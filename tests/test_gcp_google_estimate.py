import ipaddress
import json
from pathlib import Path
import tempfile
import unittest

from gcp_node.accounting import CycleLedger
from gcp_node.runtime import default_config, quota_status, validate_config
from gcp_node.sampling import (
    CycleState, Sample, google_service_ranges, _google_rules,
    _google_counter, _google_ifaces, _GOOGLE_TABLE, _GOOGLE_PREFIX,
    read_google_estimate_sample,
)
from gcp_node.state_store import StateStore

BOOT = '01234567-0123-0123-0123-0123456789ab'
EPOCH = '0123456789abcdef' * 2


def feed(*nets):
    return json.dumps({'prefixes': [
        {('ipv6Prefix' if ':' in net else 'ipv4Prefix'): net} for net in nets
    ]}).encode()


class GoogleEstimateTests(unittest.TestCase):
    def test_official_difference_handles_both_families_and_cloud_overlap(self):
        result = google_service_ranges(feed('8.8.8.0/24', '2001:4860::/32'),
                                       feed('8.8.8.0/25', '2001:4860::/33'))
        self.assertEqual(tuple(map(str, result)), ('8.8.8.128/25', '2001:4860:8000::/33'))
        for bad in (b'{}', feed('8.8.8.0/24'), feed('0.0.0.0/0', '2001:4860::/32'),
                    feed('8.8.8.1/24', '2001:4860::/32')):
            with self.assertRaises(ValueError):
                google_service_ranges(bad, feed('8.8.8.0/25', '2001:4860::/33'))

    def test_rules_are_counter_only_and_validate_interfaces(self):
        ranges = tuple(map(ipaddress.ip_network, ('8.8.8.128/25', '2001:4860:8000::/33')))
        rules = _google_rules(['ens4'], ranges, epoch=EPOCH, expiry=2000).decode()
        self.assertIn('hook egress device "ens4"', rules)
        self.assertIn('ip daddr @g4 counter name c0', rules)
        self.assertIn('ip6 daddr @g6 counter name c0', rules)
        self.assertNotIn('drop', rules)
        self.assertNotIn('flush ruleset', rules)
        with self.assertRaises(ValueError):
            _google_rules(['ens4";flush ruleset'], ranges, epoch=EPOCH, expiry=2000)

    def test_counter_table_requires_owner_epoch_and_complete_interface_set(self):
        _, digest = _google_ifaces(['ens4'])
        table = {'family': 'netdev', 'name': _GOOGLE_TABLE,
                 'comment': _GOOGLE_PREFIX + EPOCH + ':2000:' + digest}
        counter = {'family': 'netdev', 'table': _GOOGLE_TABLE, 'name': 'c0', 'bytes': 123}
        rows = [{'table': table}, {'counter': counter}]
        run = lambda *a: json.dumps({'nftables': rows}).encode()
        self.assertEqual(_google_counter(['ens4'], run=run, clock=lambda: 1000), (EPOCH, (123,)))
        self.assertIsNone(_google_counter(['ens4'], run=run, clock=lambda: 2000))
        self.assertIsNone(_google_counter(['ens4', 'ens5'], run=run, clock=lambda: 1000))
        rows.append({'counter': counter})
        with self.assertRaises(ValueError):
            _google_counter(['ens4'], run=run, clock=lambda: 1000)
        rows.pop()
        table['comment'] = 'foreign'
        with self.assertRaises(ValueError):
            _google_counter(['ens4'], run=run, clock=lambda: 1000)

    def test_counter_failure_keeps_raw_sample(self):
        raw = Sample(1000, BOOT, (('ens4', 2, 100),), 1000)
        def unavailable(_):
            raise OSError('fixture unavailable')
        self.assertIs(read_google_estimate_sample(['ens4'], raw_reader=lambda _: raw,
                                                 counter_reader=unavailable), raw)
        readings = iter(((EPOCH, (10,)), (EPOCH, (12,))))
        observed = read_google_estimate_sample(['ens4'], raw_reader=lambda _: raw,
                                               counter_reader=lambda _: next(readings))
        self.assertEqual(observed.google, (EPOCH, (10,), (12,)))

    def test_bracketed_estimate_and_raw_mode_use_distinct_totals(self):
        def sample(t, raw, before=None, after=None, epoch=EPOCH):
            g = None if before is None else (epoch, (before,), (after,))
            return Sample(t, BOOT, (('ens4', 2, raw),), t * 1_000_000_000, g)
        initial = CycleState(sample(1000, 100, 5, 10), CycleLedger())
        state = initial.advance(sample(1005, 200, 60, 65))
        self.assertEqual((state.ledger.raw_tx, state.google_estimated_tx), (100, 50))
        strict = default_config()
        estimated = dict(strict, google_estimate_enabled=True)
        self.assertEqual(quota_status(strict, state)['used_bytes'], 100)
        self.assertEqual(quota_status(estimated, state)['used_bytes'], 50)
        # Missing counters, resets, generation changes, and impossible deltas
        # never produce new deductions. The default mode always counts raw.
        for newer in (sample(1010, 210), sample(1010, 210, 1, 2),
                      sample(1010, 210, 100, 110),
                      sample(1010, 210, 70, 75, 'f' * 32),
                      sample(1036, 210, 70, 75)):
            advanced = state.advance(newer)
            self.assertEqual(advanced.google_estimated_tx, 50)
            self.assertEqual(quota_status(strict, advanced)['used_bytes'], 110)
        # Legacy informational candidates never become deductible.
        legacy = CycleState(sample(1000, 100), CycleLedger(100, 99))
        self.assertEqual(quota_status(estimated, legacy)['used_bytes'], 100)
        with self.assertRaises(ValueError):
            validate_config(dict(strict, google_estimate_enabled='true'))
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            with store.locked():
                store.save(state)
                self.assertEqual(store.load(), state)
                store.save(legacy)
                self.assertEqual(store.load(), legacy)
                self.assertEqual(json.loads((Path(tmp) / 'ledger.json').read_text())['schema'], 2)


if __name__ == '__main__':
    unittest.main()
