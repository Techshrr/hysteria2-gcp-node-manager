from pathlib import Path
import tempfile
import unittest

from gcp_node.accounting import CycleLedger
from gcp_node.compute_api import NetworkTierStatus
from gcp_node.discovery import ComputeIdentity
from gcp_node.sampling import Sample, default_egress_interfaces, read_guard_sample
from gcp_node.runtime import (
    build_config, default_config, ensure_private_directory, initialize_state,
    load_config, poll_once, quota_status, read_status, reset_state, save_config,
    policy_transaction, PolicyBusy, startup_check,
)

BOOT = '01234567-0123-0123-0123-0123456789ab'
IDENTITY = ComputeIdentity('test-project', '123', '12345678', 'us-west1-b',
                           'us-west1', 'e2-micro', 'node-one')
TIER = NetworkTierStatus(123, 'test-project', 'us-west1-b', 'node-one',
                         '12345678', ('STANDARD',), 'verified')


def sample(tx, timestamp=1000):
    monotonic_ns = 100_000_000_000 + (timestamp - 1000) * 1_000_000_000
    return Sample(timestamp, BOOT, (('ens4', 2, tx),), monotonic_ns)


def make_config(limit=100, enabled=True):
    return build_config(IDENTITY, TIER, ['ens4'], limit_bytes=limit, enabled=enabled)


class GcpRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.config_dir = self.root / 'config'
        self.config_dir.mkdir(mode=0o700)
        self.state_dir = self.root / 'state'
        ensure_private_directory(self.state_dir)
        self.config_path = self.config_dir / 'gcp.json'

    def tearDown(self):
        self.temp.cleanup()

    def test_build_config_requires_verified_standard_tier(self):
        premium = NetworkTierStatus(123, 'test-project', 'us-west1-b', 'node-one',
                                    '12345678', ('PREMIUM',), 'verified')
        mixed = NetworkTierStatus(123, 'test-project', 'us-west1-b', 'node-one',
                                  '12345678', ('PREMIUM', 'STANDARD'), 'mixed')
        for tier in (premium, mixed):
            with self.subTest(tier=tier):
                config = build_config(IDENTITY, tier, ['ens4'], limit_bytes=100)
                self.assertFalse(config['enabled'])
                with self.assertRaises(ValueError):
                    build_config(IDENTITY, tier, ['ens4'], limit_bytes=100, enabled=True)
        valid = build_config(IDENTITY, TIER, ['ens4'], limit_bytes=100, enabled=True)
        self.assertTrue(valid['enabled'])
        wrong_identity = NetworkTierStatus(123, 'other-project', 'us-west1-b', 'node-one',
                                           '12345678', ('STANDARD',), 'verified')
        with self.assertRaises(ValueError):
            build_config(IDENTITY, wrong_identity, ['ens4'], limit_bytes=100, enabled=True)

    def test_config_roundtrip_and_private_permissions(self):
        config = make_config(enabled=False)
        save_config(self.config_path, config)
        self.assertEqual(load_config(self.config_path), config)
        self.assertEqual(self.config_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(default_config()['limit_bytes'], 195 * 1024 ** 3)

    def test_config_rejects_symlink_duplicate_fields_and_unsafe_directory(self):
        config = make_config(enabled=False)
        save_config(self.config_path, config)
        target = self.root / 'target'
        target.write_text('untouched')
        self.config_path.unlink()
        self.config_path.symlink_to(target)
        with self.assertRaises(OSError):
            load_config(self.config_path)
        self.config_path.unlink()
        self.config_path.write_text('{"schema":1,"schema":1}')
        self.config_path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            load_config(self.config_path)
        self.config_path.unlink()
        self.config_dir.chmod(0o755)
        with self.assertRaises(ValueError):
            save_config(self.config_path, config)

    def test_initialize_baseline_and_poll_trip(self):
        config = make_config(limit=10)
        save_config(self.config_path, config)
        baseline = initialize_state(config, self.state_dir, sample_reader=lambda names: sample(100))
        self.assertEqual(baseline.ledger, CycleLedger())
        self.assertEqual(read_status(self.config_path, self.state_dir, clock=lambda: 1000,
                                     boot_reader=lambda: BOOT)['status'], 'monitoring')
        trips = []
        state = poll_once(self.config_path, self.state_dir, trips.append,
                          sample_reader=lambda names: sample(110, 1001))
        self.assertEqual(state.ledger.raw_tx, 10)
        self.assertEqual(trips, [True])
        status = read_status(self.config_path, self.state_dir)
        self.assertEqual(status['used_bytes'], 10)
        self.assertEqual(status['remaining_bytes'], 0)

    def test_collector_error_latches_uncertainty_and_trips(self):
        config = make_config()
        save_config(self.config_path, config)
        initialize_state(config, self.state_dir, sample_reader=lambda names: sample(100))
        trips = []
        state = poll_once(self.config_path, self.state_dir, trips.append,
                          sample_reader=lambda names: (_ for _ in ()).throw(OSError('sysfs failed')))
        self.assertTrue(state.ledger.uncertain)
        self.assertEqual(trips, [True])

    def test_identity_mismatch_latches_uncertainty(self):
        config = make_config()
        save_config(self.config_path, config)
        initialize_state(config, self.state_dir, sample_reader=lambda names: sample(100))
        other = ComputeIdentity('other-project', '123', '12345678', 'us-west1-b',
                                'us-west1', 'e2-micro', 'node-one')
        trips = []
        state = poll_once(self.config_path, self.state_dir, trips.append,
                          sample_reader=lambda names: sample(110, 1001),
                          identity_reader=lambda: other)
        self.assertTrue(state.ledger.uncertain)
        self.assertEqual(trips, [True])

    def test_missing_baseline_fails_closed_without_zero_initialization(self):
        config = make_config()
        save_config(self.config_path, config)
        trips = []
        with self.assertRaises(FileNotFoundError):
            poll_once(self.config_path, self.state_dir, trips.append,
                      sample_reader=lambda names: sample(100))
        self.assertEqual(trips, [True])
        self.assertFalse((self.state_dir / 'ledger.json').exists())

    def test_duplicate_baseline_is_not_silently_reset(self):
        config = make_config()
        initialize_state(config, self.state_dir, sample_reader=lambda names: sample(100))
        with self.assertRaises(FileExistsError):
            initialize_state(config, self.state_dir, sample_reader=lambda names: sample(200))

    def test_missing_state_is_not_reported_as_zero_usage(self):
        config = make_config()
        save_config(self.config_path, config)
        status = read_status(self.config_path, self.state_dir)
        self.assertEqual(status['status'], 'baseline_required')
        self.assertIsNone(status['used_bytes'])
        self.assertTrue(status['tripped'])

    def test_policy_transaction_serializes_operations_and_refuses_symlink(self):
        with policy_transaction(self.config_path):
            with self.assertRaises(PolicyBusy):
                with policy_transaction(self.config_path):
                    self.fail('concurrent policy lock acquired')
        lock = self.config_dir / '.gcp-policy.lock'
        self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
        lock.unlink()
        lock.symlink_to(self.root / 'missing')
        with self.assertRaises(OSError):
            with policy_transaction(self.config_path):
                self.fail('symlink lock acquired')

    def test_startup_check_accounts_pending_delta_without_mutating_ledger(self):
        config = make_config(limit=100)
        save_config(self.config_path, config)
        initialize_state(config, self.state_dir, sample_reader=lambda _: sample(100))
        ledger = self.state_dir / 'ledger.json'
        before = ledger.read_bytes()
        result = startup_check(self.config_path, self.state_dir,
                               sample_reader=lambda _: sample(199, 1001), clock=lambda: 1001)
        self.assertEqual(result['prospective_used_bytes'], 99)
        self.assertEqual(ledger.read_bytes(), before)
        with self.assertRaisesRegex(RuntimeError, 'exceeded'):
            startup_check(self.config_path, self.state_dir,
                          sample_reader=lambda _: sample(200, 1001), clock=lambda: 1001)
        self.assertEqual(ledger.read_bytes(), before)

    def test_startup_check_rejects_stale_sample_counter_reset_reboot_and_duplicate(self):
        config = make_config()
        save_config(self.config_path, config)
        initialize_state(config, self.state_dir, sample_reader=lambda _: sample(100))
        for current, now in (
            (sample(101, 1001), 1001 + 21600),
            (sample(99, 1001), 1001),
            (Sample(1001, '11234567-0123-0123-0123-0123456789ab',
                    (('ens4', 2, 101),), 101_000_000_000), 1001),
            (sample(100), 1000),
            (sample(101, 1001), 1020),
        ):
            with self.subTest(current=current, now=now), self.assertRaises(RuntimeError):
                startup_check(self.config_path, self.state_dir,
                              sample_reader=lambda _: current, clock=lambda: now)
        self.assertEqual(read_status(self.config_path, self.state_dir)['used_bytes'], 0)

    def test_local_tier_record_does_not_expire_or_require_cloud_authorization(self):
        config = make_config(limit=100)
        save_config(self.config_path, config)
        now = 1000 + 30 * 86400
        initialize_state(config, self.state_dir, sample_reader=lambda _: sample(100, now))
        result = startup_check(self.config_path, self.state_dir,
                               sample_reader=lambda _: sample(101, now + 1), clock=lambda: now + 1)
        self.assertEqual(result['prospective_used_bytes'], 1)
        self.assertEqual(read_status(self.config_path, self.state_dir, clock=lambda: now,
                                     boot_reader=lambda: BOOT)['status'], 'monitoring')
        save_config(self.config_path, dict(config, tier_checked_at=now + 100))
        with self.assertRaisesRegex(RuntimeError, 'local network-tier record'):
            startup_check(self.config_path, self.state_dir,
                          sample_reader=lambda _: sample(101, now + 1), clock=lambda: now + 1)

    def test_startup_check_refuses_stale_durable_collector_even_with_fresh_counters(self):
        config = make_config(limit=100)
        save_config(self.config_path, config)
        initialize_state(config, self.state_dir, sample_reader=lambda _: sample(100))
        before = (self.state_dir / 'ledger.json').read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'durable collector sample is stale'):
            startup_check(self.config_path, self.state_dir,
                          sample_reader=lambda _: sample(101, 1031), clock=lambda: 1031)
        self.assertEqual((self.state_dir / 'ledger.json').read_bytes(), before)

    def test_startup_check_disabled_is_explicit_and_missing_state_refused(self):
        save_config(self.config_path, make_config(enabled=False))
        self.assertFalse(startup_check(self.config_path, self.state_dir)['enabled'])
        save_config(self.config_path, make_config())
        with self.assertRaises(FileNotFoundError):
            startup_check(self.config_path, self.state_dir, clock=lambda: 1001)

    def test_default_route_discovery_and_guarded_sampling(self):
        ipv4, ipv6 = self.root / 'route4', self.root / 'route6'
        ipv4.write_text('Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n'
                        'ens4 00000000 0100000A 0003 0 0 100 00000000 0 0 0\n'
                        'ens5 00000000 0100000A 0003 0 0 200 00000000 0 0 0\n'
                        'ens6 00000000 00000000 0201 0 0 200 00000000 0 0 0\n')
        ipv6.write_text('0' * 32 + ' 00 ' + '0' * 32 + ' 00 ' + '0' * 32 +
                        ' ffffffff 00000001 00000000 00200200 lo\n')
        routes = lambda: default_egress_interfaces(ipv4=ipv4, ipv6=ipv6)
        self.assertEqual(routes(), ['ens4', 'ens5'])
        with self.assertRaisesRegex(RuntimeError, 'differ from default egress'):
            read_guard_sample(['ens4'], route_reader=routes,
                              sample_reader=lambda _: self.fail('partial coverage sampled'))
        current = Sample(1001, BOOT, (('ens4', 2, 110), ('ens5', 3, 20)), 101_000_000_000)
        self.assertEqual(read_guard_sample(['ens4', 'ens5'], route_reader=routes,
                                          sample_reader=lambda _: current), current)
        changing = iter((['ens4', 'ens5'], ['ens4']))
        with self.assertRaisesRegex(RuntimeError, 'changed during'):
            read_guard_sample(['ens4', 'ens5'], route_reader=lambda: next(changing),
                              sample_reader=lambda _: current)
        ipv6.unlink()
        with self.assertRaises(OSError):
            routes()

    def test_route_drift_latches_uncertainty_and_blocks_start(self):
        config = make_config()
        save_config(self.config_path, config)
        initialize_state(config, self.state_dir, sample_reader=lambda _: sample(100))
        def guarded(names):
            return read_guard_sample(names, route_reader=lambda: ['ens4', 'ens5'],
                                     sample_reader=lambda _: sample(110, 1001))
        trips = []
        with self.assertRaisesRegex(RuntimeError, 'default egress'):
            startup_check(self.config_path, self.state_dir,
                          sample_reader=guarded, clock=lambda: 1001)
        result = poll_once(self.config_path, self.state_dir, trips.append, sample_reader=guarded)
        self.assertTrue(result.ledger.uncertain)
        self.assertEqual(trips, [True])
        self.assertEqual(read_status(self.config_path, self.state_dir)['used_bytes'], 0)

    def test_optional_startup_guard_only_allows_no_evidence_or_valid_policy(self):
        from gcp_node.runtime import enforce_optional_startup_guard
        self.state_dir.rmdir()
        kwargs = dict(config_path=self.config_path, state_directory=self.state_dir)
        enforce_optional_startup_guard(**kwargs)
        self.state_dir.mkdir(mode=0o700)
        with self.assertRaises(SystemExit):
            enforce_optional_startup_guard(**kwargs)
        save_config(self.config_path, make_config(enabled=False))
        enforce_optional_startup_guard(**kwargs)
        self.config_path.unlink()
        self.config_path.symlink_to(self.root / 'missing')
        with self.assertRaises(SystemExit):
            enforce_optional_startup_guard(**kwargs)

    def test_status_does_not_advertise_stale_or_previous_boot_evidence(self):
        config = make_config()
        save_config(self.config_path, config)
        initialize_state(config, self.state_dir, sample_reader=lambda _: sample(100))
        poll_once(self.config_path, self.state_dir, lambda _: None,
                  sample_reader=lambda _: sample(120, 1001))
        ledger = self.state_dir / 'ledger.json'
        before = ledger.read_bytes()
        good = read_status(self.config_path, self.state_dir, clock=lambda: 1001,
                           boot_reader=lambda: BOOT)
        self.assertEqual(good['status'], 'monitoring')
        self.assertEqual(good['remaining_bytes'], 80)
        for now, boot in ((1032, BOOT), (1000, BOOT), (1001, 'different-boot')):
            with self.subTest(now=now, boot=boot):
                status = read_status(self.config_path, self.state_dir, clock=lambda: now,
                                     boot_reader=lambda: boot)
                self.assertEqual(status['status'], 'evidence_stale')
                self.assertTrue(status['tripped'])
                self.assertTrue(status['uncertain'])
                self.assertEqual(status['used_bytes'], 20)
                self.assertIsNone(status['remaining_bytes'])
        self.assertEqual(ledger.read_bytes(), before)

    def test_reboot_preserves_usage_and_latches_uncertainty_until_explicit_reset(self):
        config = make_config()
        save_config(self.config_path, config)
        initialize_state(config, self.state_dir, sample_reader=lambda _: sample(100))
        trips = []
        poll_once(self.config_path, self.state_dir, trips.append,
                  sample_reader=lambda _: sample(140, 1001))
        reboot = '11234567-0123-0123-0123-0123456789ab'
        after = Sample(1002, reboot, (('ens4', 2, 3),), 1_000_000_000)
        with self.assertRaisesRegex(RuntimeError, 'continuity uncertain'):
            startup_check(self.config_path, self.state_dir, clock=lambda: 1002,
                          sample_reader=lambda _: after)
        state = poll_once(self.config_path, self.state_dir, trips.append,
                          sample_reader=lambda _: after)
        self.assertEqual(state.ledger.raw_tx, 40)
        self.assertTrue(state.ledger.uncertain)
        later = Sample(1003, reboot, (('ens4', 2, 8),), 2_000_000_000)
        state = poll_once(self.config_path, self.state_dir, trips.append,
                          sample_reader=lambda _: later)
        self.assertEqual(state.ledger.raw_tx, 45)
        self.assertTrue(state.ledger.uncertain)
        self.assertEqual(trips, [False, True, True])
        status = read_status(self.config_path, self.state_dir, clock=lambda: 1003,
                             boot_reader=lambda: reboot)
        self.assertEqual(status['status'], 'uncertain')
        self.assertIsNone(status['remaining_bytes'])

    def test_manual_reset_requires_explicit_confirmation(self):
        config = make_config()
        state = initialize_state(config, self.state_dir, sample_reader=lambda names: sample(100))
        with self.assertRaises(PermissionError):
            reset_state(config, self.state_dir, sample_reader=lambda names: sample(200))
        reset = reset_state(config, self.state_dir, confirmed=True,
                            sample_reader=lambda names: sample(200, 1001))
        self.assertEqual(reset.ledger, CycleLedger())
        self.assertEqual(reset.sample.tx_bytes if hasattr(reset.sample, 'tx_bytes') else reset.sample.interfaces[0][2], 200)


if __name__ == '__main__':
    unittest.main()
