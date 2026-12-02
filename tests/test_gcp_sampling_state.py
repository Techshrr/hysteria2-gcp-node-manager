import datetime
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gcp_node.accounting import CycleLedger
from gcp_node.sampling import CycleState, Sample, cycle_key, read_sample
from gcp_node.state_store import StateStore, poll

BOOT = '01234567-0123-0123-0123-0123456789ab'
BOOT2 = '11234567-0123-0123-0123-0123456789ab'


def ts(text):
    return int(datetime.datetime.fromisoformat(text).timestamp())


T = ts('2026-12-02T13:00:00+00:00')


def sample(t=T, tx=100, boot=BOOT, index=2, mono_ns=None):
    if mono_ns is None:
        mono_ns = 100_000_000_000 + (t - T) * 1_000_000_000
    return Sample(t, boot, (('ens4', index, tx),), mono_ns)


class SamplingTests(unittest.TestCase):
    def test_winter_and_summer_boundaries(self):
        self.assertEqual(cycle_key(ts('2027-01-01T07:59:59+00:00')), '2026-12')
        self.assertEqual(cycle_key(ts('2027-01-01T08:00:00+00:00')), '2027-01')
        self.assertEqual(cycle_key(ts('2027-07-01T06:59:59+00:00')), '2027-06')
        self.assertEqual(cycle_key(ts('2027-07-01T07:00:00+00:00')), '2027-07')

    def test_monotonic_and_duplicate(self):
        start = CycleState(sample(), CycleLedger(80))
        nxt = start.advance(sample(T+1, 140))
        self.assertEqual(nxt.ledger.raw_tx, 120)
        self.assertEqual(nxt.advance(nxt.sample), nxt)
        self.assertTrue(nxt.advance(sample(T, 100)).ledger.uncertain)
        self.assertTrue(nxt.advance(sample(T+1, 150)).ledger.uncertain)

    def test_wall_clock_forward_jump_cannot_reset_monthly_ledger(self):
        start = CycleState(sample(), CycleLedger(80))
        next_month = ts('2027-01-01T08:00:00+00:00')
        jumped = sample(next_month, 120, mono_ns=101_000_000_000)
        state = start.advance(jumped)
        self.assertTrue(state.ledger.uncertain)
        self.assertEqual(state.ledger.raw_tx, 80)
        self.assertEqual(state.sample, jumped)
        self.assertEqual(state.cycle, '2027-01')
        self.assertTrue(state.ledger.should_trip())

    def test_wall_clock_backward_jump_latches_uncertainty(self):
        start = CycleState(sample(), CycleLedger(80))
        state = start.advance(sample(T-60, 120, mono_ns=101_000_000_000))
        self.assertTrue(state.ledger.uncertain)
        self.assertEqual(state.ledger.raw_tx, 80)

    def test_same_wall_second_can_advance_with_monotonic_clock(self):
        start = CycleState(sample(), CycleLedger(80))
        state = start.advance(sample(T, 120, mono_ns=105_000_000_000))
        self.assertFalse(state.ledger.uncertain)
        self.assertEqual(state.ledger.raw_tx, 100)

    def test_boundary_assigns_full_delta_to_new_cycle(self):
        t = ts('2027-01-01T08:00:00+00:00')
        state = CycleState(sample(t-1), CycleLedger(900, 100)).advance(sample(t, 120))
        self.assertEqual(state.cycle, '2027-01')
        self.assertEqual(state.ledger, CycleLedger(20))

    def test_continuity_failure_latches(self):
        start = CycleState(sample(), CycleLedger(80))
        for nxt in (sample(T+1, 2, BOOT2), sample(T+1, 110, index=3), sample(T+1, 1)):
            with self.subTest(nxt=nxt):
                state = start.advance(nxt)
                self.assertTrue(state.ledger.should_trip())
                self.assertGreaterEqual(state.ledger.raw_tx, 80)
        self.assertTrue(start.failed().advance(sample(T+1, 101)).ledger.uncertain)

    def test_uncertainty_survives_cycle_reset(self):
        t = ts('2027-01-01T08:00:00+00:00')
        state = CycleState(sample(t-1), CycleLedger(900, uncertain=True)).advance(sample(t, 120))
        self.assertTrue(state.ledger.should_trip())

    def test_multiple_interfaces_no_negative_cancellation(self):
        old = Sample(T, BOOT, (('ens4', 2, 100), ('ens5', 3, 100)), 100_000_000_000)
        new = Sample(T+1, BOOT, (('ens4', 2, 1), ('ens5', 3, 150)), 101_000_000_000)
        state = CycleState(old, CycleLedger()).advance(new)
        self.assertEqual(state.ledger.raw_tx, 50)
        self.assertTrue(state.ledger.uncertain)

    def test_sysfs_reader(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            boot = root/'boot'
            boot.write_text(BOOT)
            nic = root/'ens4'
            (nic/'statistics').mkdir(parents=True)
            (nic/'ifindex').write_text('2\n')
            (nic/'statistics'/'tx_bytes').write_text('100\n')
            args = dict(sys_net=root, boot_file=boot, clock=lambda:T,
                        monotonic_clock=lambda:100_000_000_000)
            self.assertEqual(read_sample(['ens4'], **args), sample())
            for names in ([], ['..'], ['lo'], ['ens4','ens4'], ['a/b']):
                with self.assertRaises(ValueError):
                    read_sample(names, **args)
            with self.assertRaises(FileNotFoundError):
                read_sample(['ens5'], **args)
            (nic/'statistics'/'tx_bytes').write_text('-1')
            with self.assertRaises(ValueError):
                read_sample(['ens4'], **args)

    def test_unstable_ifindex(self):
        with tempfile.TemporaryDirectory() as d:
            boot = Path(d)/'boot'
            boot.write_text(BOOT)
            with patch('gcp_node.sampling._number', side_effect=[2, 100, 3]):
                with self.assertRaises(RuntimeError):
                    read_sample(['ens4'], sys_net=Path(d), boot_file=boot, clock=lambda:T)


class StoreTests(unittest.TestCase):
    def test_lock_contention_fails_without_waiting(self):
        with tempfile.TemporaryDirectory() as d:
            with StateStore(d).locked():
                with self.assertRaises(BlockingIOError):
                    with StateStore(d).locked():
                        self.fail('concurrent lock unexpectedly acquired')

    def test_roundtrip_permissions_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            store = StateStore(d)
            with store.locked():
                with self.assertRaises(FileNotFoundError):
                    store.load()
                state = CycleState(sample(), CycleLedger(200, 100, True))
                store.save(state)
                self.assertEqual(store.load(), state)
                self.assertEqual((Path(d)/'ledger.json').stat().st_mode & 0o777, 0o600)

    def test_corruption_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            store = StateStore(d)
            with store.locked():
                path = Path(d)/'ledger.json'
                path.write_text('{broken')
                path.chmod(0o600)
                with self.assertRaises(ValueError):
                    store.load()
                path.unlink()
                target = Path(d)/'target'
                target.write_text('untouched')
                path.symlink_to(target)
                with self.assertRaises(OSError):
                    store.load()
                self.assertEqual(target.read_text(), 'untouched')

    def test_unsafe_directory_and_file_modes(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o755)
            with self.assertRaises(ValueError):
                StateStore(d)
            os.chmod(d, 0o700)
            store = StateStore(d)
            with store.locked():
                store.save(CycleState(sample(), CycleLedger()))
                (Path(d)/'ledger.json').chmod(0o644)
                with self.assertRaises(ValueError):
                    store.load()

    def test_failed_replace_preserves_previous_state(self):
        with tempfile.TemporaryDirectory() as d:
            store = StateStore(d)
            with store.locked():
                old = CycleState(sample(), CycleLedger(12))
                store.save(old)
                with patch('gcp_node.state_store.os.replace', side_effect=OSError('test')):
                    with self.assertRaises(OSError):
                        store.save(old.advance(sample(T+1, 101)))
                self.assertEqual(store.load(), old)
                self.assertEqual(list(Path(d).glob('.ledger-*')), [])

    def test_poll_latches_collector_error_durably(self):
        with tempfile.TemporaryDirectory() as d:
            store = StateStore(d)
            with store.locked():
                store.save(CycleState(sample(), CycleLedger(20)))
            self.assertEqual(poll(store, lambda: sample(T+1, 110)).ledger.raw_tx, 30)
            def broken():
                raise OSError('test')
            self.assertTrue(poll(store, broken).ledger.should_trip())
            def type_error():
                raise TypeError('collector bug')
            self.assertTrue(poll(store, type_error).ledger.should_trip())
            with store.locked():
                self.assertTrue(store.load().ledger.uncertain)
            self.assertTrue(poll(store, lambda: sample(T+2, 120)).ledger.should_trip())

    def test_poll_missing_state_does_not_initialize(self):
        with tempfile.TemporaryDirectory() as d:
            store = StateStore(d)
            with self.assertRaises(FileNotFoundError):
                poll(store, sample)
            self.assertFalse((Path(d)/'ledger.json').exists())

    def test_duplicate_json_field_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            store = StateStore(d)
            with store.locked():
                path = Path(d)/'ledger.json'
                path.write_text('{"schema":1,"schema":1}')
                path.chmod(0o600)
                with self.assertRaisesRegex(ValueError, 'duplicate'):
                    store.load()


if __name__ == '__main__':
    unittest.main()
