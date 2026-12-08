import ast
import os
from dataclasses import replace
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from gcp_node import runtime
from gcp_node.accounting import CycleLedger
from gcp_node.sampling import CycleState, DefaultInterfacesChanged, Sample, read_guard_sample
from gcp_node.state_store import StateStore
from test_gcp_runtime import BOOT, IDENTITY, make_config


class InterfaceRenameTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / 'config'
        self.directory = runtime.ensure_private_directory(self.root / 'state')
        self.store = StateStore(self.directory)
        self.old = ['ens4', 'ens5']
        self.new = ['ens5', 'wan0']
        self.config = dict(make_config(limit=5000), interfaces=self.old, google_estimate_enabled=True)
        runtime.save_config(self.path, self.config)
        self.before = Sample(1000, BOOT, (('ens4', 2, 451), ('ens5', 3, 875)),
                             100_000_000_000, ('a' * 32, (91, 103), (95, 107)))
        self.after = Sample(1005, BOOT, (('ens5', 3, 906), ('wan0', 2, 481)), 105_000_000_000,
                            ('a' * 32, (300, 321), (311, 330)))
        self.prior = CycleState(self.before, CycleLedger(789, 123), 98)
        self.store.save(self.prior)
        self.trips = []

    def read(self, names):
        return read_guard_sample(names, route_reader=lambda: self.new, sample_reader=lambda _: self.after)

    def migrate(self, identity=IDENTITY):
        with runtime.policy_transaction(self.path):
            runtime.migrate_interface_names(self.path, self.directory, self.old, self.new,
                                             identity, sample_reader=self.read)

    def poll(self):
        return runtime.poll_once(self.path, self.directory, self.trips.append,
                                 identity_reader=lambda: IDENTITY, sample_reader=self.read)

    def test_worker_detects_rename_then_migration_retains_cursor_and_first_delta(self):
        with self.assertRaises(DefaultInterfacesChanged):
            self.poll()
        self.assertEqual(self.trips, [True])
        self.assertEqual(self.store.load(), self.prior)
        self.migrate()
        self.migrate()  # lost success response
        state = self.store.load()
        self.assertEqual(state.ledger, self.prior.ledger)
        self.assertEqual(state.sample.interfaces, (('ens5', 3, 875), ('wan0', 2, 451)))
        self.assertEqual(state.sample.timestamp, self.before.timestamp)
        self.assertIsNone(state.sample.google)
        self.assertEqual(self.trips, [True])
        self.assertEqual(runtime.load_config(self.path), dict(self.config, interfaces=self.new))
        self.assertEqual(self.poll().ledger, CycleLedger(850, 123))
        self.assertEqual(self.poll().google_estimated_tx, 98)
        self.assertEqual(self.store.load().ledger.raw_tx, 850)
        self.assertFalse(self.trips[-1])

    def test_existing_uncertainty_and_exhaustion_remain_enforced(self):
        for ledger in (CycleLedger(789, 123, True), CycleLedger(9000, 123)):
            with self.subTest(ledger=ledger):
                runtime.save_config(self.path, self.config)
                self.store.save(replace(self.prior, ledger=ledger))
                self.migrate()
                final = self.poll()
                self.assertEqual(final.ledger, ledger.observe(61))
                self.assertEqual(final.google_estimated_tx, 98)
                self.assertTrue(self.trips[-1])

    def test_replacement_reboot_counter_regression_and_incomplete_coverage(self):
        valid = self.after
        for bad in (replace(valid, boot_id='a' * 8 + BOOT[8:]),
                    replace(valid, monotonic_ns=80_000_000_000),
                    replace(valid, timestamp=3000),
                    replace(valid, interfaces=(('ens5', 3, 906), ('wan0', 9, 481))),
                    replace(valid, interfaces=(('ens5', 2, 906), ('wan0', 3, 999))),
                    replace(valid, interfaces=(('ens5', 3, 700), ('wan0', 2, 481)))):
            with self.subTest(sample=bad):
                self.after = bad
                self.store.save(self.prior)
                with self.assertRaises(ValueError):
                    self.migrate()
                self.assertEqual(self.store.load(), self.prior)
                self.assertEqual(runtime.load_config(self.path), self.config)
                self.assertEqual(self.poll(), self.prior.failed())
                self.assertTrue(self.trips[-1])
        self.after = valid
        with self.assertRaises(ValueError):
            self.migrate(identity=None)
        with self.assertRaises((DefaultInterfacesChanged, ValueError)):
            runtime.migrate_interface_names(self.path, self.directory, self.old, ['wan0'],
                                            IDENTITY, sample_reader=self.read)

    def test_retry_after_interrupted_writes_blocks_poll_and_start(self):
        for stage in ('ledger', 'final_config'):
            with self.subTest(stage=stage):
                runtime.save_config(self.path, self.config)
                self.store.save(self.prior)
                original = runtime.save_config
                def save(path, config):
                    if 'pending_interface_rename' not in config:
                        raise OSError('interrupted')
                    original(path, config)
                failure = (patch.object(StateStore, 'save', side_effect=OSError('interrupted'))
                           if stage == 'ledger' else patch.object(runtime, 'save_config', side_effect=save))
                with failure, self.assertRaises(OSError):
                    self.migrate()
                self.assertIn('pending_interface_rename', runtime.load_config(self.path))
                before = self.store.load()
                with self.assertRaisesRegex(RuntimeError, 'rename pending'):
                    self.poll()
                self.assertEqual(before, self.store.load())
                self.assertTrue(self.trips[-1])
                with self.assertRaisesRegex(RuntimeError, 'rename pending'):
                    runtime.startup_check(self.path, self.directory)
                self.migrate()
                self.assertEqual(self.poll().ledger, CycleLedger(850, 123))

    def test_competing_locks_leave_ledger_and_policy_untouched(self):
        with runtime.policy_transaction(self.path), self.assertRaises(runtime.PolicyBusy):
            self.migrate()
        with self.store.locked(), self.assertRaises(BlockingIOError):
            self.migrate()
        self.assertEqual(runtime.load_config(self.path), self.config)
        self.assertEqual(self.store.load(), self.prior)

    def test_portal_requires_session_and_explicit_confirmation_and_preserves_holds(self):
        source = Path(__file__).resolve().parents[1] / 'portal.py'
        handlers = [n for n in ast.walk(ast.parse(source.read_text(encoding='utf-8')))
                    if isinstance(n, ast.FunctionDef)
                    and n.name in ('_h_post_gcp_traffic_quota', '_apply_gcp_quota_action')]
        def migrate(path, directory, old, new, identity):
            runtime.migrate_interface_names(path, directory, old, new, identity, sample_reader=self.read)
        ns = dict(os=os, GCP_QUOTA_CONFIG_PATH=self.path, GCP_QUOTA_STATE_DIR=self.directory,
                  _gcp_discover=lambda: IDENTITY, _gcp_load_config=runtime.load_config,
                  _gcp_migrate_interface_names=migrate)
        exec(compile(ast.Module(body=handlers, type_ignores=[]), str(source), 'exec'), ns)
        handler = SimpleNamespace(reply_json=lambda code, body: (code, body), is_authenticated=lambda: False)
        self.assertEqual(ns['_h_post_gcp_traffic_quota'](handler, '')[0], 401)
        params = dict(old_interfaces=','.join(self.old), new_interfaces=','.join(self.new))
        call = lambda: ns['_apply_gcp_quota_action'](handler, 'rename', params, lambda: {'suspended': True})
        self.assertEqual(call()[0], 400)
        self.assertEqual(self.store.load(), self.prior)
        params['confirm_rename'] = 'RENAME_GCP_INTERFACES'
        status, result = call()
        self.assertEqual(status, 200)
        self.assertTrue(result['quota']['suspended'])
