import ast
import contextlib
import os
import tempfile
from types import SimpleNamespace
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PORTAL = ROOT / 'portal.py'
ASSETS = ROOT / 'portal_assets.py'


class GcpPortalIntegrationTests(unittest.TestCase):
    def test_portal_import_and_generated_unit_are_valid(self):
        # A parse-only check cannot detect a module-level forward reference.
        result = subprocess.run(
            [sys.executable, '-B', '-c',
             "import portal; assert ('IPAddressDeny=' + ' '.join(portal.PRIVATE_REJECT_RULES)) in portal.GOST_UNIT_CONTENT.splitlines()"],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_all_new_proxy_unit_templates_use_the_same_startup_gate(self):
        import portal
        units = (portal.GOST_UNIT_CONTENT, portal.XRAY_UNIT_CONTENT,
                 portal.ANYTLS_UNIT_CONTENT, portal.TUIC_UNIT_CONTENT)
        def guard(text):
            lines = [line for line in text.splitlines()
                     if line.startswith('ExecStartPre=') and 'enforce_startup_guard' in line]
            self.assertEqual(len(lines), 1)
            return lines[0]
        expected = guard(units[0])
        for unit in units[1:]:
            self.assertEqual(guard(unit), expected)
        installer = (ROOT / 'install.sh').read_text(encoding='utf-8')
        installer_guards = [line for line in installer.splitlines()
                            if line.startswith('ExecStartPre=') and 'enforce_startup_guard' in line]
        self.assertEqual(installer_guards, [expected, expected])
        self.assertEqual(guard((ROOT / 'awgctl.sh').read_text(encoding='utf-8')), expected)
        for marker in ('.signed-portal-maintenance.json', '.signed-portal-update.json',
                       '.signed-portal-proxy-hold.json', 'gcp-node-manager.json',
                       'gcp-node-manager-state'):
            self.assertIn('/etc/hysteria/' + marker, expected)

    def test_gcp_reason_survives_suspend_state_normalization(self):
        source = PORTAL.read_text(encoding='utf-8')
        tree = ast.parse(source)
        nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name in ('suspend_state', 'suspend_reasons')]
        namespace = {
            'TRAFFIC_SUSPEND_REASONS': ('controller', 'local_quota', 'gcp_quota'),
            'TRAFFIC_SUSPEND_UNIT_RE': re.compile(r'^[A-Za-z0-9_.@:-]+$'),
        }
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(PORTAL), 'exec'), namespace)
        state = namespace['suspend_state']({
            'traffic_suspend': {
                'suspended': True, 'units': ['hysteria-server'],
                'reasons': ['controller', 'gcp_quota', 'gcp_quota'],
            }
        })
        self.assertEqual(state['reasons'], ['controller', 'gcp_quota'])
        self.assertEqual(namespace['suspend_reasons'](state), ['controller', 'gcp_quota'])

    def test_gcp_routes_worker_and_startup_reapply_are_wired(self):
        source = PORTAL.read_text(encoding='utf-8')
        self.assertIn("prefix + 'gcp-traffic-quota'", source)
        self.assertIn("subpath.split('?', 1)[0] == 'gcp-traffic-quota'", source)
        self.assertIn("name=\"portal-gcp-quota-enforcer\"", source)
        self.assertIn("any(_r in ('local_quota', 'gcp_quota') for _r in _raw_reasons)", source)
        self.assertIn("_gcp_poll_once(", source)
        self.assertIn("identity_reader=_gcp_worker_identity", source)
        self.assertGreaterEqual(source.count('with _gcp_policy_transaction(GCP_QUOTA_CONFIG_PATH):'), 2)
        self.assertIn('def _apply_gcp_quota_action(self, action, params, _status_payload):', source)

    def test_missing_config_with_retained_state_refuses_actions_and_trips_worker(self):
        tree = ast.parse(PORTAL.read_text(encoding='utf-8'))
        nodes = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
                 and n.name in ('_apply_gcp_quota_action', 'gcp_traffic_quota_worker')]
        self.assertEqual(len(nodes), 2)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            state = root / 'state'
            state.mkdir()
            (state / 'ledger.json').write_bytes(b'original evidence')
            trips = []
            def fail_poll(*args, **kwargs):
                raise FileNotFoundError('missing configuration')
            def stop_loop(_):
                raise StopIteration
            ns = dict(os=os, sys=sys, GCP_QUOTA_CONFIG_PATH=root / 'config',
                      GCP_QUOTA_STATE_DIR=state, _GCP_RUNTIME_AVAILABLE=True,
                      _gcp_policy_transaction=lambda _: contextlib.nullcontext(),
                      _GCPPolicyBusy=type('PolicyBusy', (Exception,), {}),
                      _gcp_poll_once=fail_poll, _gcp_apply_suspension=trips.append,
                      _gcp_worker_identity=lambda: None,
                      time=SimpleNamespace(sleep=stop_loop))
            exec(compile(ast.Module(body=nodes, type_ignores=[]), str(PORTAL), 'exec'), ns)
            handler = SimpleNamespace(reply_json=lambda code, body: (code, body))
            for action in ('check', 'enable', 'disable', 'reset'):
                status, _ = ns['_apply_gcp_quota_action'](handler, action, {}, lambda: {})
                self.assertEqual(status, 409)
            with self.assertRaises(StopIteration):
                ns['gcp_traffic_quota_worker']()
            self.assertEqual(trips, [True] * 5)
            self.assertFalse((root / 'config').exists())
            self.assertEqual((state / 'ledger.json').read_bytes(), b'original evidence')

    def test_enable_cannot_reinitialize_missing_historical_ledger(self):
        from gcp_node.runtime import default_config
        tree = ast.parse(PORTAL.read_text(encoding='utf-8'))
        node = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
                    and n.name == '_apply_gcp_quota_action')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            config_path = root / 'config'
            config_path.touch()
            state = root / 'state'
            state.mkdir()
            config = dict(default_config(), network_tier='STANDARD', identity={'fixture': True})
            trips = []
            ns = dict(os=os, GCP_QUOTA_CONFIG_PATH=config_path, GCP_QUOTA_STATE_DIR=state,
                      _gcp_load_config=lambda _: config, _gcp_discover=lambda: object(),
                      _gcp_identity_matches=lambda *_: True, _gcp_default_egress_interfaces=lambda: ['ens4'],
                      _GCP_GIB=1024 ** 3, _gcp_validate_config=lambda _: None,
                      _gcp_apply_suspension=trips.append)
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(PORTAL), 'exec'), ns)
            handler = SimpleNamespace(reply_json=lambda code, body: (code, body))
            ns['_gcp_default_egress_interfaces'] = lambda: ['ens4', 'ens5']
            status, _ = ns['_apply_gcp_quota_action'](
                handler, 'enable', {'interfaces': ['ens4'], 'limit_gib': 195}, lambda: {})
            self.assertEqual(status, 400)
            self.assertEqual(trips, [])
            ns['_gcp_default_egress_interfaces'] = lambda: ['ens4']
            for enabled in (False, True):
                config['enabled'] = enabled
                status, _ = ns['_apply_gcp_quota_action'](
                    handler, 'enable', {'interfaces': ['ens4'], 'limit_gib': 195}, lambda: {})
                self.assertEqual(status, 409)
            self.assertEqual(trips, [True, True])
            self.assertFalse((state / 'ledger.json').exists())

    def test_local_tier_confirmation_and_existing_ledger_are_independent_of_cloud_api(self):
        from gcp_node.compute_api import read_network_tier
        from gcp_node.runtime import default_config, build_config, identity_matches, save_config, load_config
        from test_gcp_runtime import IDENTITY
        tree = ast.parse(PORTAL.read_text(encoding='utf-8'))
        node = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
                    and n.name == '_apply_gcp_quota_action')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / 'config'
            state = root / 'state'
            trips = []
            ns = dict(os=os, GCP_QUOTA_CONFIG_PATH=path, GCP_QUOTA_STATE_DIR=state,
                      _gcp_default_config=default_config, _gcp_load_config=load_config,
                      _gcp_save_config=save_config, _gcp_discover=lambda: IDENTITY,
                      _gcp_identity_matches=identity_matches,
                      _gcp_read_network_tier=read_network_tier, _gcp_build_config=build_config,
                      _gcp_apply_suspension=trips.append)
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(PORTAL), 'exec'), ns)
            handler = SimpleNamespace(reply_json=lambda code, body: (code, body))
            call = lambda action, params: ns['_apply_gcp_quota_action'](
                handler, action, params, lambda: load_config(path))
            self.assertEqual(call('check', {})[0], 200)
            self.assertEqual(load_config(path)['network_tier'], 'UNKNOWN')
            self.assertEqual(call('enable', {})[0], 409)
            self.assertEqual(call('check', {'confirm_standard': 'false'})[0], 400)
            self.assertEqual(call('check', {'confirm_standard': 'true'})[0], 200)
            config = load_config(path)
            self.assertEqual(config['network_tier'], 'STANDARD')
            config.update(enabled=True, interfaces=['ens4'])
            save_config(path, config)
            state.mkdir()
            ledger = state / 'ledger.json'
            ledger.write_bytes(b'original ledger')
            self.assertEqual(call('check', {})[0], 200)
            self.assertEqual(load_config(path), config)
            self.assertEqual(call('check', {'confirm_standard': True})[0], 200)
            self.assertTrue(load_config(path)['enabled'])
            self.assertEqual(ledger.read_bytes(), b'original ledger')
            self.assertEqual(trips, [])

    def test_local_quota_full_action_lifecycle_preserves_other_stop_reasons(self):
        import copy
        import threading
        import time
        from datetime import datetime, timezone
        from gcp_node.accounting import GIB
        from gcp_node.compute_api import read_network_tier
        from gcp_node.runtime import (
            build_config, default_config, identity_matches, initialize_state,
            ensure_private_directory, load_config, save_config, validate_config,
            poll_once, read_status, reset_state,
        )
        from gcp_node.state_store import StateStore
        from gcp_node.sampling import Sample
        from test_gcp_runtime import IDENTITY, BOOT

        # Actual portal actions, actual suspension adapter and durable ledger.
        # Only cloud identity, counters, clock and systemctl are isolated fixtures.
        tree = ast.parse(PORTAL.read_text(encoding='utf-8'))
        names = {'suspend_state', 'suspend_reasons', 'set_traffic_suspension',
                 '_set_traffic_suspension', '_gcp_apply_suspension', '_apply_gcp_quota_action'}
        nodes = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in names]
        self.assertEqual(len(nodes), len(names))
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path, state = root / 'config', root / 'state'
            data = {}
            units = {'hysteria-server': True}
            calls = []
            boundary = int(datetime(2026, 12, 1, 8, tzinfo=timezone.utc).timestamp())
            first = boundary - 100
            current = [first, 100]
            bad_sample = [False]
            def sample(_):
                if bad_sample[0]:
                    raise OSError('fixture counter read failure')
                timestamp, tx = current
                return Sample(timestamp, BOOT, (('ens4', 2, tx),),
                              (1000 + timestamp - first) * 1_000_000_000)
            def systemctl(args, **kwargs):
                calls.append(tuple(args))
                if args[1] in ('start', 'stop'):
                    units[args[2]] = args[1] == 'start'
                return SimpleNamespace(returncode=0)
            def poll(config, directory, callback, **kwargs):
                return poll_once(config, directory, callback, sample_reader=sample, **kwargs)
            def save():
                (root / 'portal.json').write_text(__import__('json').dumps(data))
            ns = dict(os=os, sys=sys, data=data, data_lock=threading.RLock(),
                      traffic_suspend_lock=threading.Lock(), _suspend_call_ctx={'reason': 'controller'},
                      copy=copy, time=SimpleNamespace(time=lambda: current[0]), re=re,
                      TRAFFIC_SUSPEND_REASONS=('controller', 'local_quota', 'gcp_quota'),
                      TRAFFIC_SUSPEND_UNIT_RE=re.compile(r'^[A-Za-z0-9_.@:-]+
        from gcp_node.release_update import proxy_release_policy
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            portal = root / 'portal.json'
            portal.write_text('{}')
            portal.chmod(0o600)
            self.assertIsNone(proxy_release_policy(root))
            (root / 'gcp-node-manager-state').mkdir(mode=0o700)
            for allow_gcp in (False, True):
                self.assertEqual(proxy_release_policy(root, allow_gcp_enabled=allow_gcp),
                                 'gcp_configuration_missing_with_retained_state')

    def test_gcp_stop_does_not_restart_proxy_after_persistence_failure(self):
        import copy
        import threading
        import time
        tree = ast.parse(PORTAL.read_text(encoding='utf-8'))
        names = {'suspend_state', 'suspend_reasons', 'set_traffic_suspension',
                 '_set_traffic_suspension', '_gcp_apply_suspension'}
        nodes = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in names]
        self.assertEqual(len(nodes), len(names))
        for error_type in (OSError, type('AtomicWriteDurabilityError', (OSError,), {})):
            with self.subTest(error=error_type):
                data = {}
                context = {'reason': 'controller'}
                units = {'hysteria-server': True}
                calls, writes = [], []
                def systemctl(args, **kwargs):
                    calls.append(tuple(args))
                    if args[1] in ('start', 'stop'):
                        units[args[2]] = args[1] == 'start'
                    return SimpleNamespace(returncode=0)
                def save():
                    writes.append(copy.deepcopy(data))
                    if len(writes) == 1:
                        raise error_type('fixture write failure')
                ns = dict(data=data, data_lock=threading.RLock(),
                          traffic_suspend_lock=threading.Lock(), _suspend_call_ctx=context,
                          copy=copy, time=time, re=re,
                          TRAFFIC_SUSPEND_REASONS=('controller', 'local_quota', 'gcp_quota'),
                          TRAFFIC_SUSPEND_UNIT_RE=re.compile(r'^[A-Za-z0-9_.@:-]+$'),
                          TRAFFIC_SUSPEND_UNITS=('hysteria-server',),
                          _unit_active=lambda unit: units.get(unit, False),
                          subprocess=SimpleNamespace(run=systemctl, SubprocessError=RuntimeError),
                          AtomicWriteDurabilityError=(error_type if error_type is not OSError
                                                      else type('DurabilityError', (OSError,), {})),
                          ANYTLS_SERVICE='hy2-anytls', TUIC_SERVICE='hy2-tuic',
                          save_data=save)
                exec(compile(ast.Module(body=nodes, type_ignores=[]), str(PORTAL), 'exec'), ns)
                with self.assertRaises(error_type):
                    ns['_gcp_apply_suspension'](True)
                self.assertFalse(units['hysteria-server'])
                self.assertTrue(context['gcp_save_pending'])
                self.assertEqual(data['traffic_suspend']['units'], ['hysteria-server'])
                self.assertEqual(data['traffic_suspend']['reasons'], ['gcp_quota'])
                ns['_gcp_apply_suspension'](True)
                self.assertEqual(len(writes), 2)
                self.assertNotIn('gcp_save_pending', context)
                self.assertEqual(data['traffic_suspend']['units'], ['hysteria-server'])
                self.assertFalse(any(c[1] == 'start' for c in calls))
                ns['_gcp_apply_suspension'](True)
                self.assertEqual(len(writes), 2)

    def test_gcp_ui_is_explicit_opt_in_and_discloses_scope(self):
        portal = PORTAL.read_text(encoding='utf-8')
        assets = ASSETS.read_text(encoding='utf-8')
        self.assertIn('id="gcp-quota-card"', portal)
        self.assertIn('id="btn-gcp-check"', portal)
        self.assertIn('id="btn-gcp-enable"', portal)
        self.assertIn('id="btn-gcp-reset"', portal)
        self.assertIn("本机原始 TX 保护，不代表 GCP 账单账户剩余额度", portal)
        self.assertIn("location.pathname + 'gcp-traffic-quota'", assets)
        self.assertIn("confirm_reset: 'true'", assets)
        self.assertIn('GCP 账单账户剩余额度', portal)
        self.assertNotIn('id="gcp-account-report"', portal)
        self.assertNotIn('_gcp_read_account_summary', portal)
        self.assertIn("confirm_standard: 'true'", assets)
        self.assertIn("status['network_tier_source'] = 'local_record_not_live_verified'", portal)
        self.assertNotIn('compute.readonly', portal)
        self.assertNotIn("gcpEls.enable.disabled = enabled ||", assets)


if __name__ == '__main__':
    unittest.main()
),
                      TRAFFIC_SUSPEND_UNITS=('hysteria-server',),
                      _unit_active=lambda name: units.get(name, False),
                      subprocess=SimpleNamespace(run=systemctl, SubprocessError=RuntimeError),
                      AtomicWriteDurabilityError=type('DurabilityError', (OSError,), {}),
                      ANYTLS_SERVICE='hy2-anytls', TUIC_SERVICE='hy2-tuic', save_data=save,
                      GCP_QUOTA_CONFIG_PATH=path, GCP_QUOTA_STATE_DIR=state,
                      _GCPStateStore=StateStore, _GCP_GIB=GIB,
                      _gcp_default_config=default_config, _gcp_load_config=load_config,
                      _gcp_save_config=save_config, _gcp_validate_config=validate_config,
                      _gcp_discover=lambda: IDENTITY, _gcp_worker_identity=lambda: IDENTITY,
                      _gcp_identity_matches=identity_matches,
                      _gcp_default_egress_interfaces=lambda: ['ens4'],
                      _gcp_read_network_tier=lambda identity, **kw: read_network_tier(
                          identity, clock=lambda: current[0], **kw),
                      _gcp_build_config=build_config, _gcp_ensure_private_directory=ensure_private_directory,
                      _gcp_initialize_state=lambda config, directory: initialize_state(
                          config, directory, sample_reader=sample),
                      _gcp_reset_state=lambda config, directory, **kw: reset_state(
                          config, directory, sample_reader=sample, **kw),
                      _gcp_poll_once=poll)
            exec(compile(ast.Module(body=nodes, type_ignores=[]), str(PORTAL), 'exec'), ns)
            handler = SimpleNamespace(reply_json=lambda code, body: (code, body))
            def status():
                result = read_status(path, state, clock=lambda: current[0], boot_reader=lambda: BOOT)
                result['suspended'] = 'gcp_quota' in ns['suspend_reasons'](ns['suspend_state'](data))
                return result
            def call(action, params):
                return ns['_apply_gcp_quota_action'](handler, action, params, status)
            def save_limit(gib):
                return call('enable', {'interfaces': ['ens4'], 'limit_gib': gib})
            def step(timestamp, tx):
                current[:] = [timestamp, tx]
                return poll(path, state, ns['_gcp_apply_suspension'], identity_reader=lambda: IDENTITY)
            self.assertEqual(call('check', {'confirm_standard': True})[0], 200)
            self.assertEqual(save_limit(1)[0], 200)
            self.assertTrue(units['hysteria-server'])
            self.assertEqual(step(first + 1, 100 + GIB).ledger.raw_tx, GIB)
            self.assertFalse(units['hysteria-server'])
            self.assertEqual(call('disable', {})[0], 409)
            ns['set_traffic_suspension'](True, reason='controller')
            ns['set_traffic_suspension'](True, reason='local_quota')
            self.assertEqual(save_limit(2)[0], 200)
            self.assertEqual(status()['used_bytes'], GIB)
            self.assertFalse(units['hysteria-server'])
            self.assertEqual(set(ns['suspend_reasons'](data['traffic_suspend'])),
                             {'controller', 'local_quota'})
            ns['set_traffic_suspension'](False, reason='controller')
            self.assertFalse(units['hysteria-server'])
            ns['set_traffic_suspension'](False, reason='local_quota')
            self.assertTrue(units['hysteria-server'])
            self.assertEqual(save_limit(1)[0], 200)
            self.assertFalse(units['hysteria-server'])
            next_month = step(boundary, 100 + GIB + 17)
            self.assertEqual(next_month.cycle, '2026-12')
            self.assertEqual(next_month.ledger.raw_tx, 17)
            self.assertTrue(units['hysteria-server'])
            step(boundary + 1, 100 + 2 * GIB)
            self.assertEqual(status()['used_bytes'], GIB)
            self.assertFalse(units['hysteria-server'])
            self.assertEqual(call('reset', {})[0], 400)
            self.assertEqual(status()['used_bytes'], GIB)
            self.assertFalse(units['hysteria-server'])
            # Confirmed reset must still poll before releasing. Simulate a
            # failure after the baseline write, not a successful recovery.
            original_reset = ns['_gcp_reset_state']
            def reset_then_fail(*args, **kwargs):
                result = original_reset(*args, **kwargs)
                bad_sample[0] = True
                return result
            ns['_gcp_reset_state'] = reset_then_fail
            self.assertEqual(call('reset', {'confirm_reset': True})[0], 200)
            self.assertTrue(status()['uncertain'])
            self.assertFalse(units['hysteria-server'])
            bad_sample[0] = False
            ns['_gcp_reset_state'] = original_reset
            self.assertEqual(call('reset', {'confirm_reset': True})[0], 200)
            self.assertEqual(status()['used_bytes'], 0)
            self.assertTrue(units['hysteria-server'])
            self.assertEqual(call('disable', {})[0], 200)
            self.assertFalse(load_config(path)['enabled'])
            self.assertTrue((state / 'ledger.json').is_file())

    def test_proxy_release_refuses_orphaned_gcp_state(self):
        from gcp_node.release_update import proxy_release_policy
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            portal = root / 'portal.json'
            portal.write_text('{}')
            portal.chmod(0o600)
            self.assertIsNone(proxy_release_policy(root))
            (root / 'gcp-node-manager-state').mkdir(mode=0o700)
            for allow_gcp in (False, True):
                self.assertEqual(proxy_release_policy(root, allow_gcp_enabled=allow_gcp),
                                 'gcp_configuration_missing_with_retained_state')

    def test_gcp_stop_does_not_restart_proxy_after_persistence_failure(self):
        import copy
        import threading
        import time
        tree = ast.parse(PORTAL.read_text(encoding='utf-8'))
        names = {'suspend_state', 'suspend_reasons', 'set_traffic_suspension',
                 '_set_traffic_suspension', '_gcp_apply_suspension'}
        nodes = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in names]
        self.assertEqual(len(nodes), len(names))
        for error_type in (OSError, type('AtomicWriteDurabilityError', (OSError,), {})):
            with self.subTest(error=error_type):
                data = {}
                context = {'reason': 'controller'}
                units = {'hysteria-server': True}
                calls, writes = [], []
                def systemctl(args, **kwargs):
                    calls.append(tuple(args))
                    if args[1] in ('start', 'stop'):
                        units[args[2]] = args[1] == 'start'
                    return SimpleNamespace(returncode=0)
                def save():
                    writes.append(copy.deepcopy(data))
                    if len(writes) == 1:
                        raise error_type('fixture write failure')
                ns = dict(data=data, data_lock=threading.RLock(),
                          traffic_suspend_lock=threading.Lock(), _suspend_call_ctx=context,
                          copy=copy, time=time, re=re,
                          TRAFFIC_SUSPEND_REASONS=('controller', 'local_quota', 'gcp_quota'),
                          TRAFFIC_SUSPEND_UNIT_RE=re.compile(r'^[A-Za-z0-9_.@:-]+$'),
                          TRAFFIC_SUSPEND_UNITS=('hysteria-server',),
                          _unit_active=lambda unit: units.get(unit, False),
                          subprocess=SimpleNamespace(run=systemctl, SubprocessError=RuntimeError),
                          AtomicWriteDurabilityError=(error_type if error_type is not OSError
                                                      else type('DurabilityError', (OSError,), {})),
                          ANYTLS_SERVICE='hy2-anytls', TUIC_SERVICE='hy2-tuic',
                          save_data=save)
                exec(compile(ast.Module(body=nodes, type_ignores=[]), str(PORTAL), 'exec'), ns)
                with self.assertRaises(error_type):
                    ns['_gcp_apply_suspension'](True)
                self.assertFalse(units['hysteria-server'])
                self.assertTrue(context['gcp_save_pending'])
                self.assertEqual(data['traffic_suspend']['units'], ['hysteria-server'])
                self.assertEqual(data['traffic_suspend']['reasons'], ['gcp_quota'])
                ns['_gcp_apply_suspension'](True)
                self.assertEqual(len(writes), 2)
                self.assertNotIn('gcp_save_pending', context)
                self.assertEqual(data['traffic_suspend']['units'], ['hysteria-server'])
                self.assertFalse(any(c[1] == 'start' for c in calls))
                ns['_gcp_apply_suspension'](True)
                self.assertEqual(len(writes), 2)

    def test_gcp_ui_is_explicit_opt_in_and_discloses_scope(self):
        portal = PORTAL.read_text(encoding='utf-8')
        assets = ASSETS.read_text(encoding='utf-8')
        self.assertIn('id="gcp-quota-card"', portal)
        self.assertIn('id="btn-gcp-check"', portal)
        self.assertIn('id="btn-gcp-enable"', portal)
        self.assertIn('id="btn-gcp-reset"', portal)
        self.assertIn("本机原始 TX 保护，不代表 GCP 账单账户剩余额度", portal)
        self.assertIn("location.pathname + 'gcp-traffic-quota'", assets)
        self.assertIn("confirm_reset: 'true'", assets)
        self.assertIn('GCP 账单账户剩余额度', portal)
        self.assertNotIn('id="gcp-account-report"', portal)
        self.assertNotIn('_gcp_read_account_summary', portal)
        self.assertIn("confirm_standard: 'true'", assets)
        self.assertIn("status['network_tier_source'] = 'local_record_not_live_verified'", portal)
        self.assertNotIn('compute.readonly', portal)
        self.assertNotIn("gcpEls.enable.disabled = enabled ||", assets)


if __name__ == '__main__':
    unittest.main()
