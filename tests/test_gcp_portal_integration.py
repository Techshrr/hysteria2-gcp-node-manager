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
                      _gcp_identity_matches=lambda *_: True, node_default_ifaces=lambda: ['ens4'],
                      _GCP_GIB=1024 ** 3, _gcp_validate_config=lambda _: None,
                      _gcp_apply_suspension=trips.append)
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(PORTAL), 'exec'), ns)
            handler = SimpleNamespace(reply_json=lambda code, body: (code, body))
            for enabled in (False, True):
                config['enabled'] = enabled
                status, _ = ns['_apply_gcp_quota_action'](
                    handler, 'enable', {'interfaces': ['ens4'], 'limit_gib': 195}, lambda: {})
                self.assertEqual(status, 409)
            self.assertEqual(trips, [True, True])
            self.assertFalse((state / 'ledger.json').exists())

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
        self.assertIn('id="gcp-account-report"', portal)
        self.assertIn("status['offline_account_report'] = _gcp_read_account_summary(portal_path.parent)", portal)
        self.assertIn('gcpEls.accountReport.textContent = detail', assets)


if __name__ == '__main__':
    unittest.main()
