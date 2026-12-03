import ast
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
