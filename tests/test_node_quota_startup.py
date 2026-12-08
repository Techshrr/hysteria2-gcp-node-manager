import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import portal


@unittest.skipUnless(os.name == 'posix', 'production systemd startup lock uses flock')
class NodeQuotaStartupTests(unittest.TestCase):
    def test_only_live_authorized_unit_can_start_under_a_hold(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / 'portal.json'
            def start(unit):
                portal.enforce_local_quota_startup(state, unit=unit, directory=root)
            for data in ({'traffic_suspend': {'suspended': True, 'reasons': ['controller']}},
                         {'node_traffic_quota': {'tripped': True}}):
                state.write_text(json.dumps(data))
                with self.assertRaises(SystemExit):
                    start('hysteria-server')
                with portal._resume_lock('hysteria-server', create=True, directory=root):
                    start('hysteria-server')
                    with self.assertRaises(SystemExit):
                        start('gost')
                with self.assertRaises(SystemExit):
                    start('hysteria-server')
            state.write_text('{}')
            start('hysteria-server')
            state.unlink()
            with self.assertRaises(SystemExit):
                start('hysteria-server')

    def test_historical_signed_unit_rejects_local_trip_and_missing_state(self):
        from gcp_node.runtime import enforce_optional_startup_guard
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / '.hy2-installer-owned').touch()
            args = dict(config_path=root / 'gcp-node-manager.json', state_directory=root / 'gcp-node-manager-state')
            with self.assertRaises(SystemExit):
                enforce_optional_startup_guard(**args)
            state = root / 'portal.json'
            state.write_text('{"node_traffic_quota":{"tripped":true}}')
            with self.assertRaises(SystemExit):
                enforce_optional_startup_guard(**args)
            state.write_text('{}')
            enforce_optional_startup_guard(**args)
