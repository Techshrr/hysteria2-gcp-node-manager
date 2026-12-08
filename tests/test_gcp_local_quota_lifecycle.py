from contextlib import nullcontext
import ast
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import tempfile
import threading
from types import SimpleNamespace
import unittest

from gcp_node.accounting import GIB
from gcp_node.compute_api import read_network_tier
from gcp_node.discovery import ComputeIdentity
from gcp_node.runtime import (
    build_config, default_config, identity_matches, initialize_state,
    ensure_private_directory, load_config, save_config, validate_config,
    poll_once, read_status, reset_state,
)
from gcp_node.sampling import Sample
from gcp_node.state_store import StateStore

PORTAL = Path(__file__).resolve().parents[1] / 'portal.py'
IDENTITY = ComputeIdentity('test-project', '123', '12345678', 'us-west1-b',
                           'us-west1', 'e2-micro', 'node-one')
BOOT = '01234567-0123-0123-0123-0123456789ab'


class LocalQuotaLifecycleTests(unittest.TestCase):
    def test_quota_changes_and_cycle_preserve_other_stop_reasons(self):
        # Real action, suspension adapter and ledger; fixture identity, counters,
        # clock and systemctl. No cloud credential, network or real unit changes.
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
                if args[1] in ('start', 'stop'):
                    units[args[2]] = args[1] == 'start'
                return SimpleNamespace(returncode=0)

            def poll(config, directory, callback, **kwargs):
                return poll_once(config, directory, callback, sample_reader=sample, **kwargs)

            def save():
                (root / 'portal.json').write_text(json.dumps(data))

            ns = dict(_resume_lock=lambda *a, **kw: nullcontext(), os=os, data=data, data_lock=threading.RLock(),
                      traffic_suspend_lock=threading.Lock(), _suspend_call_ctx={'reason': 'controller'},
                      copy=copy, time=SimpleNamespace(time=lambda: current[0]), re=re,
                      TRAFFIC_SUSPEND_REASONS=('controller', 'local_quota', 'gcp_quota'),
                      TRAFFIC_SUSPEND_UNIT_RE=re.compile(r'^[A-Za-z0-9_.@:-]+\Z'),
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
                code, body = ns['_apply_gcp_quota_action'](handler, action, params, status)
                return code, body

            def expect(action, params, code=200):
                actual, body = call(action, params)
                self.assertEqual(actual, code, body)

            def save_limit(gib):
                expect('enable', {'interfaces': ['ens4'], 'limit_gib': gib})

            def step(timestamp, tx):
                current[:] = [timestamp, tx]
                return poll(path, state, ns['_gcp_apply_suspension'], identity_reader=lambda: IDENTITY)

            expect('check', {'confirm_standard': True})
            save_limit(1)
            self.assertTrue(units['hysteria-server'])
            self.assertEqual(step(first + 1, 100 + GIB).ledger.raw_tx, GIB)
            self.assertFalse(units['hysteria-server'])
            expect('disable', {}, 409)
            ns['set_traffic_suspension'](True, reason='controller')
            ns['set_traffic_suspension'](True, reason='local_quota')
            save_limit(2)
            self.assertEqual(status()['used_bytes'], GIB)
            self.assertFalse(units['hysteria-server'])
            self.assertEqual(set(ns['suspend_reasons'](data['traffic_suspend'])),
                             {'controller', 'local_quota'})
            ns['set_traffic_suspension'](False, reason='controller')
            self.assertFalse(units['hysteria-server'])
            ns['set_traffic_suspension'](False, reason='local_quota')
            self.assertTrue(units['hysteria-server'])
            save_limit(1)
            self.assertFalse(units['hysteria-server'])
            next_month = step(boundary, 100 + GIB + 17)
            self.assertEqual(next_month.cycle, '2026-12')
            self.assertEqual(next_month.ledger.raw_tx, 17)
            self.assertTrue(units['hysteria-server'])
            step(boundary + 1, 100 + 2 * GIB)
            self.assertEqual(status()['used_bytes'], GIB)
            self.assertFalse(units['hysteria-server'])
            expect('reset', {}, 400)
            self.assertEqual(status()['used_bytes'], GIB)
            self.assertFalse(units['hysteria-server'])
            original_reset = ns['_gcp_reset_state']

            def reset_then_fail(*args, **kwargs):
                result = original_reset(*args, **kwargs)
                bad_sample[0] = True
                return result

            ns['_gcp_reset_state'] = reset_then_fail
            expect('reset', {'confirm_reset': True})
            self.assertTrue(status()['uncertain'])
            self.assertFalse(units['hysteria-server'])
            bad_sample[0] = False
            ns['_gcp_reset_state'] = original_reset
            expect('reset', {'confirm_reset': True})
            self.assertEqual(status()['used_bytes'], 0)
            self.assertTrue(units['hysteria-server'])
            expect('disable', {})
            self.assertFalse(load_config(path)['enabled'])
            self.assertTrue((state / 'ledger.json').is_file())


if __name__ == '__main__':
    unittest.main()
