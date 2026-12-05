"""Offline recovery behavior against real file operations and isolated fake units."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import recover_warp as recovery


class FakeSystemd:
    def __init__(self, unit_paths):
        self.paths = unit_paths
        self.calls = []
        self.states = {name: ['enabled' if i != 1 else 'static', 'active']
                       for i, name in enumerate(unit_paths)}
        self.foreign = False
        self.fail_start = False

    def __call__(self, *args):
        self.calls.append(args)
        cmd, unit = args[0], args[-1]
        output = ''
        rc = 0
        if cmd == 'show':
            prop = args[2]
            path = self.paths[unit]
            if prop == 'LoadState':
                output = 'loaded' if path.exists() else 'not-found'
            elif prop == 'FragmentPath':
                output = '/foreign.service' if self.foreign else str(path)
            elif prop == 'DropInPaths':
                output = ''
        elif cmd == 'stop':
            self.states[unit][1] = 'inactive'
        elif cmd == 'disable':
            self.states[unit][0] = 'disabled'
        elif cmd == 'enable':
            self.states[unit][0] = 'enabled'
        elif cmd in ('start', 'restart', 'try-restart'):
            if self.fail_start:
                rc = 1
            else:
                self.states[unit][1] = 'active'
        elif cmd == 'is-enabled':
            output = self.states[unit][0]
        elif cmd == 'is-active':
            output = self.states[unit][1]
            rc = 0 if output == 'active' else 3
        elif cmd == 'daemon-reload':
            pass
        else:
            raise AssertionError(args)
        return SimpleNamespace(returncode=rc, stdout=output + '\n')


@unittest.skipUnless(os.name == 'posix', 'requires POSIX file semantics')
class WarpRecoveryTests(unittest.TestCase):
    def fixture(self, root):
        node, wg, units, binary = (root / name for name in ('node', 'wg', 'units', 'bin'))
        for directory in (node, wg, units, binary):
            directory.mkdir(mode=0o700)
        self.write(node / '.hy2-warp-owned', b'')
        return node, wg, units, binary

    def write(self, path, data, mode=0o600):
        path.write_bytes(data)
        path.chmod(mode)

    def runtime(self, wg, units, binary, *, fresh=False):
        paths = [wg / recovery.FILES[0], units / recovery.FILES[1],
                 binary / recovery.FILES[2], units / recovery.FILES[3],
                 units / recovery.FILES[4]]
        stage = wg / '.warp-runtime.fixture'
        stage.mkdir(mode=0o700)
        rows = ['WARP_RUNTIME_RECOVERY_V1']
        prior = {}
        for i, (path, marker) in enumerate(zip(paths, recovery.MARKERS)):
            old = marker + b'\noriginal\n'
            mode = 0o600 if i == 0 else 0o755 if i == 2 else 0o644
            if fresh:
                rows.append(f'file\t{i}\tabsent')
            else:
                self.write(stage / str(i), old, mode)
                prior[path] = (old, mode)
                rows.append(f'file\t{i}\tpresent\t{mode:o}\t{hashlib.sha256(old).hexdigest()}')
            self.write(path, marker + b'\nnew\n', mode)
        for i, unit in enumerate(recovery.UNITS):
            enabled, active = ('absent', 'inactive') if fresh else (
                'static' if i == 1 else 'enabled', 'active')
            rows.append(f'unit\t{unit}\t{enabled}\t{active}')
        self.write(stage / 'recovery.tsv', ('\n'.join(rows) + '\n').encode())
        system = FakeSystemd(dict(zip(recovery.UNITS, (paths[1], paths[3], paths[4]))))
        return stage, paths, prior, system

    def test_runtime_restore_and_refusal(self):
        for case in ('fresh', 'existing', 'tampered', 'foreign', 'unsafe-live', 'start-fails', 'busy'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                node, wg, units, binary = self.fixture(Path(td))
                stage, paths, prior, system = self.runtime(wg, units, binary, fresh=case == 'fresh')
                if case == 'tampered':
                    (stage / '0').write_bytes(b'changed')
                if case == 'foreign':
                    system.foreign = True
                if case == 'unsafe-live':
                    paths[0].write_bytes(b'foreign')
                if case == 'start-fails':
                    system.fail_start = True
                if case == 'busy':
                    with recovery.lock_core(node):
                        with self.assertRaises(OSError):
                            recovery.recover(node, wg, units, binary, run=system)
                    self.assertEqual(system.calls, [])
                    self.assertTrue(stage.exists())
                    continue
                if case in ('fresh', 'existing'):
                    result = recovery.recover(node, wg, units, binary, run=system)
                    self.assertEqual(result['status'], 'restored')
                    self.assertFalse(stage.exists())
                    self.assertEqual(len(list(wg.glob('.warp-recovered.*'))), 1)
                    for path in paths:
                        if path in prior:
                            self.assertEqual((path.read_bytes(), path.stat().st_mode & 0o777), prior[path])
                        else:
                            self.assertFalse(path.exists())
                    continue
                with self.assertRaises((ValueError, OSError, RuntimeError)):
                    recovery.recover(node, wg, units, binary, run=system)
                self.assertTrue(stage.exists())
                if case != 'start-fails':
                    self.assertFalse(any(a[0] in ('stop', 'disable', 'enable', 'start') for a in system.calls))
                self.assertEqual(list(wg.glob('.warp-recovered.*')), [])

    def test_credentials_recover_only_transaction_owned_links(self):
        for case in ('account-only', 'both', 'existing-account', 'foreign-profile', 'unknown-link'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                node, wg, units, binary = self.fixture(Path(td))
                stage = wg / '.wgcf-stage.fixture'
                stage.mkdir(mode=0o700)
                self.write(stage / 'account.toml', b'account')
                self.write(stage / 'wgcf-profile.conf', b'profile')
                live_account = wg / 'wgcf-account.toml'
                live_profile = wg / 'wgcf.conf'
                if case in ('existing-account', 'foreign-profile'):
                    self.write(live_account, b'original')
                else:
                    os.link(stage / 'account.toml', live_account)
                if case in ('both', 'existing-account'):
                    os.link(stage / 'wgcf-profile.conf', live_profile)
                if case == 'foreign-profile':
                    self.write(live_profile, b'foreign')
                if case == 'unknown-link':
                    os.link(stage / 'wgcf-profile.conf', wg / 'unknown')
                if case in ('foreign-profile', 'unknown-link'):
                    with self.assertRaises(ValueError):
                        recovery.recover(node, wg, units, binary)
                    self.assertTrue(stage.exists())
                    self.assertTrue(live_account.exists())
                    continue
                result = recovery.recover(node, wg, units, binary)
                self.assertFalse(result['remote_registration_reversed'])
                self.assertFalse(live_profile.exists())
                if case == 'existing-account':
                    self.assertEqual(live_account.read_bytes(), b'original')
                else:
                    self.assertFalse(live_account.exists())
                self.assertFalse(stage.exists())
                self.assertEqual(len(list(wg.glob('.warp-recovered.*'))), 1)

    def test_migration_recovery_checks_both_digests_and_unit(self):
        for case in ('old', 'new', 'pending', 'changed', 'legacy', 'restart-fail', 'stopped', 'suspended', 'bad-state'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                node, wg, units, binary = self.fixture(Path(td))
                stage = node / 'config.yaml.rollback.fixture'
                stage.mkdir(mode=0o700)
                old = b'addr: 127.0.0.1:40000\n'
                new = b'addr: 127.0.0.1:19898\n'
                self.write(stage / 'original', old)
                if case != 'legacy':
                    self.write(stage / 'migration.tsv', (
                        f'WARP_MIGRATION_V1\nold\t600\t{hashlib.sha256(old).hexdigest()}\n'
                        f'new\t{hashlib.sha256(new).hexdigest()}\nunit\tactive\n').encode())
                config = node / 'config.yaml'
                self.write(config, b'changed' if case == 'changed' else old if case == 'old' else new)
                if case == 'pending':
                    self.write(node / 'config.yaml.migrate.fixture', new)
                unit = units / 'hysteria-server.service'
                self.write(unit, b'[Service]\nExecStart=/usr/local/bin/hysteria server -c /etc/hysteria/config.yaml\n', 0o644)
                system = FakeSystemd({'hysteria-server.service': unit})
                system.fail_start = case == 'restart-fail'
                if case == 'stopped':
                    system.states['hysteria-server.service'][1] = 'inactive'
                if case == 'suspended':
                    self.write(node / 'portal.json', b'{"traffic_suspend":{"suspended":true}}')
                if case == 'bad-state':
                    self.write(node / 'portal.json', b'{"traffic_suspend":null}')
                if case in ('changed', 'legacy', 'restart-fail', 'stopped', 'suspended', 'bad-state'):
                    with self.assertRaises((ValueError, RuntimeError)):
                        recovery.recover(node, wg, units, binary, run=system)
                    self.assertTrue(stage.exists())
                    if case != 'restart-fail':
                        self.assertFalse(any(a[0] in ('start', 'restart', 'try-restart') for a in system.calls))
                    if case in ('stopped', 'suspended', 'bad-state'):
                        self.assertEqual(config.read_bytes(), new)
                    if case == 'restart-fail':
                        self.assertEqual(config.read_bytes(), old)
                else:
                    self.assertEqual(recovery.recover(node, wg, units, binary, run=system)['status'], 'restored')
                    self.assertEqual(config.read_bytes(), old)
                    self.assertFalse(stage.exists())
                    self.assertEqual(list(node.glob('config.yaml.migrate.*')), [])

    def test_dependency_publication_recovery(self):
        for case in ('prepared', 'linked', 'committed', 'partial-cleanup', 'foreign', 'done'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                node, wg, units, binary = self.fixture(Path(td))
                (node / '.hy2-warp-owned').unlink()
                stage = binary / ('.warp-deps-done.fixture' if case == 'done' else '.warp-deps-stage.fixture')
                stage.mkdir(mode=0o700)
                payload = b'verified fixture'
                marker = 'warp-pinned-v1 ' + stage.name + '\n'
                self.write(stage / 'publication.json', json.dumps({
                    'schema': 1, 'new': {'wireproxy': hashlib.sha256(payload).hexdigest()},
                    'marker': marker}).encode())
                if case != 'done':
                    self.write(stage / 'wireproxy', payload, 0o755)
                    if case in ('linked', 'committed', 'partial-cleanup'):
                        os.link(stage / 'wireproxy', binary / 'wireproxy')
                    elif case == 'foreign':
                        self.write(binary / 'wireproxy', b'foreign', 0o755)
                if case in ('committed', 'partial-cleanup', 'done'):
                    self.write(stage / 'committed', b'1\n')
                    self.write(node / '.hy2-warp-owned', marker.encode())
                    if case == 'partial-cleanup':
                        (stage / 'wireproxy').unlink()
                if case == 'foreign':
                    with self.assertRaises(ValueError):
                        recovery.recover(node, wg, units, binary)
                    self.assertEqual((binary / 'wireproxy').read_bytes(), b'foreign')
                    self.assertTrue(stage.exists())
                else:
                    self.assertEqual(recovery.recover(node, wg, units, binary)['status'], 'restored')
                    self.assertFalse(stage.exists())
                    if case in ('committed', 'partial-cleanup'):
                        live = binary / 'wireproxy'
                        self.assertEqual(live.read_bytes(), payload)
                        self.assertEqual(live.stat().st_nlink, 1)
                    elif case != 'done':
                        self.assertFalse((binary / 'wireproxy').exists())
                    self.assertEqual(len(list(binary.glob('.warp-recovered.*'))), 1)

    def test_ambiguous_pending_operations_refused(self):
        with tempfile.TemporaryDirectory() as td:
            node, wg, units, binary = self.fixture(Path(td))
            (wg / '.wgcf-stage.a').mkdir(mode=0o700)
            (wg / '.warp-runtime.b').mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                recovery.recover(node, wg, units, binary)


if __name__ == '__main__':
    unittest.main()
