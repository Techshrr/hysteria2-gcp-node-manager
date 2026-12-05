"""Independent signed AWG controller delivery, with real Ed25519 fixtures."""
import ast
import hashlib
import json
import os
import threading
from types import SimpleNamespace
from unittest.mock import Mock
from pathlib import Path
import subprocess
import tempfile
import unittest

from gcp_node.signature import ensure_signed_awg_controller
from test_gcp_release_bundle import bundle, VERSION


class SignedAwgControllerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.node = self.root / 'node'
        self.node.mkdir(mode=0o700)
        self.trust = self.node / 'awg-controller-trust'
        self.trust.mkdir(mode=0o700)
        self.source = self.node / 'awg-controller-release'
        self.source.mkdir(mode=0o700)
        self.target = self.root / 'hy2-awgctl'
        self.key = self.root / 'key.pem'
        pub = self.trust / 'public.der'
        self.ssl('genpkey', '-algorithm', 'ED25519', '-out', str(self.key))
        self.ssl('pkey', '-in', str(self.key), '-pubout', '-outform', 'DER', '-out', str(pub))
        pub.chmod(0o600)
        self.policy = {'schema': 1, 'commit': 'a'*40, 'version': VERSION,
                       'key_sha256': hashlib.sha256(pub.read_bytes()).hexdigest()}
        self.write_policy()
        self.payload = b'#!/bin/bash\nexit 88\n'
        self.make_bundle(self.payload)

    def ssl(self, *args):
        subprocess.run(['/usr/bin/openssl', *args], check=True, timeout=5,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def write_policy(self, **changes):
        path = self.trust / 'selection.json'
        path.write_text(json.dumps(dict(self.policy, **changes)))
        path.chmod(0o600)

    def make_bundle(self, payload):
        obj, archive, _ = bundle(extra=[('awgctl.sh', payload)])
        manifest = self.source / 'manifest.json'
        manifest.write_bytes(json.dumps(obj, sort_keys=True).encode())
        (self.source / 'bundle.zip').write_bytes(archive)
        self.ssl('pkeyutl', '-sign', '-inkey', str(self.key), '-rawin',
                 '-in', str(manifest), '-out', str(self.source / 'manifest.sig'))

    def ensure(self):
        return ensure_signed_awg_controller(self.node, self.target)

    def test_real_signature_atomic_install_and_idempotence(self):
        self.assertTrue(self.ensure())
        self.assertEqual(self.target.read_bytes(), self.payload)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o755)
        inode = self.target.stat().st_ino
        self.assertFalse(self.ensure())
        self.assertEqual(self.target.stat().st_ino, inode)
        self.make_bundle(b'#!/bin/bash\nexit 99\n')
        self.assertTrue(self.ensure())
        self.assertEqual(self.target.read_bytes(), b'#!/bin/bash\nexit 99\n')

    def test_wrong_pin_commit_version_missing_trust_and_corruption_preserve_target(self):
        self.ensure()
        for change in ({'commit': 'b'*40}, {'key_sha256': '0'*64}, {'version': '1.0.0'}):
            self.write_policy(**change)
            with self.assertRaises(ValueError):
                self.ensure()
            self.assertEqual(self.target.read_bytes(), self.payload)
        self.write_policy()
        archive = self.source / 'bundle.zip'
        archive.write_bytes(archive.read_bytes() + b'x')
        with self.assertRaises(ValueError):
            self.ensure()
        self.assertEqual(self.target.read_bytes(), self.payload)
        (self.trust / 'selection.json').unlink()
        with self.assertRaises(OSError):
            self.ensure()
        self.assertEqual(self.target.read_bytes(), self.payload)

    def test_portal_helpers_reverify_before_execution_and_never_fetch(self):
        # Extract the actual nested portal helpers, replacing only the host
        # path in their namespace. Execute a harmless signed fixture, never
        # the real AWG engine or any network operation.
        source = (Path(__file__).resolve().parents[1] / 'portal.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        names = {'ensure_awgctl', 'awg_run'}
        functions = [n for n in ast.walk(tree)
                     if isinstance(n, ast.FunctionDef) and n.name in names]
        self.assertEqual({n.name for n in functions}, names)
        self.assertEqual(len(functions), 2)
        command = Mock(wraps=subprocess.run)
        remote = Mock(side_effect=AssertionError('network fallback forbidden'))
        env = {
            'Path': lambda p: self.node if str(p) == '/etc/hysteria' else Path(p),
            'AWG_CTL': str(self.target), 'os': os,
            '_ensure_signed_awg_controller': ensure_signed_awg_controller,
            'awg_operation_lock': threading.Lock(),
            'subprocess': SimpleNamespace(run=command),
            'resolve_update_ref': remote, '_remote_blob_sha': remote,
            '_fetch_repo_file': remote,
        }
        exec(compile(ast.Module(body=functions, type_ignores=[]), 'portal.py', 'exec'), env)
        self.assertTrue(env['ensure_awgctl'](force=True))
        self.assertEqual(self.target.read_bytes(), self.payload)
        rc, _, _ = env['awg_run'](['version'])
        self.assertEqual(rc, 88)
        command.assert_called_once()
        command.reset_mock()
        archive = self.source / 'bundle.zip'
        archive.write_bytes(archive.read_bytes() + b'x')
        self.assertFalse(env['ensure_awgctl'](force=True))
        rc, _, _ = env['awg_run'](['version'])
        self.assertEqual(rc, 1)
        command.assert_not_called()
        self.assertEqual(self.target.read_bytes(), self.payload)
        self.make_bundle(self.payload)
        env['_ensure_signed_awg_controller'] = None
        self.assertFalse(env['ensure_awgctl']())
        self.assertEqual(env['awg_run'](['version'])[0], 1)
        command.assert_not_called()
        remote.assert_not_called()

    def test_group_writable_destination_is_refused_before_installation(self):
        parent = self.root / 'bin'
        parent.mkdir(mode=0o700)
        parent.chmod(0o775)
        target = parent / 'hy2-awgctl'
        with self.assertRaisesRegex(ValueError, 'unsafe controller destination directory'):
            ensure_signed_awg_controller(self.node, target)
        self.assertFalse(target.exists())
        parent.chmod(0o755)
        self.assertTrue(ensure_signed_awg_controller(self.node, target))
        self.assertEqual(target.read_bytes(), self.payload)
        parent.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'unsafe controller destination directory'):
            ensure_signed_awg_controller(self.node, target)
        self.assertEqual(target.read_bytes(), self.payload)

    def test_invalid_script_and_symlink_refused(self):
        self.ensure()
        self.make_bundle(b'#!/bin/bash\nif then\n')
        with self.assertRaises(subprocess.CalledProcessError):
            self.ensure()
        self.assertEqual(self.target.read_bytes(), self.payload)
        self.make_bundle(self.payload)
        self.target.unlink()
        victim = self.root / 'victim'
        victim.write_bytes(b'untouched')
        self.target.symlink_to(victim)
        with self.assertRaises(OSError):
            self.ensure()
        self.assertEqual(victim.read_bytes(), b'untouched')
        self.assertEqual(list(self.root.glob('.signed-awgctl-*')), [])


if __name__ == '__main__':
    unittest.main()
