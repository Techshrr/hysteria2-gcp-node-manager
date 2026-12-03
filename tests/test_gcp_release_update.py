import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from gcp_node.release import PRODUCT_REPOSITORY
from gcp_node.release_bundle import REQUIRED
from gcp_node.release_update import JOURNAL, MANAGED, PREVIOUS_REQUIRED, PortalUpdate
from test_gcp_release_bundle import VERSION


class PortalUpdateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.node = self.root / 'node'
        self.node.mkdir(mode=0o700)
        (self.node / 'gcp_node').mkdir(mode=0o700)
        self.key = self.root / 'key.pem'
        pub = self.root / 'public.der'
        self.ssl('genpkey', '-algorithm', 'ED25519', '-out', str(self.key))
        self.ssl('pkey', '-in', str(self.key), '-pubout', '-outform', 'DER', '-out', str(pub))
        public = pub.read_bytes()
        self.updater = PortalUpdate(self.node, public, hashlib.sha256(public).hexdigest())
        self.old, self.old_files = self.package('a', PREVIOUS_REQUIRED)
        self.new, self.new_files = self.package('b', REQUIRED)
        for name in MANAGED & self.old_files.keys():
            path = self.node / name
            path.write_bytes(self.old_files[name])
            path.chmod(0o600 if name == 'portal.py' else 0o644)
        self.config = self.node / 'portal.json'
        self.config.write_bytes(b'customer state')
        self.config.chmod(0o600)
        self.ledger = self.node / 'gcp-node-manager.json'
        self.ledger.write_bytes(b'quota state')
        self.ledger.chmod(0o600)

    def ssl(self, *args):
        subprocess.run(['/usr/bin/openssl', *args], check=True, timeout=5,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def package(self, marker, required, *, overrides=None):
        files = {p: (marker + ':' + p).encode() for p in required}
        if overrides:
            if not set(overrides) <= set(files):
                raise ValueError('fixture override outside required set')
            files.update(overrides)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as archive:
            for name, data in sorted(files.items()):
                archive.writestr(name, data)
        payload = buffer.getvalue()
        manifest = json.dumps({
            'schema': 1, 'product': PRODUCT_REPOSITORY, 'version': VERSION,
            'commit': marker * 40, 'archive_sha256': hashlib.sha256(payload).hexdigest(),
            'files': {p: {'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
                      for p, data in files.items()},
        }, sort_keys=True).encode()
        source = self.root / 'manifest'
        signature = self.root / 'signature'
        source.write_bytes(manifest)
        self.ssl('pkeyutl', '-sign', '-inkey', str(self.key), '-rawin',
                 '-in', str(source), '-out', str(signature))
        return (manifest, payload, signature.read_bytes()), files

    def args(self, **kwargs):
        return dict(previous_version=VERSION, candidate_version=VERSION,
                    quiesced=lambda: True, validate=lambda root: True) | kwargs

    def assert_code(self, files):
        for name in MANAGED:
            path = self.node / name
            if name in files:
                self.assertEqual(path.read_bytes(), files[name], name)
            else:
                self.assertFalse(path.exists(), name)
        self.assertEqual(self.config.read_bytes(), b'customer state')
        self.assertEqual(self.ledger.read_bytes(), b'quota state')
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.node / 'portal.py').stat().st_mode & 0o777, 0o600)

    def test_signed_update_preserves_data_modes_and_removes_stale_cache(self):
        cache = self.node / '__pycache__'
        cache.mkdir(mode=0o700)
        (cache / 'portal.cpython-312.pyc').write_bytes(b'old cache')
        self.updater.apply(self.old, self.new, **self.args())
        self.assert_code(self.new_files)
        self.assertFalse((self.node / JOURNAL).exists())
        self.assertFalse((cache / 'portal.cpython-312.pyc').exists())

    def test_bad_signature_and_nonquiesced_refused_before_writes(self):
        with self.assertRaises(ValueError):
            self.updater.apply(self.old, (*self.new[:2], b'0' * 64), **self.args())
        with self.assertRaisesRegex(RuntimeError, 'not quiesced'):
            self.updater.apply(self.old, self.new, **self.args(quiesced=lambda: False))
        self.assert_code(self.old_files)
        self.assertFalse((self.node / JOURNAL).exists())

    def test_modified_installed_source_refused(self):
        (self.node / 'portal.py').write_bytes(b'local changes')
        with self.assertRaisesRegex(ValueError, 'does not match'):
            self.updater.apply(self.old, self.new, **self.args())
        self.assertEqual((self.node / 'portal.py').read_bytes(), b'local changes')
        self.assertFalse((self.node / JOURNAL).exists())

    def test_candidate_validation_failure_restores_previous(self):
        def validate(root):
            return (root / 'portal.py').read_bytes() == self.old_files['portal.py']
        with self.assertRaisesRegex(RuntimeError, 'candidate offline validation failed'):
            self.updater.apply(self.old, self.new, **self.args(validate=validate))
        self.assert_code(self.old_files)
        self.assertFalse((self.node / JOURNAL).exists())

    def test_interrupted_update_requires_explicit_verified_recovery(self):
        from gcp_node import release_update
        original = release_update._replace
        def interrupt(path, data, mode):
            if path.name == 'portal_assets.py':
                raise KeyboardInterrupt()
            original(path, data, mode)
        with patch.object(release_update, '_replace', side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.updater.apply(self.old, self.new, **self.args())
        self.assertTrue((self.node / JOURNAL).is_file())
        with self.assertRaisesRegex(RuntimeError, 'recovery required'):
            self.updater.apply(self.old, self.new, **self.args())
        self.updater.recover(self.old, self.new, **self.args())
        self.assert_code(self.old_files)
        self.assertFalse((self.node / JOURNAL).exists())

    def test_interrupted_temporary_file_and_older_catalog_package(self):
        from gcp_node.release_catalog import ReleaseCatalog
        catalog_root = self.root / 'catalog'
        catalog_root.mkdir(mode=0o700)
        catalog = ReleaseCatalog(catalog_root, self.updater.public_key, self.updater.pin)
        first = catalog.activate(*self.old, version=VERSION, expected_current=None)['id']
        second = catalog.activate(*self.new, version=VERSION, expected_current=first)['id']
        self.assertEqual(catalog.rollback(expected_current=second, expected_previous=first)['id'], first)
        with patch.object(self.updater, '_write_set', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.updater.apply(self.old, self.new, **self.args())
        orphan = self.node / 'gcp_node' / '.signed-update-abcdefgh'
        orphan.write_bytes(b'partial')
        orphan.chmod(0o600)
        self.updater.recover(self.old, self.new, **self.args())
        self.assertFalse(orphan.exists())
        self.assert_code(self.old_files)

    def test_recovery_refuses_unexpected_source_and_keeps_journal(self):
        with patch.object(self.updater, '_write_set', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.updater.apply(self.old, self.new, **self.args())
        (self.node / 'portal.py').write_bytes(b'unexpected')
        with self.assertRaisesRegex(ValueError, 'unexpected source'):
            self.updater.recover(self.old, self.new, **self.args())
        self.assertTrue((self.node / JOURNAL).is_file())

    def test_symlink_and_shared_lock_refused(self):
        with self.updater._locked():
            with self.assertRaises(BlockingIOError):
                self.updater.apply(self.old, self.new, **self.args())
        path = self.node / 'portal.py'
        path.unlink()
        path.symlink_to(self.config)
        with self.assertRaises(OSError):
            self.updater.apply(self.old, self.new, **self.args())
        self.assertEqual(self.config.read_bytes(), b'customer state')

    def test_recovery_validation_failure_retains_journal(self):
        with self.assertRaisesRegex(RuntimeError, 'previous code validation failed'):
            self.updater.apply(self.old, self.new, **self.args(validate=lambda root: False))
        self.assert_code(self.old_files)
        self.assertTrue((self.node / JOURNAL).is_file())
        self.updater.recover(self.old, self.new, **self.args())
        self.assertFalse((self.node / JOURNAL).exists())


if __name__ == '__main__':
    unittest.main()
