import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from gcp_node.release_catalog import ReleaseCatalog
from test_gcp_release_bundle import bundle, VERSION


class CatalogTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = self.root / 'catalog'
        self.store.mkdir(mode=0o700)
        self.key = self.root / 'key.pem'
        self.public = self.root / 'public.der'
        self.ssl('genpkey', '-algorithm', 'ED25519', '-out', str(self.key))
        self.ssl('pkey', '-in', str(self.key), '-pubout', '-outform', 'DER',
                 '-out', str(self.public))
        public = self.public.read_bytes()
        self.catalog = ReleaseCatalog(self.store, public, hashlib.sha256(public).hexdigest())

    def ssl(self, *args):
        subprocess.run(['/usr/bin/openssl', *args], check=True, timeout=5,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def package(self, commit):
        obj, archive, _ = bundle()
        obj['commit'] = commit * 40
        manifest = json.dumps(obj, sort_keys=True).encode()
        source = self.root / 'manifest'
        signature = self.root / 'signature'
        source.write_bytes(manifest)
        self.ssl('pkeyutl', '-sign', '-inkey', str(self.key), '-rawin',
                 '-in', str(source), '-out', str(signature))
        return manifest, archive, signature.read_bytes()

    def activate(self, package, current=None):
        return self.catalog.activate(*package, version=VERSION,
                                     expected_current=current)['id']

    def test_first_selection_update_rollback_and_persistence(self):
        self.assertEqual(self.catalog.status(), {'current': None, 'previous': None})
        first = self.activate(self.package('a'))
        second = self.activate(self.package('b'), first)
        self.assertNotEqual(first, second)
        self.assertEqual(self.catalog.status()['current']['id'], second)
        self.assertEqual(self.catalog.status()['previous']['id'], first)
        self.assertEqual(self.catalog.rollback(expected_current=second,
                                              expected_previous=first)['id'], first)
        self.assertEqual(self.catalog.status()['current']['id'], first)
        self.assertTrue((self.store / second).is_dir())

    def test_wrong_expected_current_and_bad_signature_do_not_select(self):
        first = self.activate(self.package('a'))
        candidate = self.package('b')
        with self.assertRaisesRegex(ValueError, 'changed'):
            self.activate(candidate)
        with self.assertRaises(ValueError):
            self.activate((candidate[0], candidate[1], b'0' * 64), first)
        self.assertEqual(self.catalog.status()['current']['id'], first)

    def test_tampered_rollback_is_refused(self):
        first = self.activate(self.package('a'))
        second = self.activate(self.package('b'), first)
        (self.store / first / 'bundle.zip').write_bytes(b'corrupt')
        original = (self.store / 'selection.json').read_bytes()
        with self.assertRaises(ValueError):
            self.catalog.rollback(expected_current=second, expected_previous=first)
        self.assertEqual((self.store / 'selection.json').read_bytes(), original)

    def test_failed_commit_preserves_old_selection_and_retry(self):
        first = self.activate(self.package('a'))
        candidate = self.package('b')
        with patch('gcp_node.release_catalog.os.replace', side_effect=OSError('fault')):
            with self.assertRaises(OSError):
                self.activate(candidate, first)
        self.assertEqual(self.catalog.status()['current']['id'], first)
        second = self.activate(candidate, first)
        self.assertEqual(self.catalog.status()['current']['id'], second)

    def test_lock_contention_and_missing_state_fail_closed(self):
        with self.catalog._locked():
            with self.assertRaises(BlockingIOError):
                self.catalog.status()
        self.activate(self.package('a'))
        (self.store / 'selection.json').unlink()
        with self.assertRaisesRegex(ValueError, 'recovery'):
            self.catalog.status()

    def test_symlink_package_file_refused(self):
        first = self.activate(self.package('a'))
        file = self.store / first / 'manifest.json'
        file.unlink()
        file.symlink_to(self.root / 'manifest')
        with self.assertRaises(OSError):
            self.catalog.status()


if __name__ == '__main__':
    unittest.main()
