import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from gcp_node.signature import verify_manifest_signature, verify_signed_bundle
from test_gcp_release_bundle import bundle, VERSION


class SignatureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = self.root/'private.pem'
        self.pub = self.root/'public.der'
        self.run_ssl('genpkey', '-algorithm', 'ED25519', '-out', str(self.key))
        self.run_ssl('pkey', '-in', str(self.key), '-pubout', '-outform', 'DER', '-out', str(self.pub))
        self.public = self.pub.read_bytes()
        self.pin = hashlib.sha256(self.public).hexdigest()

    def run_ssl(self, *args):
        subprocess.run(['/usr/bin/openssl', *args], check=True, timeout=5,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def sign(self, manifest):
        source = self.root/'manifest'
        target = self.root/'signature'
        source.write_bytes(manifest)
        self.run_ssl('pkeyutl', '-sign', '-inkey', str(self.key), '-rawin', '-in', str(source), '-out', str(target))
        return target.read_bytes()

    def test_real_signature_and_bundle(self):
        obj, archive, contents = bundle()
        manifest = json.dumps(obj, sort_keys=True).encode()
        signature = self.sign(manifest)
        self.assertEqual(verify_signed_bundle(manifest, archive, signature, self.public, self.pin,
                                             expected_version=VERSION), contents)

    def test_tampering_fails(self):
        manifest = b'test manifest'
        signature = self.sign(manifest)
        for content, sig in ((manifest+b'x', signature), (manifest, bytes([signature[0]^1])+signature[1:])):
            with self.assertRaisesRegex(ValueError, 'verification failed'):
                verify_manifest_signature(content, sig, self.public, self.pin)

    def test_wrong_pin_and_malformed_key_rejected_before_openssl(self):
        signature = self.sign(b'test')
        with patch('gcp_node.signature.subprocess.run') as run:
            for key, pin in ((self.public, '0'*64), (b'fake', self.pin)):
                with self.assertRaises(ValueError):
                    verify_manifest_signature(b'test', signature, key, pin)
            run.assert_not_called()

    def test_signature_does_not_bypass_archive_checks(self):
        obj, archive, _ = bundle()
        manifest = json.dumps(obj, sort_keys=True).encode()
        signature = self.sign(manifest)
        with self.assertRaisesRegex(ValueError, 'archive digest'):
            verify_signed_bundle(manifest, archive+b'x', signature, self.public, self.pin,
                                 expected_version=VERSION)


if __name__ == '__main__':
    unittest.main()
