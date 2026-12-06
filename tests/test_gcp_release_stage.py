import hashlib
import json
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

from gcp_node.release_stage import stage_release, read_regular
from test_gcp_release_bundle import bundle, VERSION


class ReleaseStageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.private = self.root/'key.pem'
        self.public = self.root/'public.der'
        self.ssl('genpkey', '-algorithm', 'ED25519', '-out', str(self.private))
        self.ssl('pkey', '-in', str(self.private), '-pubout', '-outform', 'DER', '-out', str(self.public))
        self.pub = self.public.read_bytes()
        self.pin = hashlib.sha256(self.pub).hexdigest()
        self.parent = self.root/'staging'
        self.parent.mkdir(mode=0o700)

    def ssl(self, *args):
        subprocess.run(['/usr/bin/openssl', *args], check=True, timeout=5,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def signed(self, **kwargs):
        obj, archive, contents = bundle(**kwargs)
        manifest = json.dumps(obj, sort_keys=True).encode()
        source = self.root/'manifest'
        signature = self.root/'signature'
        source.write_bytes(manifest)
        self.ssl('pkeyutl', '-sign', '-inkey', str(self.private), '-rawin',
                 '-in', str(source), '-out', str(signature))
        return manifest, archive, signature.read_bytes(), contents

    def test_verified_stage_is_private_and_nonexecuting(self):
        manifest, archive, signature, contents = self.signed()
        one = stage_release(self.parent, manifest, archive, signature, self.pub, self.pin, expected_version=VERSION)
        two = stage_release(self.parent, manifest, archive, signature, self.pub, self.pin, expected_version=VERSION)
        self.assertNotEqual(one, two)
        self.assertEqual(one.stat().st_mode & 0o777, 0o700)
        for path, content in contents.items():
            file = one/path
            self.assertEqual(file.read_bytes(), content)
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        self.assertEqual((one/'.manifest.json').read_bytes(), manifest)

    def test_bad_signature_and_extra_file_leave_no_stage(self):
        manifest, archive, signature, _ = self.signed()
        with self.assertRaises(ValueError):
            stage_release(self.parent, manifest, archive, b'\0'*64, self.pub, self.pin, expected_version=VERSION)
        manifest, archive, signature, _ = self.signed(extra=[('unexpected.py', b'bad')])
        with self.assertRaisesRegex(ValueError, 'unexpected'):
            stage_release(self.parent, manifest, archive, signature, self.pub, self.pin, expected_version=VERSION)
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_unsafe_parent_and_bounded_input(self):
        manifest, archive, signature, _ = self.signed()
        self.parent.chmod(0o755)
        with self.assertRaises(ValueError):
            stage_release(self.parent, manifest, archive, signature, self.pub, self.pin, expected_version=VERSION)
        self.parent.chmod(0o700)
        data = self.root/'data'
        data.write_bytes(b'123')
        self.assertEqual(read_regular(data, 3), b'123')
        with self.assertRaises(ValueError):
            read_regular(data, 2)
        link = self.root/'link'
        link.symlink_to(data)
        with self.assertRaises(OSError):
            read_regular(link, 3)


if __name__ == '__main__':
    unittest.main()
