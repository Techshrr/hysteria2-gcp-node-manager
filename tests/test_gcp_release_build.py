from pathlib import Path
import subprocess
import tempfile
import unittest
import hashlib

from gcp_node.release_build import build_from_commit, write_release
from gcp_node.release_bundle import REQUIRED, verify_bundle


class ReleaseBuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git('init', '-q')
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        for path in REQUIRED:
            target = self.root/path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.encode())
        self.git('add', '.')
        self.git('commit', '-qm', 'fixture')
        self.commit = self.git('rev-parse', 'HEAD').decode().strip()

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.root), *args], check=True, timeout=15,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

    def test_reproducible_immutable_commit(self):
        first = build_from_commit(self.root, self.commit, '0.1.0.dev0')
        (self.root/'portal.py').write_text('uncommitted change')
        second = build_from_commit(self.root, self.commit, '0.1.0.dev0')
        self.assertEqual(first, second)
        manifest, archive = first
        result = verify_bundle(manifest, archive, hashlib.sha256(manifest).hexdigest(), expected_version='0.1.0.dev0')
        self.assertEqual(result['portal.py'], b'portal.py')

    def test_artifact_output_unique_and_private(self):
        parent = self.root/'output'
        parent.mkdir(mode=0o700)
        first = write_release(self.root, self.commit, '0.1.0.dev0', parent)
        second = write_release(self.root, self.commit, '0.1.0.dev0', parent)
        self.assertNotEqual(first, second)
        self.assertEqual(first.stat().st_mode & 0o777, 0o700)
        for name in ('manifest.json', 'bundle.zip'):
            self.assertEqual((first/name).read_bytes(), (second/name).read_bytes())
            self.assertEqual((first/name).stat().st_mode & 0o777, 0o600)
        manifest, archive = ((first/name).read_bytes() for name in ('manifest.json', 'bundle.zip'))
        verified = verify_bundle(manifest, archive, hashlib.sha256(manifest).hexdigest(), expected_version='0.1.0.dev0')
        self.assertEqual(verified['portal.py'], b'portal.py')

    def test_unsafe_artifact_output_rejected(self):
        parent = self.root/'output'
        parent.mkdir(mode=0o755)
        with self.assertRaises(ValueError):
            write_release(self.root, self.commit, '0.1.0.dev0', parent)
        self.assertEqual(list(parent.iterdir()), [])
        parent.chmod(0o700)
        link = self.root/'link'
        link.symlink_to(parent)
        with self.assertRaises(ValueError):
            write_release(self.root, self.commit, '0.1.0.dev0', link)

    def test_reject_mutable_ref(self):
        with self.assertRaises(ValueError):
            build_from_commit(self.root, 'HEAD', '0.1.0.dev0')

    def test_reject_symlink_in_commit(self):
        path = self.root/'portal.py'
        path.unlink()
        path.symlink_to('LICENSE')
        self.git('add', 'portal.py')
        self.git('commit', '-qm', 'symlink')
        commit = self.git('rev-parse', 'HEAD').decode().strip()
        with self.assertRaisesRegex(ValueError, 'non-regular'):
            build_from_commit(self.root, commit, '0.1.0.dev0')


if __name__ == '__main__':
    unittest.main()
