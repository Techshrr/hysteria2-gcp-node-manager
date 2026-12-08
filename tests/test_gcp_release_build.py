from pathlib import Path
import subprocess
import tempfile
import unittest
import hashlib

from gcp_node.release_build import build_from_commit, write_release, review_release, main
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
        parent.chmod(0o755)  # Set the fixture mode even under a private umask.
        with self.assertRaises(ValueError):
            write_release(self.root, self.commit, '0.1.0.dev0', parent)
        self.assertEqual(list(parent.iterdir()), [])
        parent.chmod(0o700)
        link = self.root/'link'
        link.symlink_to(parent)
        with self.assertRaises(ValueError):
            write_release(self.root, self.commit, '0.1.0.dev0', link)

    def test_review_matches_immutable_commit_not_worktree(self):
        parent = self.root / 'output'
        parent.mkdir(mode=0o700)
        candidate = write_release(self.root, self.commit, '0.1.0.dev0', parent)
        manifest = (candidate / 'manifest.json').read_bytes()
        archive = (candidate / 'bundle.zip').read_bytes()
        (self.root / 'portal.py').write_text('uncommitted modification')
        self.assertEqual(review_release(self.root, self.commit, '0.1.0.dev0', candidate),
                         hashlib.sha256(manifest).hexdigest())
        self.assertEqual((candidate / 'manifest.json').read_bytes(), manifest)
        self.assertEqual((candidate / 'bundle.zip').read_bytes(), archive)
        self.assertEqual(set(p.name for p in candidate.iterdir()), {'manifest.json', 'bundle.zip'})
        self.assertEqual(main(['--repo', str(self.root), '--commit', self.commit,
                               '--version', '0.1.0.dev0', '--review-dir', str(candidate)]), 0)

    def test_review_rejects_wrong_commit_version_and_tampering(self):
        parent = self.root / 'output'
        parent.mkdir(mode=0o700)
        candidate = write_release(self.root, self.commit, '0.1.0.dev0', parent)
        (self.root / 'portal.py').write_text('different reviewed source')
        self.git('add', 'portal.py')
        self.git('commit', '-qm', 'different source')
        other = self.git('rev-parse', 'HEAD').decode().strip()
        for commit, version in ((other, '0.1.0.dev0'), (self.commit, '0.1.1.dev0')):
            with self.subTest(commit=commit, version=version), self.assertRaises(ValueError):
                review_release(self.root, commit, version, candidate)
        for name in ('manifest.json', 'bundle.zip'):
            path = candidate / name
            original = path.read_bytes()
            path.write_bytes(original + b'\n')
            with self.subTest(file=name), self.assertRaises(ValueError):
                review_release(self.root, self.commit, '0.1.0.dev0', candidate)
            path.write_bytes(original)

    def test_review_rejects_extra_missing_and_nonregular_inputs(self):
        parent = self.root / 'output'
        parent.mkdir(mode=0o700)
        candidate = write_release(self.root, self.commit, '0.1.0.dev0', parent)
        extra = candidate / 'manifest.sig'
        extra.write_bytes(b'untrusted signature')
        with self.assertRaises(ValueError):
            review_release(self.root, self.commit, '0.1.0.dev0', candidate)
        extra.unlink()
        archive = candidate / 'bundle.zip'
        archive.unlink()
        with self.assertRaises(ValueError):
            review_release(self.root, self.commit, '0.1.0.dev0', candidate)
        archive.symlink_to(candidate / 'manifest.json')
        with self.assertRaises(OSError):
            review_release(self.root, self.commit, '0.1.0.dev0', candidate)
        link = parent / 'candidate-link'
        link.symlink_to(candidate, target_is_directory=True)
        with self.assertRaises(ValueError):
            review_release(self.root, self.commit, '0.1.0.dev0', link)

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
