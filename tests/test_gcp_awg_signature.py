"""AWG signed manifest tests; fixture archives are opaque, never executed."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from gcp_node.signature import (AWG_ASSETS, awg_asset_name, build_awg_manifest,
                                verify_awg_manifest, stage_awg_archive, stage_local_awg)

COMMIT = 'a' * 40


class AwgSignatureTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / 'dist'
        self.source.mkdir()
        self.parent = self.root / 'stage'
        self.parent.mkdir(mode=0o700)
        self.key = self.root / 'key.pem'
        pub = self.root / 'public.der'
        self.openssl('genpkey', '-algorithm', 'ED25519', '-out', str(self.key))
        self.openssl('pkey', '-in', str(self.key), '-pubout', '-outform', 'DER', '-out', str(pub))
        self.public = pub.read_bytes()
        self.pin = hashlib.sha256(self.public).hexdigest()
        self.sums = self.source / 'SHA256SUMS'
        rows = []
        for name in sorted(AWG_ASSETS):
            raw = name.encode('ascii')
            (self.source / name).write_bytes(raw)
            rows.append(hashlib.sha256(raw).hexdigest() + '  ./' + name)
        self.sums.write_text('\n'.join(rows) + '\n')
        self.manifest = build_awg_manifest(self.source, COMMIT)
        self.signature = self.sign(self.manifest)

    def openssl(self, *args):
        subprocess.run(['/usr/bin/openssl', *args], check=True, timeout=5,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def sign(self, data):
        manifest = self.root / 'to-sign'
        signature = self.root / 'sig'
        manifest.write_bytes(data)
        self.openssl('pkeyutl', '-sign', '-inkey', str(self.key), '-rawin',
                     '-in', str(manifest), '-out', str(signature))
        return signature.read_bytes()

    def stage(self, **overrides):
        args = dict(expected_commit=COMMIT, arch='amd64', line='3')
        args.update(overrides)
        return stage_awg_archive(self.source, self.parent, self.manifest, self.signature,
                                 self.public, self.pin, **args)

    def test_complete_manifest_and_non_executable_unique_stage(self):
        assets = verify_awg_manifest(self.manifest, self.signature, self.public, self.pin,
                                     expected_commit=COMMIT)
        self.assertEqual(set(assets), AWG_ASSETS)
        for arch in ('amd64', 'arm64', 'armv7'):
            for line in ('2', '3'):
                name = awg_asset_name(arch, line)
                path = self.stage(arch=arch, line=line)
                self.assertEqual(path.name, name)
                self.assertEqual(path.read_bytes(), (self.source / name).read_bytes())
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(list(self.parent.iterdir())), 6)

    def test_wrong_identity_key_and_tampering(self):
        for manifest, signature, pin, commit in (
            (self.manifest, self.signature, '0' * 64, COMMIT),
            (self.manifest, self.signature, self.pin, 'b' * 40),
            (self.manifest + b' ', self.signature, self.pin, COMMIT),
            (self.manifest, b'x' * 64, self.pin, COMMIT),
        ):
            with self.assertRaises(ValueError):
                verify_awg_manifest(manifest, signature, self.public, pin,
                                    expected_commit=commit)
        for key, val in (('kind', 'product'), ('product', 'other/repo'), ('schema', True),
                         ('assets', {})):
            obj = json.loads(self.manifest)
            obj[key] = val
            altered = json.dumps(obj).encode()
            with self.assertRaises(ValueError):
                verify_awg_manifest(altered, self.sign(altered), self.public, self.pin,
                                    expected_commit=COMMIT)
        duplicate = self.manifest.replace(b'{"assets":', b'{"schema":1,"assets":', 1)
        with self.assertRaises(ValueError):
            verify_awg_manifest(duplicate, self.sign(duplicate), self.public, self.pin,
                                expected_commit=COMMIT)

    def test_corrupt_archive_and_bad_paths_leave_no_stage(self):
        name = awg_asset_name('amd64', '3')
        target = self.source / name
        raw = target.read_bytes()
        target.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        with self.assertRaises(ValueError):
            self.stage()
        target.unlink()
        target.symlink_to(self.source / awg_asset_name('arm64', '3'))
        with self.assertRaises(OSError):
            self.stage()
        target.unlink()
        target.write_bytes(raw)
        for arch, line in (('../amd64', '3'), ('amd64', '1')):
            with self.assertRaises(ValueError):
                self.stage(arch=arch, line=line)
        self.parent.chmod(0o755)
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_local_operator_trust_is_separate_from_candidate(self):
        node = self.root / 'node'
        node.mkdir(mode=0o700)
        trust = node / 'awg-trust'
        trust.mkdir(mode=0o700)
        candidate = node / 'awg-release'
        self.source.rename(candidate)
        (candidate / 'awg-manifest.json').write_bytes(self.manifest)
        (candidate / 'awg-manifest.sig').write_bytes(self.signature)
        key = trust / 'public.der'
        key.write_bytes(self.public)
        key.chmod(0o600)
        policy = trust / 'selection.json'
        selection = {'schema': 1, 'commit': COMMIT, 'key_sha256': self.pin}
        policy.write_text(json.dumps(selection))
        policy.chmod(0o600)
        path = stage_local_awg(node, self.parent, arch='amd64', line='3')
        self.assertEqual(path.read_bytes(), (candidate / path.name).read_bytes())
        for invalid in (dict(selection, commit='b' * 40),
                        dict(selection, key_sha256='0' * 64)):
            policy.write_text(json.dumps(invalid))
            with self.assertRaises(ValueError):
                stage_local_awg(node, self.parent, arch='amd64', line='3')
        policy.write_text(json.dumps(selection))
        policy.chmod(0o644)
        with self.assertRaises(ValueError):
            stage_local_awg(node, self.parent, arch='amd64', line='3')
        policy.chmod(0o600)
        key.unlink()
        key.symlink_to(self.root / 'public.der')
        with self.assertRaises(OSError):
            stage_local_awg(node, self.parent, arch='amd64', line='3')
        self.assertEqual(len(list(self.parent.iterdir())), 1)

    def test_build_rejects_missing_extra_duplicate_and_wrong_checksums(self):
        original = self.sums.read_bytes()
        self.sums.write_bytes(original + original.splitlines()[0] + b'\n')
        with self.assertRaises(ValueError):
            build_awg_manifest(self.source, COMMIT)
        self.sums.write_bytes(original.replace(original[:64], b'0' * 64))
        with self.assertRaises(ValueError):
            build_awg_manifest(self.source, COMMIT)
        self.sums.write_bytes(original)
        extra = self.source / 'unexpected'
        extra.touch()
        with self.assertRaises(ValueError):
            build_awg_manifest(self.source, COMMIT)
        extra.unlink()
        (self.source / sorted(AWG_ASSETS)[0]).unlink()
        with self.assertRaises(ValueError):
            build_awg_manifest(self.source, COMMIT)


if __name__ == '__main__':
    unittest.main()
