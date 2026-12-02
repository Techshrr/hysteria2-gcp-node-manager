import hashlib
import io
import json
import stat
import unittest
import warnings
import zipfile

from gcp_node.release import PRODUCT_REPOSITORY
from gcp_node.release_bundle import REQUIRED, verify_bundle

VERSION = '0.1.0.dev0'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def bundle(extra=(), omit=None, symlink=None):
    contents = {p: p.encode() for p in REQUIRED if p != omit}
    contents.update(extra)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        for name, data in contents.items():
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = ((stat.S_IFLNK if name == symlink else stat.S_IFREG) | 0o644) << 16
            zf.writestr(info, data)
    archive = buf.getvalue()
    obj = {'schema': 1, 'product': PRODUCT_REPOSITORY, 'version': VERSION, 'commit': 'a'*40,
           'archive_sha256': digest(archive),
           'files': {p: {'size': len(data), 'sha256': digest(data)} for p, data in contents.items()}}
    return obj, archive, contents


def verify(obj, archive, trusted=None, version=VERSION):
    manifest = json.dumps(obj, sort_keys=True).encode()
    return verify_bundle(manifest, archive, trusted or digest(manifest), expected_version=version)


class ReleaseBundleTests(unittest.TestCase):
    def test_roundtrip(self):
        obj, archive, contents = bundle()
        self.assertEqual(verify(obj, archive), contents)

    def test_untrusted_manifest(self):
        obj, archive, _ = bundle()
        with self.assertRaisesRegex(ValueError, 'untrusted'):
            verify(obj, archive, '0'*64)

    def test_wrong_version_or_product(self):
        obj, archive, _ = bundle()
        with self.assertRaisesRegex(ValueError, 'version'):
            verify(obj, archive, version='0.1.1')
        obj['product'] = 'other/project'
        with self.assertRaisesRegex(ValueError, 'product'):
            verify(obj, archive)

    def test_partial_bundle(self):
        obj, archive, _ = bundle(omit='portal.py')
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            verify(obj, archive)

    def test_path_traversal_and_case_collision(self):
        for path in ('../escape', '/absolute', 'a/../b', 'a\\b', 'PORTAL.PY'):
            with self.subTest(path=path):
                obj, archive, _ = bundle(extra=[(path, b'x')])
                with self.assertRaises(ValueError):
                    verify(obj, archive)

    def test_file_directory_collision(self):
        obj, archive, _ = bundle(extra=[('extra', b'a'), ('EXTRA/child', b'b')])
        with self.assertRaisesRegex(ValueError, 'collision'):
            verify(obj, archive)

    def test_symlink(self):
        obj, archive, _ = bundle(symlink='portal.py')
        with self.assertRaisesRegex(ValueError, 'unsafe archive'):
            verify(obj, archive)

    def test_modified_archive_and_file_digest(self):
        obj, archive, _ = bundle()
        with self.assertRaisesRegex(ValueError, 'archive digest'):
            verify(obj, archive+b'x')
        obj['files']['portal.py']['sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'entry digest'):
            verify(obj, archive)

    def test_duplicate_archive_entry(self):
        obj, archive, _ = bundle()
        buf = io.BytesIO(archive)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(buf, 'a') as zf:
                zf.writestr('portal.py', b'duplicate')
        duplicate = buf.getvalue()
        obj['archive_sha256'] = digest(duplicate)
        with self.assertRaisesRegex(ValueError, 'entries'):
            verify(obj, duplicate)

    def test_duplicate_manifest_and_invalid_size(self):
        obj, archive, _ = bundle()
        raw = b'{"schema":1,"schema":1}'
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            verify_bundle(raw, archive, digest(raw), expected_version=VERSION)
        obj['files']['portal.py']['size'] = True
        with self.assertRaisesRegex(ValueError, 'file size'):
            verify(obj, archive)


if __name__ == '__main__':
    unittest.main()
