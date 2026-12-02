"""Deterministically build an unsigned bundle from a local Git commit.

Build-time only. No network calls, signing keys, deployment or execution of
source files. Sign the resulting manifest separately with a trusted key.
"""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import zipfile

from .release import PRODUCT_REPOSITORY
from .release_bundle import REQUIRED, MAX_FILE, MAX_TOTAL, _SHA1, _VERSION, verify_bundle


def _git(repo, *args):
    return subprocess.run(['git', '-C', str(repo), *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, timeout=15).stdout


def build_from_commit(repo, commit, version):
    """Read regular blobs only, using an exact immutable commit, not worktree."""
    if not isinstance(commit, str) or not _SHA1.fullmatch(commit):
        raise ValueError('a full commit SHA is required')
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ValueError('invalid release version')
    root = Path(repo).resolve(strict=True)
    if _git(root, 'cat-file', '-t', commit).strip() != b'commit':
        raise ValueError('release ref is not a commit')
    files = {}
    total = 0
    for path in sorted(REQUIRED):
        entry = _git(root, 'ls-tree', '-z', commit, '--', path)
        if not entry.endswith(b'\0') or entry.count(b'\0') != 1:
            raise ValueError(f'missing or ambiguous release file: {path}')
        meta, actual_path = entry[:-1].split(b'\t', 1)
        mode, kind, oid = meta.split()
        if actual_path != path.encode('ascii') or mode not in (b'100644', b'100755') or kind != b'blob' or not _SHA1.fullmatch(oid.decode('ascii')):
            raise ValueError(f'non-regular release file: {path}')
        size = int(_git(root, 'cat-file', '-s', oid.decode('ascii')).strip())
        total += size
        if not 0 <= size <= MAX_FILE or total > MAX_TOTAL:
            raise ValueError('release file size exceeds limit')
        content = _git(root, 'cat-file', 'blob', oid.decode('ascii'))
        if len(content) != size:
            raise ValueError('release blob size mismatch')
        files[path] = content
    archive_io = io.BytesIO()
    with zipfile.ZipFile(archive_io, 'w', compression=zipfile.ZIP_STORED) as zf:
        for path, content in files.items():
            info = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            zf.writestr(info, content)
    archive = archive_io.getvalue()
    manifest = json.dumps({
        'schema': 1, 'product': PRODUCT_REPOSITORY, 'version': version, 'commit': commit,
        'archive_sha256': hashlib.sha256(archive).hexdigest(),
        'files': {path: {'size': len(content), 'sha256': hashlib.sha256(content).hexdigest()}
                  for path, content in files.items()},
    }, sort_keys=True, separators=(',', ':')).encode('ascii')
    # Self-check identity and content, not authenticity; signing remains external.
    verify_bundle(manifest, archive, hashlib.sha256(manifest).hexdigest(), expected_version=version)
    return manifest, archive
