"""Deterministically build an unsigned bundle from a local Git commit.

Build-time only. No network calls, signing keys, deployment or execution of
source files. Sign the resulting manifest separately with a trusted key.
"""
import argparse
import hashlib
import io
import json
import os
import shutil
import stat
import tempfile
from pathlib import Path
import subprocess
import zipfile

from .release import PRODUCT_REPOSITORY
from .release_bundle import (REQUIRED, MAX_FILE, MAX_TOTAL, MAX_MANIFEST, MAX_ARCHIVE,
                             _SHA1, _VERSION, verify_bundle)
from .release_stage import read_regular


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


def write_release(repo, commit, version, parent):
    """Write the unsigned artifact pair into a unique private directory.

    Parent and its ancestors must be trusted by the release operator.
    Never overwrite an existing artifact; no signing or publishing.
    """
    root = Path(parent)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('output parent must be owned by caller, mode 0700')
    manifest, archive = build_from_commit(repo, commit, version)
    destination = Path(tempfile.mkdtemp(prefix='gcp-build-', dir=root))
    try:
        for name, data in (('manifest.json', manifest), ('bundle.zip', archive)):
            fd = os.open(destination / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        # Both files and their directory entries must be durable before success.
        for directory in (destination, root):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    except BaseException:
        shutil.rmtree(destination)
        raise
    return destination


def review_release(repo, commit, version, candidate):
    """Compare an untrusted unsigned candidate with a trusted reviewed Git commit.

    Run from an independently obtained and reviewed source checkout, not from
    the downloaded candidate. The commit and version must be selected through
    the operator's trusted review process. No candidate code is imported or
    executed, no signing occurs, and no candidate file is modified.
    """
    root = Path(candidate)
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError('candidate must be a real directory')
    # The caller must keep the candidate directory and its ancestors stable
    # during review. No recursive walking, archive extraction, or extra files.
    if {entry.name for entry in root.iterdir()} != {'manifest.json', 'bundle.zip'}:
        raise ValueError('unexpected unsigned candidate file set')
    manifest = read_regular(root / 'manifest.json', MAX_MANIFEST)
    archive = read_regular(root / 'bundle.zip', MAX_ARCHIVE)
    expected_manifest, expected_archive = build_from_commit(repo, commit, version)
    if manifest != expected_manifest or archive != expected_archive:
        raise ValueError('unsigned candidate differs from reviewed commit and version')
    return hashlib.sha256(manifest).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'commit', 'version'):
        parser.add_argument('--' + name, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--parent', help='private directory for a newly built unsigned pair')
    mode.add_argument('--review-dir', help='compare downloaded unsigned pair with reviewed Git objects')
    args = parser.parse_args(argv)
    try:
        if args.review_dir is not None:
            digest = review_release(args.repo, args.commit, args.version, args.review_dir)
            print('Reviewed unsigned manifest SHA-256: ' + digest)
        else:
            result = write_release(args.repo, args.commit, args.version, args.parent)
            print(result)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, 'Release build/review failed: ' + str(error) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
