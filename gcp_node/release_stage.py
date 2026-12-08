"""Stage a verified independent release without executing or installing it.

The verifier, key and expected fingerprint must come from a trusted source
separate from the bundle. Intended for a private operator-owned staging area.
"""
import argparse
import os
from pathlib import Path
import shutil
import stat
import tempfile

from .release_bundle import MAX_ARCHIVE, MAX_MANIFEST, REQUIRED
from .signature import verify_signed_bundle


def read_regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('invalid input file')
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError('input exceeds size limit')
    return data


def stage_release(parent, manifest, archive, signature, public_key, key_sha256, *, expected_version):
    """Verify first; create a unique private directory; never overwrite a release.

    The caller must choose a trusted parent and protect its ancestors from
    untrusted modification. No archive extraction or executable mode bits.
    """
    root = Path(parent)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('staging parent must be owned by caller, mode 0700')
    verified = verify_signed_bundle(manifest, archive, signature, public_key,
                                    key_sha256, expected_version=expected_version)
    if set(verified) != REQUIRED:
        raise ValueError('unexpected release payload')
    destination = Path(tempfile.mkdtemp(prefix='gcp-release-', dir=root))
    try:
        for name, payload in sorted(verified.items()):
            target = destination / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        # Preserve proof of verification for subsequent inspection; never execute.
        for name, payload in (('.manifest.json', manifest), ('.manifest.sig', signature)):
            fd = os.open(destination / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
    except BaseException:
        shutil.rmtree(destination)
        raise
    return destination


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('manifest', 'archive', 'signature', 'public-key', 'key-sha256', 'version', 'parent'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    try:
        result = stage_release(
            args.parent, read_regular(args.manifest, MAX_MANIFEST),
            read_regular(args.archive, MAX_ARCHIVE), read_regular(args.signature, 64),
            read_regular(args.public_key, 128), args.key_sha256, expected_version=args.version,
        )
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, 'Release staging failed: ' + str(error) + '\n')
    print(result)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
