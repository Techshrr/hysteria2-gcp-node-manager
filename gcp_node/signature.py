"""Verify Ed25519 release signatures against an out-of-band pinned public key.

Uses Debian/Ubuntu's OpenSSL 3 CLI without shell expansion, network access or
private key handling. Verification failure never yields executable content.
"""
import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path
import subprocess
import tempfile

from .release import PRODUCT_REPOSITORY
from .release_bundle import MAX_ARCHIVE, MAX_FILE, MAX_MANIFEST, REQUIRED, verify_bundle, _unique_object

_OPENSSL = '/usr/bin/openssl'
# RFC 8410 SubjectPublicKeyInfo, Ed25519 OID, 32-byte public key.
_ED25519_SPKI = bytes.fromhex('302a300506032b6570032100')


def verify_manifest_signature(manifest, signature, public_key_der, trusted_key_sha256):
    if type(manifest) is not bytes or not 0 < len(manifest) <= MAX_MANIFEST:
        raise ValueError('invalid manifest')
    if type(signature) is not bytes or len(signature) != 64:
        raise ValueError('invalid Ed25519 signature size')
    if type(public_key_der) is not bytes or len(public_key_der) != len(_ED25519_SPKI) + 32 or not public_key_der.startswith(_ED25519_SPKI):
        raise ValueError('invalid Ed25519 public key format')
    if not isinstance(trusted_key_sha256, str) or hashlib.sha256(public_key_der).hexdigest() != trusted_key_sha256:
        raise ValueError('untrusted release signing key')
    with tempfile.TemporaryDirectory(prefix='hy2-release-verify-') as directory:
        root = Path(directory)
        for name, data in (('manifest', manifest), ('signature', signature), ('public.der', public_key_der)):
            path = root / name
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(data)
        result = subprocess.run([
            _OPENSSL, 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER',
            '-inkey', str(root / 'public.der'), '-rawin', '-in', str(root / 'manifest'),
            '-sigfile', str(root / 'signature'),
        ], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=5, check=False, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'OPENSSL_CONF': '/dev/null'})
        if result.returncode != 0:
            raise ValueError('release signature verification failed')


def verify_signed_bundle(manifest, archive, signature, public_key_der, trusted_key_sha256, *, expected_version, required_files=REQUIRED):
    verify_manifest_signature(manifest, signature, public_key_der, trusted_key_sha256)
    return verify_bundle(manifest, archive, hashlib.sha256(manifest).hexdigest(), expected_version=expected_version, required_files=required_files)


# Separate signed object type for independently built AWG dependency archives.
# This deliberately does not change the existing product bundle schema.
AWG_ARCHES = ('amd64', 'arm64', 'armv7')
AWG_LINES = ('2', '3')
AWG_MAX_ARCHIVE = 160 * 1024 * 1024
AWG_MANIFEST = 'awg-manifest.json'


def awg_asset_name(arch, line):
    if arch not in AWG_ARCHES or line not in AWG_LINES:
        raise ValueError('unsupported AWG architecture or protocol line')
    return f'amneziawg-linux-{arch}-awg{line}.tar.gz'


AWG_ASSETS = frozenset(awg_asset_name(a, l) for a in AWG_ARCHES for l in AWG_LINES)


def _awg_read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError('invalid AWG input file')
        data = handle.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError('invalid AWG input size')
    return data


def _awg_commit(commit):
    if type(commit) is not str or not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('expected immutable AWG build commit')


def _awg_directory(path):
    path = Path(path)
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError('AWG input directory must not be a symlink')
    return path


def build_awg_manifest(directory, commit):
    """Build the unsigned manifest from the exact six archives. No signing."""
    _awg_commit(commit)
    root = _awg_directory(directory)
    if {p.name for p in root.iterdir()} != AWG_ASSETS | {'SHA256SUMS'}:
        raise ValueError('unexpected AWG candidate file set')
    assets = {}
    for name in sorted(AWG_ASSETS):
        raw = _awg_read(root / name, AWG_MAX_ARCHIVE)
        assets[name] = {'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    # Check the build's independent checksum list; no duplicate or extra rows.
    sums = {}
    for row in _awg_read(root / 'SHA256SUMS', MAX_MANIFEST).decode('ascii').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  (?:\./)?([A-Za-z0-9.-]+)', row)
        if not match or match[2] in sums:
            raise ValueError('invalid or duplicate AWG checksum row')
        sums[match[2]] = match[1]
    if sums != {name: meta['sha256'] for name, meta in assets.items()}:
        raise ValueError('AWG checksum list disagrees with candidate bytes')
    obj = {'schema': 1, 'kind': 'awg-binaries', 'product': PRODUCT_REPOSITORY,
           'commit': commit, 'assets': assets}
    return (json.dumps(obj, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')


def verify_awg_manifest(manifest, signature, public_key, key_sha256, *, expected_commit):
    """Authenticate complete asset index with an independently supplied key pin."""
    _awg_commit(expected_commit)
    verify_manifest_signature(manifest, signature, public_key, key_sha256)
    obj = json.loads(manifest, object_pairs_hook=_unique_object)
    if (type(obj) is not dict or set(obj) != {'schema', 'kind', 'product', 'commit', 'assets'}
            or type(obj['schema']) is not int or obj['schema'] != 1
            or obj['kind'] != 'awg-binaries' or obj['product'] != PRODUCT_REPOSITORY
            or obj['commit'] != expected_commit or type(obj['assets']) is not dict
            or set(obj['assets']) != AWG_ASSETS):
        raise ValueError('invalid AWG manifest identity or asset set')
    for meta in obj['assets'].values():
        if (type(meta) is not dict or set(meta) != {'size', 'sha256'}
                or type(meta['size']) is not int or not 0 < meta['size'] <= AWG_MAX_ARCHIVE
                or type(meta['sha256']) is not str or not re.fullmatch(r'[0-9a-f]{64}', meta['sha256'])):
            raise ValueError('invalid AWG asset metadata')
    return obj['assets']


def stage_awg_archive(directory, parent, manifest, signature, public_key, key_sha256,
                      *, expected_commit, arch, line):
    """Stage verified archive bytes, never unpack or execute a binary.

    The caller supplies a trusted private parent and independently obtained
    verifier, key pin and exact build commit. The untrusted candidate directory
    can contain other architectures, but only the selected exact file is read.
    """
    name = awg_asset_name(arch, line)
    assets = verify_awg_manifest(manifest, signature, public_key, key_sha256,
                                 expected_commit=expected_commit)
    source = _awg_directory(directory)
    root = _awg_directory(parent)
    info = root.lstat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('AWG staging parent must be private and owned by caller')
    meta = assets[name]
    raw = _awg_read(source / name, meta['size'])
    if len(raw) != meta['size'] or hashlib.sha256(raw).hexdigest() != meta['sha256']:
        raise ValueError('AWG archive digest or size mismatch')
    stage = Path(tempfile.mkdtemp(prefix='awg-verified-', dir=root))
    target = stage / name
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        target.unlink(missing_ok=True)
        stage.rmdir()
        raise
    return target


def _awg_trust_read(path, limit):
    """Read operator-provisioned trust, not candidate-provided metadata."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or not 0 < info.st_size <= limit):
            raise ValueError('unsafe AWG trust file')
        data = handle.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError('invalid AWG trust size')
    return data


def stage_local_awg(node, parent, *, arch, line):
    """Use only separately provisioned local trust; no network or fallback.

    The installed node and its ancestors must be operator-controlled.
    Candidate files are untrusted until authenticated against the trust directory.
    """
    root = _awg_directory(node)
    info = root.lstat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError('unsafe AWG node directory')
    trust = _awg_directory(root / 'awg-trust')
    info = trust.lstat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('unsafe AWG trust directory')
    policy = json.loads(_awg_trust_read(trust / 'selection.json', 4096),
                        object_pairs_hook=_unique_object)
    if (type(policy) is not dict or set(policy) != {'schema', 'commit', 'key_sha256'}
            or type(policy['schema']) is not int or policy['schema'] != 1
            or type(policy['key_sha256']) is not str
            or not re.fullmatch(r'[0-9a-f]{64}', policy['key_sha256'])):
        raise ValueError('invalid AWG trust selection')
    _awg_commit(policy['commit'])
    public_key = _awg_trust_read(trust / 'public.der', 128)
    source = _awg_directory(root / 'awg-release')
    return stage_awg_archive(
        source, parent, _awg_read(source / AWG_MANIFEST, MAX_MANIFEST),
        _awg_read(source / 'awg-manifest.sig', 64), public_key,
        policy['key_sha256'], expected_commit=policy['commit'], arch=arch, line=line)


def ensure_signed_awg_controller(node, target):
    """Install only the controller from a separately pinned signed product bundle.

    Trust and candidate are operator-provisioned, not web request parameters.
    The node and destination ancestors must be trusted. This does not execute
    the controller or change its configuration, binaries, peers or services.
    """
    root = _awg_directory(node)
    info = root.lstat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError('unsafe controller node directory')
    trust = _awg_directory(root / 'awg-controller-trust')
    info = trust.lstat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('unsafe controller trust directory')
    policy = json.loads(_awg_trust_read(trust / 'selection.json', 4096),
                        object_pairs_hook=_unique_object)
    if (type(policy) is not dict or set(policy) != {'schema', 'commit', 'version', 'key_sha256'}
            or type(policy['schema']) is not int or policy['schema'] != 1
            or type(policy['version']) is not str
            or type(policy['key_sha256']) is not str
            or not re.fullmatch(r'[0-9a-f]{64}', policy['key_sha256'])):
        raise ValueError('invalid controller trust selection')
    _awg_commit(policy['commit'])
    source = _awg_directory(root / 'awg-controller-release')
    manifest = _awg_read(source / 'manifest.json', MAX_MANIFEST)
    files = verify_signed_bundle(manifest, _awg_read(source / 'bundle.zip', MAX_ARCHIVE),
                                 _awg_read(source / 'manifest.sig', 64),
                                 _awg_trust_read(trust / 'public.der', 128),
                                 policy['key_sha256'], expected_version=policy['version'])
    if set(files) != REQUIRED:
        raise ValueError('unexpected controller product file set')
    if json.loads(manifest, object_pairs_hook=_unique_object)['commit'] != policy['commit']:
        raise ValueError('controller build commit mismatch')
    payload = files['awgctl.sh']
    if not payload or len(payload) > MAX_FILE:
        raise ValueError('invalid signed controller')
    destination = Path(target)
    if not destination.is_absolute() or destination.name != 'hy2-awgctl':
        raise ValueError('invalid controller destination')
    parent = _awg_directory(destination.parent)
    info = parent.lstat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError('unsafe controller destination directory')
    try:
        fd = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        pass
    else:
        with os.fdopen(fd, 'rb') as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o755
                    or info.st_size > MAX_FILE):
                raise ValueError('unsafe existing controller')
            if handle.read(MAX_FILE + 1) == payload:
                return False
    fd, name = tempfile.mkstemp(prefix='.signed-awgctl-', dir=parent)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(payload)
            handle.flush()
            os.fchmod(handle.fileno(), 0o755)
            os.fsync(handle.fileno())
        # Parse only, with a clean environment; never run the signed script here.
        subprocess.run(['/bin/bash', '-n', name], check=True, timeout=5,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        os.replace(name, destination)
        directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        Path(name).unlink(missing_ok=True)
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description='Offline AWG manifest and archive verification; no installation')
    commands = parser.add_subparsers(dest='command', required=True)
    build = commands.add_parser('awg-manifest')
    build.add_argument('--directory', required=True)
    build.add_argument('--commit', required=True)
    stage = commands.add_parser('awg-stage')
    for name in ('directory', 'parent', 'manifest', 'signature', 'public-key', 'key-sha256', 'commit'):
        stage.add_argument('--' + name, required=True)
    stage.add_argument('--arch', choices=AWG_ARCHES, required=True)
    stage.add_argument('--line', choices=AWG_LINES, required=True)
    local = commands.add_parser('awg-local-stage')
    local.add_argument('--node', required=True)
    local.add_argument('--parent', required=True)
    local.add_argument('--arch', choices=AWG_ARCHES, required=True)
    local.add_argument('--line', choices=AWG_LINES, required=True)
    controller = commands.add_parser('awg-controller')
    controller.add_argument('--node', required=True)
    controller.add_argument('--target', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'awg-manifest':
            root = Path(args.directory)
            payload = build_awg_manifest(root, args.commit)
            fd = os.open(root / AWG_MANIFEST,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            print(hashlib.sha256(payload).hexdigest())
        elif args.command == 'awg-controller':
            changed = ensure_signed_awg_controller(args.node, args.target)
            print('Signed AWG controller installed' if changed else 'Signed AWG controller unchanged')
        elif args.command == 'awg-local-stage':
            print(stage_local_awg(args.node, args.parent, arch=args.arch, line=args.line))
        else:
            print(stage_awg_archive(
                args.directory, args.parent, _awg_read(args.manifest, MAX_MANIFEST),
                _awg_read(args.signature, 64), _awg_read(args.public_key, 128),
                args.key_sha256, expected_commit=args.commit, arch=args.arch, line=args.line))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, 'AWG offline verification refused: ' + str(error) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
