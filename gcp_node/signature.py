"""Verify Ed25519 release signatures against an out-of-band pinned public key.

Uses Debian/Ubuntu's OpenSSL 3 CLI without shell expansion, network access or
private key handling. Verification failure never yields executable content.
"""
import argparse
import hashlib
import io
import json
import os
import platform
import re
import stat
from pathlib import Path
import subprocess
import tempfile
import tarfile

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



# Fixed dependency selection is part of the signed product source, not
# release metadata fetched at install time. Reviewed exact-tag API and
# asset digests on 2026-12-06; upstream publisher compromise is not excluded.
WARP_RELEASES = {
    'wgcf': ('ViRb3/wgcf', 'v2.3.1', 'de6bba7147dc965a1b8e4de113a709750697ccea'),
    'wireproxy': ('windtf/wireproxy', 'v1.1.3', '31a9a34498267d7fb8aeff05aba79d929b15eb39'),
}
WARP_PINS = {
    'amd64': {
        'wgcf': ('wgcf_2.3.1_linux_amd64', 14987424, '4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8'),
        'wireproxy': ('wireproxy_linux_amd64.tar.gz', 4123755, 'e88c1d090740373fc606c1bafd81d9a5eadc642cce5667616e20e9d7a444f51c'),
    },
    'arm64': {
        'wgcf': ('wgcf_2.3.1_linux_arm64', 13959328, '710ab2d8ac145d81a4cf0c11bdb0e05914f77ae2a45f67b87e718d84b4cb7301'),
        'wireproxy': ('wireproxy_linux_arm64.tar.gz', 3779562, '370e00bd2167960d1ecd1c3c1439715bbaa94a0a110a2040468670c9af6021b6'),
    },
    'armv7': {
        'wgcf': ('wgcf_2.3.1_linux_armv7', 14614688, 'de57cf6cdc8678cb15ae1cde75dacca39959e30a3a27482a14b9828da2308f03'),
        'wireproxy': ('wireproxy_linux_arm.tar.gz', 3955640, '19bbc5571f8f7a00e35f6f0d653201f25de2ce1a25659e4a45fb9e00929c954c'),
    },
}
WARP_MAX_BINARY = 64 * 1024 * 1024


def warp_native_arch():
    value = platform.machine().lower()
    arch = {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64',
            'arm64': 'arm64', 'armv7l': 'armv7', 'armv7': 'armv7',
            'armhf': 'armv7'}.get(value)
    if arch is None:
        raise ValueError('unsupported WARP architecture')
    return arch


def _warp_elf(payload, arch):
    # ELF class, little-endian format, executable/shared-object and machine.
    elf_class, machine = {'amd64': (2, 62), 'arm64': (2, 183), 'armv7': (1, 40)}[arch]
    if (len(payload) < 64 or payload[:4] != b'\x7fELF'
            or payload[4:7] != bytes((elf_class, 1, 1))
            or int.from_bytes(payload[16:18], 'little') not in (2, 3)
            or int.from_bytes(payload[18:20], 'little') != machine):
        raise ValueError('WARP binary architecture mismatch')


def verify_warp_asset(kind, arch, raw):
    if arch not in WARP_PINS or kind not in WARP_RELEASES:
        raise ValueError('unsupported WARP dependency')
    _, size, digest = WARP_PINS[arch][kind]
    if type(raw) is not bytes or len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('WARP pinned asset size or SHA-256 mismatch')
    payload = raw
    if kind == 'wireproxy':
        payload = None
        seen = set()
        total = 0
        try:
            with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
                for member in archive:
                    name = member.name
                    while name.startswith('./'):
                        name = name[2:]
                    if member.isdir() and name in ('', '.'):
                        continue
                    if (not name or name.startswith('/') or '\\' in name or ':' in name
                            or any(part in ('', '.', '..') for part in name.split('/'))
                            or any(ord(c) < 32 or ord(c) == 127 for c in name)
                            or name in seen or len(seen) >= 64
                            or not (member.isfile() or member.isdir())):
                        raise ValueError('unsafe WARP archive member')
                    seen.add(name)
                    total += member.size
                    if member.size < 0 or total > WARP_MAX_BINARY:
                        raise ValueError('oversized WARP archive')
                    if name == 'wireproxy':
                        if not member.isfile() or not 0 < member.size <= WARP_MAX_BINARY:
                            raise ValueError('invalid wireproxy executable member')
                        with archive.extractfile(member) as handle:
                            payload = handle.read(member.size + 1)
                        if len(payload) != member.size:
                            raise ValueError('incomplete wireproxy executable')
        except (tarfile.TarError, EOFError) as error:
            raise ValueError('invalid WARP archive') from error
        if payload is None:
            raise ValueError('wireproxy executable missing')
    _warp_elf(payload, arch)
    return payload


def _warp_download(kind, arch):
    name, size, _ = WARP_PINS[arch][kind]
    repository, tag, _ = WARP_RELEASES[kind]
    url = f'https://github.com/{repository}/releases/download/{tag}/{name}'
    # -q first: never load an operator's ~/.curlrc or accept its redirect/TLS options.
    with tempfile.TemporaryDirectory(prefix='hy2-warp-download-') as directory:
        target = Path(directory) / 'asset'
        result = subprocess.run(['/usr/bin/curl', '-q', '--fail', '--silent', '--show-error',
                                 '--location', '--proto', '=https', '--proto-redir', '=https',
                                 '--max-redirs', '5', '--connect-timeout', '10', '--max-time', '45',
                                 '--max-filesize', str(size), '--output', str(target), url],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, timeout=50, check=False,
                                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        if result.returncode:
            raise ValueError('WARP pinned asset download failed')
        return _awg_read(target, size)


def _warp_safe_directory(path):
    root = Path(path)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError('unsafe WARP dependency directory')
    return root


def _warp_existing(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o755
                or not 0 < info.st_size <= WARP_MAX_BINARY):
            raise ValueError('unsafe existing WARP binary')
        payload = handle.read(WARP_MAX_BINARY + 1)
        if len(payload) != info.st_size:
            raise ValueError('unstable existing WARP binary')
        return payload



def _warp_read_marker(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 4096):
            raise ValueError('unsafe existing WARP marker')
        data = os.read(fd, 4097)
        if len(data) != info.st_size:
            raise ValueError('unstable WARP marker')
        return data
    finally:
        os.close(fd)


def _warp_write_new(path, raw, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(raw)
        handle.flush()
        os.fchmod(handle.fileno(), mode)
        os.fsync(handle.fileno())


def _warp_sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_warp_dependencies(node, target, arch, *, download=_warp_download):
    """Verify both pinned dependencies before publishing either executable.

    An explicitly provisioned local candidate directory is authoritative; missing
    or corrupted assets there never fall back to network. Existing executables
    must byte-match the pinned release; no automatic replacement or downgrade.
    This function never runs the binaries, registers an account, or starts units.
    Caller holds the shared core lock and checks product ownership first.
    """
    if arch not in WARP_PINS:
        raise ValueError('unsupported WARP dependency architecture')
    root = _warp_safe_directory(node)
    destination = _warp_safe_directory(target)
    if any(destination.glob('.warp-deps-stage.*')) or any(destination.glob('.warp-deps-done.*')):
        raise ValueError('unresolved WARP dependency publication')
    marker = root / '.hy2-warp-owned'
    marker_exists = marker.exists() or marker.is_symlink()
    if marker_exists:
        _warp_read_marker(marker)
    source = root / 'warp-dependencies'
    if source.exists() or source.is_symlink():
        source = _warp_safe_directory(source)
    else:
        source = None
    payloads = {}
    missing = []
    for kind in ('wgcf', 'wireproxy'):
        existing = _warp_existing(destination / kind)
        name, size, digest = WARP_PINS[arch][kind]
        # Raw wgcf can be verified without another download when already installed.
        if kind == 'wgcf' and existing is not None and source is None:
            raw = existing
        else:
            raw = _awg_read(source / name, size) if source is not None else download(kind, arch)
        payload = verify_warp_asset(kind, arch, raw)
        if existing is not None and existing != payload:
            raise ValueError('existing WARP binary differs from reviewed selection')
        payloads[kind] = payload
        if existing is None:
            missing.append(kind)
    if not missing and marker_exists:
        return False
    stage = Path(tempfile.mkdtemp(prefix='.warp-deps-stage.', dir=destination))
    token = ('warp-pinned-v1 ' + stage.name + '\n').encode('ascii')
    marker_payload = None if marker_exists else token
    manifest = {'schema': 1, 'new': {kind: hashlib.sha256(payloads[kind]).hexdigest()
                                    for kind in missing},
                'marker': None if marker_payload is None else marker_payload.decode('ascii')}
    published = []
    marker_attempted = False
    committed = False
    try:
        for kind in missing:
            _warp_write_new(stage / kind, payloads[kind], 0o755)
        _warp_write_new(stage / 'publication.json',
                        json.dumps(manifest, sort_keys=True).encode('ascii'), 0o600)
        _warp_sync_dir(stage)
        _warp_sync_dir(destination)
        for kind in missing:
            os.link(stage / kind, destination / kind, follow_symlinks=False)
            published.append(kind)
        _warp_sync_dir(destination)
        if marker_payload is not None:
            marker_attempted = True
            _warp_write_new(marker, marker_payload, 0o600)
            _warp_sync_dir(root)
        _warp_write_new(stage / 'committed', b'1\n', 0o600)
        _warp_sync_dir(stage)
        committed = True
    except BaseException:
        # If the cleanup itself fails, keep the evidence for explicit recovery.
        if (stage / 'committed').exists():
            (stage / 'committed').unlink()
            _warp_sync_dir(stage)
        if marker_attempted and (marker.exists() or marker.is_symlink()):
            if _warp_read_marker(marker) != marker_payload:
                raise ValueError('WARP marker changed during publication')
            marker.unlink()
            _warp_sync_dir(root)
        for kind in reversed(published):
            path = destination / kind
            if path.is_symlink() or not path.exists() or not path.samefile(stage / kind):
                raise ValueError('WARP dependency changed during publication')
            path.unlink()
        _warp_sync_dir(destination)
        for kind in missing:
            (stage / kind).unlink(missing_ok=True)
        (stage / 'publication.json').unlink(missing_ok=True)
        stage.rmdir()
        _warp_sync_dir(destination)
        raise
    if committed:
        # The durable committed record distinguishes this cleanup from rollback.
        # Keep it until all temporary executable links have been removed.
        for kind in missing:
            (stage / kind).unlink()
        _warp_sync_dir(stage)
        _warp_sync_dir(destination)
        # Remove the complete journal in one directory rename. A crash after
        # this rename cannot leave any shared executable inode.
        done = stage.with_name('.warp-deps-done.' + stage.name.rsplit('.', 1)[-1])
        if done.exists() or done.is_symlink():
            raise ValueError('WARP dependency completion path already exists')
        stage.rename(done)
        _warp_sync_dir(destination)
        (done / 'publication.json').unlink()
        (done / 'committed').unlink()
        done.rmdir()
        _warp_sync_dir(destination)
    return bool(missing)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Independent AWG and WARP dependency verification and staging')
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
    warp = commands.add_parser('warp-dependencies')
    warp.add_argument('--node', required=True)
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
        elif args.command == 'warp-dependencies':
            changed = ensure_warp_dependencies(args.node, '/usr/local/bin', warp_native_arch())
            print('Pinned WARP dependencies installed' if changed else 'Pinned WARP dependencies verified')
        elif args.command == 'awg-local-stage':
            print(stage_local_awg(args.node, args.parent, arch=args.arch, line=args.line))
        else:
            print(stage_awg_archive(
                args.directory, args.parent, _awg_read(args.manifest, MAX_MANIFEST),
                _awg_read(args.signature, 64), _awg_read(args.public_key, 128),
                args.key_sha256, expected_commit=args.commit, arch=args.arch, line=args.line))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        if args.command == 'warp-dependencies':
            parser.exit(1, 'Pinned WARP dependency verification refused. Check reviewed assets and existing binary ownership.\n')
        parser.exit(1, 'AWG offline verification refused: ' + str(error) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
