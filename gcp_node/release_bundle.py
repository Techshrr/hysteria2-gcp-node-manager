"""Offline release bundle verification, not an installer.

The expected manifest SHA-256 must arrive via a separately trusted channel.
A digest downloaded alongside an untrusted bundle is NOT authentication.
No network, archive extraction, process execution or key storage occurs here.
"""
import hashlib
import io
import json
import re
import stat
import zipfile

from .release import PRODUCT_REPOSITORY

MAX_MANIFEST = 65536
MAX_ARCHIVE = 32 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
REQUIRED = frozenset({
    'LICENSE', 'install.sh', 'awgctl.sh', 'portal.py', 'portal_assets.py',
    'panel-join.py', 'fix_cert_chain.sh', 'alpine2debian.sh', 'reinstall-debian13.sh',
    'usage-meter-core-20261007-v1.py', 'usage-meter-readers-20261007-v1.py',
    'usage-meter-runtime-20261007-v1.py', 'usage-meter-xray-config-20261007-v1.py',
    'gcp_node/__init__.py', 'gcp_node/accounting.py', 'gcp_node/runtime.py', 'gcp_node/release.py',
    'gcp_node/sampling.py', 'gcp_node/state_store.py', 'gcp_node/release_bundle.py',
    'gcp_node/discovery.py', 'gcp_node/compute_api.py', 'gcp_node/reconcile.py', 'gcp_node/signature.py',
    'gcp_node/release_build.py', 'gcp_node/release_stage.py', 'gcp_node/release_install.py', 'gcp_node/release_catalog.py', 'gcp_node/release_update.py',
    'usage-meter-config.json.example',
})
_SHA256 = re.compile(r'[0-9a-f]{64}\Z')
_SHA1 = re.compile(r'[0-9a-f]{40}\Z')
_PATH = re.compile(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\Z')
_VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9.-]+)?\Z')


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate manifest field')
        result[key] = value
    return result


def _path_ok(path):
    return (isinstance(path, str) and len(path) <= 240 and _PATH.fullmatch(path)
            and all(part not in ('.', '..') for part in path.split('/')))


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def verify_bundle(manifest, archive, trusted_manifest_sha256, *, expected_version, required_files=REQUIRED):
    """Return verified file bytes; never write or execute them.

    Reject partial bundles, wrong release identity, unsafe zip members and
    untrusted or inconsistent hashes. Caller supplies the exact expected version.
    """
    if type(manifest) is not bytes or not 0 < len(manifest) <= MAX_MANIFEST:
        raise ValueError('invalid manifest size')
    if not _matches(_SHA256, trusted_manifest_sha256) or _digest(manifest) != trusted_manifest_sha256:
        raise ValueError('untrusted manifest digest')
    if type(archive) is not bytes or not 0 < len(archive) <= MAX_ARCHIVE:
        raise ValueError('invalid archive size')
    obj = json.loads(manifest, object_pairs_hook=_unique_object)
    if type(obj) is not dict or set(obj) != {'schema', 'product', 'version', 'commit', 'archive_sha256', 'files'}:
        raise ValueError('invalid manifest schema')
    if type(obj['schema']) is not int or obj['schema'] != 1 or obj['product'] != PRODUCT_REPOSITORY:
        raise ValueError('wrong product or schema')
    if not _matches(_VERSION, expected_version) or obj['version'] != expected_version:
        raise ValueError('wrong release version')
    if not _matches(_SHA1, obj['commit']) or not _matches(_SHA256, obj['archive_sha256']) or _digest(archive) != obj['archive_sha256']:
        raise ValueError('invalid commit or archive digest')
    files = obj['files']
    if type(files) is not dict or not required_files.issubset(files) or len(files) > 256:
        raise ValueError('incomplete or oversized bundle manifest')
    total = 0
    for path, meta in files.items():
        if not _path_ok(path) or type(meta) is not dict or set(meta) != {'size', 'sha256'}:
            raise ValueError('invalid file manifest entry')
        size = meta['size']
        if type(size) is not int or not 0 <= size <= MAX_FILE or not _matches(_SHA256, meta['sha256']):
            raise ValueError('invalid file size or digest')
        total += size
    folded = {p.casefold() for p in files}
    if any('/'.join(p.split('/')[:i]).casefold() in folded
           for p in files for i in range(1, len(p.split('/')))):
        raise ValueError('file and directory path collision')
    if total > MAX_TOTAL or len(folded) != len(files):
        raise ValueError('unsafe bundle file set')
    verified = {}
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        members = zf.infolist()
        names = [member.filename for member in members]
        if len(names) != len(files) or set(names) != set(files):
            raise ValueError('archive entries do not match manifest')
        for member in members:
            path = member.filename
            meta = files[path]
            mode = (member.external_attr >> 16) & 0xffff
            if member.orig_filename != path or member.is_dir() or stat.S_IFMT(mode) not in (0, stat.S_IFREG) or member.flag_bits & 1:
                raise ValueError('unsafe archive member')
            if member.file_size != meta['size']:
                raise ValueError('archive entry size mismatch')
            with zf.open(member, 'r') as handle:
                payload = handle.read(meta['size'] + 1)
            if len(payload) != meta['size'] or _digest(payload) != meta['sha256']:
                raise ValueError('archive entry digest mismatch')
            verified[path] = payload
    return verified
