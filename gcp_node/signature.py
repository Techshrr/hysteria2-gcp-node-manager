"""Verify Ed25519 release signatures against an out-of-band pinned public key.

Uses Debian/Ubuntu's OpenSSL 3 CLI without shell expansion, network access or
private key handling. Verification failure never yields executable content.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

from .release_bundle import MAX_MANIFEST, REQUIRED, verify_bundle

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
