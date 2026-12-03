"""Offline signed release catalog with atomic selection and explicit rollback.

Does not install files into /etc/hysteria, restart services, or migrate data.
Use a dedicated owner-only directory with trusted ancestors. All writers must
use this API. A selected package is not a running node version.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

from .release_bundle import MAX_ARCHIVE, MAX_MANIFEST, REQUIRED, _unique_object
from .release_stage import read_regular
from .signature import verify_signed_bundle

_ID = re.compile(r'[0-9a-f]{64}\Z')
_STATE = 'selection.json'
_ARTIFACTS = ('manifest.json', 'bundle.zip', 'manifest.sig')
_LIMITS = (MAX_MANIFEST, MAX_ARCHIVE, 64)


def _directory(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('release directory must be private and owned by caller')


def _file(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise ValueError('unsafe release catalog file')


def _read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        _file(handle.fileno())
        payload = handle.read(limit + 1)
    if len(payload) > limit:
        raise ValueError('release catalog file too large')
    return payload


def _sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(path, payload):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())


def _identifier(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


class ReleaseCatalog:
    def __init__(self, directory, public_key, key_sha256):
        self.root = Path(directory).absolute()
        _directory(self.root)
        self.public_key = public_key
        self.key_sha256 = key_sha256

    @contextlib.contextmanager
    def _locked(self):
        _directory(self.root)
        fd = os.open(self.root / 'catalog.lock',
                     os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            _file(fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def _state(self):
        path = self.root / _STATE
        try:
            payload = _read(path, 4096)
        except FileNotFoundError:
            # Missing selection after any package was imported is ambiguous,
            # not an empty catalog. Explicit operator recovery is required.
            if any(_identifier(p.name) for p in self.root.iterdir()):
                raise ValueError('selection missing; recovery required')
            return {'schema': 1, 'current': None, 'previous': None}
        obj = json.loads(payload, object_pairs_hook=_unique_object)
        if (type(obj) is not dict or set(obj) != {'schema', 'current', 'previous'}
                or type(obj['schema']) is not int or obj['schema'] != 1
                or not _identifier(obj['current'])
                or (obj['previous'] is not None and
                    (not _identifier(obj['previous']) or obj['previous'] == obj['current']))):
            raise ValueError('invalid release selection')
        return obj

    def _save(self, current, previous):
        payload = json.dumps({'schema': 1, 'current': current, 'previous': previous},
                             sort_keys=True, separators=(',', ':')).encode('ascii')
        fd, name = tempfile.mkstemp(prefix='.selection-', dir=self.root)
        try:
            with os.fdopen(fd, 'wb') as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(name, self.root / _STATE)
            _sync(self.root)
        finally:
            try:
                os.unlink(name)
            except FileNotFoundError:
                pass

    def _verify(self, manifest, archive, signature, version):
        # Existing authenticated catalog packages remain readable when the
        # fixed development payload gains the portal-update module.
        previous = REQUIRED - {'gcp_node/release_update.py'}
        required = REQUIRED
        if type(manifest) is bytes and 0 < len(manifest) <= MAX_MANIFEST:
            obj = json.loads(manifest, object_pairs_hook=_unique_object)
            if (type(obj) is dict and type(obj.get('files')) is dict
                    and set(obj['files']) == previous):
                required = previous
        files = verify_signed_bundle(manifest, archive, signature, self.public_key,
                                     self.key_sha256, expected_version=version,
                                     required_files=required)
        if set(files) != required:
            raise ValueError('unexpected release payload')

    def _package(self, identifier):
        if not _identifier(identifier):
            raise ValueError('invalid release identifier')
        folder = self.root / identifier
        _directory(folder)
        if set(p.name for p in folder.iterdir()) != set(_ARTIFACTS):
            raise ValueError('unexpected catalog package contents')
        manifest, archive, signature = (
            _read(folder / name, limit) for name, limit in zip(_ARTIFACTS, _LIMITS))
        if hashlib.sha256(manifest).hexdigest() != identifier:
            raise ValueError('catalog package identity mismatch')
        # The exact signed manifest version is used for re-verification; import
        # separately requires the operator's expected version.
        obj = json.loads(manifest, object_pairs_hook=_unique_object)
        if type(obj) is not dict:
            raise ValueError('invalid release manifest')
        self._verify(manifest, archive, signature, obj.get('version'))
        return {'id': identifier, 'version': obj['version'], 'commit': obj['commit']}

    def status(self):
        with self._locked():
            state = self._state()
            return {key: self._package(state[key]) if state[key] else None
                    for key in ('current', 'previous')}

    def activate(self, manifest, archive, signature, *, version, expected_current):
        """CAS selection of a verified package, retaining the previous package.

        No automatic downgrade policy: operator explicitly pins the version and
        acknowledges the current manifest digest. No package is ever deleted.
        A power loss before the first selection may leave an orphan package;
        missing state then fails closed and needs operator inspection.
        """
        with self._locked():
            state = self._state()
            if state['current'] != expected_current:
                raise ValueError('current release changed')
            for key in ('current', 'previous'):
                if state[key] is not None:
                    self._package(state[key])
            self._verify(manifest, archive, signature, version)
            identifier = hashlib.sha256(manifest).hexdigest()
            if identifier == state['current']:
                return self._package(identifier)
            target = self.root / identifier
            if os.path.lexists(target):
                self._package(identifier)
            else:
                temporary = Path(tempfile.mkdtemp(prefix='.package-', dir=self.root))
                try:
                    for name, payload in zip(_ARTIFACTS, (manifest, archive, signature)):
                        _write(temporary / name, payload)
                    _sync(temporary)
                    os.rename(temporary, target)
                    _sync(self.root)
                finally:
                    if temporary.exists():
                        shutil.rmtree(temporary)
            result = self._package(identifier)
            self._save(identifier, state['current'])
            return result

    def rollback(self, *, expected_current, expected_previous):
        """Re-verify both signed packages before atomically swapping selection."""
        with self._locked():
            state = self._state()
            if (state['current'] != expected_current or state['previous'] != expected_previous
                    or state['previous'] is None):
                raise ValueError('rollback selection changed or unavailable')
            self._package(state['current'])
            result = self._package(state['previous'])
            self._save(state['previous'], state['current'])
            return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('directory', 'public-key', 'key-sha256'):
        parser.add_argument('--' + name, required=True)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('status')
    activate = commands.add_parser('activate')
    for name in ('manifest', 'archive', 'signature', 'version', 'expected-current'):
        activate.add_argument('--' + name, required=True)
    rollback = commands.add_parser('rollback')
    rollback.add_argument('--expected-current', required=True)
    rollback.add_argument('--expected-previous', required=True)
    args = parser.parse_args(argv)
    try:
        catalog = ReleaseCatalog(args.directory, read_regular(args.public_key, 128), args.key_sha256)
        if args.command == 'status':
            result = catalog.status()
        elif args.command == 'activate':
            result = catalog.activate(read_regular(args.manifest, MAX_MANIFEST),
                                      read_regular(args.archive, MAX_ARCHIVE),
                                      read_regular(args.signature, 64), version=args.version,
                                      expected_current=None if args.expected_current == 'none'
                                      else args.expected_current)
        else:
            result = catalog.rollback(expected_current=args.expected_current,
                                      expected_previous=args.expected_previous)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, 'Release catalog refused: ' + str(error) + '\n')
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
