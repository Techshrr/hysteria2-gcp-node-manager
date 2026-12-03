"""Signed, quiesced portal-code update transaction (development API).

Not a live service orchestrator. The caller must independently stop all
processes that read/write the managed code and prevent automatic restarts.
Health validation here must be offline and must not start services.
No migration, core-binary update, configuration change or quota reset.
Use only on an authorized isolated host until systemd orchestration is tested.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import tempfile

from .release_bundle import REQUIRED, MAX_FILE, MAX_MANIFEST, _unique_object
from .signature import verify_signed_bundle

JOURNAL = '.signed-portal-update.json'
# The immediately preceding development bundle lacks this module. Do not
# accept arbitrary partial bundles or unsigned legacy installations.
PREVIOUS_REQUIRED = REQUIRED - {'gcp_node/release_update.py'}
PORTAL_FILES = frozenset({
    'portal.py', 'portal_assets.py',
    'usage-meter-core-20261007-v1.py',
    'usage-meter-readers-20261007-v1.py',
    'usage-meter-runtime-20261007-v1.py',
    'usage-meter-xray-config-20261007-v1.py',
})
MANAGED = PORTAL_FILES | frozenset(p for p in REQUIRED if p.startswith('gcp_node/'))


def _digest(payload):
    return hashlib.sha256(payload).hexdigest()


def _directory(path, *, private=False):
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or mode & 0o022 or (private and mode != 0o700)):
        raise ValueError('unsafe update directory: ' + str(path))


def _read(path, limit=MAX_FILE):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        mode = stat.S_IMODE(info.st_mode)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or mode not in (0o600, 0o644)
                or info.st_size > limit):
            raise ValueError('unsafe update file: ' + str(path))
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError('update file too large')
    return data, mode


def _sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _replace(path, payload, mode):
    fd, name = tempfile.mkstemp(prefix='.signed-update-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
        _sync(path.parent)
    finally:
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass


def _verify(package, public_key, pin, version, *, previous=False):
    manifest, archive, signature = package
    required = REQUIRED
    if previous:
        if type(manifest) is not bytes or not 0 < len(manifest) <= MAX_MANIFEST:
            raise ValueError('invalid previous manifest')
        obj = json.loads(manifest, object_pairs_hook=_unique_object)
        if (type(obj) is dict and type(obj.get('files')) is dict
                and set(obj['files']) == PREVIOUS_REQUIRED):
            required = PREVIOUS_REQUIRED
    files = verify_signed_bundle(manifest, archive, signature, public_key, pin,
                                 expected_version=version, required_files=required)
    if set(files) != required:
        raise ValueError('unexpected signed update files')
    managed = {name: files[name] for name in MANAGED if name in files}
    return _digest(manifest), managed


class PortalUpdate:
    """Only manages the six portal files and the fixed gcp_node module list.

    Both old and new complete signed artifacts must remain available until
    recovery is no longer needed. The signed old artifact is the byte-exact
    code backup; the journal retains original file modes and identities.
    """

    def __init__(self, root, public_key, pin):
        self.root = Path(root).absolute()
        _directory(self.root, private=True)
        self.public_key = public_key
        self.pin = pin

    @contextlib.contextmanager
    def _locked(self):
        _directory(self.root, private=True)
        _directory(self.root / 'gcp_node')
        fds = []
        try:
            # Same order as core operations that acquire the portal lock.
            for name in ('.core-operation.lock', '.portal-update.lock'):
                fd = os.open(self.root / name,
                             os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
                fds.append(fd)
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                    raise ValueError('unsafe shared update lock')
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            for fd in reversed(fds):
                os.close(fd)

    def _ensure_quiesced(self, check):
        if check() is not True:
            raise RuntimeError('portal readers/writers are not quiesced')

    def _current(self, name):
        try:
            return _read(self.root / name)
        except FileNotFoundError:
            return None, None

    def _check_package_directory(self, *, recovering=False):
        # Refuse unexpected executable package members rather than accidentally
        # running code not present in either authenticated artifact.
        for path in (self.root / 'gcp_node').iterdir():
            if path.name == '__pycache__':
                _directory(path)
            elif recovering and re.fullmatch(r'\.signed-update-[a-z0-9_]{8}', path.name):
                # SIGKILL before replace can leave an owner-only temporary file.
                # Only clean our reserved names, never unknown package members.
                _read(path)
                path.unlink()
                _sync(path.parent)
            elif 'gcp_node/' + path.name not in MANAGED:
                raise ValueError('unmanaged package member: ' + path.name)

    def _clear_caches(self):
        for directory, names in (
                (self.root, PORTAL_FILES),
                (self.root / 'gcp_node', {Path(p).name for p in MANAGED if p.startswith('gcp_node/')})):
            cache = directory / '__pycache__'
            if not os.path.lexists(cache):
                continue
            _directory(cache)
            prefixes = tuple(Path(n).stem + '.' for n in names)
            for path in cache.iterdir():
                if path.name.startswith(prefixes) and path.suffix == '.pyc':
                    info = path.lstat()
                    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                        raise ValueError('unsafe compiled code cache')
                    path.unlink()
            _sync(cache)

    def _snapshot(self, old):
        self._check_package_directory()
        modes = {}
        for name in sorted(MANAGED):
            payload, mode = self._current(name)
            if payload != old.get(name):
                raise ValueError('installed source does not match signed previous release: ' + name)
            modes[name] = mode
        return modes

    def _journal(self, old_id, new_id, modes):
        state = {'schema': 1, 'old': old_id, 'new': new_id, 'modes': modes}
        _replace(self.root / JOURNAL, json.dumps(state, sort_keys=True).encode('ascii'), 0o600)
        return state

    def _load_journal(self, old_id, new_id, old):
        raw, mode = _read(self.root / JOURNAL, 16384)
        state = json.loads(raw, object_pairs_hook=_unique_object)
        if (mode != 0o600 or type(state) is not dict
                or set(state) != {'schema', 'old', 'new', 'modes'}
                or type(state['schema']) is not int or state['schema'] != 1
                or state['old'] != old_id or state['new'] != new_id
                or type(state['modes']) is not dict or set(state['modes']) != MANAGED
                or any((type(m) is not int or m not in (0o600, 0o644))
                       if name in old else m is not None
                       for name, m in state['modes'].items())):
            raise ValueError('invalid or mismatched update journal')
        return state

    def _write_set(self, files, modes, check):
        self._ensure_quiesced(check)
        for name in sorted(MANAGED):
            self._ensure_quiesced(check)
            target = self.root / name
            current, current_mode = self._current(name)
            if name not in files:
                if current is not None:
                    target.unlink()
                    _sync(target.parent)
                continue
            mode = modes[name] if modes[name] is not None else 0o644
            if current != files[name] or current_mode != mode:
                _replace(target, files[name], mode)
        self._clear_caches()
        self._ensure_quiesced(check)
        for name in MANAGED:
            if self._current(name)[0] != files.get(name):
                raise RuntimeError('written code verification failed: ' + name)

    def _finish(self):
        (self.root / JOURNAL).unlink()
        _sync(self.root)

    def _recover(self, state, old, new, quiesced, validate):
        self._ensure_quiesced(quiesced)
        self._check_package_directory(recovering=True)
        for path in self.root.glob('.signed-update-*'):
            if re.fullmatch(r'\.signed-update-[a-z0-9_]{8}', path.name):
                _read(path)
                path.unlink()
                _sync(self.root)
        for name in MANAGED:
            current, _ = self._current(name)
            if current not in (old.get(name), new.get(name)):
                raise ValueError('unexpected source during recovery: ' + name)
        self._write_set(old, state['modes'], quiesced)
        if validate(self.root) is not True:
            raise RuntimeError('previous code validation failed; journal retained')
        self._ensure_quiesced(quiesced)
        self._finish()

    def apply(self, previous, candidate, *, previous_version, candidate_version,
              quiesced, validate):
        """Replace only authenticated code; on failure restore the old code.

        Caller must keep services stopped throughout, including validation.
        Exceptions propagate. An interrupted process leaves a durable journal;
        call recover() with the same signed inputs before permitting service start.
        """
        old_id, old = _verify(previous, self.public_key, self.pin, previous_version, previous=True)
        new_id, new = _verify(candidate, self.public_key, self.pin, candidate_version)
        if old_id == new_id:
            raise ValueError('candidate already installed')
        with self._locked():
            self._ensure_quiesced(quiesced)
            if os.path.lexists(self.root / JOURNAL):
                raise RuntimeError('unfinished signed update; recovery required')
            modes = self._snapshot(old)
            state = self._journal(old_id, new_id, modes)
            try:
                self._write_set(new, modes, quiesced)
                if validate(self.root) is not True:
                    raise RuntimeError('candidate offline validation failed')
                self._ensure_quiesced(quiesced)
            except Exception:
                self._recover(state, old, new, quiesced, validate)
                raise
            self._finish()
        return new_id

    def recover(self, previous, candidate, *, previous_version, candidate_version,
                quiesced, validate):
        old_id, old = _verify(previous, self.public_key, self.pin, previous_version, previous=True)
        new_id, new = _verify(candidate, self.public_key, self.pin, candidate_version)
        with self._locked():
            self._ensure_quiesced(quiesced)
            state = self._load_journal(old_id, new_id, old)
            self._recover(state, old, new, quiesced, validate)
        return old_id
