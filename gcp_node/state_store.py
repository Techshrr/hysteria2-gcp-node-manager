"""Atomic private state storage; callers must hold the transaction lock.

The directory must already be owned by the current user and mode 0700.
Missing/corrupt state raises; no implicit reset or zero baseline.
"""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile

from .accounting import CycleLedger
from .sampling import CycleState, Sample

MAX_STATE = 65536


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate state field')
        result[key] = value
    return result


class StateStore:
    def __init__(self, directory):
        self.directory = Path(directory)
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('state directory must be private and owned by the current user')

    @contextlib.contextmanager
    def locked(self):
        fd = os.open(self.directory / 'ledger.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            self._check_file(fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield self
        finally:
            os.close(fd)

    @staticmethod
    def _check_file(fd):
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
            raise ValueError('unsafe state file')

    def load(self):
        fd = os.open(self.directory / 'ledger.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as handle:
            self._check_file(handle.fileno())
            data = handle.read(MAX_STATE + 1)
        if len(data) > MAX_STATE:
            raise ValueError('state exceeds size limit')
        obj = json.loads(data, object_pairs_hook=_unique_object)
        if type(obj) is not dict or set(obj) != {'schema', 'sample', 'ledger'} or type(obj['schema']) is not int or obj['schema'] != 2:
            raise ValueError('unsupported state schema')
        sample, ledger = obj['sample'], obj['ledger']
        if type(sample) is not dict or set(sample) != {'timestamp', 'boot_id', 'interfaces', 'monotonic_ns'}:
            raise ValueError('invalid sample schema')
        if type(ledger) is not dict or set(ledger) != {'raw_tx', 'candidate_tx', 'uncertain'}:
            raise ValueError('invalid ledger schema')
        if type(sample['interfaces']) is not list or any(type(r) is not list for r in sample['interfaces']):
            raise ValueError('invalid interface schema')
        return CycleState(Sample(sample['timestamp'], sample['boot_id'],
                                 tuple(tuple(r) for r in sample['interfaces']),
                                 sample['monotonic_ns']), CycleLedger(**ledger))

    def save(self, state):
        if not isinstance(state, CycleState):
            raise ValueError('invalid cycle state')
        payload = json.dumps({'schema': 2, 'sample': vars(state.sample), 'ledger': vars(state.ledger)}, sort_keys=True, separators=(',', ':')).encode('ascii')
        if len(payload) > MAX_STATE:
            raise ValueError('state exceeds size limit')
        fd, temp = tempfile.mkstemp(prefix='.ledger-', dir=self.directory)
        try:
            with os.fdopen(fd, 'wb') as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, self.directory / 'ledger.json')
            dir_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            try:
                os.unlink(temp)
            except FileNotFoundError:
                pass


def poll(store, collect):
    """Read/advance/save under one lock; return state only after durable write.

    Collector errors latch uncertainty. Load/save/locking errors propagate:
    the future enforcement adapter must trip on any such error, not reset.
    """
    with store.locked():
        previous = store.load()
        try:
            state = previous.advance(collect())
        except Exception:
            state = previous.failed()
        store.save(state)
        return state
