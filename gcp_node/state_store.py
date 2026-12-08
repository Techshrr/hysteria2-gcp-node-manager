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
from .sampling import CycleState, DefaultInterfacesChanged, Sample, renamed_cursor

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
        if (type(obj) is not dict or type(obj.get('schema')) is not int
                or obj['schema'] not in (2, 3)
                or set(obj) != ({'schema', 'sample', 'ledger'} if obj['schema'] == 2
                                else {'schema', 'sample', 'ledger', 'google_estimated_tx'})):
            raise ValueError('unsupported state schema')
        sample, ledger = obj['sample'], obj['ledger']
        fields = {'timestamp', 'boot_id', 'interfaces', 'monotonic_ns'}
        if obj['schema'] == 3:
            fields.add('google')
        if type(sample) is not dict or set(sample) != fields:
            raise ValueError('invalid sample schema')
        if type(ledger) is not dict or set(ledger) != {'raw_tx', 'candidate_tx', 'uncertain'}:
            raise ValueError('invalid ledger schema')
        if type(sample['interfaces']) is not list or any(type(r) is not list for r in sample['interfaces']):
            raise ValueError('invalid interface schema')
        google = sample.get('google')
        if google is not None:
            if type(google) is not list or len(google) != 3 or any(type(row) is not list for row in google[1:]):
                raise ValueError('invalid Google estimate evidence')
            google = (google[0], tuple(google[1]), tuple(google[2]))
        return CycleState(Sample(sample['timestamp'], sample['boot_id'],
                                 tuple(tuple(r) for r in sample['interfaces']),
                                 sample['monotonic_ns'], google), CycleLedger(**ledger),
                          obj.get('google_estimated_tx', 0))

    def save(self, state):
        if not isinstance(state, CycleState):
            raise ValueError('invalid cycle state')
        sample = dict(vars(state.sample))
        obj = {'schema': 2, 'sample': sample, 'ledger': vars(state.ledger)}
        if state.sample.google is not None or state.google_estimated_tx:
            obj.update(schema=3, google_estimated_tx=state.google_estimated_tx)
        else:
            sample.pop('google')
        payload = json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('ascii')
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


def poll(store, collect, *, rename_sample_reader=None):
    """Read/advance/save under one lock; return state only after durable write.

    Collector errors latch uncertainty. Load/save/locking errors propagate:
    the future enforcement adapter must trip on any such error, not reset.
    """
    with store.locked():
        previous = store.load()
        try:
            state = previous.advance(collect())
        except DefaultInterfacesChanged as error:
            # A verified rename blocks enforcement until operator confirmation.
            # The retained cursor can still account for the entire interval.
            try:
                if (rename_sample_reader is None
                        or len(error.available) != len(previous.sample.interfaces)):
                    raise ValueError('rename evidence unavailable')
                candidate = rename_sample_reader(error.available)
                if [row[0] for row in candidate.interfaces] != error.available:
                    raise ValueError('default interfaces changed again')
                renamed_cursor(previous.sample, candidate)
            except Exception:
                state = previous.failed()
            else:
                raise  # Caller suspends. No new baseline or durable uncertainty.
        except Exception:
            state = previous.failed()
        store.save(state)
        return state
