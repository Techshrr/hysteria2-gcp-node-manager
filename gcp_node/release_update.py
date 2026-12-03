"""Signed, quiesced portal-code update transaction (development API).

Not a live service orchestrator. The caller must independently stop all
processes that read/write the managed code and prevent automatic restarts.
Health validation here must be offline and must not start services.
No migration, core-binary update, configuration change or quota reset.
Use only on an authorized isolated host until systemd orchestration is tested.
"""
import argparse
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import tempfile
import time

from .release_bundle import REQUIRED, MAX_ARCHIVE, MAX_FILE, MAX_MANIFEST, _unique_object
from .release_stage import read_regular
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


# Persistent gates do not depend on the Python files being upgraded. These
# conditions apply before service start, including at boot. Unknown or foreign
# services are refused rather than stopped or rewritten.
MAINTENANCE = '.signed-portal-maintenance.json'
PROXY_HOLD = '.signed-portal-proxy-hold.json'
PORTAL_UNIT = 'hysteria-portal.service'
DROPIN = '90-hy2-signed-maintenance.conf'
UNITS = {
    'hysteria-portal.service': '/usr/bin/python3 /etc/hysteria/portal.py serve /etc/hysteria/portal.json',
    'hysteria-server.service': '/usr/local/bin/hysteria server -c /etc/hysteria/config.yaml',
    'xray.service': '/usr/local/bin/xray run -c /etc/hysteria/xray.json',
    'gost.service': '/usr/local/bin/gost -C /etc/hysteria/gost.yml -R 30s',
    'hy2-anytls.service': '/usr/local/bin/sing-box run -c /etc/hysteria/anytls.json',
    'hy2-tuic.service': '/usr/local/bin/sing-box run -c /etc/hysteria/tuic.json',
    'amneziawg-server.service': '/usr/local/bin/awg-quick up awg0',
}
DROPIN_DATA = (
    '# Managed by Hysteria 2 GCP Node Manager; do not reset these conditions.\n'
    '[Unit]\n'
    'ConditionPathExists=!/etc/hysteria/' + MAINTENANCE + '\n'
    'ConditionPathExists=!/etc/hysteria/' + JOURNAL + '\n'
    '[Service]\n'
    'ExecStartPre=/usr/bin/test ! -L /etc/hysteria/' + MAINTENANCE + '\n'
    'ExecStartPre=/usr/bin/test ! -L /etc/hysteria/' + JOURNAL + '\n'
 ).encode('ascii')
# A held proxy must fail start, not report a skipped condition as success.
PROXY_DROPIN_DATA = DROPIN_DATA + (
    'ExecStartPre=/usr/bin/test ! -e /etc/hysteria/' + PROXY_HOLD + '\n'
    'ExecStartPre=/usr/bin/test ! -L /etc/hysteria/' + PROXY_HOLD + '\n'
).encode('ascii')
_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}


def _systemctl(*args):
    return subprocess.run(['/usr/bin/systemctl', *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, encoding='utf-8', errors='strict',
                          timeout=45, check=False, env=_ENV)


def _must_run(run, *args):
    result = run(*args)
    if result.returncode != 0:
        raise RuntimeError('systemctl failed: ' + ' '.join(args))
    return result


def offline_validate(root):
    """Check the exact on-disk Python bundle in an isolated process, no service start."""
    code = (
        'import ast, pathlib, sys\n'
        'root = pathlib.Path(sys.argv[1])\n'
        'sys.path.insert(0, str(root))\n'
        'for p in list(root.glob("portal*.py")) + list(root.glob("usage-meter-*-v1.py")) + list((root/"gcp_node").glob("*.py")):\n'
        '    ast.parse(p.read_text(encoding="utf-8"), filename=str(p))\n'
        'import portal, portal_assets\n'
        'from gcp_node import runtime, sampling, accounting, release\n'
        'assert callable(portal.serve) and callable(runtime.poll_once)\n'
        'assert portal._GCP_RUNTIME_AVAILABLE is True\n'
        'assert portal._GCP_GIB == accounting.GIB\n'
    )
    with tempfile.TemporaryDirectory(prefix='hy2-update-cache-') as cache:
        result = subprocess.run(['/usr/bin/python3', '-I', '-B', '-X',
                                 'pycache_prefix=' + cache, '-c', code, str(root)],
                                cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=45, check=False, env=_ENV)
    return result.returncode == 0


def portal_port(root):
    raw, _ = _read(root / 'portal.json')
    obj = json.loads(raw, object_pairs_hook=_unique_object)
    if type(obj) is not dict:
        raise ValueError('invalid portal configuration')
    port = obj.get('port')
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('invalid portal health port')
    return port


def http_health(port):
    """Bounded loopback HTTP probe, no redirects or proxy settings."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('invalid portal health port')
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
    try:
        connection.request('GET', '/api/health', headers={'Connection': 'close'})
        response = connection.getresponse()
        if response.status != 200:
            return False
        payload = response.read(1025)
        if len(payload) > 1024:
            return False
        obj = json.loads(payload, object_pairs_hook=_unique_object)
        return type(obj) is dict and set(obj) == {'ok'} and obj['ok'] is True
    except (OSError, ValueError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def proxy_release_policy(root):
    """Do not automatically clear any enabled or uncertain quota policy."""
    raw, _ = _read(root / 'portal.json')
    obj = json.loads(raw, object_pairs_hook=_unique_object)
    if type(obj) is not dict:
        raise ValueError('invalid portal configuration')
    suspension = obj.get('traffic_suspend', {})
    if type(suspension) is not dict or (suspension and
            (set(suspension) != {'suspended'} or suspension['suspended'] is not False)):
        return 'traffic_suspension_present_or_uncertain'
    quota = obj.get('node_traffic_quota', {'enabled': False})
    if (type(quota) is not dict or quota.get('enabled') is not False
            or quota.get('tripped', False) is not False):
        return 'local_quota_enabled_or_uncertain'
    config = root / 'gcp-node-manager.json'
    if os.path.lexists(config):
        from .runtime import load_config
        if load_config(config)['enabled'] is not False:
            return 'gcp_quota_enabled'
    return None


class SystemdMaintenance:
    """Persistent maintenance window for a dedicated, owned test node.

    A successful enter never starts a service. A successful leave removes only
    the maintenance marker, and only after authenticated source verification.
    Restarting previously active proxies is deliberately an operator action:
    their traffic-suspension and other policy state must be checked first.
    All privileged callers must respect the shared core/portal locks; arbitrary
    root-side modifications and direct binary launches are outside this model.
    """

    def __init__(self, updater, *, systemd_root=Path('/etc/systemd/system'),
                 run=_systemctl):
        self.updater = updater
        self.root = updater.root
        self.units_root = Path(systemd_root).absolute()
        _directory(self.units_root)
        self.run = run

    def _show(self, unit):
        fields = ('LoadState', 'FragmentPath', 'ActiveState', 'SubState',
                  'DropInPaths', 'NeedDaemonReload', 'Job')
        result = self.run('show', '--no-pager', '--all', '--property=' + ','.join(fields), unit)
        if len(result.stdout) > 65536:
            raise ValueError('oversized systemd unit status')
        obj = {}
        for line in result.stdout.splitlines():
            key, sep, value = line.partition('=')
            if not sep or key not in fields or key in obj:
                raise ValueError('invalid systemd unit status')
            obj[key] = value
        if set(obj) != set(fields):
            raise RuntimeError('incomplete systemd unit status: ' + unit)
        if obj['Job'] == '0':
            obj['Job'] = ''
        if result.returncode and obj['LoadState'] != 'not-found':
            raise RuntimeError('systemd unit inspection failed: ' + unit)
        return obj

    def _gate_path(self, unit):
        return self.units_root / (unit + '.d') / DROPIN

    def _gate_data(self, unit):
        return DROPIN_DATA if unit == PORTAL_UNIT else PROXY_DROPIN_DATA

    def _owned_units(self, *, require_gate=False):
        _directory(self.units_root)
        _directory(self.root, private=True)
        # This marker is already created by the product's installer.
        _read(self.root / '.hy2-installer-owned', 4096)
        units = {}
        for unit, expected in UNITS.items():
            status = self._show(unit)
            path = self.units_root / unit
            gate = self._gate_path(unit)
            if os.path.lexists(gate.parent):
                _directory(gate.parent)
            if os.path.lexists(gate):
                actual = _read(gate, 4096)
                accepted = [(self._gate_data(unit), 0o644)]
                if not require_gate:
                    accepted.append((DROPIN_DATA, 0o644))
                if actual not in accepted:
                    raise ValueError('foreign maintenance drop-in: ' + unit)
            if status['LoadState'] == 'not-found':
                if (os.path.lexists(path) or status['FragmentPath']
                        or status['ActiveState'] != 'inactive' or status['Job']):
                    raise ValueError('ambiguous missing service: ' + unit)
                if unit in ('hysteria-portal.service', 'hysteria-server.service'):
                    raise ValueError('required product service missing: ' + unit)
                continue
            if (status['LoadState'] != 'loaded' or status['FragmentPath'] != str(path)
                    or status['NeedDaemonReload'] != 'no'):
                raise ValueError('unowned or stale systemd service: ' + unit)
            raw, _ = _read(path, 1024 * 1024)
            # Only the known single ExecStart is accepted; an admin's custom
            # service or override is not automatically modified.
            lines = raw.decode('utf-8').splitlines()
            if [line.strip() for line in lines if line.strip().startswith('ExecStart=')] != ['ExecStart=' + expected]:
                raise ValueError('foreign or customized service: ' + unit)
            if unit == 'gost.service':
                _read(self.root / '.hy2-gost-owned', 4096)
            allowed = {str(gate)}
            if unit == 'hysteria-server.service':
                allowed.add(str(gate.parent / 'loglevel.conf'))
            dropins = set(status['DropInPaths'].split())
            if not dropins <= allowed:
                raise ValueError('unreviewed systemd override: ' + unit)
            for dropin in dropins - {str(gate)}:
                raw, _ = _read(Path(dropin), 8192)
                for line in raw.decode('utf-8').splitlines():
                    line = line.strip()
                    if line and not line.startswith('#') and line != '[Service]' and not re.fullmatch(
                            r'Environment=HYSTERIA_LOG_LEVEL=(debug|info|warn|error)', line):
                        raise ValueError('unreviewed log override')
            if require_gate and (str(gate) not in dropins or not os.path.lexists(gate)):
                raise ValueError('maintenance gate not loaded: ' + unit)
            units[unit] = status
        return units

    def _marker(self):
        raw, mode = _read(self.root / MAINTENANCE, 4096)
        obj = json.loads(raw, object_pairs_hook=_unique_object)
        if (mode != 0o600 or type(obj) is not dict or set(obj) != {'schema', 'units', 'active'}
                or type(obj['schema']) is not int or obj['schema'] != 1
                or type(obj['units']) is not list or type(obj['active']) is not list
                or any(type(u) is not str or u not in UNITS for u in obj['units'] + obj['active'])
                or obj['units'] != sorted(set(obj['units']))
                or obj['active'] != sorted(set(obj['active']))
                or not set(obj['active']) <= set(obj['units'])):
            raise ValueError('invalid maintenance state')
        return obj

    @staticmethod
    def _stopped(status):
        return status['ActiveState'] in ('inactive', 'failed') and not status['Job']

    def enter(self):
        """Install persistent gates, record active units, and stop owned services.

        If interrupted, the marker is retained. Enter can be retried. A failure
        before the marker is written does not permit an update transaction.
        """
        with self.updater._locked():
            # Also recovers a crash between drop-in creation and reload.
            _must_run(self.run, 'daemon-reload')
            units = self._owned_units()
            if os.path.lexists(self.root / MAINTENANCE):
                marker = self._marker()
                if set(marker['units']) != set(units):
                    raise RuntimeError('service set changed during maintenance')
            else:
                if os.path.lexists(self.root / JOURNAL):
                    raise RuntimeError('unfinished update without maintenance state')
                if any(s['ActiveState'] not in ('active', 'inactive', 'failed') or s['Job']
                       for s in units.values()):
                    raise RuntimeError('service transition in progress')
                if os.path.lexists(self.root / PROXY_HOLD):
                    held = self._hold()
                    if set(held['units']) != set(units):
                        raise RuntimeError('held service set changed')
                    marker = {'schema': 1, 'units': held['units'], 'active': held['active']}
                else:
                    marker = {'schema': 1, 'units': sorted(units),
                              'active': sorted(u for u, s in units.items() if s['ActiveState'] == 'active')}
            for unit in units:
                gate = self._gate_path(unit)
                if not os.path.lexists(gate.parent):
                    gate.parent.mkdir(mode=0o755)
                    _sync(self.units_root)
                _directory(gate.parent)
                if not os.path.lexists(gate) or _read(gate, 4096) != (self._gate_data(unit), 0o644):
                    _replace(gate, self._gate_data(unit), 0o644)
            _must_run(self.run, 'daemon-reload')
            loaded = self._owned_units(require_gate=True)
            if set(loaded) != set(marker['units']):
                raise RuntimeError('service set changed during gate provisioning')
            if not os.path.lexists(self.root / MAINTENANCE):
                _replace(self.root / MAINTENANCE,
                         json.dumps(marker, sort_keys=True).encode('ascii'), 0o600)
            # Stop portal last, so no running proxy loses its policy controller
            # while the maintenance gate is being established.
            proxies = [u for u in marker['units'] if u != 'hysteria-portal.service']
            for unit in proxies + ['hysteria-portal.service']:
                _must_run(self.run, 'stop', unit)
            if not self.quiesced():
                raise RuntimeError('maintenance could not establish quiescence')
            return marker

    def quiesced(self):
        """Recheck persistent guards and the actual systemd state on every use."""
        try:
            marker = self._marker()
            units = self._owned_units(require_gate=True)
            return (set(units) == set(marker['units'])
                    and all(self._stopped(status) for status in units.values()))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            return False

    def leave(self, package, *, version, validate=offline_validate):
        """Verify selected code before clearing the maintenance marker.

        Does not restart anything or change enablement. Caller must inspect
        quota/suspension state before starting any previously active proxy.
        """
        identifier, files = _verify(package, self.updater.public_key,
                                    self.updater.pin, version, previous=True)
        with self.updater._locked():
            if os.path.lexists(self.root / JOURNAL):
                raise RuntimeError('unfinished update; recover before leaving maintenance')
            if not self.quiesced():
                raise RuntimeError('maintenance state not quiescent')
            self.updater._snapshot(files)
            if validate(self.root) is not True or not self.quiesced():
                raise RuntimeError('offline validation failed; maintenance retained')
            marker = self._marker()
            hold = {'schema': 1, 'release': identifier, 'units': marker['units'], 'active': marker['active']}
            path = self.root / PROXY_HOLD
            if os.path.lexists(path):
                existing = self._hold()
                if existing['units'] != hold['units'] or existing['active'] != hold['active']:
                    raise ValueError('existing hold differs from maintenance snapshot')
            # Persist proxy hold before permitting portal startup.
            _replace(path, json.dumps(hold, sort_keys=True).encode('ascii'), 0o600)
            (self.root / MAINTENANCE).unlink()
            _sync(self.root)
        return {'verified_release': identifier, 'previously_active': marker['active'],
                'services_started': [], 'proxies_held': True}

    def _hold(self):
        raw, mode = _read(self.root / PROXY_HOLD, 4096)
        obj = json.loads(raw, object_pairs_hook=_unique_object)
        if (mode != 0o600 or type(obj) is not dict
                or set(obj) != {'schema', 'release', 'units', 'active'}
                or type(obj['schema']) is not int or obj['schema'] != 1
                or type(obj['release']) is not str or not re.fullmatch(r'[0-9a-f]{64}', obj['release'])
                or type(obj['units']) is not list or type(obj['active']) is not list
                or any(type(unit) is not str or unit not in UNITS for unit in obj['units'] + obj['active'])
                or obj['units'] != sorted(set(obj['units']))
                or obj['active'] != sorted(set(obj['active']))
                or not set(obj['active']) <= set(obj['units'])
                or PORTAL_UNIT not in obj['units']):
            raise ValueError('invalid proxy hold state')
        return obj

    def _verify_held(self, identifier, files):
        if os.path.lexists(self.root / MAINTENANCE) or os.path.lexists(self.root / JOURNAL):
            raise RuntimeError('unfinished maintenance or update')
        hold = self._hold()
        if hold['release'] != identifier:
            raise ValueError('selected release differs from proxy hold')
        units = self._owned_units(require_gate=True)
        if set(units) != set(hold['units']):
            raise RuntimeError('service set changed during resumption')
        if any(not self._stopped(s) for name, s in units.items() if name != PORTAL_UNIT):
            raise RuntimeError('a held proxy is unexpectedly running')
        self.updater._snapshot(files)
        return hold, units

    def _wait_portal(self, port, probe, sleep):
        for attempt in range(10):
            before = self._show(PORTAL_UNIT)
            if before['ActiveState'] == 'active' and not before['Job'] and probe(port) is True:
                after = self._show(PORTAL_UNIT)
                if after['ActiveState'] == 'active' and not after['Job']:
                    return
            if attempt < 9:
                sleep(1)
        raise RuntimeError('portal failed loopback HTTP health validation')

    def resume_portal(self, package, *, version, probe=http_health, sleep=time.sleep):
        """Start only a previously running portal, keeping all proxies held."""
        identifier, files = _verify(package, self.updater.public_key,
                                    self.updater.pin, version, previous=True)
        with self.updater._locked():
            hold, units = self._verify_held(identifier, files)
            if PORTAL_UNIT not in hold['active']:
                raise RuntimeError('portal was not previously active')
            port = portal_port(self.root)
            try:
                if units[PORTAL_UNIT]['ActiveState'] != 'active':
                    _must_run(self.run, 'start', PORTAL_UNIT)
                self._wait_portal(port, probe, sleep)
                self._verify_held(identifier, files)
            except Exception:
                _must_run(self.run, 'stop', PORTAL_UNIT)
                raise
        return {'verified_release': identifier, 'portal_healthy': True, 'proxies_held': True}

    def release_proxies(self, package, *, version, probe=http_health):
        """Explicit gate removal only; no automatic proxy start or quota reset."""
        identifier, files = _verify(package, self.updater.public_key,
                                    self.updater.pin, version, previous=True)
        with self.updater._locked():
            hold, units = self._verify_held(identifier, files)
            if units[PORTAL_UNIT]['ActiveState'] != 'active' or units[PORTAL_UNIT]['Job']:
                raise RuntimeError('portal must be running before proxy release')
            if probe(portal_port(self.root)) is not True:
                raise RuntimeError('portal health check failed')
            reason = proxy_release_policy(self.root)
            if reason is not None:
                raise RuntimeError('proxy hold retained: ' + reason)
            self._verify_held(identifier, files)
            (self.root / PROXY_HOLD).unlink()
            _sync(self.root)
        return {'verified_release': identifier, 'proxies_held': False,
                'previously_active_proxies': [u for u in hold['active'] if u != PORTAL_UNIT],
                'services_started': []}


def _artifact(args, prefix):
    return (read_regular(getattr(args, prefix + '_manifest'), MAX_MANIFEST),
            read_regular(getattr(args, prefix + '_archive'), MAX_ARCHIVE),
            read_regular(getattr(args, prefix + '_signature'), 64))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--public-key', required=True)
    parser.add_argument('--key-sha256', required=True)
    parser.add_argument('--isolated-host', action='store_true',
                        help='explicit acknowledgement: authorized dedicated disposable test host')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('enter')
    for action in ('apply', 'recover', 'leave', 'resume-portal', 'release-proxies'):
        command = commands.add_parser(action)
        for prefix in (('previous', 'candidate') if action in ('apply', 'recover') else ('selected',)):
            for suffix in ('manifest', 'archive', 'signature', 'version'):
                command.add_argument('--' + prefix + '-' + suffix, required=True)
    args = parser.parse_args(argv)
    try:
        node = Path('/etc/hysteria')
        # Run the trusted updater from an independent verified staging area.
        # Never import or execute a partly updated live package for recovery.
        if not args.isolated_host or os.geteuid() != 0:
            raise PermissionError('root and explicit isolated-host acknowledgement required')
        if Path(__file__).resolve().is_relative_to(node.resolve()):
            raise ValueError('use independently verified updater outside the installed node')
        updater = PortalUpdate(node, read_regular(args.public_key, 128), args.key_sha256)
        maintenance = SystemdMaintenance(updater)
        if args.command == 'enter':
            result = maintenance.enter()
        elif args.command in ('leave', 'resume-portal', 'release-proxies'):
            operation = {'leave': maintenance.leave, 'resume-portal': maintenance.resume_portal,
                         'release-proxies': maintenance.release_proxies}[args.command]
            result = operation(_artifact(args, 'selected'), version=args.selected_version)
        else:
            previous = _artifact(args, 'previous')
            candidate = _artifact(args, 'candidate')
            operation = updater.apply if args.command == 'apply' else updater.recover
            result = {'verified_release': operation(
                previous, candidate, previous_version=args.previous_version,
                candidate_version=args.candidate_version,
                quiesced=maintenance.quiesced, validate=offline_validate),
                'maintenance_retained': True}
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, 'Signed update refused: ' + str(error) + '\n')
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
