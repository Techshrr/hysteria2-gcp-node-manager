"""Signed, quiesced portal-code update transaction (development API).

Not a live service orchestrator. The caller must independently stop all
processes that read/write the managed code and prevent automatic restarts.
Health validation here must be offline and must not start services.
No migration, core-binary update, configuration change or quota reset.
Use only on an authorized isolated host until systemd orchestration is tested.
"""
import argparse
import ast
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
import re
from pathlib import Path
import stat
import shutil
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
SELFHEAL_UNIT = 'hy2-cert-selfheal.service'
SELFHEAL_EXEC = '/usr/local/bin/hy2-cert-selfheal.sh'
DROPIN = '90-hy2-signed-maintenance.conf'
GCP_START_DROPIN = '91-hy2-gcp-startup-guard.conf'
# Self-contained across signed rollback. systemd assigns a fresh invocation ID
# and runs ExecStopPost even when a pre-start command fails. The cgroup match
# scopes the rules to Hysteria. Inspect the local route after conntrack
# classifies replies but before the port-hopping OUTPUT rules redirect traffic.
LOCAL_FIB_COMMANDS = b"""ExecStartPre=/usr/sbin/nft create table inet hy2_local_${INVOCATION_ID}
ExecStartPre=/usr/sbin/nft 'add chain inet hy2_local_${INVOCATION_ID} outbound { type filter hook output priority -150; policy accept; }'
ExecStartPre=/usr/sbin/nft 'add rule inet hy2_local_${INVOCATION_ID} outbound ct direction reply return'
ExecStartPre=/usr/sbin/nft 'add rule inet hy2_local_${INVOCATION_ID} outbound socket cgroupv2 level 2 "system.slice/hysteria-server.service" ip daddr != 127.0.0.0/8 fib daddr type local counter reject with icmpx type admin-prohibited'
ExecStartPre=/usr/sbin/nft 'add rule inet hy2_local_${INVOCATION_ID} outbound socket cgroupv2 level 2 "system.slice/hysteria-server.service" ip6 daddr != ::1 fib daddr type local counter reject with icmpx type admin-prohibited'
ExecStopPost=-/usr/sbin/nft delete table inet hy2_local_${INVOCATION_ID}
"""
GCP_START_DATA = (
    '# Managed GCP quota startup guard; fail closed on missing evidence.\n'
    '[Service]\n'
    'ExecStartPre=/usr/bin/python3 -I -B -c "import sys; sys.path.insert(0, \'/etc/hysteria\'); '
    'from gcp_node.runtime import enforce_startup_guard; enforce_startup_guard()"\n'
).encode('ascii')
GCP_OPTIONAL_START_DATA = (
    '# Managed GCP quota startup guard; allow only never-configured or verified nodes.\n'
    '[Service]\n'
    'ExecStartPre=/usr/bin/python3 -I -B -c "import sys; sys.path.insert(0, \'/etc/hysteria\'); '
    'from gcp_node.runtime import enforce_optional_startup_guard; enforce_optional_startup_guard()"\n'
).encode('ascii')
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
LEGACY_PROXY_DROPIN_DATA = DROPIN_DATA + (
    'ExecStartPre=/usr/bin/test ! -e /etc/hysteria/' + PROXY_HOLD + '\n'
    'ExecStartPre=/usr/bin/test ! -L /etc/hysteria/' + PROXY_HOLD + '\n'
).encode('ascii')
# A failing ExecStartPre is subject to Restart=on-failure/always. Reject a
# held start at the unit assertion stage instead, before any service job can
# enter an automatic restart cycle. Keep the pre-start checks for races.
PROXY_DROPIN_DATA = LEGACY_PROXY_DROPIN_DATA.replace(b'[Service]\n', (
    'AssertPathExists=!/etc/hysteria/' + PROXY_HOLD + '\n'
    'AssertPathIsSymbolicLink=!/etc/hysteria/' + PROXY_HOLD + '\n'
    '[Service]\n'
).encode('ascii'), 1)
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


def remove_uninstalled_unit_gates(units_root=Path('/etc/systemd/system'), run=_systemctl):
    """Remove our exact gate files only after systemd confirms the unit is gone."""
    _directory(units_root)
    for unit in (*UNITS, SELFHEAL_UNIT):
        parent = units_root / (unit + '.d')
        if not os.path.lexists(parent):
            continue
        _directory(parent)
        status = run('show', '--property=LoadState', '--value', unit)
        if status.stdout.strip() != 'not-found' or os.path.lexists(units_root / unit):
            continue
        for filename, recognized in ((DROPIN, (DROPIN_DATA, LEGACY_PROXY_DROPIN_DATA, PROXY_DROPIN_DATA)),
                                     (GCP_START_DROPIN, (GCP_START_DATA, GCP_OPTIONAL_START_DATA))):
            path = parent / filename
            if os.path.lexists(path):
                data, mode = _read(path, 4096)
                if mode != 0o644 or data not in recognized:
                    raise ValueError('unrecognized service override: ' + str(path))
                path.unlink()
        if not any(parent.iterdir()):
            parent.rmdir()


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


def proxy_release_policy(root, *, allow_gcp_enabled=False):
    """Never clear suspension or local quota policy; GCP has a separate verified path."""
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
    if not os.path.lexists(config) and os.path.lexists(root / 'gcp-node-manager-state'):
        return 'gcp_configuration_missing_with_retained_state'
    if os.path.lexists(config):
        from .runtime import load_config
        if load_config(config)['enabled'] is not False and not allow_gcp_enabled:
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
                    if unit != PORTAL_UNIT:
                        accepted.append((LEGACY_PROXY_DROPIN_DATA, 0o644))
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
            startup_gate = gate.parent / GCP_START_DROPIN
            if unit != PORTAL_UNIT and os.path.lexists(startup_gate):
                if _read(startup_gate, 4096) not in ((GCP_START_DATA, 0o644), (GCP_OPTIONAL_START_DATA, 0o644)):
                    raise ValueError('foreign GCP startup guard: ' + unit)
                allowed.add(str(startup_gate))
            if unit == 'hysteria-server.service':
                allowed.add(str(gate.parent / 'loglevel.conf'))
            dropins = set(status['DropInPaths'].split())
            if not dropins <= allowed:
                raise ValueError('unreviewed systemd override: ' + unit)
            if str(startup_gate) in allowed and str(startup_gate) not in dropins:
                raise ValueError('GCP startup guard not loaded: ' + unit)
            for dropin in dropins - {str(gate), str(startup_gate)}:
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

    def _owned_selfheal(self, *, require_gate=False):
        """Certificate self-heal also executes portal code and writes metadata.

        Its path/timer triggers stay configured; the persistent service gate
        prevents them from launching the helper during maintenance. Refuse
        foreign overrides instead of attempting to control them.
        """
        status = self._show(SELFHEAL_UNIT)
        path = self.units_root / SELFHEAL_UNIT
        gate = self._gate_path(SELFHEAL_UNIT)
        if status['LoadState'] == 'not-found':
            if (os.path.lexists(path) or status['FragmentPath']
                    or status['ActiveState'] != 'inactive' or status['Job']):
                raise ValueError('ambiguous certificate self-heal service')
            return None
        if (status['LoadState'] != 'loaded' or status['FragmentPath'] != str(path)
                or status['NeedDaemonReload'] != 'no'):
            raise ValueError('unowned or stale certificate self-heal service')
        raw, _ = _read(path, 1024 * 1024)
        if [line.strip() for line in raw.decode('utf-8').splitlines()
                if line.strip().startswith('ExecStart=')] != ['ExecStart=' + SELFHEAL_EXEC]:
            raise ValueError('foreign certificate self-heal service')
        if os.path.lexists(gate.parent):
            _directory(gate.parent)
        if os.path.lexists(gate) and _read(gate, 4096) != (DROPIN_DATA, 0o644):
            raise ValueError('foreign certificate self-heal drop-in')
        dropins = set(status['DropInPaths'].split())
        if not dropins <= {str(gate)}:
            raise ValueError('unreviewed certificate self-heal override')
        if require_gate and (str(gate) not in dropins or not os.path.lexists(gate)):
            raise ValueError('certificate self-heal maintenance gate not loaded')
        return status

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
            selfheal = self._owned_selfheal()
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
            if selfheal is not None:
                gate = self._gate_path(SELFHEAL_UNIT)
                if not os.path.lexists(gate.parent):
                    gate.parent.mkdir(mode=0o755)
                    _sync(self.units_root)
                _directory(gate.parent)
                if not os.path.lexists(gate):
                    _replace(gate, DROPIN_DATA, 0o644)
            _must_run(self.run, 'daemon-reload')
            loaded = self._owned_units(require_gate=True)
            if (self._owned_selfheal(require_gate=True) is None) != (selfheal is None):
                raise RuntimeError('certificate self-heal service set changed')
            if set(loaded) != set(marker['units']):
                raise RuntimeError('service set changed during gate provisioning')
            if not os.path.lexists(self.root / MAINTENANCE):
                _replace(self.root / MAINTENANCE,
                         json.dumps(marker, sort_keys=True).encode('ascii'), 0o600)
            # Stop portal last, so no running proxy loses its policy controller
            # while the maintenance gate is being established.
            proxies = [u for u in marker['units'] if u != 'hysteria-portal.service']
            for unit in proxies + ([SELFHEAL_UNIT] if selfheal is not None else []) + [PORTAL_UNIT]:
                _must_run(self.run, 'stop', unit)
            if not self.quiesced():
                raise RuntimeError('maintenance could not establish quiescence')
            return marker

    def quiesced(self):
        """Recheck persistent guards and the actual systemd state on every use."""
        try:
            marker = self._marker()
            units = self._owned_units(require_gate=True)
            selfheal = self._owned_selfheal(require_gate=True)
            return (set(units) == set(marker['units'])
                    and all(self._stopped(status) for status in units.values())
                    and (selfheal is None or self._stopped(selfheal)))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            return False

    def _migrate_local_address_guard(self, files):
        if b'\nLOCAL_FIB_COMMANDS = ' not in files.get('gcp_node/release_update.py', b''):
            return
        unit = 'hysteria-server.service'
        path = self.units_root / unit
        raw, mode = _read(path, 1024 * 1024)
        if LOCAL_FIB_COMMANDS in raw:
            return
        if not os.access('/usr/sbin/nft', os.X_OK):
            raise RuntimeError('nftables is required for the Hysteria local address guard')
        start = ('ExecStart=' + UNITS[unit] + '\n').encode('ascii')
        if (raw.count(start) != 1
                or b'Description=Hysteria 2 Server Service\n' not in raw
                or b'[Service]\nType=simple\nUser=root\nWorkingDirectory=/etc/hysteria\n' not in raw):
            raise ValueError('unrecognized Hysteria service for local address guard')
        previous = LOCAL_FIB_COMMANDS.replace(b'output priority -150;', b'output priority 10;')
        if raw.count(previous) == 1:
            raw = raw.replace(previous, LOCAL_FIB_COMMANDS)
        elif b'hy2_local_' in raw:
            raise ValueError('unrecognized Hysteria local address guard')
        else:
            raw = raw.replace(b'[Service]\n', b'After=nftables.service\n\n[Service]\n', 1)
            raw = raw.replace(start, LOCAL_FIB_COMMANDS + start)
        _replace(path, raw, mode)
        _must_run(self.run, 'daemon-reload')
        if not self.quiesced():
            raise RuntimeError('maintenance not quiescent after local address guard provisioning')

    def _migrate_startup_guards(self, files):
        """Provision or migrate owned guards only while persistent maintenance holds.

        An older signed runtime cannot enforce the new startup guard. Never
        remove that protection for an enabled, malformed or ambiguous policy.
        Leave all counters, config, and other drop-ins untouched. A partial
        removal is safe while maintenance remains active; enter can reload
        and retry after an interruption.
        """
        units = self._owned_units(require_gate=True)
        self._migrate_local_address_guard(files)
        gates = [self._gate_path(unit).parent / GCP_START_DROPIN
                 for unit in units if unit != PORTAL_UNIT]
        gates = [path for path in gates if os.path.lexists(path)]
        config = self.root / 'gcp-node-manager.json'
        state = self.root / 'gcp-node-manager-state'
        try:
            syntax = ast.parse(files['gcp_node/runtime.py'])
        except (KeyError, SyntaxError, ValueError):
            syntax = None
        supports_guard = syntax is not None and any(
            isinstance(node, ast.FunctionDef) and node.name == 'enforce_startup_guard'
            for node in syntax.body)
        supports_optional = syntax is not None and any(
            isinstance(node, ast.FunctionDef) and node.name == 'enforce_optional_startup_guard'
            for node in syntax.body)
        if supports_guard and supports_optional:
            # All owned proxy units, even currently disabled ones, receive a
            # guard before maintenance is removed. A missing policy is allowed
            # only when there is no retained state. Never touch user data.
            for unit in units:
                if unit == PORTAL_UNIT:
                    continue
                path = self._gate_path(unit).parent / GCP_START_DROPIN
                if not os.path.lexists(path) or _read(path, 4096) != (GCP_OPTIONAL_START_DATA, 0o644):
                    _replace(path, GCP_OPTIONAL_START_DATA, 0o644)
            _must_run(self.run, 'daemon-reload')
            if not self.quiesced():
                raise RuntimeError('maintenance not quiescent after guard provisioning')
            return []
        if not gates:
            return []
        # A missing configuration cannot be treated as disabled if accounting
        # state survives; that would conceal a damaged or removed policy.
        if not os.path.lexists(config) and os.path.lexists(state):
            raise RuntimeError('GCP ledger without configuration; maintenance retained')
        if supports_guard and os.path.lexists(config):
            from .runtime import load_config
            load_config(config)
            # Older signed code may support the strict guard but not its new
            # optional entry point. Preserve protection when rolling back.
            for path in gates:
                if _read(path, 4096) == (GCP_OPTIONAL_START_DATA, 0o644):
                    _replace(path, GCP_START_DATA, 0o644)
            _must_run(self.run, 'daemon-reload')
            if not self.quiesced():
                raise RuntimeError('maintenance not quiescent after strict guard migration')
            return []
        reason = proxy_release_policy(self.root)
        if reason is not None:
            raise RuntimeError('obsolete startup guard cannot be removed: ' + reason)
        if not self.quiesced():
            raise RuntimeError('guard migration requires quiescent maintenance')
        for path in gates:
            if _read(path, 4096) not in ((GCP_START_DATA, 0o644), (GCP_OPTIONAL_START_DATA, 0o644)):
                raise ValueError('foreign GCP startup guard')
            path.unlink()
            _sync(path.parent)
        _must_run(self.run, 'daemon-reload')
        if not self.quiesced():
            raise RuntimeError('maintenance no longer quiescent after guard migration')
        return sorted(path.parent.name.removesuffix('.d') for path in gates)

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
            migrated_guards = self._migrate_startup_guards(files)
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
                'services_started': [], 'proxies_held': True,
                'obsolete_startup_guards_removed': migrated_guards}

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
        try:
            syntax = ast.parse(files['gcp_node/runtime.py'])
        except (KeyError, SyntaxError, ValueError):
            syntax = None
        if syntax is not None and any(isinstance(node, ast.FunctionDef)
                and node.name == 'enforce_optional_startup_guard' for node in syntax.body):
            for unit, status in units.items():
                if unit == PORTAL_UNIT:
                    continue
                path = self._gate_path(unit).parent / GCP_START_DROPIN
                if str(path) not in status['DropInPaths'].split():
                    raise RuntimeError('required GCP startup guard missing: ' + unit)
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

    def release_gcp_proxies(self, package, *, version, probe=http_health):
        """Explicitly release a GCP-only healthy node, with a persistent startup guard.

        No local quota or controller suspension is cleared. Every later
        managed proxy start checks current local counter continuity and limit.
        This does not start any proxy, verify protocol handshakes or bypass
        the portal's normal quota worker. Use only on isolated test hosts.
        """
        from .runtime import (policy_transaction, load_config,
                              identity_matches, startup_check, poll_once)
        from .discovery import discover

        identifier, files = _verify(package, self.updater.public_key,
                                    self.updater.pin, version, previous=True)
        # Older signed bundles do not supply this guard. Fail closed rather
        # than install a service pre-start command that they cannot support.
        try:
            syntax = ast.parse(files['gcp_node/runtime.py'])
        except (SyntaxError, ValueError) as error:
            raise ValueError('selected release has invalid runtime source') from error
        if not any(isinstance(n, ast.FunctionDef) and n.name == 'enforce_startup_guard'
                   for n in syntax.body):
            raise ValueError('selected release lacks GCP startup guard')
        config_path = self.root / 'gcp-node-manager.json'
        state_path = self.root / 'gcp-node-manager-state'
        with self.updater._locked(), policy_transaction(config_path):
            hold, units = self._verify_held(identifier, files)
            if units[PORTAL_UNIT]['ActiveState'] != 'active' or units[PORTAL_UNIT]['Job']:
                raise RuntimeError('portal must be running before proxy release')
            if probe(portal_port(self.root)) is not True:
                raise RuntimeError('portal health check failed')
            reason = proxy_release_policy(self.root, allow_gcp_enabled=True)
            if reason is not None:
                raise RuntimeError('proxy hold retained: ' + reason)
            config = load_config(config_path)
            if not config['enabled']:
                raise ValueError('GCP-only release requires enabled GCP quota')
            identity = discover()
            if not identity_matches(identity, config['identity']):
                raise RuntimeError('GCP identity changed; proxy hold retained')
            # Preserve the operator's existing tier record and original ledger.
            # No cloud credential or cloud API is required for maintenance.
            if config['network_tier'] != 'STANDARD' or config['tier_checked_at'] <= 0:
                raise RuntimeError('GCP local tier record invalid; proxy hold retained')
            trips = []
            # Advance the original ledger with real counters, not a new baseline.
            state = poll_once(config_path, state_path, trips.append,
                              identity_reader=lambda: identity)
            if state is None or trips != [False]:
                raise RuntimeError('GCP quota exceeded or uncertain; proxy hold retained')
            evidence = startup_check(config_path, state_path)
            for name in units:
                if name == PORTAL_UNIT:
                    continue
                path = self._gate_path(name).parent / GCP_START_DROPIN
                if os.path.lexists(path):
                    current = _read(path, 4096)
                    if current not in ((GCP_START_DATA, 0o644), (GCP_OPTIONAL_START_DATA, 0o644)):
                        raise ValueError('foreign GCP startup guard')
                    if current != (GCP_START_DATA, 0o644):
                        _replace(path, GCP_START_DATA, 0o644)
                else:
                    _replace(path, GCP_START_DATA, 0o644)
            _must_run(self.run, 'daemon-reload')
            hold, units = self._verify_held(identifier, files)
            for name, status in units.items():
                if name != PORTAL_UNIT and str(self._gate_path(name).parent / GCP_START_DROPIN) not in status['DropInPaths'].split():
                    raise RuntimeError('GCP startup guard not active')
            if (units[PORTAL_UNIT]['ActiveState'] != 'active' or units[PORTAL_UNIT]['Job']
                    or probe(portal_port(self.root)) is not True
                    or proxy_release_policy(self.root, allow_gcp_enabled=True) is not None
                    or load_config(config_path) != config):
                raise RuntimeError('policy or portal changed; proxy hold retained')
            evidence = startup_check(config_path, state_path)
            (self.root / PROXY_HOLD).unlink()
            _sync(self.root)
        return {'verified_release': identifier, 'proxies_held': False,
                'gcp_startup_guard_installed': True, 'gcp_evidence': evidence,
                'previously_active_proxies': [u for u in hold['active'] if u != PORTAL_UNIT],
                'services_started': [], 'quota_reset': False}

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


# Local private snapshot, not a portable encrypted export. These are fixed
# product-owned paths; external certificates, AWG/WARP data and OS configuration
# require separate migration planning. No unknown paths or executable content.
SNAPSHOT_REQUIRED = frozenset({'config.yaml', 'portal.json', 'portal-access.json', 'client_meta.json'})
SNAPSHOT_OPTIONAL = frozenset({
    'usage-meter-config.json', 'xray.json', 'gost.yml', 'anytls.json', 'tuic.json',
    'cert/server.crt', 'cert/server.key', 'cert-selfheal.json',
    'gcp-node-manager.json', 'gcp-node-manager-state/ledger.json', 'gcp-account-report.json',
})
SNAPSHOT_FILES = SNAPSHOT_REQUIRED | SNAPSHOT_OPTIONAL
SNAPSHOT_MANIFEST = 'snapshot.json'
SNAPSHOT_EXCLUSIONS = (
    'external_certificate_paths', 'gost_external_or_generated_certificates',
    'amneziawg_and_wireguard_data', 'systemd_and_firewall_configuration',
    'core_binaries_and_dependencies', 'github_token_and_other_external_credentials',
)
MAX_SNAPSHOT = 64 * 1024 * 1024


def _snapshot_read(root, name):
    target = root / name
    for parent in target.parents:
        if parent == root:
            break
        _directory(parent)
    return _read(target)


def _snapshot_collect(root):
    result = {}
    for name in sorted(SNAPSHOT_FILES):
        try:
            result[name] = _snapshot_read(root, name)
        except FileNotFoundError:
            if name in SNAPSHOT_REQUIRED or os.path.lexists(root / name):
                raise ValueError('required snapshot source missing: ' + name) from None
    if ('cert/server.crt' in result) != ('cert/server.key' in result):
        raise ValueError('incomplete local TLS certificate pair')
    config = 'gcp-node-manager.json'
    ledger = 'gcp-node-manager-state/ledger.json'
    if ledger in result and config not in result:
        raise ValueError('GCP ledger exists without configuration')
    if config in result:
        from .runtime import validate_config
        gcp_config = validate_config(json.loads(result[config][0], object_pairs_hook=_unique_object))
        if gcp_config['enabled'] and ledger not in result:
            raise ValueError('enabled GCP quota has no ledger')
        if ledger in result:
            from .state_store import StateStore
            store = StateStore(root / 'gcp-node-manager-state')
            with store.locked():
                store.load()
    # Check basic portal schema without changing credentials or counters.
    portal = json.loads(result['portal.json'][0], object_pairs_hook=_unique_object)
    if (type(portal) is not dict or type(portal.get('users')) is not dict
            or not isinstance(portal.get('auth_hash'), str) or not portal['auth_hash']
            or not isinstance(portal.get('token'), str) or not portal['token']):
        raise ValueError('invalid portal data for snapshot')
    if sum(len(payload) for payload, _ in result.values()) > MAX_SNAPSHOT:
        raise ValueError('snapshot exceeds size limit')
    return result


def _snapshot_meta(files, release):
    return {'schema': 1, 'release': release,
            'files': {name: {'size': len(data), 'sha256': _digest(data), 'mode': mode}
                      for name, (data, mode) in sorted(files.items())},
            'excluded': list(SNAPSHOT_EXCLUSIONS),
            'scope': 'partial_local_node_data_not_full_host_backup'}


def _snapshot_destination(parent, source):
    parent = Path(parent).absolute()
    _directory(parent, private=True)
    if parent.resolve().is_relative_to(source.resolve()):
        raise ValueError('snapshot destination must be outside source node')
    return parent


def create_data_snapshot(maintenance, package, *, version, parent):
    """Take a bounded byte-exact local snapshot while all managed services stop.

    The signed installed release is checked first. The private directory is
    sensitive plaintext, not for uploading or transporting to another host.
    Snapshot SHA-256 must be retained separately to authenticate a later read.
    """
    updater = maintenance.updater
    root = updater.root
    parent = _snapshot_destination(parent, root)
    identifier, code = _verify(package, updater.public_key, updater.pin, version, previous=True)
    with updater._locked():
        if os.path.lexists(root / JOURNAL) or not maintenance.quiesced():
            raise RuntimeError('quiesced maintenance without pending journal required')
        updater._snapshot(code)
        files = _snapshot_collect(root)
        manifest = json.dumps(_snapshot_meta(files, identifier), sort_keys=True,
                              separators=(',', ':')).encode('ascii')
        destination = Path(tempfile.mkdtemp(prefix='node-data-', dir=parent))
        try:
            for name, (payload, _) in files.items():
                path = destination / name
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                _replace(path, payload, 0o600)
            if not maintenance.quiesced() or _snapshot_collect(root) != files:
                raise RuntimeError('node data changed during snapshot')
            _replace(destination / SNAPSHOT_MANIFEST, manifest, 0o600)
            for directory in {str(Path(name).parent) for name in files} - {'.'}:
                _sync(destination / directory)
            _sync(destination)
            _sync(parent)
            verify_data_snapshot(destination, _digest(manifest))
        except BaseException:
            shutil.rmtree(destination)
            raise
    return {'directory': str(destination), 'manifest_sha256': _digest(manifest),
            'files': len(files), 'excluded': list(SNAPSHOT_EXCLUSIONS)}


def verify_data_snapshot(directory, expected_sha256):
    """Authenticate against an independently retained manifest digest.

    Return metadata, not secret contents. Unknown files, unsafe modes and
    partial sets are refused. Never execute or apply snapshot content.
    """
    root = Path(directory).absolute()
    _directory(root, private=True)
    raw, mode = _read(root / SNAPSHOT_MANIFEST, 65536)
    if mode != 0o600 or _digest(raw) != expected_sha256:
        raise ValueError('untrusted snapshot manifest')
    obj = _validate_snapshot_manifest(raw)
    expected_dirs = {str(Path(name).parent) for name in obj['files']} - {'.'}
    seen = set()
    for entry in root.iterdir():
        if entry.name in expected_dirs:
            _directory(entry, private=True)
            for item in entry.iterdir():
                seen.add(str(item.relative_to(root)))
        else:
            seen.add(entry.name)
    if seen != set(obj['files']) | {SNAPSHOT_MANIFEST}:
        raise ValueError('unexpected or missing snapshot files')
    for name, meta in obj['files'].items():
        payload, mode = _snapshot_read(root, name)
        if mode != 0o600 or len(payload) != meta['size'] or _digest(payload) != meta['sha256']:
            raise ValueError('snapshot file integrity failure: ' + name)
    return obj


def _validate_snapshot_manifest(raw):
    if not 0 < len(raw) <= 65536:
        raise ValueError('invalid snapshot manifest length')
    obj = json.loads(raw, object_pairs_hook=_unique_object)
    if (type(obj) is not dict or set(obj) != {'schema', 'release', 'files', 'excluded', 'scope'}
            or type(obj['schema']) is not int or obj['schema'] != 1
            or type(obj['release']) is not str or not re.fullmatch(r'[0-9a-f]{64}', obj['release'])
            or obj['excluded'] != list(SNAPSHOT_EXCLUSIONS)
            or obj['scope'] != 'partial_local_node_data_not_full_host_backup'
            or type(obj['files']) is not dict
            or not SNAPSHOT_REQUIRED <= set(obj['files']) <= SNAPSHOT_FILES):
        raise ValueError('invalid snapshot manifest')
    total = 0
    for name, meta in obj['files'].items():
        if (type(meta) is not dict or set(meta) != {'size', 'sha256', 'mode'}
                or type(meta['size']) is not int or not 0 <= meta['size'] <= MAX_FILE
                or type(meta['mode']) is not int or meta['mode'] not in (0o600, 0o644)
                or type(meta['sha256']) is not str or not re.fullmatch(r'[0-9a-f]{64}', meta['sha256'])):
            raise ValueError('invalid snapshot file metadata')
        total += meta['size']
        if total > MAX_SNAPSHOT:
            raise ValueError('snapshot exceeds size limit')
    return obj


def stage_data_snapshot(directory, expected_sha256, parent):
    """Restore only into a new private staging directory, never a running node.

    Keep original bytes, including all quota state. No rewrite of VM identity,
    certificates, users or tokens. Cross-instance quota reset is not supported.
    """
    source = Path(directory).absolute()
    parent = _snapshot_destination(parent, source)
    meta = verify_data_snapshot(source, expected_sha256)
    destination = Path(tempfile.mkdtemp(prefix='node-restore-', dir=parent))
    try:
        for name, record in sorted(meta['files'].items()):
            payload, mode = _snapshot_read(source, name)
            if mode != 0o600 or len(payload) != record['size'] or _digest(payload) != record['sha256']:
                raise ValueError('snapshot changed during staging')
            path = destination / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            _replace(path, payload, 0o600)
        raw, mode = _read(source / SNAPSHOT_MANIFEST, 65536)
        if mode != 0o600 or _digest(raw) != expected_sha256:
            raise ValueError('snapshot manifest changed during staging')
        _replace(destination / SNAPSHOT_MANIFEST, raw, 0o600)
        verify_data_snapshot(destination, expected_sha256)
        for directory in {str(Path(name).parent) for name in meta['files']} - {'.'}:
            _sync(destination / directory)
        _sync(destination)
        _sync(parent)
    except BaseException:
        shutil.rmtree(destination)
        raise
    return {'directory': str(destination), 'manifest_sha256': expected_sha256,
            'files': len(meta['files']), 'live_data_modified': False}


# A recovery transaction deliberately permits only configuration material
# that cannot independently roll back the stored user/accounting database.
# The complete portal state and all auxiliary protocol/user/usage files must
# match the destination's current snapshot byte-for-byte. This is not a
# cross-host activation mechanism.
RESTORABLE_DATA = frozenset({'config.yaml', 'cert/server.crt', 'cert/server.key'})


def _restore_inputs(maintenance, package, version, before, before_sha256,
                    candidate, candidate_sha256):
    root = maintenance.root
    identifier, code = _verify(package, maintenance.updater.public_key,
                               maintenance.updater.pin, version, previous=True)
    snapshots = []
    for directory, digest in ((before, before_sha256), (candidate, candidate_sha256)):
        source = Path(directory).absolute()
        if source.resolve().is_relative_to(root.resolve()) or root.resolve().is_relative_to(source.resolve()):
            raise ValueError('restore inputs must be independent of the live node')
        meta = verify_data_snapshot(source, digest)
        if meta['release'] != identifier:
            raise ValueError('snapshot release does not match selected signed release')
        files = {}
        for name, record in sorted(meta['files'].items()):
            payload, mode = _snapshot_read(source, name)
            if mode != 0o600 or len(payload) != record['size'] or _digest(payload) != record['sha256']:
                raise ValueError('restore input changed: ' + name)
            files[name] = (payload, record['mode'])
        snapshots.append(files)
    old, new = snapshots
    if set(old) != set(new):
        raise ValueError('restore file sets differ; no implicit creation or deletion')
    changed = sorted(name for name in old if old[name] != new[name])
    if not changed:
        raise ValueError('restore has no changes')
    if not set(changed) <= RESTORABLE_DATA:
        raise ValueError('restore would change protected user, quota or auxiliary data')
    if any(old[name][1] != new[name][1] for name in changed):
        raise ValueError('restore would change live file permissions')
    return identifier, code, old, new, changed


def _data_restore_journal(identifier, before_sha256, candidate_sha256, changed):
    return {'schema': 1, 'kind': 'partial_configuration_restore', 'release': identifier,
            'before': before_sha256, 'candidate': candidate_sha256, 'changed': changed}


def _check_restore_live(root, old, new, changed, *, recovery=False):
    live = _snapshot_collect(root)
    if set(live) != set(old):
        raise ValueError('live snapshot file set changed')
    for name, value in live.items():
        if value != old[name] and not (recovery and name in changed and value == new[name]):
            raise ValueError('unexpected live data during restore: ' + name)
    return live


def _write_restore_set(maintenance, desired, other, changed):
    root = maintenance.root
    for name in changed:
        if not maintenance.quiesced():
            raise RuntimeError('maintenance no longer quiescent')
        if _snapshot_read(root, name) not in (desired[name], other[name]):
            raise ValueError('unexpected live data during write: ' + name)
        if _snapshot_read(root, name) != desired[name]:
            _replace(root / name, *desired[name])
    if not maintenance.quiesced() or _snapshot_collect(root) != desired:
        raise RuntimeError('restored data failed byte-exact verification')


def restore_configuration(maintenance, package, *, version, before, before_sha256,
                          candidate, candidate_sha256, recover=False, commit=False,
                          reviewed=False):
    """Apply or roll back a bounded configuration snapshot on an isolated node.

    Both external, independently digest-verified snapshots must remain
    available. The before snapshot is the exact live CAS/rollback image.
    The existing signed-update journal blocks all managed starts and leave;
    no service is started, and host-specific config requires separate
    operator validation before exiting maintenance. User state and usage
    cannot be overwritten, including disabled quotas and historical ledgers.
    """
    if recover and commit:
        raise ValueError('choose one recovery operation')
    if commit and reviewed is not True:
        raise PermissionError('explicit independent host-configuration review required')
    identifier, code, old, new, changed = _restore_inputs(
        maintenance, package, version, before, before_sha256, candidate, candidate_sha256)
    root = maintenance.root
    expected = _data_restore_journal(identifier, before_sha256, candidate_sha256, changed)
    journal = root / JOURNAL
    with maintenance.updater._locked():
        if not maintenance.quiesced():
            raise RuntimeError('quiesced maintenance required for data restore')
        maintenance.updater._snapshot(code)

        def rollback():
            _check_restore_live(root, old, new, changed, recovery=True)
            _write_restore_set(maintenance, old, new, changed)
            journal.unlink()
            _sync(root)

        if recover or commit:
            raw, mode = _read(journal, 16384)
            actual = json.loads(raw, object_pairs_hook=_unique_object)
            if mode != 0o600 or type(actual) is not dict or actual != expected or type(actual.get('schema')) is not int:
                raise ValueError('mismatched configuration recovery journal')
            if recover:
                rollback()
            else:
                if _snapshot_collect(root) != new or not maintenance.quiesced():
                    raise RuntimeError('candidate not completely restored; recover before committing')
                journal.unlink()
                _sync(root)
        else:
            if os.path.lexists(journal):
                raise RuntimeError('unfinished transaction; recover before restoring')
            _check_restore_live(root, old, new, changed)
            _replace(journal, json.dumps(expected, sort_keys=True).encode('ascii'), 0o600)
            try:
                _write_restore_set(maintenance, new, old, changed)
            except Exception:
                rollback()
                raise
            # Do not clear the journal merely because bytes were written. A
            # separate explicit review/commit or recovery is required.
    return {'verified_release': identifier, 'changed_files': changed,
            'restored_to': 'before' if recover else 'candidate',
            'maintenance_retained': True, 'review_pending': not (recover or commit),
            'operator_review_acknowledged': commit, 'user_and_quota_data_modified': False,
            'services_started': [], 'host_configuration_validated_by_tool': False}


# Offline customer migration staging; never apply this candidate with the
# restricted configuration restore transaction. Snapshots do not prove source
# shutdown or the final unmeasured tail of usage.
_MIGRATION_USER = re.compile(r'[A-Za-z0-9_.-]{1,64}\Z')
_MIGRATION_MASTER = 'admin_master'
_MIGRATION_PROTOCOLS = ('reality_config', 'vmess_config', 'vlessenc_config',
                        'anytls_config', 'tuic_config', 'proxy_services', 'awg_config')


def _migration_inputs(directory, digest):
    root = Path(directory).absolute()
    meta = verify_data_snapshot(root, digest)
    files = {}
    for name, record in sorted(meta['files'].items()):
        data, mode = _snapshot_read(root, name)
        if mode != 0o600 or len(data) != record['size'] or _digest(data) != record['sha256']:
            raise ValueError('migration input changed')
        files[name] = (data, record['mode'])
    portal = json.loads(files['portal.json'][0], object_pairs_hook=_unique_object)
    if (type(portal) is not dict or type(portal.get('users')) is not dict
            or type(portal.get('port')) is not int or not 1 <= portal['port'] <= 65535
            or any(type(portal.get(k)) is not str or not portal[k] for k in ('token', 'auth_hash'))):
        raise ValueError('invalid migration portal')
    suspension = portal.get('traffic_suspend', {})
    if (type(suspension) is not dict or (suspension and
            (set(suspension) != {'suspended'} or suspension['suspended'] is not False))):
        raise ValueError('suspension requires dedicated migration')
    if portal.get('_pending_revocations', []) != []:
        raise ValueError('pending revocations require review')
    quota = portal.get('node_traffic_quota', {'enabled': False})
    if (type(quota) is not dict or quota.get('enabled') is not False
            or quota.get('tripped', False) is not False):
        raise ValueError('local quota requires dedicated migration')
    if 'gcp-node-manager-state/ledger.json' in files:
        raise ValueError('GCP ledger requires cross-instance accounting migration')
    if 'gcp-node-manager.json' in files:
        from .runtime import validate_config
        cfg = validate_config(json.loads(files['gcp-node-manager.json'][0], object_pairs_hook=_unique_object))
        if cfg['enabled']:
            raise ValueError('enabled GCP quota requires dedicated migration')
    if {'xray.json', 'gost.yml', 'anytls.json', 'tuic.json'} & set(files) or any(
            portal.get(key) not in (None, {}, []) for key in _MIGRATION_PROTOCOLS):
        raise ValueError('auxiliary protocols require dedicated migration')
    users = portal['users']
    passwords = set()
    for uid, user in users.items():
        if (not _MIGRATION_USER.fullmatch(uid) or not uid.strip('.') or uid == 'placeholder'
                or type(user) is not dict):
            raise ValueError('invalid migration user')
        pwd = user.get('password')
        if (type(pwd) is not str or not 1 <= len(pwd) <= 256 or pwd != pwd.strip()
                or any(ord(c) < 32 or ord(c) == 127 for c in pwd) or pwd in passwords):
            raise ValueError('invalid or duplicate user password')
        passwords.add(pwd)
        if any(type(user.get(k, 0)) is not int or user.get(k, 0) < 0
               for k in ('used_bytes', 'limit_bytes', 'ip_limit')):
            raise ValueError('invalid migration usage or limits')
        expiry = user.get('expires_at')
        if expiry is not None and (type(expiry) is not int or expiry < 0):
            raise ValueError('invalid expiration')
        if type(user.get('status', 'active')) is not str:
            raise ValueError('invalid user status')
    meter = portal.get('usage_meter', {})
    if type(meter) is not dict:
        raise ValueError('invalid meter')
    totals, adjustments, cursors = (meter.get(k, {}) for k in ('totals', 'adjustments', 'sources'))
    if any(type(x) is not dict for x in (totals, adjustments, cursors)):
        raise ValueError('invalid meter fields')
    if not set(totals) <= set(users) or not set(adjustments) <= set(users):
        raise ValueError('orphaned accounting requires review')
    for uid in users:
        bucket, offset = totals.get(uid, {}), adjustments.get(uid, 0)
        if (type(bucket) is not dict or not set(bucket) <= {'hysteria', 'reality'}
                or any(type(v) is not int or v < 0 for v in bucket.values())
                or type(offset) is not int):
            raise ValueError('invalid meter quantities')
        if uid in totals or uid in adjustments:
            if sum(bucket.values()) + offset != users[uid].get('used_bytes', 0):
                raise ValueError('recorded usage differs from ledger')
    retired = meter.get('retired_users', [])
    if type(retired) is not list or any(type(uid) is not str for uid in retired):
        raise ValueError('invalid retired users')
    return meta, files, portal, meter


def _customer_migration_plan(source, source_sha256, destination, destination_sha256, migration_at):
    """Reproducible candidate from the two independently pinned inputs."""
    if type(migration_at) is not int or not 0 < migration_at <= int(time.time()):
        raise ValueError('invalid migration timestamp')
    source, destination = Path(source).absolute(), Path(destination).absolute()
    if source.resolve() == destination.resolve():
        raise ValueError('source and destination must differ')
    sm, sf, sp, smeter = _migration_inputs(source, source_sha256)
    dm, df, dp, dmeter = _migration_inputs(destination, destination_sha256)
    if sm['release'] != dm['release']:
        raise ValueError('different snapshot release identifiers')
    su, du = sp['users'], dp['users']
    if set(du) - {_MIGRATION_MASTER}:
        raise ValueError('destination contains existing customers')
    customers = {uid: user for uid, user in su.items() if uid != _MIGRATION_MASTER}
    if not customers:
        raise ValueError('source contains no customers')
    if {u['password'] for u in customers.values()} & {u['password'] for u in du.values()}:
        raise ValueError('destination master password conflicts')
    if set(customers) & (set(smeter.get('retired_users', [])) | set(dmeter.get('retired_users', []))):
        raise ValueError('customer lifecycle requires review')
    for record in dmeter.get('sources', {}).values():
        if (type(record) is not dict or type(record.get('counters')) is not dict
                or not set(record['counters']) <= set(du)
                or type(record.get('sampled_users', [])) is not list
                or any(type(uid) is not str or uid not in du for uid in record.get('sampled_users', []))):
            raise ValueError('destination cursors require review')
    gaps = dmeter.get('gaps', [])
    if type(gaps) is not list:
        raise ValueError('invalid meter gaps')
    # Destination admin and host settings remain exactly as parsed. Preserve
    # historical recorded usage rather than transplant source raw cursors.
    dp['users'].update(customers)
    totals = dmeter.setdefault('totals', {})
    offsets = dmeter.setdefault('adjustments', {})
    st, sa = smeter.get('totals', {}), smeter.get('adjustments', {})
    for uid, user in customers.items():
        if uid in st:
            totals[uid] = st[uid]
        offsets[uid] = sa.get(uid, 0) if uid in st or uid in sa else user.get('used_bytes', 0)
    dmeter['gaps'] = (gaps + [{'source': 'hysteria', 'at': migration_at,
                              'reason': 'cross_host_migration_unsampled_tail_unknown'}])[-100:]
    dp['usage_meter'] = dmeter
    raw = json.dumps(dp, ensure_ascii=False, allow_nan=False, sort_keys=True,
                     separators=(',', ':')).encode('utf-8')
    if len(raw) > MAX_FILE:
        raise ValueError('migration candidate too large')
    df['portal.json'] = (raw, df['portal.json'][1])
    if sum(len(data) for data, _ in df.values()) > MAX_SNAPSHOT:
        raise ValueError('migration candidate too large')
    return dm, df, customers


def prepare_customer_migration(source, source_sha256, destination, destination_sha256, parent):
    """Stage exact customer records, without changing either live node."""
    source, destination = Path(source).absolute(), Path(destination).absolute()
    parent = _snapshot_destination(parent, source)
    _snapshot_destination(parent, destination)
    migration_at = int(time.time())
    dm, df, customers = _customer_migration_plan(
        source, source_sha256, destination, destination_sha256, migration_at)
    manifest = json.dumps(_snapshot_meta(df, dm['release']), sort_keys=True,
                          separators=(',', ':')).encode('ascii')
    target = Path(tempfile.mkdtemp(prefix='node-migration-', dir=parent))
    try:
        for name, (data, _) in sorted(df.items()):
            path = target / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            _replace(path, data, 0o600)
        _replace(target / SNAPSHOT_MANIFEST, manifest, 0o600)
        for directory in {str(Path(name).parent) for name in df} - {'.'}:
            _sync(target / directory)
        _sync(target)
        _sync(parent)
        verify_data_snapshot(target, _digest(manifest))
    except BaseException:
        shutil.rmtree(target)
        raise
    return {'directory': str(target), 'manifest_sha256': _digest(manifest),
            'source_manifest_sha256': source_sha256, 'destination_manifest_sha256': destination_sha256,
            'migration_at': migration_at, 'customer_count': len(customers), 'recorded_used_bytes': sum(u.get('used_bytes', 0) for u in customers.values()),
            'live_data_modified': False, 'source_shutdown_verified': False,
            'source_final_usage_verified': False, 'activation_supported': False,
            'scope': 'offline_customer_migration_candidate'}


def apply_customer_migration(maintenance, package, *, version,
                             source, source_sha256, destination, destination_sha256,
                             candidate, candidate_sha256, migration_at,
                             recover=False, commit=False, source_isolated=False,
                             target_reviewed=False):
    """Journal a restricted customer-only transfer on an isolated destination.

    Requires explicit operator isolation acknowledgement, not a remote
    shutdown proof. No service starts. Before and source inputs must remain
    available; a separate review/commit is needed before maintenance leave.
    Recovery is permitted without the isolation acknowledgement.
    """
    if recover and commit:
        raise ValueError('choose exactly one migration operation')
    if not recover and source_isolated is not True:
        raise PermissionError('explicit source isolation acknowledgement required')
    if commit and target_reviewed is not True:
        raise PermissionError('independent target review acknowledgement required')
    root = maintenance.root
    for path in (source, destination, candidate):
        absolute = Path(path).absolute().resolve()
        if absolute.is_relative_to(root.resolve()) or root.resolve().is_relative_to(absolute):
            raise ValueError('migration inputs must be independent of destination node')
    identifier, code = _verify(package, maintenance.updater.public_key,
                               maintenance.updater.pin, version, previous=True)
    dm, old, _, _ = _migration_inputs(destination, destination_sha256)
    expected_meta, new, customers = _customer_migration_plan(
        source, source_sha256, destination, destination_sha256, migration_at)
    cm, supplied, _, _ = _migration_inputs(candidate, candidate_sha256)
    if any(meta['release'] != identifier for meta in (dm, expected_meta, cm)):
        raise ValueError('migration snapshots differ from signed installed release')
    # The destination snapshot was read twice. Reject changes even if the
    # independently pinned inputs somehow changed between reads.
    if dm != expected_meta or supplied != new:
        raise ValueError('candidate differs from reproducible migration plan')
    if set(old) != set(new) or any(old[name] != new[name] for name in old if name != 'portal.json'):
        raise ValueError('migration would change non-customer files')
    if old['portal.json'][1] != 0o600 or new['portal.json'][1] != 0o600:
        raise ValueError('migration portal must be owner-only')
    changed = ['portal.json']
    expected = {'schema': 1, 'kind': 'restricted_customer_migration', 'release': identifier,
                'source': source_sha256, 'before': destination_sha256,
                'candidate': candidate_sha256, 'migration_at': migration_at, 'changed': changed}
    journal = root / JOURNAL
    with maintenance.updater._locked():
        if not maintenance.quiesced():
            raise RuntimeError('quiesced destination maintenance required')
        units = maintenance._owned_units(require_gate=True)
        if set(units) != {PORTAL_UNIT, 'hysteria-server.service'}:
            raise RuntimeError('destination auxiliary services require separate migration')
        maintenance.updater._snapshot(code)

        def rollback():
            _check_restore_live(root, old, new, changed, recovery=True)
            _write_restore_set(maintenance, old, new, changed)
            journal.unlink()
            _sync(root)

        if recover or commit:
            raw, mode = _read(journal, 16384)
            actual = json.loads(raw, object_pairs_hook=_unique_object)
            if mode != 0o600 or type(actual) is not dict or actual != expected or type(actual.get('schema')) is not int:
                raise ValueError('mismatched customer migration journal')
            if recover:
                rollback()
            else:
                if _snapshot_collect(root) != new or not maintenance.quiesced():
                    raise RuntimeError('migration candidate not completely applied; recover before committing')
                journal.unlink()
                _sync(root)
        else:
            if os.path.lexists(journal):
                raise RuntimeError('unfinished transaction; recover before migration')
            _check_restore_live(root, old, new, changed)
            _replace(journal, json.dumps(expected, sort_keys=True).encode('ascii'), 0o600)
            try:
                _write_restore_set(maintenance, new, old, changed)
            except Exception:
                rollback()
                raise
            # Persistent journal blocks leave and all managed service starts.
    return {'verified_release': identifier, 'customer_count': len(customers),
            'migration_state': 'rolled_back' if recover else ('committed_held' if commit else 'review_pending'),
            'maintenance_retained': True, 'services_started': [],
            'source_isolation_acknowledged': source_isolated is True,
            'source_shutdown_verified': False, 'source_final_usage_verified': False,
            'target_review_acknowledged': commit, 'gcp_ledger_modified': False,
            'production_activation_verified': False}


# OpenSSL CMS AuthEnvelopedData: AES-256-GCM with an RSA-OAEP SHA-256
# recipient. No passphrases, keys or plaintext are passed as argv/environment.
# The separately retained ciphertext and manifest digests bind the expected
# backup; public-key encryption alone does not authenticate its sender.
_CMS_MAGIC = b'HY2-DATA-CMS\x01'
_CMS_MAX = MAX_SNAPSHOT + 1024 * 1024
_AUTH_ENVELOPED_OID = bytes.fromhex('060b2a864886f70d0109100117')


def _auth_enveloped(payload):
    """Require a definite-length DER CMS AuthEnvelopedData outer content type."""
    if len(payload) < 16 or payload[0] != 0x30:
        raise ValueError('invalid CMS envelope')
    size = payload[1]
    offset = 2
    if size & 0x80:
        count = size & 0x7f
        if not 1 <= count <= 4 or len(payload) < 2 + count:
            raise ValueError('invalid CMS length')
        encoded = payload[2:2 + count]
        if encoded[0] == 0:
            raise ValueError('invalid CMS length')
        size = int.from_bytes(encoded, 'big')
        if size < 128:
            raise ValueError('invalid CMS length')
        offset += count
    if size != len(payload) - offset or not payload[offset:].startswith(_AUTH_ENVELOPED_OID):
        raise ValueError('expected authenticated CMS envelope')


@contextlib.contextmanager
def _memory_file(name, payload):
    """Linux anonymous file for OpenSSL key/certificate inputs; never on disk."""
    fd = os.memfd_create(name, flags=os.MFD_CLOEXEC)
    try:
        with os.fdopen(os.dup(fd), 'wb') as handle:
            handle.write(payload)
        os.lseek(fd, 0, os.SEEK_SET)
        yield fd
    finally:
        os.close(fd)


def _openssl_cms(args, payload, fds):
    result = subprocess.run(['/usr/bin/openssl', 'cms', *args], input=payload,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            pass_fds=tuple(fds), timeout=90, check=False,
                            env={**_ENV, 'OPENSSL_CONF': '/dev/null'})
    if result.returncode != 0 or not 0 < len(result.stdout) <= _CMS_MAX:
        # Never log OpenSSL output: some error paths can disclose input details.
        raise ValueError('authenticated backup cryptographic operation failed')
    return result.stdout


def _recipient(certificate, expected_sha256):
    raw, _ = _read(Path(certificate), 65536)
    if _digest(raw) != expected_sha256:
        raise ValueError('untrusted recipient certificate')
    return raw


def _pack_snapshot(directory, manifest_sha256):
    root = Path(directory).absolute()
    meta = verify_data_snapshot(root, manifest_sha256)
    manifest, mode = _read(root / SNAPSHOT_MANIFEST, 65536)
    if mode != 0o600 or _digest(manifest) != manifest_sha256:
        raise ValueError('snapshot manifest changed')
    parts = [_CMS_MAGIC, len(manifest).to_bytes(4, 'big'), manifest]
    for name, record in sorted(meta['files'].items()):
        payload, mode = _snapshot_read(root, name)
        if mode != 0o600 or len(payload) != record['size'] or _digest(payload) != record['sha256']:
            raise ValueError('snapshot changed during encryption')
        parts.append(payload)
    return b''.join(parts)


def encrypt_data_snapshot(directory, manifest_sha256, *, certificate, certificate_sha256, parent):
    """Encrypt a verified partial snapshot for a separately pinned RSA certificate.

    The recipient private key is not needed for encryption. The source snapshot
    remains unchanged; protect or remove that plaintext independently.
    """
    parent = _snapshot_destination(parent, Path(directory).absolute())
    recipient = _recipient(certificate, certificate_sha256)
    payload = _pack_snapshot(directory, manifest_sha256)
    with _memory_file('recipient-cert', recipient) as fd:
        ciphertext = _openssl_cms(
            ['-encrypt', '-binary', '-outform', 'DER', '-aes-256-gcm',
             '-recip', '/proc/self/fd/' + str(fd), '-keyopt', 'rsa_padding_mode:oaep',
             '-keyopt', 'rsa_oaep_md:sha256', '-keyopt', 'rsa_mgf1_md:sha256'],
            payload, (fd,))
    _auth_enveloped(ciphertext)
    destination = Path(tempfile.mkdtemp(prefix='node-encrypted-', dir=parent))
    try:
        path = destination / 'backup.cms'
        _replace(path, ciphertext, 0o600)
        _sync(parent)
    except BaseException:
        shutil.rmtree(destination)
        raise
    return {'file': str(path), 'ciphertext_sha256': _digest(ciphertext),
            'manifest_sha256': manifest_sha256, 'recipient_sha256': certificate_sha256,
            'scope': 'partial_local_node_data_not_full_host_backup'}


def _unpack_snapshot(payload, manifest_sha256):
    if not payload.startswith(_CMS_MAGIC) or len(payload) < len(_CMS_MAGIC) + 4:
        raise ValueError('invalid encrypted backup payload')
    offset = len(_CMS_MAGIC)
    size = int.from_bytes(payload[offset:offset + 4], 'big')
    offset += 4
    if not 0 < size <= 65536 or offset + size > len(payload):
        raise ValueError('invalid embedded snapshot manifest length')
    manifest = payload[offset:offset + size]
    offset += size
    if _digest(manifest) != manifest_sha256:
        raise ValueError('untrusted embedded snapshot manifest')
    meta = _validate_snapshot_manifest(manifest)
    files = {}
    for name, record in sorted(meta['files'].items()):
        end = offset + record['size']
        if end > len(payload):
            raise ValueError('truncated encrypted snapshot')
        data = payload[offset:end]
        if _digest(data) != record['sha256']:
            raise ValueError('encrypted snapshot file integrity failure')
        files[name] = data
        offset = end
    if offset != len(payload):
        raise ValueError('trailing encrypted snapshot data')
    return manifest, files


def decrypt_data_snapshot(ciphertext_path, ciphertext_sha256, manifest_sha256, *,
                          certificate, certificate_sha256, private_key, parent):
    """Authenticate and decrypt in memory, then stage only into a new private tree.

    An unencrypted owner-only PEM RSA key is required; protect it separately.
    Do not transport the key with the backup. All digests must arrive via a
    trusted independent channel. No live restore or quota reset is attempted.
    """
    parent = _snapshot_destination(parent, Path(ciphertext_path).absolute().parent)
    recipient = _recipient(certificate, certificate_sha256)
    key, mode = _read(Path(private_key), 65536)
    if mode != 0o600:
        raise ValueError('recipient private key must have mode 0600')
    ciphertext, mode = _read(Path(ciphertext_path), _CMS_MAX)
    if mode != 0o600 or _digest(ciphertext) != ciphertext_sha256:
        raise ValueError('untrusted encrypted backup')
    _auth_enveloped(ciphertext)
    with _memory_file('recipient-cert', recipient) as cert_fd, _memory_file('recipient-key', key) as key_fd:
        payload = _openssl_cms(
            ['-decrypt', '-binary', '-inform', 'DER', '-recip', '/proc/self/fd/' + str(cert_fd),
             '-inkey', '/proc/self/fd/' + str(key_fd), '-passin', 'pass:'],
            ciphertext, (cert_fd, key_fd))
    manifest, files = _unpack_snapshot(payload, manifest_sha256)
    destination = Path(tempfile.mkdtemp(prefix='node-decrypted-', dir=parent))
    try:
        for name, data in files.items():
            path = destination / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            _replace(path, data, 0o600)
        _replace(destination / SNAPSHOT_MANIFEST, manifest, 0o600)
        verify_data_snapshot(destination, manifest_sha256)
        for directory in {str(Path(name).parent) for name in files} - {'.'}:
            _sync(destination / directory)
        _sync(destination)
        _sync(parent)
    except BaseException:
        shutil.rmtree(destination)
        raise
    return {'directory': str(destination), 'manifest_sha256': manifest_sha256,
            'files': len(files), 'live_data_modified': False}


def _artifact(args, prefix):
    return (read_regular(getattr(args, prefix + '_manifest'), MAX_MANIFEST),
            read_regular(getattr(args, prefix + '_archive'), MAX_ARCHIVE),
            read_regular(getattr(args, prefix + '_signature'), 64))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--public-key', help='required for signed node operations')
    parser.add_argument('--key-sha256', help='required for signed node operations')
    parser.add_argument('--isolated-host', action='store_true',
                        help='explicit acknowledgement: authorized dedicated disposable test host')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('enter')
    snap = commands.add_parser('snapshot-data')
    snap.add_argument('--parent', required=True)
    for suffix in ('manifest', 'archive', 'signature', 'version'):
        snap.add_argument('--selected-' + suffix, required=True)
    verify = commands.add_parser('verify-data')
    restore = commands.add_parser('stage-data')
    for command in (verify, restore):
        command.add_argument('--snapshot', required=True)
        command.add_argument('--manifest-sha256', required=True)
    restore.add_argument('--parent', required=True)
    migration = commands.add_parser('prepare-customer-migration')
    for name in ('source', 'source-sha256', 'destination', 'destination-sha256', 'parent'):
        migration.add_argument('--' + name, required=True)
    encrypt = commands.add_parser('encrypt-data')
    decrypt = commands.add_parser('decrypt-data')
    for command in (encrypt, decrypt):
        for name in ('parent', 'certificate', 'certificate-sha256', 'manifest-sha256'):
            command.add_argument('--' + name, required=True)
    encrypt.add_argument('--snapshot', required=True)
    for name in ('ciphertext', 'ciphertext-sha256', 'private-key'):
        decrypt.add_argument('--' + name, required=True)
    for action in ('apply-customer-migration', 'recover-customer-migration', 'commit-customer-migration'):
        command = commands.add_parser(action)
        for name in ('source', 'source-sha256', 'destination', 'destination-sha256',
                     'candidate', 'candidate-sha256'):
            command.add_argument('--' + name, required=True)
        command.add_argument('--migration-at', required=True, type=int)
        if action != 'recover-customer-migration':
            command.add_argument('--confirm-source-isolated', action='store_true', required=True)
        if action == 'commit-customer-migration':
            command.add_argument('--confirm-target-review', action='store_true', required=True)
        for suffix in ('manifest', 'archive', 'signature', 'version'):
            command.add_argument('--selected-' + suffix, required=True)
    for action in ('restore-config', 'recover-config', 'commit-config'):
        command = commands.add_parser(action)
        if action == 'commit-config':
            command.add_argument('--confirm-host-review', action='store_true', required=True)
        for name in ('before', 'before-sha256', 'candidate', 'candidate-sha256'):
            command.add_argument('--' + name, required=True)
        for suffix in ('manifest', 'archive', 'signature', 'version'):
            command.add_argument('--selected-' + suffix, required=True)
    for action in ('apply', 'recover', 'leave', 'resume-portal', 'release-proxies', 'release-gcp-proxies'):
        command = commands.add_parser(action)
        for prefix in (('previous', 'candidate') if action in ('apply', 'recover') else ('selected',)):
            for suffix in ('manifest', 'archive', 'signature', 'version'):
                command.add_argument('--' + prefix + '-' + suffix, required=True)
    args = parser.parse_args(argv)
    try:
        node = Path('/etc/hysteria')
        # Offline backup verification/recovery works on a clean Linux host,
        # independently of the installed node and its release signing key.
        if args.command == 'prepare-customer-migration':
            _snapshot_destination(args.parent, node)
            result = prepare_customer_migration(args.source, args.source_sha256,
                args.destination, args.destination_sha256, args.parent)
            print(json.dumps(result, sort_keys=True))
            return 0
        if args.command in ('verify-data', 'stage-data', 'encrypt-data', 'decrypt-data'):
            if args.command != 'verify-data':
                _snapshot_destination(args.parent, node)
            if args.command == 'verify-data':
                result = verify_data_snapshot(args.snapshot, args.manifest_sha256)
            elif args.command == 'stage-data':
                result = stage_data_snapshot(args.snapshot, args.manifest_sha256, args.parent)
            elif args.command == 'encrypt-data':
                result = encrypt_data_snapshot(args.snapshot, args.manifest_sha256,
                                               certificate=args.certificate,
                                               certificate_sha256=args.certificate_sha256, parent=args.parent)
            else:
                result = decrypt_data_snapshot(args.ciphertext, args.ciphertext_sha256,
                                               args.manifest_sha256, certificate=args.certificate,
                                               certificate_sha256=args.certificate_sha256,
                                               private_key=args.private_key, parent=args.parent)
            print(json.dumps(result, sort_keys=True))
            return 0
        # Run the trusted updater from an independent verified staging area.
        if not args.isolated_host or os.geteuid() != 0:
            raise PermissionError('root and explicit isolated-host acknowledgement required')
        if not args.public_key or not args.key_sha256:
            raise ValueError('signed node operations require public key and fingerprint')
        if Path(__file__).resolve().is_relative_to(node.resolve()):
            raise ValueError('use independently verified updater outside the installed node')
        updater = PortalUpdate(node, read_regular(args.public_key, 128), args.key_sha256)
        maintenance = SystemdMaintenance(updater)
        if args.command == 'enter':
            result = maintenance.enter()
        elif args.command == 'snapshot-data':
            result = create_data_snapshot(maintenance, _artifact(args, 'selected'),
                                          version=args.selected_version, parent=args.parent)
        elif args.command in ('apply-customer-migration', 'recover-customer-migration', 'commit-customer-migration'):
            result = apply_customer_migration(maintenance, _artifact(args, 'selected'),
                version=args.selected_version, source=args.source, source_sha256=args.source_sha256,
                destination=args.destination, destination_sha256=args.destination_sha256,
                candidate=args.candidate, candidate_sha256=args.candidate_sha256,
                migration_at=args.migration_at,
                recover=args.command == 'recover-customer-migration',
                commit=args.command == 'commit-customer-migration',
                source_isolated=getattr(args, 'confirm_source_isolated', False),
                target_reviewed=getattr(args, 'confirm_target_review', False))
        elif args.command in ('restore-config', 'recover-config', 'commit-config'):
            result = restore_configuration(maintenance, _artifact(args, 'selected'),
                version=args.selected_version, before=args.before, before_sha256=args.before_sha256,
                candidate=args.candidate, candidate_sha256=args.candidate_sha256,
                recover=args.command == 'recover-config', commit=args.command == 'commit-config',
                reviewed=getattr(args, 'confirm_host_review', False))
        elif args.command in ('leave', 'resume-portal', 'release-proxies', 'release-gcp-proxies'):
            operation = {'leave': maintenance.leave, 'resume-portal': maintenance.resume_portal,
                         'release-proxies': maintenance.release_proxies,
                         'release-gcp-proxies': maintenance.release_gcp_proxies}[args.command]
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
