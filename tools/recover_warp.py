"""Explicit rollback of interrupted WARP operations on an isolated test host.

Run from independently reviewed source. Default is read-only. Applying requires
root, explicit evidence review, and the shared core lock. Retain all evidence
in private archives. No remote account changes or quota/startup guard bypass.
"""
import argparse
import contextlib
try:
    import fcntl
except ImportError:  # Non-Linux development hosts may inspect source, not recover.
    fcntl = None
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from inspect_warp_recovery import FILES, UNITS, MAX_BACKUP, load_evidence

FIXED_WG = Path('/etc/wireguard')
FIXED_NODE = Path('/etc/hysteria')
FIXED_UNITS = Path('/etc/systemd/system')
FIXED_BIN = Path('/usr/local/bin')
MARKERS = (
    b'# wireproxy config (managed by hysteria2-installer, do not edit)',
    b'ExecStart=/usr/local/bin/wireproxy -c /etc/wireguard/wp.conf',
    b'logger -t hy2-warp-watchdog "WARP local proxy failed. Restarting wireproxy..."',
    b'ExecStart=/usr/local/bin/hy2-warp-watchdog.sh',
    b'Unit=hy2-warp-watchdog.service',
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_dir(path, private=False):
    p = Path(path)
    info = p.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or mode & 0o7022 or (private and mode != 0o700)):
        raise ValueError('unsafe recovery directory')
    return p


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def lock_core(node):
    if fcntl is None:
        raise RuntimeError('Linux flock required')
    safe_dir(node)
    fd = os.open(node / '.core-operation.lock',
                 os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError('unsafe shared core lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def read_path(path, limit=MAX_BACKUP, *, allow_missing=False, shared=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if allow_missing:
            return None
        raise
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        mode = stat.S_IMODE(info.st_mode)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                mode & 0o7022 or info.st_nlink not in ((1, 2) if shared else (1,))
                or info.st_size > limit):
            raise ValueError('unsafe recovery file')
        raw = handle.read(limit + 1)
        after = os.fstat(handle.fileno())
        if (len(raw) != info.st_size or len(raw) > limit or
                (after.st_mtime_ns, after.st_ctime_ns, after.st_size) !=
                (info.st_mtime_ns, info.st_ctime_ns, info.st_size)):
            raise ValueError('unstable recovery file')
        return raw, mode, (info.st_dev, info.st_ino, info.st_nlink)


def replace_file(path, raw, mode):
    safe_dir(path.parent)
    read_path(path, allow_missing=True)
    fd, name = tempfile.mkstemp(prefix='.warp-restore-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(raw)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        os.replace(name, path)
        sync_dir(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def systemctl(*args):
    return subprocess.run(['/usr/bin/systemctl', *args], check=False,
                          stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=30,
                          env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})


def must(run, *args):
    if run(*args).returncode:
        raise RuntimeError('systemd recovery operation failed')


def property_value(run, unit, prop):
    result = run('show', '-p', prop, '--value', unit)
    value = result.stdout.strip()
    if result.returncode and not (prop == 'LoadState' and value == 'not-found'):
        raise RuntimeError('cannot determine unit ownership')
    return value


def owned_unit(run, unit, path, present):
    load = property_value(run, unit, 'LoadState')
    if not present:
        if load != 'not-found':
            raise ValueError('foreign or unexpectedly loaded unit')
        return
    if (load != 'loaded' or property_value(run, unit, 'FragmentPath') != str(path)
            or property_value(run, unit, 'DropInPaths')):
        raise ValueError('foreign, masked or overridden unit')


def state(run, unit):
    return (run('is-enabled', unit).stdout.strip(), run('is-active', unit).stdout.strip())


def archive_target(stage):
    target = stage.with_name('.warp-recovered.' + stage.name.lstrip('.'))
    if target.exists() or target.is_symlink():
        raise ValueError('recovery archive already exists')
    return target


def archive_evidence(stage):
    stage.rename(archive_target(stage))
    sync_dir(stage.parent)


def runtime_rollback(stage, paths, units=UNITS, markers=MARKERS, run=systemctl):
    """Caller owns the shared lock; fixture parameters are not CLI inputs."""
    stage = safe_dir(stage, private=True)
    archive_target(stage)
    names = tuple(p.name for p in paths)
    report, backups = load_evidence(stage, file_names=names, unit_names=units)
    unit_paths = (paths[1], paths[3], paths[4])
    current = {}
    for p, marker in zip(paths, markers):
        safe_dir(p.parent)
        prior = backups.get(p.name)
        live = read_path(p, allow_missing=True)
        if prior is not None and marker not in prior[0]:
            raise ValueError('unrecognized prior WARP file')
        if live is not None and marker not in live[0]:
            raise ValueError('unrecognized current WARP file')
        current[p] = live
    for unit, p in zip(units, unit_paths):
        prior = report['prior_unit_state'][unit]
        if prior['active'] == 'failed':
            raise ValueError('failed prior unit state requires manual review')
        owned_unit(run, unit, p, current[p] is not None)
    for i in (2, 1, 0):
        if current[unit_paths[i]] is not None:
            must(run, 'stop', units[i])
            if i != 1:
                must(run, 'disable', units[i])
    for p in paths:
        if read_path(p, allow_missing=True) != current[p]:
            raise ValueError('current recovery target changed')
        prior = backups.get(p.name)
        if prior is not None:
            replace_file(p, *prior)
        elif current[p] is not None:
            p.unlink()
            sync_dir(p.parent)
    must(run, 'daemon-reload')
    for i, (unit, p) in enumerate(zip(units, unit_paths)):
        prior = report['prior_unit_state'][unit]
        if prior['enabled'] == 'absent':
            owned_unit(run, unit, p, False)
            continue
        owned_unit(run, unit, p, True)
        if prior['enabled'] == 'enabled':
            must(run, 'enable', unit)
        if prior['active'] == 'active':
            must(run, 'start', unit)
    for unit in units:
        prior = report['prior_unit_state'][unit]
        if prior['enabled'] != 'absent' and state(run, unit) != (prior['enabled'], prior['active']):
            raise RuntimeError('restored unit state differs from evidence')
    for p in paths:
        prior = backups.get(p.name)
        live = read_path(p, allow_missing=True)
        if (prior is None and live is not None) or (prior is not None and
                (live is None or live[:2] != prior)):
            raise ValueError('restored file does not match original bytes and mode')
    for directory in {p.parent for p in paths}:
        sync_dir(directory)
    archive_evidence(stage)
    return {'operation': 'runtime-rollback', 'status': 'restored', 'evidence_retained': True}


def credential_rollback(stage, wg):
    stage = safe_dir(stage, private=True)
    archive_target(stage)
    names = ('account.toml', 'wgcf-profile.conf')
    if not set(p.name for p in stage.iterdir()).issubset(names):
        raise ValueError('unexpected credential stage contents')
    live_paths = (wg / 'wgcf-account.toml', wg / 'wgcf.conf')
    plans = []
    for i, (name, live) in enumerate(zip(names, live_paths)):
        staged = read_path(stage / name, allow_missing=True, shared=True)
        existing = read_path(live, allow_missing=True, shared=True)
        same = staged is not None and existing is not None and staged[2][:2] == existing[2][:2]
        if same:
            if staged[2][2] != 2 or existing[2][2] != 2:
                raise ValueError('inconsistent credential publication link count')
            plans.append((live, existing))
        else:
            if (staged is not None and staged[2][2] != 1) or (existing is not None and existing[2][2] != 1):
                raise ValueError('unrelated shared credential inode')
            if i == 1 and existing is not None:
                raise ValueError('unrecognized live credential profile')
    for live, old in reversed(plans):
        if read_path(live, shared=True) != old:
            raise ValueError('credential publication changed')
        live.unlink()
    sync_dir(wg)
    sync_dir(stage)
    archive_evidence(stage)
    return {'operation': 'credential-rollback', 'status': 'restored',
            'remote_registration_reversed': False, 'evidence_retained': True}


def migration_rollback(stage, node, units_dir, run=systemctl):
    stage = safe_dir(stage, private=True)
    archive_target(stage)
    if set(p.name for p in stage.iterdir()) not in (
            {'original', 'migration.tsv'}, {'original', 'migration.tsv', 'candidate.pending'}):
        raise ValueError('legacy or incomplete migration record requires manual review')
    record, mode, _ = read_path(stage / 'migration.tsv', 1024)
    if mode != 0o600:
        raise ValueError('unsafe migration record')
    match = re.fullmatch(rb'WARP_MIGRATION_V1\nold\t([0-7]{3,4})\t([0-9a-f]{64})\nnew\t([0-9a-f]{64})\nunit\tactive\n', record)
    if not match:
        raise ValueError('invalid migration record')
    original, original_mode, _ = read_path(stage / 'original', 4 * 1024 * 1024)
    old_hash, new_hash = match[2].decode(), match[3].decode()
    if original_mode != int(match[1], 8) or digest(original) != old_hash:
        raise ValueError('migration backup digest mismatch')
    config = node / 'config.yaml'
    live, _, _ = read_path(config, 4 * 1024 * 1024)
    if digest(live) not in (old_hash, new_hash):
        raise ValueError('current core configuration changed outside transaction')
    pending = list(node.glob('config.yaml.migrate.*'))
    archived_candidate = stage / 'candidate.pending'
    if len(pending) > 1 or (pending and (archived_candidate.exists() or archived_candidate.is_symlink())):
        raise ValueError('ambiguous migration candidates')
    candidate = pending[0] if pending else archived_candidate
    if candidate.exists() or candidate.is_symlink():
        raw, _, _ = read_path(candidate, 4 * 1024 * 1024)
        if digest(raw) != new_hash:
            raise ValueError('migration candidate changed')
    unit_path = units_dir / 'hysteria-server.service'
    core_unit = read_path(unit_path, allow_missing=True)
    if core_unit is None or b'ExecStart=/usr/local/bin/hysteria server -c /etc/hysteria/config.yaml' not in core_unit[0].splitlines():
        raise ValueError('core unit missing or not owned')
    # Existing product quota and maintenance drop-ins remain intact.
    if (property_value(run, 'hysteria-server.service', 'LoadState') != 'loaded' or
            property_value(run, 'hysteria-server.service', 'FragmentPath') != str(unit_path)):
        raise ValueError('foreign core unit')
    # An interruption may be followed by a quota hold or intentional stop.
    # Refuse automatic restart of an inactive core. Never bypass a hold.
    portal_state = read_path(node / 'portal.json', 16 * 1024 * 1024, allow_missing=True)
    if portal_state is not None:
        state = json.loads(portal_state[0])
        if not isinstance(state, dict) or not isinstance(state.get('traffic_suspend', {}), dict):
            raise ValueError('unknown core suspension state')
        if state.get('traffic_suspend', {}).get('suspended') is True:
            raise ValueError('core is quota-suspended')
    must(run, 'is-active', '--quiet', 'hysteria-server.service')
    replace_file(config, original, original_mode)
    must(run, 'try-restart', 'hysteria-server.service')
    must(run, 'is-active', '--quiet', 'hysteria-server.service')
    if pending:
        pending[0].rename(archived_candidate)
        sync_dir(stage)
        sync_dir(node)
    archive_evidence(stage)
    return {'operation': 'migration-rollback', 'status': 'restored', 'evidence_retained': True}



def dependency_recovery(stage, node, binary):
    """Resolve only the current publication's verified, linked executable files."""
    stage = safe_dir(stage, private=True)
    archive_target(stage)
    entries = {p.name for p in stage.iterdir()}
    if stage.name.startswith('.warp-deps-done.'):
        # The installer only renames to done after all staging links are removed.
        if not entries.issubset({'publication.json', 'committed'}):
            raise ValueError('unexpected completed dependency evidence')
        for name in entries:
            raw, mode, _ = read_path(stage / name, 4096)
            if mode != 0o600 or (name == 'committed' and raw != b'1\n'):
                raise ValueError('unsafe completed dependency evidence')
        archive_evidence(stage)
        return {'operation': 'dependency-finalize', 'status': 'restored', 'evidence_retained': True}
    if not entries.issubset({'wgcf', 'wireproxy', 'publication.json', 'committed'}):
        raise ValueError('unexpected dependency stage contents')
    if 'publication.json' not in entries:
        # Preparation was interrupted before the durable publication record.
        if 'committed' in entries:
            raise ValueError('missing dependency journal')
        for name in entries:
            read_path(stage / name, 64 * 1024 * 1024)
        archive_evidence(stage)
        return {'operation': 'dependency-preparation-rollback', 'status': 'restored',
                'evidence_retained': True}
    raw, mode, _ = read_path(stage / 'publication.json', 4096)
    record = json.loads(raw)
    if (mode != 0o600 or type(record) is not dict or set(record) != {'schema', 'new', 'marker'}
            or type(record['schema']) is not int or record['schema'] != 1
            or type(record['new']) is not dict or not set(record['new']).issubset({'wgcf', 'wireproxy'})
            or any(type(h) is not str or not re.fullmatch(r'[0-9a-f]{64}', h)
                   for h in record['new'].values())):
        raise ValueError('invalid dependency publication record')
    token = ('warp-pinned-v1 ' + stage.name + '\n').encode('ascii')
    if record['marker'] not in (None, token.decode('ascii')):
        raise ValueError('invalid publication marker')
    marker = node / '.hy2-warp-owned'
    marker_before = read_path(marker, 4096, allow_missing=True)
    if marker_before is not None and marker_before[1] != 0o600:
        raise ValueError('unsafe ownership marker')
    committed = 'committed' in entries
    if committed:
        data, mode, _ = read_path(stage / 'committed', 8)
        if data != b'1\n' or mode != 0o600 or marker_before is None:
            raise ValueError('invalid committed publication')
        if record['marker'] is not None and marker_before[0] != token:
            raise ValueError('changed committed ownership marker')
    plans = []
    for kind in ('wgcf', 'wireproxy'):
        saved = read_path(stage / kind, 64 * 1024 * 1024, allow_missing=True, shared=True)
        live = read_path(binary / kind, 64 * 1024 * 1024, allow_missing=True, shared=True)
        if kind not in record['new']:
            if saved is not None:
                raise ValueError('unexpected dependency backup')
            continue
        expected = record['new'][kind]
        same = saved is not None and live is not None and saved[2][:2] == live[2][:2]
        if saved is not None and (saved[1] != 0o755 or digest(saved[0]) != expected):
            raise ValueError('dependency stage digest mismatch')
        if committed:
            if (live is None or live[1] != 0o755 or digest(live[0]) != expected
                    or (saved is None and live[2][2] != 1)
                    or (saved is not None and (not same or saved[2][2] != 2 or live[2][2] != 2))):
                raise ValueError('committed dependency changed')
            if saved is not None:
                plans.append((stage / kind, saved))
        else:
            if live is not None and (not same or live[2][2] != 2 or saved[2][2] != 2):
                raise ValueError('foreign dependency publication')
            if live is not None:
                plans.append((binary / kind, live))
            elif saved is not None and saved[2][2] != 1:
                raise ValueError('unexpected shared dependency inode')
    if not committed and record['marker'] is not None and marker_before is not None and marker_before[0] != token:
        raise ValueError('foreign ownership marker')
    for path, prior in plans:
        if read_path(path, 64 * 1024 * 1024, shared=True) != prior:
            raise ValueError('dependency publication changed')
        path.unlink()
    if not committed and record['marker'] is not None and marker_before is not None:
        if read_path(marker, 4096) != marker_before:
            raise ValueError('ownership marker changed')
        marker.unlink()
        sync_dir(node)
    sync_dir(stage)
    sync_dir(binary)
    archive_evidence(stage)
    return {'operation': 'dependency-finalize' if committed else 'dependency-rollback',
            'status': 'restored', 'evidence_retained': True}


def find_pending(wg, node, binary=FIXED_BIN):
    runtime = sorted(wg.glob('.warp-runtime.*'))
    credential = sorted(wg.glob('.wgcf-stage.*'))
    migration = sorted(node.glob('config.yaml.rollback.*'))
    temp = sorted(node.glob('config.yaml.migrate.*'))
    dependencies = sorted(binary.glob('.warp-deps-stage.*')) + sorted(binary.glob('.warp-deps-done.*'))
    if len(runtime) + len(credential) + len(migration) + len(dependencies) != 1 or (temp and not migration):
        raise ValueError('no unique recoverable operation; preserve all evidence')
    if dependencies:
        return 'dependency', dependencies[0]
    return ('runtime', runtime[0]) if runtime else (
        ('credential', credential[0]) if credential else ('migration', migration[0]))


def recover(node=FIXED_NODE, wg=FIXED_WG, units_dir=FIXED_UNITS, bin_dir=FIXED_BIN, *, run=systemctl):
    node, units_dir, bin_dir = map(safe_dir, (node, units_dir, bin_dir))
    wg = Path(wg)
    if wg.exists() or wg.is_symlink():
        safe_dir(wg)
    with lock_core(node):
        for name in ('.signed-portal-update.json', '.signed-portal-maintenance.json',
                     '.signed-portal-proxy-hold.json'):
            if (node / name).exists() or (node / name).is_symlink():
                raise ValueError('other maintenance transaction present')
        kind, stage = find_pending(wg, node, bin_dir)
        if kind == 'dependency':
            return dependency_recovery(stage, node, bin_dir)
        safe_dir(wg)
        marker = read_path(node / '.hy2-warp-owned', 4096)
        if marker[1] != 0o600:
            raise ValueError('unsafe WARP ownership marker')
        if kind == 'runtime':
            paths = (wg / FILES[0], units_dir / FILES[1], bin_dir / FILES[2],
                     units_dir / FILES[3], units_dir / FILES[4])
            return runtime_rollback(stage, paths, run=run)
        if kind == 'credential':
            return credential_rollback(stage, wg)
        return migration_rollback(stage, node, units_dir, run=run)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply-rollback', action='store_true')
    parser.add_argument('--isolated-host', action='store_true')
    parser.add_argument('--reviewed-evidence', action='store_true')
    args = parser.parse_args()
    try:
        if not args.apply_rollback:
            kind, stage = find_pending(FIXED_WG, FIXED_NODE)
            if kind == 'runtime':
                report, _ = load_evidence(stage)
                result = {'operation': kind, 'inspection': report}
            else:
                result = {'operation': kind, 'inspection': 'pending; not yet validated'}
        else:
            if os.geteuid() != 0 or not args.isolated_host or not args.reviewed_evidence:
                raise ValueError('explicit root isolated-host review acknowledgement required')
            for path in ('/etc', '/etc/systemd', '/usr', '/usr/local'):
                safe_dir(path)
            result = recover()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        parser.exit(1, 'WARP recovery refused or incomplete; retain evidence and review independently.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
