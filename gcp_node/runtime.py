"""Opt-in local GCP Standard Tier egress guard runtime.

This is a conservative per-instance physical-TX cap, not a billing-account
balance and not a billable-SKU classifier. It never exempts traffic.
"""
import contextlib
from dataclasses import replace
import fcntl
import json
import time
import os
from pathlib import Path
import re
import stat
import tempfile

from .accounting import CycleLedger, DEFAULT_LIMIT_BYTES, GIB
from .compute_api import NetworkTierStatus
from .discovery import ComputeIdentity
from .sampling import CycleState, read_guard_sample, read_google_estimate_sample, renamed_cursor
from .state_store import StateStore, poll

MAX_CONFIG = 65536
MAX_INTERFACES = 8
MAX_LIMIT_BYTES = 1024 * GIB
_CONFIG_FIELDS = frozenset({
    'schema', 'enabled', 'interfaces', 'limit_bytes', 'identity',
    'network_tier', 'tier_checked_at',
})
_IDENTITY_FIELDS = frozenset({
    'project_id', 'project_number', 'instance_id', 'zone', 'region',
    'machine_type', 'instance_name',
})
_IFACE = re.compile(r'[A-Za-z0-9_.-]{1,15}\Z')
_PROJECT = re.compile(r'[a-z][a-z0-9-]{4,28}[a-z0-9]\Z')
_NAME = re.compile(r'[a-z]([-a-z0-9]{0,61}[a-z0-9])?\Z')
_ZONE = re.compile(r'[a-z][a-z0-9-]+-[a-z]\Z')
_MACHINE = re.compile(r'[a-z][a-z0-9-]{1,62}\Z')


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate GCP config field')
        result[key] = value
    return result


def _check_directory(path):
    info = Path(path).lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('GCP state directory must be owned by the current user, mode 0700')


def ensure_private_directory(path):
    directory = Path(path)
    try:
        os.mkdir(directory, 0o700)
    except FileExistsError:
        pass
    _check_directory(directory)
    return directory


def _check_regular_fd(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise ValueError('unsafe GCP config file')


def _validate_identity(identity):
    if identity is None:
        return
    if type(identity) is not dict or set(identity) != _IDENTITY_FIELDS:
        raise ValueError('invalid GCP identity schema')
    if (not isinstance(identity['project_id'], str) or not _PROJECT.fullmatch(identity['project_id'])
            or not isinstance(identity['project_number'], str)
            or not re.fullmatch(r'[0-9]{1,20}', identity['project_number'])
            or not isinstance(identity['instance_id'], str)
            or not re.fullmatch(r'[0-9]{1,20}', identity['instance_id'])
            or not isinstance(identity['zone'], str) or not _ZONE.fullmatch(identity['zone'])
            or not isinstance(identity['region'], str)
            or not isinstance(identity['machine_type'], str) or not _MACHINE.fullmatch(identity['machine_type'])
            or not isinstance(identity['instance_name'], str) or not _NAME.fullmatch(identity['instance_name'])):
        raise ValueError('invalid GCP identity values')
    if identity['zone'].rsplit('-', 1)[0] != identity['region']:
        raise ValueError('GCP zone and region do not match')


def _validate_interfaces(interfaces):
    if type(interfaces) is not list or len(interfaces) > MAX_INTERFACES:
        raise ValueError('invalid GCP interface allowlist')
    if any(not isinstance(name, str) or not _IFACE.fullmatch(name)
           or name in ('.', '..', 'lo') for name in interfaces):
        raise ValueError('invalid GCP interface name')
    if interfaces != sorted(set(interfaces)):
        raise ValueError('GCP interfaces must be unique and sorted')


def validate_config(config):
    optional = {'google_estimate_enabled', 'pending_interface_rename'}
    if type(config) is not dict or set(config) - optional != _CONFIG_FIELDS:
        raise ValueError('invalid GCP config schema')
    if type(config['schema']) is not int or config['schema'] != 1:
        raise ValueError('unsupported GCP config schema')
    if type(config.get('google_estimate_enabled', False)) is not bool:
        raise ValueError('Google network estimate opt-in must be boolean')
    if type(config['enabled']) is not bool:
        raise ValueError('enabled must be boolean')
    interfaces = config['interfaces']
    _validate_interfaces(interfaces)
    if 'pending_interface_rename' in config:
        names = config['pending_interface_rename']
        _validate_interfaces(names)
        if not config['enabled'] or names == interfaces or len(names) != len(interfaces):
            raise ValueError('invalid pending GCP interface rename')
    limit = config['limit_bytes']
    if type(limit) is not int or not 1 <= limit <= MAX_LIMIT_BYTES:
        raise ValueError('GCP limit must be a positive byte count no greater than 1 TiB')
    _validate_identity(config['identity'])
    if config['network_tier'] not in (None, 'STANDARD', 'PREMIUM', 'MIXED', 'UNKNOWN'):
        raise ValueError('invalid GCP network tier')
    checked = config['tier_checked_at']
    if type(checked) is not int or checked < 0:
        raise ValueError('invalid GCP network tier check time')
    if config['identity'] is None and (config['network_tier'] is not None or checked != 0):
        raise ValueError('network tier cannot exist without a verified identity')
    if config['enabled'] and (
            not interfaces or config['identity'] is None
            or config['network_tier'] != 'STANDARD' or checked <= 0):
        raise ValueError('GCP protection requires interfaces and a recorded STANDARD network tier')
    return config


def default_config():
    return {
        'schema': 1, 'enabled': False, 'interfaces': [],
        'limit_bytes': DEFAULT_LIMIT_BYTES, 'identity': None,
        'network_tier': None, 'tier_checked_at': 0,
    }


def build_config(identity, tier_status, interfaces, *, limit_bytes=DEFAULT_LIMIT_BYTES, enabled=False):
    if not isinstance(identity, ComputeIdentity) or not isinstance(tier_status, NetworkTierStatus):
        raise ValueError('verified Compute Engine identity and network-tier result are required')
    if (tier_status.project_id != identity.project_id or tier_status.zone != identity.zone
            or tier_status.instance_name != identity.instance_name
            or tier_status.instance_id != identity.instance_id):
        raise ValueError('network-tier result does not match the discovered instance')
    if tier_status.status in ('verified', 'operator_confirmed') and len(tier_status.tiers) == 1:
        tier = tier_status.tiers[0]
    elif tier_status.status == 'mixed':
        tier = 'MIXED'
    else:
        tier = 'UNKNOWN'
    names = list(interfaces) if isinstance(interfaces, (list, tuple)) else None
    if names is None:
        raise ValueError('interfaces must be a list')
    config = {
        'schema': 1, 'enabled': enabled, 'interfaces': sorted(names),
        'limit_bytes': limit_bytes,
        'identity': {
            'project_id': identity.project_id,
            'project_number': identity.project_number,
            'instance_id': identity.instance_id,
            'zone': identity.zone,
            'region': identity.region,
            'machine_type': identity.machine_type,
            'instance_name': identity.instance_name,
        },
        'network_tier': tier, 'tier_checked_at': tier_status.checked_at,
    }
    return validate_config(config)


def save_config(path, config):
    validate_config(config)
    target = Path(path)
    _check_directory(target.parent)
    try:
        info = target.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError('unsafe existing GCP config file')
    except FileNotFoundError:
        pass
    payload = json.dumps(config, sort_keys=True, separators=(',', ':')).encode('ascii')
    if len(payload) > MAX_CONFIG:
        raise ValueError('GCP config exceeds size limit')
    fd, temp = tempfile.mkstemp(prefix='.gcp-config-', dir=target.parent)
    try:
        with os.fdopen(fd, 'wb') as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, target)
        dir_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass


def load_config(path):
    target = Path(path)
    _check_directory(target.parent)
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        _check_regular_fd(handle.fileno())
        payload = handle.read(MAX_CONFIG + 1)
    if len(payload) > MAX_CONFIG:
        raise ValueError('GCP config exceeds size limit')
    config = json.loads(payload.decode('ascii'), object_pairs_hook=_unique_object)
    return validate_config(config)


class PolicyBusy(RuntimeError):
    """A different cooperative quota operation owns the transaction lock."""


@contextlib.contextmanager
def policy_transaction(config_path):
    """Serialize portal quota mutations, polling and maintenance release.

    This lock is separate from the ledger lock; callers take policy first,
    ledger second. Never delete the lock file. Uncooperative root writers
    remain outside the model.
    """
    parent = Path(config_path).parent
    _check_directory(parent)
    fd = os.open(parent / '.gcp-policy.lock',
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        _check_regular_fd(fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PolicyBusy('another GCP quota operation is in progress') from None
        yield
    finally:
        os.close(fd)


def _collect_sample(config, sample_reader, *, prepare=False):
    if config.get('google_estimate_enabled', False) and sample_reader is read_guard_sample:
        return read_google_estimate_sample(config['interfaces'], prepare=prepare)
    return sample_reader(config['interfaces'])


def _quota_used(config, state):
    # The legacy candidate_tx field is never an exemption. Only the new
    # explicitly opted-in, bracketed local network estimate is deductible.
    estimated = state.google_estimated_tx if config.get('google_estimate_enabled', False) else 0
    return state.ledger.raw_tx - estimated


def _quota_trip(config, state):
    return state.ledger.uncertain or _quota_used(config, state) >= config['limit_bytes']


def migrate_interface_names(config_path, state_directory, expected, names, identity, *,
                            sample_reader=read_guard_sample):
    """Caller holds policy_transaction. Keep the historical TX cursor for the next poll."""
    config = load_config(config_path)
    _validate_interfaces(expected)
    _validate_interfaces(names)
    if (not config['enabled'] or not identity_matches(identity, config['identity'])
            or not expected or expected == names or len(expected) != len(names)):
        raise ValueError('不能验证已启用保护的实例或改名前后的接口列表')
    pending = config.get('pending_interface_rename')
    if (config['interfaces'] not in (expected, names) or
            pending is not None and (pending != names or config['interfaces'] != expected)):
        raise ValueError('接口配置已变化，请刷新后重试')
    store = StateStore(state_directory)
    with store.locked():
        prior = store.load()
        previous = prior.sample
        old_names = [row[0] for row in previous.interfaces]
        if old_names != config['interfaces'] and not (pending == names and old_names == names):
            raise ValueError('账本与配置的接口列表不一致')
        current = sample_reader(names)  # Checks all defaults before and after sampling.
        if [r[0] for r in current.interfaces] != names:
            raise ValueError('默认出口在采样时发生变化')
        cursor = renamed_cursor(previous, current)
        if config['interfaces'] == names:
            return  # A completed request may be safely retried.
        if pending is None:
            save_config(config_path, dict(config, pending_interface_rename=names))
        if old_names != names:
            store.save(replace(prior, sample=cursor))
        final = dict(config, interfaces=names)
        final.pop('pending_interface_rename', None)
        save_config(config_path, final)


def startup_check(config_path, state_directory, *, sample_reader=read_guard_sample, clock=time.time):
    """Check a prospective current TX sample without rewriting the ledger.

    No network or cloud credential lookup from a proxy's systemd pre-start
    context. Boot/interface continuity, current counters and cached tier
    record must be valid. The live portal owns ongoing accounting.
    A caller must not interpret a pass as account-wide free usage.
    """
    config = load_config(config_path)
    if 'pending_interface_rename' in config:
        raise RuntimeError('GCP interface rename pending')
    if not config['enabled']:
        return {'enabled': False, 'prospective_used_bytes': None}
    now = int(clock())
    checked = config['tier_checked_at']
    if not 0 < checked <= now:
        raise RuntimeError('GCP local network-tier record is invalid')
    store = StateStore(state_directory)
    with store.locked():
        prior = store.load()
        # A stale durable sample cannot establish that the portal's collector
        # is keeping up. The maintenance release path polls before this check.
        if not 0 <= now - prior.sample.timestamp <= 30:
            raise RuntimeError('GCP durable collector sample is stale or invalid')
        if [row[0] for row in prior.sample.interfaces] != config['interfaces']:
            raise RuntimeError('GCP configured interfaces differ from ledger')
        current = _collect_sample(config, sample_reader)
        if not 0 <= int(clock()) - current.timestamp <= 10:
            raise RuntimeError('GCP startup sample is stale or invalid')
        if current == prior.sample:
            # An exact duplicate cannot prove new collector activity.
            raise RuntimeError('GCP startup sample did not advance')
        prospective = prior.advance(current)
        if _quota_trip(config, prospective):
            raise RuntimeError('GCP quota exceeded or continuity uncertain')
        if load_config(config_path) != config:
            raise RuntimeError('GCP policy changed during startup check')
    return {'enabled': True, 'prospective_used_bytes': _quota_used(config, prospective),
            'limit_bytes': config['limit_bytes'], 'cycle': prospective.cycle}


def enforce_startup_guard():
    """Fixed local paths for an owned systemd drop-in; fail with no secret data."""
    try:
        startup_check(Path('/etc/hysteria/gcp-node-manager.json'),
                      Path('/etc/hysteria/gcp-node-manager-state'))
    except Exception:
        raise SystemExit('GCP proxy startup refused: quota evidence unavailable or unsafe') from None


def enforce_optional_startup_guard(*, config_path=Path('/etc/hysteria/gcp-node-manager.json'),
                                   state_directory=Path('/etc/hysteria/gcp-node-manager-state')):
    """Allow a never-configured node; any retained GCP evidence requires validation."""
    try:
        # Signed upgrades retain their historical base unit. Its owned
        # drop-in must enforce the ordinary-node trip on those units too.
        portal_path = Path(config_path).parent / 'portal.json'
        if (os.path.lexists(portal_path) or
                os.path.lexists(portal_path.parent / '.hy2-installer-owned') or
                os.path.lexists(portal_path.parent / 'portal.py')):
            from portal import enforce_local_quota_startup
            enforce_local_quota_startup(portal_path)
        present = []
        for path in (config_path, state_directory):
            try:
                Path(path).lstat()
                present.append(True)
            except FileNotFoundError:
                present.append(False)
        if any(present):
            startup_check(config_path, state_directory)
    except Exception:
        raise SystemExit('GCP proxy startup refused: quota evidence unavailable or unsafe') from None


def identity_matches(identity, stored):
    if not isinstance(identity, ComputeIdentity) or not isinstance(stored, dict):
        return False
    return all(getattr(identity, key) == stored[key] for key in _IDENTITY_FIELDS)


def initialize_state(config, state_directory, *, sample_reader=read_guard_sample, replace_existing=False):
    validate_config(config)
    if not config['enabled']:
        raise ValueError('cannot initialize a disabled GCP quota')
    directory = ensure_private_directory(state_directory)
    store = StateStore(directory)
    with store.locked():
        state_path = directory / 'ledger.json'
        try:
            info = state_path.lstat()
            if (not replace_existing or not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1):
                raise FileExistsError('GCP ledger already exists; explicit safe reset is required')
        except FileNotFoundError:
            pass
        sample = _collect_sample(config, sample_reader, prepare=True)
        state = CycleState(sample, CycleLedger())
        store.save(state)
    return state


def reset_state(config, state_directory, *, confirmed=False, sample_reader=read_guard_sample):
    if confirmed is not True:
        raise PermissionError('explicit confirmation is required to reset GCP usage')
    return initialize_state(config, state_directory, sample_reader=sample_reader, replace_existing=True)


def poll_once(config_path, state_directory, suspend_callback, *,
              sample_reader=read_guard_sample, identity_reader=None):
    """One durable sample. Any collector, identity, state or lock failure trips protection."""
    try:
        config = load_config(config_path)
        if 'pending_interface_rename' in config:
            raise RuntimeError('GCP interface rename pending')
        if not config['enabled']:
            return None
        if config['network_tier'] != 'STANDARD' or config['identity'] is None:
            raise RuntimeError('GCP Standard Tier is not recorded')

        def collect():
            if identity_reader is not None:
                current = identity_reader()
                if not identity_matches(current, config['identity']):
                    raise RuntimeError('GCP instance identity changed')
            return _collect_sample(config, sample_reader, prepare=True)

        state = poll(StateStore(state_directory), collect, rename_sample_reader=sample_reader)
    except Exception:
        try:
            suspend_callback(True)
        except Exception:
            pass
        raise
    suspend_callback(_quota_trip(config, state))
    return state


def quota_status(config, state=None):
    validate_config(config)
    enabled = config['enabled']
    estimate_enabled = config.get('google_estimate_enabled', False)
    if state is None:
        return {
            'enabled': enabled,
            'status': 'disabled' if not enabled else 'baseline_required',
            'tripped': enabled, 'uncertain': enabled,
            'used_bytes': None, 'remaining_bytes': None, 'percent': None,
            'raw_tx_bytes': None, 'google_estimated_tx_bytes': None,
            'google_estimate_enabled': estimate_enabled, 'google_estimate_available': False,
            'cycle': None, 'last_sample_at': None,
            'interfaces': list(config['interfaces']),
            'limit_bytes': config['limit_bytes'],
            'network_tier': config['network_tier'],
            'tier_checked_at': config['tier_checked_at'],
            'identity': config['identity'],
        }
    used = _quota_used(config, state)
    limit = config['limit_bytes']
    uncertain = state.ledger.uncertain
    tripped = enabled and _quota_trip(config, state)
    return {
        'enabled': enabled,
        'status': 'uncertain' if uncertain else ('tripped' if tripped else ('monitoring' if enabled else 'disabled')),
        'tripped': tripped, 'uncertain': uncertain,
        'used_bytes': used, 'remaining_bytes': max(0, limit - used),
        'raw_tx_bytes': state.ledger.raw_tx,
        'google_estimated_tx_bytes': state.google_estimated_tx,
        'google_estimate_enabled': estimate_enabled,
        'google_estimate_available': estimate_enabled and state.sample.google is not None,
        'percent': min(100.0, used * 100.0 / limit),
        'cycle': state.cycle, 'last_sample_at': state.sample.timestamp,
        'interfaces': list(config['interfaces']),
        'limit_bytes': limit, 'network_tier': config['network_tier'],
        'tier_checked_at': config['tier_checked_at'], 'identity': config['identity'],
    }


def _read_boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text(encoding='ascii').strip()


def read_status(config_path, state_directory, *, clock=time.time, boot_reader=_read_boot_id):
    """Report durable evidence only, without collecting traffic or modifying state."""
    config = load_config(config_path)
    if not config['enabled']:
        return quota_status(config)
    try:
        store = StateStore(state_directory)
        with store.locked():
            state = store.load()
    except FileNotFoundError:
        return quota_status(config)
    except Exception:
        result = quota_status(config)
        result.update({'status': 'state_error', 'tripped': True, 'uncertain': True})
        return result
    result = quota_status(config, state)
    if 'pending_interface_rename' in config:
        result.update(status='interface_rename_pending', tripped=True, uncertain=True,
                      remaining_bytes=None, google_estimate_available=False)
        return result
    # Keep the last known usage for diagnosis. A stale or previous-boot
    # sample must not advertise healthy monitoring or usable headroom.
    # This status is read-only; the independent worker owns stop operations.
    try:
        now = int(clock())
        fresh = (0 <= now - state.sample.timestamp <= 30
                 and 0 < config['tier_checked_at'] <= now
                 and state.sample.boot_id == boot_reader()
                 and [row[0] for row in state.sample.interfaces] == config['interfaces'])
    except Exception:
        fresh = False
    if not fresh and result['status'] == 'monitoring':
        result.update(status='evidence_stale', tripped=True, uncertain=True, google_estimate_available=False)
    if result['uncertain']:
        result['remaining_bytes'] = None
    return result
