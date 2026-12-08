"""Experimental signed fresh-node installer handoff.

The verifier and pinned key must originate independently of the bundle.
Default is staging only. Actual execution requires --apply-fresh, root,
and a dedicated disposable Debian/Ubuntu test host. The supervised path
records a private receipt and verifies installed source and local health. No migration or
whole-host rollback is implemented here.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time

from .release_bundle import MAX_ARCHIVE, MAX_FILE, MAX_MANIFEST, REQUIRED, _unique_object
from .release_stage import read_regular, stage_release
from .signature import verify_signed_bundle
from .release_update import (MANAGED, PORTAL_UNIT, UNITS, _directory, _read, _replace,
                             _systemctl, offline_validate, http_health, portal_port,
                             SystemdMaintenance, PortalUpdate)

EXISTING_PATHS = (
    '/etc/hysteria', '/etc/amnezia/amneziawg', '/etc/wireguard/wgcf.conf',
    '/usr/bin/hysteria', '/usr/local/bin/hysteria', '/usr/local/sbin/hysteria',
    '/usr/bin/hy2-awgctl', '/usr/local/bin/hy2-awgctl',
    '/usr/bin/xray', '/usr/local/bin/xray',
    '/usr/bin/sing-box', '/usr/local/bin/sing-box',
    '/usr/bin/gost', '/usr/local/bin/gost',
    '/usr/bin/amneziawg', '/usr/local/bin/amneziawg',
    '/etc/systemd/system/hysteria.service',
    '/etc/systemd/system/hysteria-server.service',
    '/etc/systemd/system/hysteria-portal.service',
    '/etc/systemd/system/xray.service',
    '/etc/systemd/system/sing-box.service',
    '/etc/systemd/system/gost.service',
    '/etc/systemd/system/amneziawg-server.service',
    '/etc/systemd/system/warp-svc.service',
    '/usr/lib/systemd/system/hysteria.service',
    '/usr/lib/systemd/system/hysteria-server.service',
    '/usr/lib/systemd/system/xray.service',
    '/usr/lib/systemd/system/sing-box.service',
    '/usr/lib/systemd/system/gost.service',
    '/lib/systemd/system/hysteria.service',
    '/lib/systemd/system/hysteria-server.service',
    '/lib/systemd/system/xray.service',
    '/lib/systemd/system/sing-box.service',
    '/lib/systemd/system/gost.service',
    '/etc/sysctl.d/99-hysteria2.conf', '/usr/local/bin/hy2-cert-selfheal.sh',
    '/usr/local/bin/wireproxy', '/etc/wireguard/wp.conf',
)
_EXISTING_UNITS = frozenset(UNITS) | {'hysteria.service', 'sing-box.service',
    'wireproxy.service', 'warp-svc.service', 'hy2-cert-selfheal.service',
    'hy2-cert-selfheal.timer', 'hy2-cert-selfheal.path',
    'hy2-warp-watchdog.service', 'hy2-warp-watchdog.timer'}
EXISTING_PATHS += tuple('/' + directory + '/' + unit + suffix
    for directory in ('etc/systemd/system', 'run/systemd/system', 'usr/lib/systemd/system', 'lib/systemd/system')
    for unit in sorted(_EXISTING_UNITS) for suffix in ('', '.d'))
_ALLOWED = frozenset({
    'HY2_PORT', 'HY2_PASSWORD', 'HY2_CERT_TYPE', 'HY2_DOMAIN', 'HY2_EMAIL',
    'HY2_CUSTOM_CERT_FILE', 'HY2_CUSTOM_KEY_FILE', 'HY2_CUSTOM_INSECURE',
    'HY2_CF_TOKEN', 'HY2_CF_KEY', 'HY2_CF_EMAIL', 'HY2_ALICLOUD_KEY',
    'HY2_ALICLOUD_SECRET', 'HY2_DP_TOKEN', 'HY2_LOG_LEVEL',
})


def _uninstalled_directory(directory, inherited_lock):
    """Recognize only the private, otherwise empty directory retained by uninstall."""
    try:
        _directory(directory, private=True)
        lock = directory / '.core-operation.lock'
        if set(directory.iterdir()) != {lock}:
            return False
        fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_size != 0):
                return False
            if inherited_lock is not None and not os.path.samestat(info, os.fstat(inherited_lock)):
                return False
            fcntl.flock(fd if inherited_lock is None else inherited_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return set(directory.iterdir()) == {lock}
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return False


def check_fresh_host(*, root=Path('/'), uid=None, inherited_lock=None):
    """Minimal collision check; cannot establish that a host is disposable."""
    if (os.geteuid() if uid is None else uid) != 0:
        raise PermissionError('fresh install requires root')
    for path in EXISTING_PATHS:
        target = root / path.lstrip('/')
        if path == '/etc/hysteria' and _uninstalled_directory(target, inherited_lock):
            continue
        if os.path.lexists(target):
            raise ValueError('existing installation or core: ' + path)
    release = (root / 'etc/os-release').read_text(encoding='utf-8')
    ids = [line.partition('=')[2].strip().strip('"') for line in release.splitlines()
           if line.startswith('ID=')]
    if ids not in (['debian'], ['ubuntu']):
        raise ValueError('only Debian and Ubuntu are supported by this entry point')


def installer_environment(inherited):
    result = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
              'HOME': '/root', 'LANG': 'C.UTF-8', 'HY2_PRODUCT_BUNDLE_ONLY': '1',
              'HY2_NODE_MODE': '2', 'HY2_PRESERVE_PORTAL': '1'}
    for key in _ALLOWED:
        if key in inherited:
            result[key] = inherited[key]
    if 'TERM' in inherited:
        result['TERM'] = inherited['TERM']
    return result


def handoff(stage, *, inherited=None):
    """Internal handoff for a freshly verified private stage only.

    Replace the CLI process; the installer's exit status is propagated.
    No shell string or arbitrary subcommand. The stage is kept for diagnosis.
    """
    root = Path(stage)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('unsafe installer stage')
    root = root.resolve(strict=True)
    installer = root / 'install.sh'
    script = installer.lstat()
    if not stat.S_ISREG(script.st_mode) or script.st_uid != os.geteuid() or stat.S_IMODE(script.st_mode) != 0o600:
        raise ValueError('unsafe installer file')
    check_fresh_host()
    env = installer_environment(os.environ if inherited is None else inherited)
    os.chdir(root)
    os.execve('/bin/bash', ['/bin/bash', str(installer), 'install'], env)


RECEIPT = '.install-receipt.json'
CORE_UNIT = 'hysteria-server.service'


def _verify_stage(stage, package, public_key, pin, version):
    """Reauthenticate the exact staged tree immediately before root execution."""
    stage = Path(stage).absolute()
    _directory(stage, private=True)
    manifest, archive, signature = package
    verified = verify_signed_bundle(manifest, archive, signature, public_key, pin,
                                    expected_version=version)
    if set(verified) != REQUIRED:
        raise ValueError('unexpected signed installer payload')
    expected = dict(verified, **{'.manifest.json': manifest, '.manifest.sig': signature})
    dirs = {str(Path(name).parent) for name in expected} - {'.'}
    seen = set()
    for item in stage.iterdir():
        if item.name in dirs:
            _directory(item, private=True)
            seen.update(str(child.relative_to(stage)) for child in item.iterdir())
        else:
            seen.add(item.name)
    if seen != set(expected):
        raise ValueError('unexpected or missing staged installer files')
    for name, data in expected.items():
        raw, mode = _read(stage / name, max(MAX_FILE, MAX_MANIFEST))
        if mode != 0o600 or raw != data:
            raise ValueError('staged installer source mismatch: ' + name)
    return verified


def _systemd_preflight(run=_systemctl):
    manager = run('show', '--property=Version', '--value')
    if manager.returncode or not manager.stdout.strip():
        raise RuntimeError('working systemd manager is required')
    for unit in sorted(_EXISTING_UNITS):
        result = run('show', '--all', '--property=LoadState', '--value', unit)
        if result.stdout.strip() != 'not-found':
            raise ValueError('existing or unverified systemd unit: ' + unit)


def verify_installed_node(node, verified, public_key, pin, *,
                          systemd_root=Path('/etc/systemd/system'),
                          run=_systemctl, probe=http_health, validate=offline_validate,
                          sleep=time.sleep):
    """Read-only fresh-install postflight, not a full protocol test."""
    node = Path(node)
    updater = PortalUpdate(node, public_key, pin)
    files = {name: verified[name] for name in MANAGED}
    updater._snapshot(files)
    maintenance = SystemdMaintenance(updater, systemd_root=systemd_root, run=run)
    units = maintenance._owned_units()
    if set(units) != {PORTAL_UNIT, CORE_UNIT}:
        raise RuntimeError('unexpected optional services on fresh node')
    for name in ('config.yaml', 'portal.json', 'portal-access.json', 'client_meta.json',
                 'usage-meter-config.json'):
        payload, mode = _read(node / name)
        if not payload or mode != 0o600:
            raise ValueError('missing or unsafe installed data: ' + name)
    if validate(node) is not True:
        raise RuntimeError('installed portal import validation failed')
    port = portal_port(node)
    for attempt in range(10):
        states = maintenance._owned_units()
        if (set(states) == {PORTAL_UNIT, CORE_UNIT}
                and all(s['ActiveState'] == 'active' and not s['Job'] for s in states.values())
                and probe(port) is True):
            states = maintenance._owned_units()
            if set(states) == {PORTAL_UNIT, CORE_UNIT} and all(
                    s['ActiveState'] == 'active' and not s['Job'] for s in states.values()):
                updater._snapshot(files)
                return {'signed_source_verified': True, 'portal_http_healthy': True,
                        'active_services': sorted(states), 'protocol_connectivity_verified': False}
        if attempt < 9:
            sleep(1)
    raise RuntimeError('fresh node services or loopback portal health check failed')


@contextlib.contextmanager
def _fresh_install_lock(path=Path('/run/lock/hy2-gcp-signed-install.lock')):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError('unsafe fresh installation lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def supervised_install(stage, package, public_key, pin, *, version,
                       inherited=None, execute=subprocess.run, postflight=verify_installed_node):
    """Serialize signed fresh installs, including host preflight and postflight."""
    with _fresh_install_lock():
        return _supervised_install(stage, package, public_key, pin, version=version,
                                   inherited=inherited, execute=execute, postflight=postflight)


def _supervised_install(stage, package, public_key, pin, *, version,
                        inherited, execute, postflight):
    stage = Path(stage).absolute()
    check_fresh_host()
    _systemd_preflight()
    verified = _verify_stage(stage, package, public_key, pin, version)
    manifest = json.loads(package[0], object_pairs_hook=_unique_object)
    receipt = {'schema': 1, 'version': version, 'commit': manifest['commit'],
               'manifest_sha256': hashlib.sha256(package[0]).hexdigest(),
               'state': 'installation_started', 'installer_exit_code': None,
               'postflight': None}
    target = stage / RECEIPT

    def save():
        _replace(target, json.dumps(receipt, sort_keys=True).encode('ascii'), 0o600)

    save()
    try:
        result = execute(['/bin/bash', str(stage / 'install.sh'), 'install'],
                         cwd=stage, env=installer_environment(os.environ if inherited is None else inherited),
                         check=False)
        receipt['installer_exit_code'] = result.returncode
        if result.returncode != 0:
            raise RuntimeError('installer exited with nonzero status')
        receipt['state'] = 'postflight_pending'
        save()
        checks = postflight(Path('/etc/hysteria'), verified, public_key, pin)
        if (type(checks) is not dict or checks.get('signed_source_verified') is not True
                or checks.get('portal_http_healthy') is not True
                or checks.get('active_services') != sorted((PORTAL_UNIT, CORE_UNIT))):
            raise RuntimeError('installation postflight did not verify required checks')
        receipt['postflight'] = {'signed_source_verified': True, 'portal_http_healthy': True,
                                 'active_services': sorted((PORTAL_UNIT, CORE_UNIT)),
                                 'protocol_connectivity_verified': False}
        receipt['state'] = 'postflight_passed'
        save()
    except BaseException:
        receipt['state'] = 'failed_or_interrupted'
        save()
        raise
    return target


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('manifest', 'archive', 'signature', 'public-key', 'key-sha256', 'version', 'parent'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--apply-fresh', action='store_true',
                        help='experimental: execute on an authorized disposable fresh host')
    args = parser.parse_args(argv)
    try:
        if args.apply_fresh:
            check_fresh_host()
        package = (read_regular(args.manifest, MAX_MANIFEST), read_regular(args.archive, MAX_ARCHIVE),
                   read_regular(args.signature, 64))
        public_key = read_regular(args.public_key, 128)
        stage = stage_release(args.parent, *package, public_key, args.key_sha256,
                              expected_version=args.version)
        if args.apply_fresh:
            print('Private installation stage: ' + str(stage), flush=True)
            receipt = supervised_install(stage, package, public_key, args.key_sha256, version=args.version)
            print('Installation postflight receipt: ' + str(receipt))
        else:
            print(stage)
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, 'Release installer refused: ' + str(error) + '\n')


if __name__ == '__main__':
    raise SystemExit(main())
