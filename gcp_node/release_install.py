"""Experimental signed fresh-node installer handoff.

The verifier and pinned key must originate independently of the bundle.
Default is staging only. Actual execution requires --apply-fresh, root,
and a dedicated disposable Debian/Ubuntu test host. No migration or
whole-host rollback is implemented here.
"""
import argparse
import os
from pathlib import Path
import stat

from .release_bundle import MAX_ARCHIVE, MAX_MANIFEST
from .release_stage import read_regular, stage_release

EXISTING_PATHS = (
    # Product configuration and persistent network add-ons.
    '/etc/hysteria', '/etc/amnezia/amneziawg', '/etc/wireguard/wgcf.conf',
    # Known executable locations (package-managed or manually installed).
    '/usr/bin/hysteria', '/usr/local/bin/hysteria', '/usr/local/sbin/hysteria',
    '/usr/bin/hy2-awgctl', '/usr/local/bin/hy2-awgctl',
    '/usr/bin/xray', '/usr/local/bin/xray',
    '/usr/bin/sing-box', '/usr/local/bin/sing-box',
    '/usr/bin/gost', '/usr/local/bin/gost',
    '/usr/bin/amneziawg', '/usr/local/bin/amneziawg',
    # Unit files and enablement links: a node is not fresh merely because
    # its /etc/hysteria directory was manually removed.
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
)
_ALLOWED = frozenset({
    'HY2_PORT', 'HY2_PASSWORD', 'HY2_CERT_TYPE', 'HY2_DOMAIN', 'HY2_EMAIL',
    'HY2_CUSTOM_CERT_FILE', 'HY2_CUSTOM_KEY_FILE', 'HY2_CUSTOM_INSECURE',
    'HY2_CF_TOKEN', 'HY2_CF_KEY', 'HY2_CF_EMAIL', 'HY2_ALICLOUD_KEY',
    'HY2_ALICLOUD_SECRET', 'HY2_DP_TOKEN', 'HY2_LOG_LEVEL',
})


def check_fresh_host(*, root=Path('/'), uid=None):
    """Minimal collision check; cannot establish that a host is disposable."""
    if (os.geteuid() if uid is None else uid) != 0:
        raise PermissionError('fresh install requires root')
    for path in EXISTING_PATHS:
        if os.path.lexists(root / path.lstrip('/')):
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
        stage = stage_release(
            args.parent, read_regular(args.manifest, MAX_MANIFEST),
            read_regular(args.archive, MAX_ARCHIVE), read_regular(args.signature, 64),
            read_regular(args.public_key, 128), args.key_sha256, expected_version=args.version,
        )
        if args.apply_fresh:
            handoff(stage)
        print(stage)
        return 0
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, 'Release installer refused: ' + str(error) + '\n')


if __name__ == '__main__':
    raise SystemExit(main())
