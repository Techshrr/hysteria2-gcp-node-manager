"""32-bit ARM executable smoke; not a native ARMv7 or service acceptance.

Only a disposable unprivileged hosted x86_64 runner. AWG archives must have
been staged by the existing signed-candidate verification in the same CI job.
WARP assets are independently checked against the fixed product pins.
No account registration, service, interface, VPN data plane or public listener.
"""
import base64
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from gcp_node import signature as sig

QEMU = '/usr/bin/qemu-arm'


def run_arm(binary, *args, input=None):
    result = subprocess.run([QEMU, '-cpu', 'cortex-a15', str(binary), *args],
                            input=input, capture_output=True, timeout=45, check=False,
                            cwd=binary.parent, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                                                   'HOME': str(binary.parent)})
    if result.returncode:
        raise RuntimeError('ARMv7 executable smoke failed: ' + binary.name +
                           ' (exit ' + str(result.returncode) + ')')
    return result.stdout


def check_key(raw):
    # Ephemeral keys remain only in memory; never print or store them.
    value = raw.strip()
    if not re.fullmatch(rb'[A-Za-z0-9+/]{43}=', value) or len(base64.b64decode(value, validate=True)) != 32:
        raise RuntimeError('invalid emulated AWG key output')
    return value


def stage_binary(archive, member, target):
    with tarfile.open(archive, 'r:gz') as tf:
        matches = [m for m in tf.getmembers() if m.name in (member, './' + member)]
        if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= sig.WARP_MAX_BINARY:
            raise ValueError('invalid signed AWG member')
        with tf.extractfile(matches[0]) as handle:
            payload = handle.read(matches[0].size + 1)
        if len(payload) != matches[0].size:
            raise ValueError('incomplete AWG member')
    sig._warp_elf(payload, 'armv7')
    target.write_bytes(payload)
    target.chmod(0o700)


def main():
    if (len(sys.argv) != 2 or os.environ.get('GITHUB_ACTIONS') != 'true' or
            os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted' or
            os.geteuid() == 0 or os.uname().machine != 'x86_64' or
            not Path(QEMU).is_file()):
        raise SystemExit('requires disposable unprivileged hosted x86_64 runner with qemu-arm')
    staged = Path(sys.argv[1]).resolve(strict=True)
    info = staged.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise SystemExit('requires private independently verified AWG stage')
    with tempfile.TemporaryDirectory(prefix='hy2-armv7-smoke-') as directory:
        root = Path(directory)
        for line in ('2', '3'):
            work = root / ('awg' + line)
            work.mkdir(mode=0o700)
            candidates = list(staged.glob('awg-verified-*/' + sig.awg_asset_name('armv7', line)))
            if len(candidates) != 1:
                raise ValueError('expected one independently verified ARMv7 archive per line')
            archive = candidates[0]
            parent_info = archive.parent.lstat()
            if (not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != os.geteuid()
                    or stat.S_IMODE(parent_info.st_mode) != 0o700):
                raise ValueError('unsafe verified AWG stage directory')
            info = archive.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                    info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                raise ValueError('unsafe verified AWG archive')
            for component in ('amneziawg-go', 'awg'):
                stage_binary(archive, component, work / component)
                version = run_arm(work / component, '--version')
                if not version.strip():
                    raise RuntimeError('missing emulated AWG version output')
            private = check_key(run_arm(work / 'awg', 'genkey'))
            public = check_key(run_arm(work / 'awg', 'pubkey', input=private + b'\n'))
            if private == public:
                raise RuntimeError('emulated AWG key derivation failed')
            print('PASS emulated ARMv7 AWG ' + line + ' version and key operations', flush=True)
        node, binary = root / 'node', root / 'bin'
        node.mkdir(mode=0o700)
        binary.mkdir(mode=0o700)
        sig.ensure_warp_dependencies(node, binary, 'armv7')
        help_output = run_arm(binary / 'wgcf', '--help')
        version = run_arm(binary / 'wireproxy', '--version')
        if b'Available Commands:' not in help_output or b'generate' not in help_output:
            raise RuntimeError('missing emulated wgcf help')
        if b'wireproxy, version ' not in version:
            raise RuntimeError('missing emulated wireproxy version')
        print('PASS emulated ARMv7 pinned wgcf and wireproxy executable smoke', flush=True)


if __name__ == '__main__':
    main()
