"""Explicit hosted-CI-only smoke of the product's actual systemd gate text.

Uses a unique temporary runtime unit running sleep, not a proxy or installer.
No /etc/hysteria, permanent units, network/firewall changes, or cloud resources.
Run only on the disposable GitHub-hosted Linux runner.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

from gcp_node.release_update import DROPIN_DATA, PROXY_DROPIN_DATA, MAINTENANCE, JOURNAL, PROXY_HOLD


def cmd(*args, check=True):
    result = subprocess.run(['sudo', '-n', *args], text=True, capture_output=True,
                            timeout=30, check=False)
    if check and result.returncode:
        raise RuntimeError('CI systemd operation failed: ' + ' '.join(args)
                           + ': ' + result.stderr[-1000:])
    return result


def main():
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise SystemExit('hosted CI only')
    if not Path('/run/systemd/system').is_dir():
        raise SystemExit('real systemd manager required')
    unit = 'hy2-gcp-gate-ci-' + uuid.uuid4().hex + '.service'
    target = '/run/systemd/system/' + unit
    dropdir = target + '.d'
    with tempfile.TemporaryDirectory(prefix='hy2-gate-ci-') as directory:
        root = Path(directory)
        path = root / 'unit'
        path.write_text('[Unit]\nDescription=Temporary CI gate probe\n'
                        '[Service]\nType=simple\nExecStart=/usr/bin/sleep 30\nRestart=no\n')
        gate = root / 'gate'
        try:
            cmd('install', '-m', '0644', str(path), target)
            cmd('mkdir', '-m', '0755', dropdir)
            def load(data):
                gate.write_bytes(data.replace(b'/etc/hysteria/', (directory + '/').encode()))
                cmd('install', '-m', '0644', str(gate), dropdir + '/90-gate.conf')
                cmd('systemctl', 'daemon-reload')

            def active():
                return cmd('systemctl', 'is-active', '--quiet', unit, check=False).returncode == 0

            def stop():
                cmd('systemctl', 'stop', unit)
                cmd('systemctl', 'reset-failed', unit, check=False)

            load(PROXY_DROPIN_DATA)
            cmd('systemctl', 'start', unit)
            if not active():
                raise RuntimeError('unheld unit did not start')
            stop()
            for marker in (MAINTENANCE, JOURNAL):
                (root / marker).touch()
                cmd('systemctl', 'start', unit, check=False)
                if active():
                    raise RuntimeError('persistent maintenance gate allowed start')
                (root / marker).unlink()
                stop()
            for symlink in (False, True):
                hold = root / PROXY_HOLD
                if symlink:
                    hold.symlink_to(root / 'nonexistent')
                else:
                    hold.touch()
                result = cmd('systemctl', 'start', unit, check=False)
                if result.returncode == 0 or active():
                    raise RuntimeError('proxy hold did not fail start')
                hold.unlink()
                stop()
            (root / PROXY_HOLD).touch()
            load(DROPIN_DATA)
            cmd('systemctl', 'start', unit)
            if not active():
                raise RuntimeError('portal gate wrongly blocked proxy-only hold')
            stop()
            print('Real systemd smoke passed: unheld start, maintenance/journal block, proxy hold, dangling link, portal separation.')
        finally:
            cmd('systemctl', 'stop', unit, check=False)
            cmd('systemctl', 'reset-failed', unit, check=False)
            cmd('rm', '-f', dropdir + '/90-gate.conf', target, check=False)
            cmd('rmdir', dropdir, check=False)
            cmd('systemctl', 'daemon-reload')


if __name__ == '__main__':
    main()
