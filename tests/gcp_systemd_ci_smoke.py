"""Explicit hosted-CI-only smoke of the product's actual systemd gate text.

Uses a unique temporary runtime unit running sleep, not a proxy or installer.
No /etc/hysteria, permanent units, network/firewall changes, or cloud resources.
Run only on the disposable GitHub-hosted Linux runner.
"""
import os
import pwd
import shutil
import time
from pathlib import Path
import subprocess
import tempfile
import uuid

from gcp_node.release_update import DROPIN_DATA, PROXY_DROPIN_DATA, MAINTENANCE, JOURNAL, PROXY_HOLD, GCP_START_DATA
from gcp_node.runtime import build_config, save_config, initialize_state
from gcp_node.discovery import ComputeIdentity
from gcp_node.compute_api import NetworkTierStatus
from gcp_node.accounting import CycleLedger
from gcp_node.sampling import CycleState
from gcp_node.state_store import StateStore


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
                        '[Service]\nType=simple\nUser=' + pwd.getpwuid(os.getuid()).pw_name +
                        '\nExecStart=/usr/bin/sleep 30\nRestart=no\n')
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
            (root / PROXY_HOLD).unlink()
            # Execute the actual generated Python ExecStartPre command in
            # systemd, as the unprivileged runner. Only the fixture root is
            # substituted, including the runtime's two fixed data paths.
            # No real /etc/hysteria, metadata/API, or proxy core is touched.
            source = Path(__file__).resolve().parents[1] / 'gcp_node'
            shutil.copytree(source, root / 'gcp_node', ignore=shutil.ignore_patterns('__pycache__'))
            runtime = root / 'gcp_node/runtime.py'
            runtime.write_text(runtime.read_text().replace('/etc/hysteria/', directory + '/'))
            gate.write_bytes(GCP_START_DATA.replace(b'/etc/hysteria', directory.encode()))
            cmd('install', '-m', '0644', str(gate), dropdir + '/90-gate.conf')
            cmd('systemctl', 'daemon-reload')
            identity = ComputeIdentity('test-project', '123', '12345678', 'us-west1-b',
                                       'us-west1', 'e2-micro', 'node-one')
            tier = NetworkTierStatus(int(time.time()), 'test-project', 'us-west1-b',
                                     'node-one', '12345678', ('STANDARD',), 'verified')
            names = sorted(p.name for p in Path('/sys/class/net').iterdir() if p.name != 'lo')
            if not names:
                raise RuntimeError('runner lacks a non-loopback interface')
            config = build_config(identity, tier, names[:1], limit_bytes=1024 ** 4, enabled=True)
            config_path = root / 'gcp-node-manager.json'
            state_path = root / 'gcp-node-manager-state'
            save_config(config_path, config)
            state = initialize_state(config, state_path)
            cmd('systemctl', 'start', unit)
            if not active():
                raise RuntimeError('healthy GCP startup guard refused service')
            stop()
            store = StateStore(state_path)
            with store.locked():
                store.save(CycleState(state.sample, CycleLedger(raw_tx=config['limit_bytes'])))
            if cmd('systemctl', 'start', unit, check=False).returncode == 0 or active():
                raise RuntimeError('over-limit startup guard allowed service')
            stop()
            config_path.unlink()
            if cmd('systemctl', 'start', unit, check=False).returncode == 0 or active():
                raise RuntimeError('missing policy startup guard allowed service')
            stop()
            print('Real GCP startup guard smoke passed: healthy ledger, over-limit ledger, missing policy.')
        finally:
            cmd('systemctl', 'stop', unit, check=False)
            cmd('systemctl', 'reset-failed', unit, check=False)
            cmd('rm', '-f', dropdir + '/90-gate.conf', target, check=False)
            cmd('rmdir', dropdir, check=False)
            cmd('systemctl', 'daemon-reload')


if __name__ == '__main__':
    main()
