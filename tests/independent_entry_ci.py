"""Test the actual public entry on a disposable hosted runner; no production."""
import hashlib
import importlib.util
import json
import os
import pty
from pathlib import Path
import re
import secrets
import selectors
import shutil
import socket
import subprocess
import sys
import tempfile
import time


PIN = '3e095b9f1bacd769d5ed02a1f82026a4ed190c8b'
MANIFEST = 'c40bacce9a0084207ec2efa0ffa0591a28754fce44b9786fa8ec86a6284c9bf0'
BUNDLE = 'e43f9bb575363efdb86999bdd5368173d699a68a24656320aa1301da71febc86'


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def interactive_entry(entry, env, choice, timeout):
    master, slave = pty.openpty()
    deadline = time.monotonic() + timeout
    args = ['/bin/bash', '-c', 'bash <(cat "$1")', 'entry', str(entry)]
    prompts = [(b'Select [0/1/2]:', choice.encode('ascii'))]
    if choice == '1':
        prompts.append(('请设置节点通信 API Key [回车自动生成]:'.encode(), b''))
    output = bytearray()
    try:
        with subprocess.Popen(args, env=env, stdin=slave, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as proc, selectors.DefaultSelector() as ready:
            ready.register(proc.stdout, selectors.EVENT_READ)
            try:
                while ready.select(max(0, deadline - time.monotonic())):
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    output.extend(chunk)
                    if prompts and prompts[0][0] in output:
                        _, answer = prompts.pop(0)
                        os.write(master, answer + b'\n')
                else:
                    raise TimeoutError('interactive installation timed out; prompts pending=' + str(len(prompts)))
                status = proc.wait(timeout=max(0, deadline - time.monotonic()))
            finally:
                if proc.poll() is None:
                    proc.kill()
        require(not prompts, 'expected interactive prompt missing')
        return subprocess.CompletedProcess(args, status, bytes(output))
    finally:
        os.close(slave)
        os.close(master)


def main():
    require(os.environ.get('GITHUB_ACTIONS') == 'true' and
            os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted' and os.geteuid() == 0,
            'dedicated GitHub-hosted root runner required')
    require(len(sys.argv) == 2 and Path('/run/systemd/system').is_dir(), 'invalid CI runtime')
    root = Path(sys.argv[1]).resolve(strict=True)
    reference = root / 'candidate-reference'
    entry = root / 'install-gcp.sh'
    # The Actions checkout belongs to the runner user; trust only this exact
    # reference checkout for Git operations performed by this root test.
    os.environ.update(GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0='safe.directory',
                      GIT_CONFIG_VALUE_0=str(reference))
    readme = (root / 'README.md').read_text(encoding='utf-8')
    require(digest(entry) in readme and
            'https://raw.githubusercontent.com/Techshrr/hysteria2-gcp-node-manager/main/install-gcp.sh' in readme,
            'homepage entry digest or repository mismatch')
    require('raw.githubusercontent.com/yys9253462-gif/' not in readme, 'upstream entry advertised')
    require(subprocess.check_output(['git', '-C', str(reference), 'rev-parse', 'HEAD'],
                                    text=True, timeout=15).strip() == PIN, 'reference commit mismatch')
    # Reference checkout uses a different acquisition route from the entry.
    sys.path.insert(0, str(reference))
    from gcp_node.release_install import check_fresh_host, RECEIPT
    from gcp_node.release_build import build_from_commit
    from gcp_node.release_update import MANAGED
    check_fresh_host()
    spec = importlib.util.spec_from_file_location('reference_acceptance',
                                                  reference / 'tests/gcp_live_lifecycle_ci.py')
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    os.umask(0o077)
    env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
           'HOME': '/root', 'LANG': 'C.UTF-8',
           'HY2_CERT_TYPE': '1', 'HY2_LOG_LEVEL': 'warn',
           'HY2_PORT': str(helper.free_port(socket.SOCK_DGRAM, outside_hopping=True)),
           'HY2_PASSWORD': secrets.token_hex(24)}
    created = set()

    def invoke(*args, expected=0, timeout=240, choice=None):
        if choice is None:
            result = subprocess.run(['/bin/bash', str(entry), *args], env=env,
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        else:
            require(not args and choice in ('0', '1', '2', 'invalid'), 'invalid menu fixture')
            result = interactive_entry(entry, env, choice, timeout)
            require(b'Select [0/1/2]:' in result.stdout, 'interactive menu did not appear')
        # Installer stdout can contain credentials; do not publish it.
        match = re.search(rb'^Private work directory: (/tmp/hy2-gcp-candidate\.[A-Za-z0-9]+)$',
                          result.stdout, re.M)
        directory = Path(os.fsdecode(match[1])) if match else None
        if directory is not None:
            created.add(directory)
            require(not (directory / 'test-private.pem').exists(), 'temporary private key retained')
        require(result.returncode == expected, 'entry exit=' + str(result.returncode) +
                ' expected=' + str(expected))
        return directory

    def stage(directory):
        require(directory is not None and directory.is_dir(), 'missing private stage root')
        stages = list((directory / 'stages').iterdir())
        require(len(stages) == 1, 'unexpected stage count')
        return stages[0]

    fenced = False
    fence = 'hy2_entry_' + secrets.token_hex(6)
    try:
        with tempfile.TemporaryDirectory(prefix='hy2-entry-ci-') as folder:
            work = Path(folder)
            candidate = work / 'candidate'
            candidate.mkdir(mode=0o700)
            manifest, archive = build_from_commit(reference, PIN, '0.1.0.dev0')
            (candidate / 'manifest.json').write_bytes(manifest)
            (candidate / 'bundle.zip').write_bytes(archive)
            require(digest(candidate / 'manifest.json') == MANIFEST and
                    digest(candidate / 'bundle.zip') == BUNDLE, 'independent candidate mismatch')
            invoke('--apply-fresh', expected=2)
            invoke('--isolated-host', expected=2)
            invoke('--unknown', expected=2)
            invoke('--stage-only', '--apply-fresh', '--isolated-host', expected=2)
            require(invoke(choice='0') is None, 'exit staged or installed files')
            require(invoke(choice='invalid', expected=2) is None, 'invalid menu selection modified files')
            offline = invoke('--candidate-dir', str(candidate))
            verified = stage(offline)
            for name in MANAGED:
                require((verified / name).read_bytes() == (reference / name).read_bytes(),
                        'offline stage differs from reviewed source: ' + name)
            require(not (verified / RECEIPT).exists() and not Path('/etc/hysteria').exists(),
                    'stage-only modified installed node')
            with (candidate / 'bundle.zip').open('ab') as handle:
                handle.write(b'tamper')
            tampered = invoke('--candidate-dir', str(candidate), expected=1)
            require(tampered is not None and not list((tampered / 'stages').iterdir()),
                    'tampered candidate was staged')
            print('PASS homepage pin, offline stage, tampering and install consent', flush=True)
            # Fence external ingress before the public entry opens any listener.
            helper.cmd('/usr/sbin/nft', '-f', '-', input=(
                'add table inet ' + fence + '\n'
                'add chain inet ' + fence + ' inbound { type filter hook input priority -100; policy accept; }\n'
                'add rule inet ' + fence + ' inbound iifname != "lo" meta l4proto { tcp, udp } ct state != { established, related } drop\n'
            ).encode('ascii'))
            fenced = True
            online = invoke(choice='1', timeout=900)
            installed_stage = stage(online)
            receipt = json.loads((installed_stage / RECEIPT).read_bytes())
            require(receipt['commit'] == PIN and receipt['manifest_sha256'] == MANIFEST and
                    receipt['state'] == 'postflight_passed', 'wrong installed receipt')
            node = Path('/etc/hysteria')
            for name in MANAGED:
                require((node / name).read_bytes() == (reference / name).read_bytes(),
                        'installed code differs from pinned source: ' + name)
            require(b'ct state !=' in helper.cmd('/usr/sbin/nft', 'list', 'table', 'inet', fence),
                    'external ingress fence lost')
            helper.test_real_connection(node, work, 'public independent entry')
            # Confirm a repeated online entry cannot overwrite the running node.
            before = helper.credential_state(node)
            invoke('--apply-fresh', '--isolated-host', timeout=240, expected=1)
            require(helper.credential_state(node) == before, 'repeat install modified credentials')
            print('PASS interactive one-command entry, verified installed source and repeat-install refusal', flush=True)
    finally:
        if fenced:
            result = subprocess.run(['/usr/bin/systemctl', 'stop',
                                     'hysteria-server.service', 'hysteria-portal.service'],
                                    capture_output=True, timeout=45)
            if result.returncode == 0:
                helper.cmd('/usr/sbin/nft', 'delete', 'table', 'inet', fence)
            else:
                print('CI cleanup: ingress fence retained', file=sys.stderr)
        # Only delete private directories explicitly returned by this entry.
        for directory in created:
            shutil.rmtree(directory)


if __name__ == '__main__':
    main()
