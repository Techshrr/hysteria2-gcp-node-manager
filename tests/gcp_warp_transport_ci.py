"""Actual pinned wireproxy SOCKS5 over a local WireGuard peer, hosted CI only.

No WARP registration, Cloudflare credentials, public proxy listener, kernel
WireGuard dependency, external data-plane destination or production resources.
All peer traffic runs in two private network namespaces without default routes.
"""
import argparse
import base64
import hashlib
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from gcp_node import signature as sig


def cmd(*args, data=None, check=True, timeout=20):
    return subprocess.run(args, input=data, capture_output=True, check=check,
                          timeout=timeout, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})


def keypair():
    private = cmd('/usr/bin/openssl', 'genpkey', '-algorithm', 'X25519', '-outform', 'DER').stdout
    public = cmd('/usr/bin/openssl', 'pkey', '-inform', 'DER', '-pubout', '-outform', 'DER', data=private).stdout
    if len(private) != 48 or len(public) != 44:
        raise RuntimeError('unexpected X25519 key format')
    return tuple(base64.b64encode(x[-32:]).decode('ascii') for x in (private, public))


def ready(process, namespace, port, udp=False):
    until = time.monotonic() + 12
    while time.monotonic() < until:
        if process.poll() is not None:
            raise RuntimeError('fixture process exited before readiness')
        result = cmd('ip', 'netns', 'exec', namespace, 'ss', '-H', '-lun' if udp else '-ltn')
        if re.search(rb':' + str(port).encode() + rb'\s', result.stdout):
            return
        time.sleep(.15)
    raise RuntimeError('fixture listener not ready')


def render(source, profile, destination):
    raw = (ROOT / source).read_text(encoding='utf-8')
    begin = 'install_warp_local_proxy() {' if source == 'install.sh' else "install_warp_sh = r'''"
    section = raw[raw.index(begin):]
    match = re.search(r'(?m)^[ \t]*WG_PRIV=\$\(awk .*?'
                      r'^[ \t]*warp_write_runtime\(\) \{\n'
                      r'.*?^[ \t]*\) \|\| return 1\n', section, re.S)
    if not match:
        raise RuntimeError('production configuration renderer missing')
    script = ('set -euo pipefail\nWGCF_CONF="$1"\nWP_CFG="$2"\nWARP_SOCKS_PORT=19898\n'
              'WARP_SOCKS_ADDR=127.0.0.1:19898\nclaim_warp_assets() { :; }\n'
              + match.group(0) + '\n}\nwarp_write_runtime\n')
    cmd('/bin/bash', '-c', script, 'fixture', str(profile), str(destination))
    if destination.stat().st_mode & 0o777 != 0o600:
        raise RuntimeError('renderer did not protect credentials')


def communication(binary, work, source):
    token = uuid.uuid4().hex[:8]
    left, right = 'hy2-wpl-' + token, 'hy2-wpr-' + token
    created, processes = [], []
    def spawn(namespace, *args):
        p = subprocess.Popen(['ip', 'netns', 'exec', namespace, *map(str, args)],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,
                             env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
        processes.append(p)
        return p
    try:
        for namespace in (left, right):
            cmd('ip', 'netns', 'add', namespace)
            created.append(namespace)
            cmd('ip', '-n', namespace, 'link', 'set', 'lo', 'up')
        # Create the veth directly inside the two fixture namespaces. No
        # host-side interface or default route; external egress is impossible.
        cmd('ip', '-n', left, 'link', 'add', 'wgtest0', 'type', 'veth',
            'peer', 'name', 'wgtest1', 'netns', right)
        for namespace, dev, addr in ((left, 'wgtest0', '192.0.2.1/30'),
                                     (right, 'wgtest1', '192.0.2.2/30')):
            cmd('ip', '-n', namespace, 'addr', 'add', addr, 'dev', dev)
            cmd('ip', '-n', namespace, 'link', 'set', dev, 'up')
            if cmd('ip', '-n', namespace, 'route', 'show', 'default').stdout.strip():
                raise RuntimeError('unexpected fixture default route')
            if cmd('ip', '-n', namespace, '-6', 'route', 'show', 'default').stdout.strip():
                raise RuntimeError('unexpected fixture IPv6 default route')
        client_priv, client_pub = keypair()
        server_priv, server_pub = keypair()
        profile, client, server = (work / x for x in ('profile', 'client.conf', 'server.conf'))
        profile.write_text(f'[Interface]\nPrivateKey = {client_priv}\n'
                           'Address = 10.200.200.2/32, fd00:1234::2/128\n'
                           '[Peer]\n'
                           f'PublicKey = {server_pub}\nEndpoint = 192.0.2.2:51820\n')
        profile.chmod(0o600)
        server.write_text(f'[Interface]\nPrivateKey = {server_priv}\n'
                          'Address = 10.200.200.1/32, fd00:1234::1/128\nListenPort = 51820\n'
                          'DNS = 10.200.200.1\n[Peer]\n'
                          f'PublicKey = {client_pub}\nAllowedIPs = 10.200.200.2/32, fd00:1234::2/128\n'
                          '[TCPServerTunnel]\nListenPort = 18080\nTarget = 127.0.0.1:18081\n')
        server.chmod(0o600)
        render(source, profile, client)
        for config in (server, client):
            result = cmd(str(binary), '-n', '-c', str(config))
            if b'Config OK' not in result.stdout:
                raise RuntimeError('native wireproxy configtest did not affirm valid configuration')
        print('PASS native wireproxy configuration parsing: ' + source, flush=True)
        reply = secrets.token_bytes(32768)
        response = work / 'response'
        response.write_bytes(reply)
        handler = work / 'fixture.py'
        handler.write_text('''import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        size = int(self.headers['Content-Length'])
        if size != 32768:
            self.send_error(400)
            return
        body = self.rfile.read(size)
        answer = hashlib.sha256(body).digest() + Path(sys.argv[1]).read_bytes()
        self.send_response(200)
        self.send_header('Content-Length', str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)
    def log_message(self, *args):
        pass
HTTPServer(('127.0.0.1', 18081), Handler).serve_forever()
''')
        http = spawn(right, '/usr/bin/python3', '-I', '-B', handler, response)
        ready(http, right, 18081)
        server_proc = spawn(right, binary, '-c', server)
        ready(server_proc, right, 51820, udp=True)
        client_proc = spawn(left, binary, '-c', client)
        ready(client_proc, left, 19898)
        for host in ('10.200.200.1', '[fd00:1234::1]'):
            payload = secrets.token_bytes(32768)
            request = work / 'request'
            request.write_bytes(payload)
            url = 'http://' + host + ':18080/'
            direct = cmd('ip', 'netns', 'exec', left, '/usr/bin/curl', '-q', '--noproxy', '*',
                         '--silent', '--max-time', '2', url, check=False)
            if direct.returncode == 0:
                raise RuntimeError('fixture tunnel address unexpectedly reachable directly')
            result = cmd('ip', 'netns', 'exec', left, '/usr/bin/curl', '-q', '--noproxy', '',
                         '--proxy', 'socks5h://127.0.0.1:19898', '--silent', '--fail',
                         '--connect-timeout', '10', '--max-time', '20',
                         '--data-binary', '@' + str(request), url, timeout=25)
            if result.stdout != hashlib.sha256(payload).digest() + reply:
                raise RuntimeError('authenticated local tunnel payload mismatch')
            print('PASS isolated wireproxy payload round trip: ' + source + ' ' +
                  ('IPv6' if host.startswith('[') else 'IPv4'), flush=True)
        print('PASS pinned wireproxy real IPv4/IPv6 SOCKS5 transfer: ' + source, flush=True)
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        for namespace in reversed(created):
            cmd('ip', 'netns', 'delete', namespace)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected-arch', choices=('amd64', 'arm64'), default='amd64')
    parser.add_argument('--native-only', action='store_true')
    args = parser.parse_args()
    if (os.environ.get('GITHUB_ACTIONS') != 'true' or
            os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted' or os.geteuid() != 0 or
            not Path('/run/systemd/system').is_dir()):
        raise SystemExit('requires disposable hosted root Linux runner')
    native_arch = sig.warp_native_arch()
    if native_arch != args.expected_arch:
        raise SystemExit('native WARP runner architecture mismatch')
    with tempfile.TemporaryDirectory(prefix='hy2-warp-transport-') as directory:
        root = Path(directory)
        arches = (native_arch,) if args.native_only else tuple(sig.WARP_PINS)
        for arch in arches:
            node, binary = root / ('node-' + arch), root / ('bin-' + arch)
            node.mkdir(mode=0o700)
            binary.mkdir(mode=0o700)
            sig.ensure_warp_dependencies(node, binary, arch)
            print('PASS pinned selection, ELF and publication: ' + arch, flush=True)
            if arch == native_arch:
                # wgcf's pinned Cobra root has no --version flag. Help does
                # not register a device or read/write account configuration.
                wgcf_help = cmd(str(binary / 'wgcf'), '--help')
                if b'Available Commands:' not in wgcf_help.stdout or b'generate' not in wgcf_help.stdout:
                    raise RuntimeError('wgcf native help did not expose expected commands')
                wireproxy_version = cmd(str(binary / 'wireproxy'), '--version')
                if b'wireproxy, version ' not in wireproxy_version.stdout:
                    raise RuntimeError('wireproxy native version output missing')
                print('PASS native pinned wgcf help and wireproxy version', flush=True)
                native = binary / 'wireproxy'
        for i, source in enumerate(('install.sh', 'portal.py')):
            work = root / ('transport-' + str(i))
            work.mkdir(mode=0o700)
            communication(native, work, source)
        print('PASS native WARP end-to-end fixture architecture=' + native_arch, flush=True)


if __name__ == '__main__':
    main()
