"""Real product lifecycle on a dedicated GitHub-hosted Linux runner only.

Uses a real signed bundle, actual installer and systemd, a real local Hysteria
client, and a second signed source revision. Never contacts a production
node or enables GCP APIs/resources. All protocol requests are loopback.
Third-party core/dependency installation uses the product's normal sources.
No CI secrets or production signing keys are passed to the installer.
"""
import base64
import contextlib
import hashlib
import http.client
import json
import os
import pwd
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import urlencode


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def cmd(*args, timeout=45, input=None):
    result = subprocess.run(args, input=input, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout, check=False)
    if result.returncode:
        # Commands can indirectly emit generated credentials. Do not put
        # their raw output into public/persistent CI logs.
        raise RuntimeError('command failed: ' + Path(args[0]).name +
                           ' exit=' + str(result.returncode))
    return result.stdout


def lifecycle_unit_status(unit):
    """Only non-secret systemd state fields; never emit logs or command lines."""
    require(unit in ('hysteria-server.service', 'hysteria-portal.service'),
            'unexpected lifecycle diagnostic unit')
    fields = ('ActiveState', 'SubState', 'Result', 'AssertResult', 'ConditionResult')
    raw = cmd('/usr/bin/systemctl', 'show', '--no-pager',
              '--property=' + ','.join(fields), unit).decode('ascii', errors='replace')
    values = {}
    for line in raw.splitlines():
        key, sep, value = line.partition('=')
        require(sep and key in fields and key not in values and
                value.isascii() and len(value) <= 64 and
                all(c.isalnum() or c in '-_' for c in value),
                'unexpected lifecycle systemd diagnostic value')
        values[key] = value
    require(set(values) == set(fields), 'incomplete lifecycle diagnostics')
    return values


def reset_planned_lifecycle_budget(maintenance, root, unit_names):
    """Fresh budget before deliberate churn, never recovery after a failed start."""
    from gcp_node.release_update import MAINTENANCE, JOURNAL, PROXY_HOLD
    require(not any(os.path.lexists(root / n) for n in (MAINTENANCE, JOURNAL, PROXY_HOLD)),
            'cannot reset test start budget with operation pending')
    for unit in unit_names:
        require(unit in ('hysteria-server.service', 'hysteria-portal.service'),
                'unexpected planned lifecycle unit')
        status = maintenance._show(unit)
        require(status['ActiveState'] == 'active' and not status['Job'],
                'planned lifecycle baseline must be active')
        require(lifecycle_unit_status(unit)['Result'] == 'success',
                'cannot reset failed lifecycle baseline')
        cmd('/usr/bin/systemctl', 'reset-failed', unit)
        status = maintenance._show(unit)
        require(status['ActiveState'] == 'active' and not status['Job'],
                'planned budget reset altered active service')


def wait_for(predicate, label, timeout=25):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if predicate():
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(0.5)
    raise RuntimeError('timed out: ' + label)


def free_port(socktype, *, outside_hopping=False):
    for _ in range(50):
        with socket.socket(socket.AF_INET, socktype) as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
            if not outside_hopping or not 20000 <= port <= 40000:
                return port
    raise RuntimeError('no available test port')


def json_request(port, path, *, body=None, headers=None):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    try:
        data = None if body is None else json.dumps(body).encode('utf-8')
        fields = dict(headers or {})
        if data is not None:
            fields['Content-Type'] = 'application/json'
        connection.request('GET' if body is None else 'POST', path, data, fields)
        response = connection.getresponse()
        raw = response.read(1024 * 1024 + 1)
        require(response.status == 200 and len(raw) <= 1024 * 1024, 'unexpected loopback HTTP response')
        return json.loads(raw)
    finally:
        connection.close()


def read_json(root, name):
    return json.loads((root / name).read_bytes())


def credential_state(root):
    portal = read_json(root, 'portal.json')
    meta = read_json(root, 'client_meta.json')
    return {
        'port': portal['port'], 'token': portal['token'],
        'auth_hash': portal['auth_hash'], 'api_key': portal['api_key'],
        'master_password': portal['users']['admin_master']['password'],
        'listen_port': meta['listen_port'], 'obfs_password': meta['obfs_password'],
        'config_digest': hashlib.sha256((root / 'config.yaml').read_bytes()).digest(),
        'cert_digest': hashlib.sha256((root / 'cert/server.crt').read_bytes()).digest(),
    }


def recv_exact(sock, length):
    """Read a bounded protocol field without accepting a truncated response."""
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        require(bool(part), 'truncated local fixture response')
        data.extend(part)
    return bytes(data)


def local_socks_connect(sock, address, port):
    """Connect only to the isolated documentation-address fixture."""
    require(address == '192.0.2.13', 'unexpected local fixture destination')
    sock.sendall(b'\x05\x01\x00')
    require(recv_exact(sock, 2) == b'\x05\x00', 'positive SOCKS5 negotiation failed')
    sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(address) + port.to_bytes(2, 'big'))
    head = recv_exact(sock, 4)
    require(head[:3] == b'\x05\x00\x00', 'local permitted fixture connection failed')
    if head[3] == 1:
        recv_exact(sock, 4)
    elif head[3] == 4:
        recv_exact(sock, 16)
    elif head[3] == 3:
        recv_exact(sock, recv_exact(sock, 1)[0])
    else:
        raise RuntimeError('invalid SOCKS5 response address type')
    recv_exact(sock, 2)


@contextlib.contextmanager
def routed_fixture_listener(address):
    """Create the permitted peer in a second network stack on this runner."""
    ip = '/usr/sbin/ip'
    token = secrets.token_hex(4)
    namespace, host, peer = 'hy2-ci-' + token, 'hy2h' + token, 'hy2p' + token
    cmd(ip, 'netns', 'add', namespace)
    try:
        # Create the pair inside the namespace first. Deleting the namespace
        # also removes its peer and connected route on every failure path.
        cmd(ip, '-n', namespace, 'link', 'add', peer, 'type', 'veth', 'peer', 'name', host)
        cmd(ip, '-n', namespace, 'link', 'set', host, 'netns', str(os.getpid()))
        cmd(ip, 'address', 'add', '192.0.2.14/30', 'dev', host)
        cmd(ip, 'link', 'set', host, 'up')
        cmd(ip, '-n', namespace, 'address', 'add', address + '/30', 'dev', peer)
        cmd(ip, '-n', namespace, 'link', 'set', peer, 'up')
        route = cmd(ip, '-4', 'route', 'get', address).split()
        require(route[:3] == [address.encode('ascii'), b'dev', host.encode('ascii')],
                'fixture target must be routed over the isolated veth')
        with open('/proc/self/ns/net', 'rb', buffering=0) as original, \
                open('/run/netns/' + namespace, 'rb', buffering=0) as isolated:
            os.setns(isolated.fileno(), 0)
            try:
                target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            finally:
                os.setns(original.fileno(), 0)
        with target:
            target.bind((address, 0))
            target.listen(1)
            target.settimeout(5)
            yield target
    finally:
        cmd(ip, 'netns', 'delete', namespace)


def test_real_connection(root, work, label, *, user_id='admin_master'):
    portal = read_json(root, 'portal.json')
    meta = read_json(root, 'client_meta.json')
    meter = read_json(root, 'usage-meter-config.json')['hysteria']
    password = portal['users'][user_id]['password']
    auth = {'auth': password, 'addr': '127.0.0.1:12345', 'tx': 0}
    require(json_request(portal['port'], '/auth', body=auth).get('ok') is True,
            'valid portal authentication rejected')
    require(json_request(portal['port'], '/auth', body=dict(auth, auth=secrets.token_hex(24))).get('ok') is False,
            'invalid portal authentication accepted')
    require(json_request(portal['port'], '/auth', body=auth,
                         headers={'X-Forwarded-For': '192.0.2.1'}).get('ok') is False,
            'forwarded authentication accepted')
    require(meter['url'] == 'http://127.0.0.1:19996', 'unexpected meter endpoint')
    cert = ssl.PEM_cert_to_DER_cert((root / 'cert/server.crt').read_text())
    fingerprint = ':'.join('%02X' % b for b in hashlib.sha256(cert).digest())
    port = free_port(socket.SOCK_STREAM)
    config = {'server': '127.0.0.1:' + str(meta['listen_port']), 'auth': password,
              'tls': {'sni': meta['server_name'], 'insecure': True, 'pinSHA256': fingerprint},
              'obfs': {'type': 'salamander', 'salamander': {'password': meta['obfs_password']}},
              'socks5': {'listen': '127.0.0.1:' + str(port)}}
    client_path = work / 'client.json'
    client_path.write_text(json.dumps(config))
    client_path.chmod(0o600)
    with (work / 'client.log').open('wb') as log:
        proc = subprocess.Popen(['/usr/local/bin/hysteria', 'client', '-c', str(client_path)],
                                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                env={'PATH': '/usr/bin:/bin', 'HOME': str(work)})
        diagnostics = {'client_listener_ready': False, 'local_transfer_passed': False,
                       'stats_response_received': False, 'expected_user_online': False}
        try:
            def listener_ready():
                if proc.poll() is not None:
                    raise RuntimeError('real Hysteria client exited early')
                with socket.create_connection(('127.0.0.1', port), timeout=1):
                    return True

            wait_for(listener_ready, 'real local client listener')
            diagnostics['client_listener_ready'] = True

            address = '192.0.2.13'
            with routed_fixture_listener(address) as target:
                with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
                    local_socks_connect(sock, address, target.getsockname()[1])
                    with target.accept()[0] as peer:
                        peer.settimeout(5)
                        request_payload = secrets.token_bytes(32)
                        response_payload = secrets.token_bytes(32)
                        sock.sendall(request_payload)
                        require(recv_exact(peer, len(request_payload)) == request_payload,
                                'local fixture request payload mismatch')
                        peer.sendall(response_payload)
                        require(recv_exact(sock, len(response_payload)) == response_payload,
                                'local fixture response payload mismatch')
                        diagnostics['local_transfer_passed'] = True

                        def online():
                            if proc.poll() is not None:
                                raise RuntimeError('real Hysteria client exited early')
                            count = json_request(19996, '/online',
                                                 headers={'Authorization': meter['secret']})
                            diagnostics['stats_response_received'] = isinstance(count, dict)
                            require(isinstance(count, dict), 'invalid online stats response')
                            matched = type(count.get(user_id)) is int and count[user_id] > 0
                            diagnostics['expected_user_online'] = matched
                            return matched

                        wait_for(online, 'actual QUIC authenticated client online')
            # The destination is a synthetic listener on this test host only.
            # The server ACL must deny a client's request to reach it.
            with socket.socket() as target:
                target.bind(('127.0.0.1', 0))
                target.listen(1)
                target.settimeout(1)
                dest_port = target.getsockname()[1]
                with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
                    sock.sendall(b'\x05\x01\x00')
                    require(sock.recv(2, socket.MSG_WAITALL) == b'\x05\x00',
                            'SOCKS5 negotiation failed')
                    sock.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + dest_port.to_bytes(2, 'big'))
                    reply = sock.recv(2, socket.MSG_WAITALL)
                    require(len(reply) == 2 and reply[0] == 5 and reply[1] != 0,
                            'proxy did not reject loopback destination')
                try:
                    accepted, _ = target.accept()
                except TimeoutError:
                    pass
                else:
                    accepted.close()
                    raise RuntimeError('proxy reached protected loopback listener')
        except Exception:
            # Fixed fields only; never print credentials or raw client logs.
            diagnostics['client_exited'] = proc.poll() is not None
            print('local QUIC acceptance diagnostics: ' +
                  json.dumps(diagnostics, sort_keys=True), file=sys.stderr, flush=True)
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    print('PASS ' + label + ': real QUIC bidirectional local transfer, authenticated online stats, '
          'negative auth, loopback ACL rejection', flush=True)


def exercise_local_address_guard():
    """Check the live unit's output policy with two disposable UDP sinks."""
    unit = 'hysteria-server.service'
    cgroup = cmd('systemctl', 'show', '--value', '-p', 'ControlGroup', unit).decode().strip()
    require(cgroup == '/system.slice/' + unit, 'unexpected core control group')
    invocation = cmd('systemctl', 'show', '--value', '-p', 'InvocationID', unit).decode().strip()
    require(len(invocation) == 32 and all(c in '0123456789abcdef' for c in invocation),
            'unexpected core invocation ID')
    table = 'hy2_local_' + invocation

    def counters():
        listing = json.loads(cmd('/usr/sbin/nft', '-j', 'list', 'table', 'inet', table))
        return [expr['counter']['packets'] for entry in listing['nftables']
                for expr in entry.get('rule', {}).get('expr', []) if 'counter' in expr]

    for index, (address, prefix, family) in enumerate((
            ('192.0.2.57', '/32', socket.AF_INET), ('2001:db8::57', '/128', socket.AF_INET6))):
        cmd('ip', 'addr', 'add', address + prefix, 'dev', 'lo')
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sink:
                # Local UDP in the hopping range is redirected to Hysteria,
                # including traffic from this unrelated positive control.
                sink.bind((address, free_port(socket.SOCK_DGRAM, outside_hopping=True)))
                sink.settimeout(1)
                endpoint = sink.getsockname()
                with socket.socket(family, socket.SOCK_DGRAM) as control:
                    control.sendto(b'control', endpoint)
                require(sink.recv(16) == b'control', 'unrelated caller could not reach local fixture')
                before = counters()
                require(len(before) == 2, 'core lacks both FIB rules')
                # Move only this short-lived sender before it creates a socket.
                # The installed service, its listeners and its config stay untouched.
                child = os.fork()
                if child == 0:
                    try:
                        Path('/sys/fs/cgroup' + cgroup + '/cgroup.procs').write_text(str(os.getpid()))
                        with socket.socket(family, socket.SOCK_DGRAM) as probe:
                            try:
                                probe.sendto(b'guard', endpoint)
                            except OSError:
                                # Some kernels surface the reject immediately.
                                # Its counter and the sink independently verify the result.
                                pass
                    except BaseException:
                        os._exit(1)
                    os._exit(0)
                require(os.waitpid(child, 0)[1] == 0, 'core cgroup probe failed')
                require(counters()[index] > before[index], 'local route missed the core FIB rule')
                try:
                    sink.recv(16)
                except TimeoutError:
                    pass
                else:
                    raise RuntimeError('guarded datagram reached local fixture')
        finally:
            cmd('ip', 'addr', 'del', address + prefix, 'dev', 'lo')
    print('PASS dynamic IPv4 and IPv6 local egress denied only for core cgroup', flush=True)


def exercise_client_ip_limit(root, work):
    """Use real QUIC source addresses on a private local route for admission tests."""
    portal = read_json(root, 'portal.json')
    meta = read_json(root, 'client_meta.json')
    meter = read_json(root, 'usage-meter-config.json')['hysteria']
    uid = 'ip_limit_' + secrets.token_hex(6)
    password = secrets.token_hex(24)
    cert = ssl.PEM_cert_to_DER_cert((root / 'cert/server.crt').read_text())
    pin = hashlib.sha256(cert).hexdigest()

    def manage(action, **fields):
        result = json_request(portal['port'], '/api/v1/users/' + action,
                              body=dict(fields, user_id=uid),
                              headers={'Authorization': 'Bearer ' + portal['api_key']})
        require(result.get('ok') is True, 'IP limit fixture management failed')

    def online():
        stats = json_request(19996, '/online', headers={'Authorization': meter['secret']})
        return stats.get(uid, 0)

    with contextlib.ExitStack() as cleanup:
        manage('create', password=password, ip_limit=1)
        cleanup.callback(manage, 'delete')
        configs = []
        for address, prefix, family in (('192.0.2.41', '/32', socket.AF_INET),
                                        ('2001:db8::42', '/128', socket.AF_INET6)):
            cmd('ip', 'address', 'add', address + prefix, 'dev', 'lo')
            cleanup.callback(cmd, 'ip', 'address', 'del', address + prefix, 'dev', 'lo')
            with socket.socket(family, socket.SOCK_DGRAM) as probe:
                probe.connect((address, meta['listen_port']))
                require(probe.getsockname()[0] == address,
                        'QUIC fixture must have two distinct kernel-selected sources')
            host = '[' + address + ']' if family == socket.AF_INET6 else address
            config = {'server': host + ':' + str(meta['listen_port']), 'auth': password,
                      'tls': {'sni': meta['server_name'], 'insecure': True, 'pinSHA256': pin},
                      'obfs': {'type': 'salamander', 'salamander': {'password': meta['obfs_password']}},
                      'socks5': {'listen': host + ':' + str(free_port(socket.SOCK_STREAM))}}
            path = work / ('client-' + family.name + '.json')
            path.write_text(json.dumps(config))
            path.chmod(0o600)
            configs.append(path)

        def start(path):
            proc = subprocess.Popen(['/usr/local/bin/hysteria', 'client', '-c', str(path)],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            def stop():
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=5)
            cleanup.callback(stop)
            return proc

        first = start(configs[0])
        wait_for(lambda: online() == 1, 'first QUIC source authenticated')
        denied = start(configs[1])
        require(denied.wait(timeout=20) != 0 and first.poll() is None and online() == 1,
                'second QUIC source must be denied while the first remains connected')
        manage('update', ip_limit=2)
        second = start(configs[1])
        wait_for(lambda: online() == 2, 'both QUIC sources authenticated after raising limit')
        require(first.poll() is None and second.poll() is None, 'QUIC source lost after limit increase')
    print('PASS simultaneous IPv4/IPv6 QUIC clients: second denied at one, both admitted at two', flush=True)


def exercise_data_recovery(maintenance, selected, version, root, work, original):
    """Exercise encrypted backup and real configuration recovery on this runner.

    The damaged configuration is a disposable fixture, never started. The
    candidate is the exact earlier working configuration from encrypted backup.
    """
    from gcp_node.release_update import (
        create_data_snapshot, verify_data_snapshot, encrypt_data_snapshot,
        decrypt_data_snapshot, restore_configuration, MAINTENANCE, JOURNAL,
        PROXY_HOLD, _replace, _read,
    )
    print('RUN real encrypted backup and configuration recovery', flush=True)
    maintenance.enter()
    require(maintenance.quiesced(), 'backup requires stopped services')
    backup_dir = work / 'recovery'
    backup_dir.mkdir(mode=0o700)
    snapshot = create_data_snapshot(maintenance, selected, version=version, parent=backup_dir)
    cert = work / 'backup-recipient.pem'
    key = work / 'backup-recipient-key.pem'
    cmd('/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-subj', '/CN=isolated-lifecycle-recipient', '-days', '1',
        '-keyout', str(key), '-out', str(cert))
    key.chmod(0o600)
    pin = hashlib.sha256(cert.read_bytes()).hexdigest()
    digest = snapshot['manifest_sha256']
    encrypted = encrypt_data_snapshot(snapshot['directory'], digest, certificate=cert,
                                      certificate_sha256=pin, parent=backup_dir)
    recovered = decrypt_data_snapshot(encrypted['file'], encrypted['ciphertext_sha256'], digest,
                                      certificate=cert, certificate_sha256=pin,
                                      private_key=key, parent=backup_dir)
    recovered_dir = Path(recovered['directory'])
    meta = verify_data_snapshot(recovered_dir, digest)
    for name, record in meta['files'].items():
        data, mode = _read(recovered_dir / name)
        require(mode == 0o600 and (data, record['mode']) == _read(root / name),
                'encrypted backup did not preserve live snapshot bytes or original mode')
    require(recovered['live_data_modified'] is False, 'decrypt modified live node')
    print('PASS real partial snapshot encryption and byte-exact recovery staging', flush=True)

    config = root / 'config.yaml'
    good, mode = _read(config)
    require(hashlib.sha256(good).digest() == original['config_digest'], 'baseline configuration changed')
    damaged = good + b'\n[ deliberately-invalid-ci-fixture\n'
    _replace(config, damaged, mode)
    before = create_data_snapshot(maintenance, selected, version=version, parent=backup_dir)
    args = dict(version=version, before=before['directory'],
                before_sha256=before['manifest_sha256'], candidate=recovered_dir,
                candidate_sha256=digest)
    result = restore_configuration(maintenance, selected, **args)
    require(result['changed_files'] == ['config.yaml'] and result['review_pending'],
            'unexpected recovery transaction scope')
    require(_read(config) == (good, mode) and (root / JOURNAL).exists(),
            'configuration restore or persistent journal missing')
    try:
        maintenance.leave(selected, version=version)
    except RuntimeError:
        pass
    else:
        raise RuntimeError('unfinished configuration restore permitted maintenance exit')
    require(maintenance.quiesced(), 'unfinished restore lost maintenance gate')
    restore_configuration(maintenance, selected, recover=True, **args)
    require(_read(config) == (damaged, mode) and not (root / JOURNAL).exists(),
            'configuration recovery did not restore exact before image')
    restore_configuration(maintenance, selected, **args)
    # Independent review in this fixture is exact equality to the known
    # previously running configuration plus all protected snapshot data.
    require(credential_state(root) == original, 'restored credentials/configuration differ')
    restore_configuration(maintenance, selected, commit=True, reviewed=True, **args)
    require(not (root / JOURNAL).exists() and maintenance.quiesced(),
            'committed configuration restore lost maintenance')
    maintenance.leave(selected, version=version)
    maintenance.resume_portal(selected, version=version)
    released = maintenance.release_proxies(selected, version=version)
    require(released['previously_active_proxies'] == ['hysteria-server.service'],
            'unexpected recovery resumption scope')
    cmd('/usr/bin/systemctl', 'start', 'hysteria-server.service')
    require(not any(os.path.lexists(root / n) for n in (MAINTENANCE, JOURNAL, PROXY_HOLD)),
            'unfinished configuration recovery')
    require(credential_state(root) == original, 'configuration recovery changed credentials')
    test_real_connection(root, work, 'configuration recovery')
    print('PASS real encrypted backup, configuration restore, recovery and commit', flush=True)


def exercise_customer_migration(maintenance, selected, version, root, work, original):
    """Real destination transaction with an offline synthetic source snapshot.

    There is no running source, remote shutdown proof or final source meter.
    All fixture credentials are generated privately on the disposable runner.
    """
    from gcp_node.release_update import (
        create_data_snapshot, verify_data_snapshot, prepare_customer_migration,
        apply_customer_migration, _snapshot_collect, _snapshot_meta, _replace,
        SNAPSHOT_MANIFEST, JOURNAL, MAINTENANCE, PROXY_HOLD,
    )
    print('RUN restricted customer migration into real destination', flush=True)
    maintenance.enter()
    require(maintenance.quiesced(), 'migration destination not quiesced')
    parent = work / 'migration'
    parent.mkdir(mode=0o700)
    destination = create_data_snapshot(maintenance, selected, version=version, parent=parent)
    destination_meta = verify_data_snapshot(destination['directory'], destination['manifest_sha256'])
    target_data = read_json(root, 'portal.json')
    require(set(target_data['users']) == {'admin_master'}, 'destination fixture not empty')
    before_bytes = (root / 'portal.json').read_bytes()
    now = int(time.time())
    def customer(used, limit):
        return dict(password=secrets.token_hex(24), used_bytes=used, limit_bytes=limit,
                    ip_limit=0, expires_at=now + 86400, status='active', created_at=now,
                    note='isolated migration fixture', view_nonce=secrets.token_hex(8))
    users = {'ci_migrated': customer(80, 1024 * 1024 * 1024),
             'ci_exhausted': customer(100, 100)}
    source_data = json.loads(before_bytes)
    source_data['token'] = secrets.token_hex(32)
    source_data['auth_hash'] = secrets.token_hex(32)
    source_data['api_key'] = secrets.token_hex(24)
    source_data['users']['admin_master']['password'] = secrets.token_hex(24)
    source_data['users'].update(users)
    source_data['usage_meter'] = {
        'totals': {'ci_migrated': {'hysteria': 100}, 'ci_exhausted': {'hysteria': 100}},
        'adjustments': {'ci_migrated': -20, 'ci_exhausted': 0}, 'sources': {},
    }
    files = _snapshot_collect(root)
    files['portal.json'] = (json.dumps(source_data).encode('utf-8'), files['portal.json'][1])
    source = parent / 'synthetic-source'
    source.mkdir(mode=0o700)
    for name, (payload, _) in files.items():
        path = source / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _replace(path, payload, 0o600)
    manifest = json.dumps(_snapshot_meta(files, destination_meta['release']),
                          sort_keys=True, separators=(',', ':')).encode('ascii')
    _replace(source / SNAPSHOT_MANIFEST, manifest, 0o600)
    source_digest = hashlib.sha256(manifest).hexdigest()
    verify_data_snapshot(source, source_digest)
    candidate = prepare_customer_migration(source, source_digest, destination['directory'],
                                           destination['manifest_sha256'], parent)
    require(candidate['customer_count'] == 2 and candidate['recorded_used_bytes'] == 180,
            'migration plan lost recorded usage')
    require(candidate['source_shutdown_verified'] is False and
            candidate['source_final_usage_verified'] is False, 'source fixture overclaimed evidence')
    args = dict(version=version, source=source, source_sha256=source_digest,
                destination=destination['directory'], destination_sha256=destination['manifest_sha256'],
                candidate=candidate['directory'], candidate_sha256=candidate['manifest_sha256'],
                migration_at=candidate['migration_at'])
    try:
        apply_customer_migration(maintenance, selected, **args)
    except PermissionError:
        pass
    else:
        raise RuntimeError('migration accepted without source isolation acknowledgement')
    require((root / 'portal.json').read_bytes() == before_bytes, 'rejected migration wrote live data')
    result = apply_customer_migration(maintenance, selected, source_isolated=True, **args)
    require(result['migration_state'] == 'review_pending' and (root / JOURNAL).exists(),
            'migration journal missing')
    try:
        maintenance.leave(selected, version=version)
    except RuntimeError:
        pass
    else:
        raise RuntimeError('uncommitted migration permitted service resumption')
    apply_customer_migration(maintenance, selected, recover=True, **args)
    require((root / 'portal.json').read_bytes() == before_bytes and not (root / JOURNAL).exists(),
            'migration rollback did not restore destination exactly')
    apply_customer_migration(maintenance, selected, source_isolated=True, **args)
    migrated = read_json(root, 'portal.json')
    require(all(migrated['users'][uid] == user for uid, user in users.items()),
            'customer records changed in migration')
    require(migrated['usage_meter']['totals']['ci_migrated']['hysteria'] == 100 and
            migrated['usage_meter']['adjustments']['ci_migrated'] == -20,
            'historical usage components changed')
    require(credential_state(root) == original, 'destination identity changed')
    result = apply_customer_migration(maintenance, selected, commit=True, source_isolated=True,
                                      target_reviewed=True, **args)
    require(result['migration_state'] == 'committed_held' and maintenance.quiesced(),
            'migration commit did not retain maintenance')
    maintenance.leave(selected, version=version)
    maintenance.resume_portal(selected, version=version)
    released = maintenance.release_proxies(selected, version=version)
    require(released['previously_active_proxies'] == ['hysteria-server.service'],
            'unexpected migration resumption scope')
    cmd('/usr/bin/systemctl', 'start', 'hysteria-server.service')
    require(not any(os.path.lexists(root / n) for n in (MAINTENANCE, JOURNAL, PROXY_HOLD)),
            'migration left unfinished operation')
    test_real_connection(root, work, 'migrated customer', user_id='ci_migrated')
    denied = json_request(target_data['port'], '/auth',
                          body={'auth': users['ci_exhausted']['password'],
                                'addr': '127.0.0.1:12346', 'tx': 0})
    require(denied.get('ok') is False, 'migrated exhausted account accepted')
    persisted = read_json(root, 'portal.json')
    require(persisted['users']['ci_migrated']['used_bytes'] >= 80 and
            persisted['users']['ci_exhausted']['used_bytes'] >= 100,
            'migrated historical usage reset on service restart')
    require(credential_state(root) == original, 'migration changed destination credentials')
    print('PASS real destination migration, rollback, customer authentication and quota denial', flush=True)


def exercise_orphaned_gcp_state(root):
    """Real portal/systemd fail-closed check, without a metadata or billing call."""
    from gcp_node.release_update import http_health
    config = root / 'gcp-node-manager.json'
    state = root / 'gcp-node-manager-state'
    require(not os.path.lexists(config) and not os.path.lexists(state),
            'unexpected GCP fixture state')
    require(subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet',
                           'hysteria-server.service'], capture_output=True).returncode == 0,
            'core must be active before GCP fault injection')
    state.mkdir(mode=0o700)
    # An orphaned directory alone must be treated as uncertain evidence.
    # Never manufacture a verified GCP identity on a non-GCP runner.
    def tripped():
        portal = read_json(root, 'portal.json')
        suspension = portal.get('traffic_suspend', {})
        status = cmd('/usr/bin/systemctl', 'show', '--property=ActiveState',
                     '--property=Job', 'hysteria-server.service').decode('utf-8')
        fields = dict(line.split('=', 1) for line in status.splitlines() if '=' in line)
        stopped = fields.get('ActiveState') in ('inactive', 'failed') and fields.get('Job') in ('', '0')
        return (suspension.get('suspended') is True and
                'gcp_quota' in suspension.get('reasons', []) and stopped)
    wait_for(tripped, 'orphaned GCP state stops real service', timeout=45)
    require(http_health(read_json(root, 'portal.json')['port']), 'GCP fault stopped portal')
    require(not os.path.lexists(config), 'GCP fault silently recreated configuration')
    # A service-only restart is not a full VM reboot. The portal must retain
    # the persisted stop reason and continue enforcing it after restart.
    cmd('/usr/bin/systemctl', 'restart', 'hysteria-portal.service')
    wait_for(lambda: http_health(read_json(root, 'portal.json')['port']),
             'portal healthy after restart', timeout=45)
    require(tripped(), 'portal restart lost GCP suspension')
    print('PASS orphaned GCP state stops real core and survives portal restart', flush=True)
    unit = 'hysteria-server.service'
    gate = cmd('/usr/bin/systemctl', 'show', '--property=ExecStartPre', '--value', unit)
    require(b'enforce_optional_startup_guard' in gate, 'migrated core guard not loaded')
    try:
        result = subprocess.run(['/usr/bin/systemctl', 'start', unit],
                                capture_output=True, timeout=45)
        require(result.returncode != 0, 'migrated core started with orphaned GCP state')
    finally:
        cmd('/usr/bin/systemctl', 'stop', unit)
    require(tripped(), 'migrated guard lost persisted suspension')
    print('PASS migrated historical core refuses startup with orphaned GCP state', flush=True)


def exercise_fresh_core_guard(root, maintenance):
    """Verify the current installer's real core pre-start gate, not a drop-in fixture."""
    from gcp_node.release_update import http_health
    unit = 'hysteria-server.service'
    config = root / 'gcp-node-manager.json'
    state = root / 'gcp-node-manager-state'
    require(not os.path.lexists(config) and not os.path.lexists(state),
            'unexpected fresh-install GCP policy')
    installed = cmd('/usr/bin/systemctl', 'show', '--property=ExecStartPre',
                    '--value', unit)
    require(b'enforce_startup_guard' in installed, 'installed core boot guard missing')
    cmd('/usr/bin/systemctl', 'stop', unit)
    require(maintenance._stopped(maintenance._show(unit)), 'core not stopped for guard test')
    state.mkdir(mode=0o700)
    try:
        result = subprocess.run(['/usr/bin/systemctl', 'start', unit],
                                capture_output=True, timeout=45)
        require(result.returncode != 0, 'fresh core started with orphaned GCP state')
        # A failed ExecStartPre can schedule a retry. Cancel that job after
        # verifying the refusal; do not hide a successful start or reset it.
        require(maintenance._show(unit)['ActiveState'] != 'active',
                'fresh core running despite startup refusal')
    finally:
        cmd('/usr/bin/systemctl', 'stop', unit)
    require(maintenance._stopped(maintenance._show(unit)), 'refused core not quiescent')
    def persisted():
        suspension = read_json(root, 'portal.json').get('traffic_suspend', {})
        return suspension.get('suspended') is True and 'gcp_quota' in suspension.get('reasons', [])
    wait_for(persisted, 'fresh core GCP suspension persisted', timeout=45)
    require(http_health(read_json(root, 'portal.json')['port']), 'fresh core guard stopped portal')
    require(not os.path.lexists(config), 'fresh core guard reconstructed policy')
    print('PASS current signed fresh install: real core boot gate refuses orphaned GCP state', flush=True)


def exercise_gost_security(root, work, stage):
    """Real GOST service; all client/target traffic is confined to this runner.

    The test uses an RFC 5737 address assigned only to loopback so the service's
    private-address ingress filter remains intact. The outer ingress fence
    stays active. The fixture config is not a portal API end-to-end test.
    """
    from portal import PRIVATE_REJECT_RULES, GOST_PRIVATE_BYPASS, GOST_PUBLIC_RESOLVER, GOST_PUBLIC_DNS
    address = '192.0.2.10'
    unit = 'gost.service'
    require(not os.path.lexists(root / 'gost.yml'), 'unexpected GOST configuration')
    cmd('/usr/sbin/ip', 'address', 'add', address + '/32', 'dev', 'lo')
    try:
        username, password = secrets.token_hex(12), secrets.token_hex(24)
        ports = set()
        while len(ports) < 3:
            ports.add(free_port(socket.SOCK_STREAM, outside_hopping=True))
        port, socks_port, tls_port = sorted(ports)
        services = []
        for name, listen_port, handler, listener in (
            ('ci-http', port, 'http', {'type': 'tcp'}),
            ('ci-socks', socks_port, 'socks5', {'type': 'tcp'}),
            ('ci-https', tls_port, 'http', {'type': 'tls', 'tls': {
                'certFile': str(root / 'gost-cert/cert.pem'),
                'keyFile': str(root / 'gost-cert/key.pem')}}),
        ):
            services.append({'name': name, 'addr': address + ':' + str(listen_port),
                             'handler': {'type': handler, 'auth': {
                                 'username': username, 'password': password}},
                             'listener': listener, 'bypass': GOST_PRIVATE_BYPASS,
                             'resolver': GOST_PUBLIC_RESOLVER})
        config = {
            'services': services,
            'resolvers': [{'name': GOST_PUBLIC_RESOLVER,
                           'nameservers': [{'addr': addr} for addr in GOST_PUBLIC_DNS]}],
            'bypasses': [{'name': GOST_PRIVATE_BYPASS,
                          'matchers': list(PRIVATE_REJECT_RULES) + [
                              'localhost', '*.localhost', 'metadata.google.internal',
                              'metadata.google.internal.', 'metadata.goog',
                              'metadata.goog.', '*.google.internal']}]}
        (root / 'gost.yml').write_text(json.dumps(config))
        (root / 'gost.yml').chmod(0o600)
        with (work / 'gost-install.log').open('wb') as log:
            result = subprocess.run(['/bin/bash', str(stage / 'install.sh'), 'gost-install'],
                                    cwd=stage, stdin=subprocess.DEVNULL, stdout=log,
                                    stderr=subprocess.STDOUT, timeout=300)
        require(result.returncode == 0, 'product GOST installation failed')
        require(subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet', unit],
                               capture_output=True).returncode == 0, 'GOST not active')
        auth = base64.b64encode((username + ':' + password).encode('ascii')).decode('ascii')
        wrong = base64.b64encode((username + ':wrong').encode('ascii')).decode('ascii')

        tls_cert = ssl.PEM_cert_to_DER_cert((root / 'gost-cert/cert.pem').read_text())
        tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # Trust only the generated test certificate via an exact DER pin.
        # This context is confined to the disposable local acceptance fixture.
        tls_context.check_hostname = False
        tls_context.verify_mode = ssl.CERT_NONE

        def connect(target, target_port, credential, *, tls=False):
            sock = socket.create_connection((address, tls_port if tls else port), timeout=8,
                                            source_address=(address, 0))
            try:
                if tls:
                    sock = tls_context.wrap_socket(sock, server_hostname='gost-proxy')
                    require(sock.getpeercert(binary_form=True) == tls_cert,
                            'GOST HTTPS test certificate mismatch')
                host = target + ':' + str(target_port)
                headers = ['CONNECT ' + host + ' HTTP/1.1', 'Host: ' + host]
                if credential is not None:
                    headers.append('Proxy-Authorization: Basic ' + credential)
                sock.sendall(('\r\n'.join(headers) + '\r\n\r\n').encode('ascii'))
                response = b''
                while b'\r\n\r\n' not in response and len(response) < 16384:
                    chunk = sock.recv(1)
                    if not chunk:
                        break
                    response += chunk
                if not response:
                    return sock, None
                status = response.split(b'\r\n', 1)[0].split()
                require(len(status) >= 2 and status[0].startswith(b'HTTP/'),
                        'invalid GOST HTTP proxy response')
                return sock, int(status[1])
            except BaseException:
                sock.close()
                raise

        def no_connection(target, message):
            target.settimeout(1)
            try:
                accepted, _ = target.accept()
            except TimeoutError:
                return
            accepted.close()
            raise RuntimeError(message)

        with socket.socket() as target:
            target.bind((address, 0))
            target.listen(4)
            destination = target.getsockname()[1]
            for credential in (None, wrong):
                sock, code = connect(address, destination, credential)
                with sock:
                    require(code == 407, 'GOST accepted missing or wrong credentials')
                no_connection(target, 'unauthenticated request reached target')
            sock, code = connect(address, destination, auth)
            with sock:
                require(code == 200, 'valid GOST HTTP CONNECT rejected')
                target.settimeout(5)
                accepted, _ = target.accept()
                with accepted:
                    accepted.settimeout(5)
                    accepted.sendall(b'isolated-gost-ci')
                    require(sock.recv(16, socket.MSG_WAITALL) == b'isolated-gost-ci',
                            'GOST tunnel data did not arrive')
        with socket.socket() as target:
            target.bind(('127.0.0.1', 0))
            target.listen(1)
            try:
                sock, code = connect('127.0.0.1', target.getsockname()[1], auth)
            except (OSError, ValueError):
                # A connection refusal/closure is acceptable only if the
                # protected target itself received no connection.
                pass
            else:
                with sock:
                    require(code != 200, 'GOST accepted protected destination')
            no_connection(target, 'GOST reached protected loopback listener')
        print('PASS real GOST HTTP CONNECT: valid auth, missing/wrong auth denial, loopback destination denial', flush=True)
        # Exercise TLS transport as well as HTTP authentication.
        with socket.socket() as target:
            target.bind((address, 0))
            target.listen(4)
            destination = target.getsockname()[1]
            for credential in (None, wrong):
                sock, code = connect(address, destination, credential, tls=True)
                with sock:
                    require(code == 407, 'HTTPS proxy accepted invalid credentials')
                no_connection(target, 'unauthenticated HTTPS reached target')
            sock, code = connect(address, destination, auth, tls=True)
            with sock:
                require(code == 200, 'valid HTTPS proxy authentication failed')
                target.settimeout(5)
                accepted, _ = target.accept()
                with accepted:
                    accepted.sendall(b'tls-gost-ci')
                    received = b''
                    while len(received) < 11:
                        chunk = sock.recv(11 - len(received))
                        if not chunk:
                            break
                        received += chunk
                    require(received == b'tls-gost-ci',
                            'HTTPS proxy data transfer failed')
        with socket.socket() as target:
            target.bind(('127.0.0.1', 0))
            target.listen(1)
            try:
                sock, code = connect('127.0.0.1', target.getsockname()[1], auth, tls=True)
            except OSError:
                pass
            else:
                with sock:
                    require(code != 200, 'HTTPS proxy accepted protected destination')
            no_connection(target, 'HTTPS proxy reached protected loopback listener')
        print('PASS real GOST HTTPS CONNECT: pinned TLS, auth and destination denial', flush=True)

        def socks_connect(target, target_port, credential):
            sock = socket.create_connection((address, socks_port), timeout=8,
                                            source_address=(address, 0))
            try:
                sock.sendall(b'\x05\x01\x02' if credential is not None else b'\x05\x01\x00')
                method = sock.recv(2, socket.MSG_WAITALL)
                if credential is None:
                    require(method != b'\x05\x00', 'SOCKS5 accepted no-auth method')
                    return sock, False
                require(method == b'\x05\x02', 'SOCKS5 user/password method missing')
                user = username.encode('ascii')
                secret = credential.encode('ascii')
                sock.sendall(b'\x01' + bytes([len(user)]) + user + bytes([len(secret)]) + secret)
                response = sock.recv(2, socket.MSG_WAITALL)
                if credential != password:
                    require(response != b'\x01\x00', 'SOCKS5 accepted incorrect password')
                    return sock, False
                require(response == b'\x01\x00', 'SOCKS5 rejected valid credentials')
                sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(target)
                             + target_port.to_bytes(2, 'big'))
                header = sock.recv(4, socket.MSG_WAITALL)
                if not header:
                    return sock, False
                require(len(header) == 4 and header[0] == 5, 'invalid SOCKS5 response')
                if header[1] != 0:
                    return sock, False
                atyp = header[3]
                if atyp == 1:
                    size = 4
                elif atyp == 4:
                    size = 16
                elif atyp == 3:
                    raw = sock.recv(1, socket.MSG_WAITALL)
                    require(len(raw) == 1, 'incomplete SOCKS5 bound address')
                    size = raw[0]
                else:
                    raise RuntimeError('invalid SOCKS5 bound address type')
                require(len(sock.recv(size + 2, socket.MSG_WAITALL)) == size + 2,
                        'incomplete SOCKS5 bound address')
                return sock, True
            except BaseException:
                sock.close()
                raise

        with socket.socket() as target:
            target.bind((address, 0))
            target.listen(4)
            destination = target.getsockname()[1]
            for credential in (None, 'wrong'):
                sock, accepted = socks_connect(address, destination, credential)
                with sock:
                    require(not accepted, 'SOCKS5 accepted invalid credentials')
                no_connection(target, 'unauthenticated SOCKS5 reached target')
            sock, accepted = socks_connect(address, destination, password)
            with sock:
                require(accepted, 'valid SOCKS5 tunnel rejected')
                target.settimeout(5)
                peer, _ = target.accept()
                with peer:
                    peer.sendall(b'socks-gost-ci')
                    require(sock.recv(13, socket.MSG_WAITALL) == b'socks-gost-ci',
                            'SOCKS5 proxy data transfer failed')
        with socket.socket() as target:
            target.bind(('127.0.0.1', 0))
            target.listen(1)
            try:
                sock, accepted = socks_connect('127.0.0.1', target.getsockname()[1], password)
            except OSError:
                pass
            else:
                with sock:
                    require(not accepted, 'SOCKS5 accepted protected destination')
            no_connection(target, 'SOCKS5 reached protected loopback listener')
        print('PASS real GOST SOCKS5: user/password auth, data transfer, destination denial', flush=True)
    finally:
        # Stop before removing the address; outer cleanup retains its fence
        # if the service cannot be stopped.
        if os.path.lexists('/etc/systemd/system/gost.service'):
            cmd('/usr/bin/systemctl', 'stop', unit)
        cmd('/usr/sbin/ip', 'address', 'del', address + '/32', 'dev', 'lo')


def exercise_xray_security(root, work):
    """Real pinned Xray core and product routing/config transaction.

    Test VMess TCP, VMess WebSocket/TLS, VLESS Encryption/TLS and Reality.
    All protocol targets, including the Reality TLS fixture, are local.
    This does not exercise the Web management endpoint.
    """
    from portal import (install_xray_binary, write_xray_unit,
                        add_private_network_guard, apply_xray_config_transaction,
                        vmess_clients, vmess_uuid_for_user, VMESS_INBOUND_TAG,
                        vlessenc_clients, reality_uuid_for_user, VLESSENC_INBOUND_TAG,
                        generate_vless_encryption_pair, reality_clients, REALITY_INBOUND_TAG)
    unit = 'xray.service'
    binary = '/usr/local/bin/xray'
    address = '192.0.2.11'
    require(not os.path.lexists(root / 'xray.json') and not os.path.lexists(binary)
            and not os.path.lexists('/etc/systemd/system/xray.service'),
            'unexpected pre-existing Xray installation')
    cmd('/usr/sbin/ip', 'address', 'add', address + '/32', 'dev', 'lo')
    decoy = None
    try:
        ok, _ = install_xray_binary()
        require(ok, 'official checksum-verified Xray installation failed')
        write_xray_unit()
        server_port = free_port(socket.SOCK_STREAM, outside_hopping=True)
        uid = vmess_uuid_for_user('admin_master')
        clients = vmess_clients(read_json(root, 'portal.json'))
        require(any(c['id'] == uid for c in clients), 'master VMess fixture not eligible')
        # An ephemeral CA signs a distinct leaf with a DNS SAN. Neither
        # key nor CA is installed into the system trust store.
        ca = work / 'xray-ca.pem'
        ca_key = work / 'xray-ca-key.pem'
        leaf = work / 'xray-leaf.pem'
        leaf_key = work / 'xray-leaf-key.pem'
        csr = work / 'xray-leaf.csr'
        ext = work / 'xray-leaf.ext'
        dns_name = 'vmess-ci.invalid'
        ws_path = '/ci-' + secrets.token_hex(12)
        cmd('/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-subj', '/CN=isolated-xray-ci-ca', '-days', '1',
            '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-keyout', str(ca_key), '-out', str(ca))
        cmd('/usr/bin/openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
            '-subj', '/CN=' + dns_name, '-keyout', str(leaf_key), '-out', str(csr))
        ext.write_text('basicConstraints=critical,CA:FALSE\n'
                       'keyUsage=critical,digitalSignature,keyEncipherment\n'
                       'extendedKeyUsage=serverAuth\n'
                       'subjectAltName=DNS:' + dns_name + '\n')
        cmd('/usr/bin/openssl', 'x509', '-req', '-in', str(csr),
            '-CA', str(ca), '-CAkey', str(ca_key), '-CAcreateserial',
            '-days', '1', '-extfile', str(ext), '-out', str(leaf))
        ca_key.unlink()
        cmd('/usr/bin/openssl', 'verify', '-CAfile', str(ca), '-verify_hostname',
            dns_name, str(leaf))

        config = add_private_network_guard({
            'log': {'loglevel': 'warning'},
            'inbounds': [{'tag': VMESS_INBOUND_TAG, 'listen': '127.0.0.1',
                          'port': server_port, 'protocol': 'vmess',
                          'settings': {'clients': clients}}],
            'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
        })
        try:
            apply_xray_config_transaction(config, enable=False)
        except Exception as error:
            # Never copy configuration, command stdout or generated credentials
            # into persistent Actions logs.
            raise RuntimeError('real Xray config transaction failed: ' + type(error).__name__) from None

        def active():
            return subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet', unit],
                                  capture_output=True, timeout=5).returncode == 0

        require(active(), 'Xray not active after product config transaction')

        @contextlib.contextmanager
        def client(identity, *, transport='tcp', trust=True, hostname=None,
                   path_override=None, encryption_override=None,
                   reality_key_override=None, short_id_override=None):
            port = free_port(socket.SOCK_STREAM)
            client_config = {
                'log': {'loglevel': 'warning'},
                'inbounds': [{'listen': '127.0.0.1', 'port': port, 'protocol': 'socks',
                              'settings': {'auth': 'noauth', 'udp': False}}],
                'outbounds': [{'protocol': 'vmess',
                               'settings': {'vnext': [{'address': '127.0.0.1',
                                   'port': server_port,
                                   'users': [{'id': identity, 'security': 'auto'}]}]}}],
            }
            if transport == 'vlessenc':
                client_config['outbounds'][0]['protocol'] = 'vless'
                client_config['outbounds'][0]['settings']['vnext'][0]['users'] = [{
                    'id': identity, 'encryption': encryption_override or encryption,
                }]
            if transport == 'reality':
                client_config['outbounds'][0]['protocol'] = 'vless'
                client_config['outbounds'][0]['settings']['vnext'][0]['users'] = [{
                    'id': identity, 'encryption': 'none', 'flow': 'xtls-rprx-vision',
                }]
                client_config['outbounds'][0]['streamSettings'] = {
                    'network': 'tcp', 'security': 'reality',
                    'realitySettings': {'serverName': hostname or dns_name,
                                        'fingerprint': 'chrome',
                                        'password': reality_key_override or public_key,
                                        'shortId': short_id_override or short_id},
                }
            if transport in ('ws', 'vlessenc'):
                tls = {'serverName': hostname or dns_name, 'disableSystemRoot': True}
                if trust:
                    tls['certificates'] = [{'usage': 'verify', 'certificateFile': str(ca)}]
                stream = {'network': 'ws' if transport == 'ws' else 'tcp',
                          'security': 'tls', 'tlsSettings': tls}
                if transport == 'ws':
                    stream['wsSettings'] = {'path': path_override or ws_path}
                client_config['outbounds'][0]['streamSettings'] = stream
            path = work / 'xray-client.json'
            path.write_text(json.dumps(client_config))
            path.chmod(0o600)
            with (work / 'xray-client.log').open('wb') as log:
                process = subprocess.Popen([binary, 'run', '-c', str(path)],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                    env={'PATH': '/usr/bin:/bin', 'HOME': str(work)})
                try:
                    def ready():
                        if process.poll() is not None:
                            raise RuntimeError('Xray test client exited early')
                        with socket.create_connection(('127.0.0.1', port), timeout=1):
                            return True
                    wait_for(ready, 'Xray client local SOCKS listener')
                    yield port
                    require(process.poll() is None, 'Xray test client exited')
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=5)
                    path.unlink(missing_ok=True)

        @contextlib.contextmanager
        def request(port, destination, target_port):
            sock = socket.create_connection(('127.0.0.1', port), timeout=5)
            try:
                sock.sendall(b'\x05\x01\x00')
                require(sock.recv(2, socket.MSG_WAITALL) == b'\x05\x00',
                        'Xray local SOCKS negotiation failed')
                if destination == 'localhost':
                    encoded = b'\x03\x09localhost'
                else:
                    encoded = b'\x01' + socket.inet_aton(destination)
                sock.sendall(b'\x05\x01\x00' + encoded + target_port.to_bytes(2, 'big'))
                header = sock.recv(4, socket.MSG_WAITALL)
                if len(header) != 4 or header[0] != 5 or header[1] != 0:
                    yield None
                    return
                if header[3] in (1, 4):
                    size = 4 if header[3] == 1 else 16
                elif header[3] == 3:
                    length = sock.recv(1, socket.MSG_WAITALL)
                    require(len(length) == 1, 'missing SOCKS bound address length')
                    size = length[0]
                else:
                    raise RuntimeError('invalid SOCKS address type')
                require(len(sock.recv(size + 2, socket.MSG_WAITALL)) == size + 2,
                        'incomplete SOCKS bound address')
                yield sock
            finally:
                sock.close()

        def deny(port, destination, targets):
            try:
                with request(port, destination, targets[0].getsockname()[1]) as sock:
                    # SOCKS success can precede the real VMess remote result;
                    # send data and independently verify no target connection.
                    if sock is not None:
                        sock.sendall(b'isolated-denial-probe')
                        sock.settimeout(2)
                        try:
                            sock.recv(1)
                        except OSError:
                            pass
            except OSError:
                pass
            for target in targets:
                target.settimeout(1)
                try:
                    accepted, _ = target.accept()
                except TimeoutError:
                    continue
                accepted.close()
                raise RuntimeError('denied Xray request reached test target')

        for transport in ('tcp', 'ws', 'vlessenc', 'reality'):
            if transport == 'ws':
                config['inbounds'][0]['streamSettings'] = {
                    'network': 'ws', 'security': 'tls',
                    'tlsSettings': {'serverName': dns_name, 'certificates': [{
                        'certificateFile': str(leaf), 'keyFile': str(leaf_key)}]},
                    'wsSettings': {'path': ws_path},
                }
                config['inbounds'][0]['sniffing'] = {
                    'enabled': True, 'destOverride': ['http', 'tls', 'quic']}
                try:
                    apply_xray_config_transaction(config, enable=False)
                except Exception as error:
                    raise RuntimeError('real Xray WS/TLS transaction failed: ' + type(error).__name__) from None
                require(active(), 'Xray WS/TLS service not active')
            if transport == 'vlessenc':
                decryption, encryption = generate_vless_encryption_pair()
                _, unrelated_encryption = generate_vless_encryption_pair()
                require(encryption != unrelated_encryption, 'test keys unexpectedly identical')
                uid = reality_uuid_for_user('admin_master')
                clients = vlessenc_clients(read_json(root, 'portal.json'))
                require(any(c['id'] == uid for c in clients), 'master VLESS fixture not eligible')
                config['inbounds'][0] = {
                    'tag': VLESSENC_INBOUND_TAG, 'listen': '127.0.0.1',
                    'port': server_port, 'protocol': 'vless',
                    'settings': {'clients': clients, 'decryption': decryption},
                    'streamSettings': {
                        'network': 'tcp', 'security': 'tls',
                        'tlsSettings': {'serverName': dns_name, 'certificates': [{
                            'certificateFile': str(leaf), 'keyFile': str(leaf_key)}]},
                    },
                    'sniffing': {'enabled': True, 'destOverride': ['http', 'tls', 'quic']},
                }
                try:
                    apply_xray_config_transaction(config, enable=False)
                except Exception as error:
                    raise RuntimeError('real VLESS Encryption transaction failed: ' +
                                       type(error).__name__) from None
                require(active(), 'VLESS Encryption service not active')
            if transport == 'reality':
                def key_pair():
                    output = cmd(binary, 'x25519').decode('ascii')
                    private, public = '', ''
                    for line in output.splitlines():
                        if 'PrivateKey:' in line:
                            private = line.split('PrivateKey:', 1)[1].strip()
                        elif 'Password (PublicKey):' in line or 'PublicKey:' in line:
                            public = line.split(':', 1)[1].strip()
                    require(bool(private and public), 'Xray X25519 test key generation failed')
                    return private, public

                private_key, public_key = key_pair()
                _, unrelated_public_key = key_pair()
                require(public_key != unrelated_public_key, 'test public keys unexpectedly identical')
                short_id = secrets.token_hex(4)
                unrelated_short_id = ('0' if short_id[0] != '0' else '1') + short_id[1:]
                decoy_port = free_port(socket.SOCK_STREAM)
                # No third-party target: use a local TLS 1.3 fixture whose
                # certificate and hostname were verified above.
                with (work / 'xray-local-tls.log').open('wb') as log:
                    fixture = Path(os.environ['HY2_CI_REALITY_TLS_FIXTURE'])
                    require(fixture.is_file() and not fixture.is_symlink(),
                            'local TLS fixture binary missing')
                    decoy = subprocess.Popen([
                        str(fixture), '127.0.0.1:' + str(decoy_port), str(leaf), str(leaf_key)],
                        stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
                tls_context = ssl.create_default_context(cafile=str(ca))
                tls_context.minimum_version = ssl.TLSVersion.TLSv1_3
                tls_context.set_alpn_protocols(['h2'])
                def tls_ready():
                    if decoy.poll() is not None:
                        raise RuntimeError('local Reality TLS fixture exited early')
                    with socket.create_connection(('127.0.0.1', decoy_port), timeout=2) as raw:
                        with tls_context.wrap_socket(raw, server_hostname=dns_name) as secured:
                            return (secured.version() == 'TLSv1.3' and
                                    secured.selected_alpn_protocol() == 'h2')
                wait_for(tls_ready, 'local Reality TLS fixture')
                print('PASS local Reality TLS 1.3 / HTTP2 fixture', flush=True)
                clients = reality_clients(read_json(root, 'portal.json'))
                uid = reality_uuid_for_user('admin_master')
                require(any(c['id'] == uid for c in clients), 'master Reality fixture not eligible')
                config['inbounds'][0] = {
                    'tag': REALITY_INBOUND_TAG, 'listen': '127.0.0.1',
                    'port': server_port, 'protocol': 'vless',
                    'settings': {'clients': clients, 'decryption': 'none'},
                    'streamSettings': {'network': 'tcp', 'security': 'reality',
                                       'realitySettings': {
                                           'show': False, 'dest': '127.0.0.1:' + str(decoy_port),
                                           'xver': 0, 'serverNames': [dns_name],
                                           'privateKey': private_key, 'shortIds': [short_id]}},
                    'sniffing': {'enabled': True, 'destOverride': ['http', 'tls', 'quic']},
                }
                try:
                    apply_xray_config_transaction(config, enable=False)
                except Exception as error:
                    raise RuntimeError('real Reality transaction failed: ' +
                                       type(error).__name__) from None
                require(active(), 'Reality service not active')
                print('PASS Reality configuration preflight and service start', flush=True)
            with socket.socket() as target:
                target.bind((address, 0))
                target.listen(4)
                with client(uid, transport=transport) as port:
                    with request(port, address, target.getsockname()[1]) as sock:
                        require(sock is not None, 'valid VMess CONNECT failed')
                        sock.sendall(b'vmess-request')
                        target.settimeout(5)
                        try:
                            peer, _ = target.accept()
                        except TimeoutError:
                            raise RuntimeError('Xray ' + transport + ' authenticated target connection timed out') from None
                        with peer:
                            peer.settimeout(5)
                            require(peer.recv(13, socket.MSG_WAITALL) == b'vmess-request',
                                    'real VMess request data mismatch')
                            peer.sendall(b'vmess-response')
                            require(sock.recv(14, socket.MSG_WAITALL) == b'vmess-response',
                                    'real VMess response data mismatch')
                with client(str(uuid.uuid4()), transport=transport) as port:
                    deny(port, address, [target])
                if transport == 'ws':
                    for options in ({'trust': False}, {'hostname': 'wrong-ci.invalid'},
                                    {'path_override': '/invalid-ci-path'}):
                        with client(uid, transport=transport, **options) as port:
                            deny(port, address, [target])
                    print('PASS real Xray VMess WS/TLS: untrusted CA, wrong hostname and wrong path denied', flush=True)
                if transport == 'vlessenc':
                    for options in ({'trust': False}, {'hostname': 'wrong-ci.invalid'},
                                    {'encryption_override': unrelated_encryption}):
                        with client(uid, transport=transport, **options) as port:
                            deny(port, address, [target])
                    print('PASS real Xray VLESS Encryption: unrelated key, untrusted CA and wrong hostname denied', flush=True)
                if transport == 'reality':
                    for options in ({'reality_key_override': unrelated_public_key},
                                    {'short_id_override': unrelated_short_id}):
                        with client(uid, transport=transport, **options) as port:
                            deny(port, address, [target])
                    require(decoy.poll() is None, 'local Reality TLS fixture exited')
                    print('PASS real Xray Reality: unrelated key and short ID denied', flush=True)
            with client(uid, transport=transport) as port, contextlib.ExitStack() as stack:
                ipv4 = stack.enter_context(socket.socket())
                ipv4.bind(('127.0.0.1', 0))
                ipv4.listen(2)
                targets = [ipv4]
                # Cover localhost resolving to either address family. A hosted
                # runner with IPv6 disabled is not treated as a dual-stack pass.
                if socket.has_ipv6:
                    try:
                        ipv6 = stack.enter_context(socket.socket(socket.AF_INET6))
                        ipv6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                        ipv6.bind(('::1', ipv4.getsockname()[1]))
                        ipv6.listen(2)
                        targets.append(ipv6)
                    except OSError:
                        pass
                deny(port, '127.0.0.1', targets)
                deny(port, 'localhost', targets)
            require(active(), 'Xray service failed during acceptance')
            label = {'vlessenc': 'VLESS Encryption/TLS', 'reality': 'Reality'}.get(
                transport, 'VMess ' + transport.upper())
            print('PASS real Xray ' + label +
                  ': bidirectional transfer, wrong UUID denial, literal and localhost destination denial', flush=True)

        # Invalid candidate must never replace the known working config.
        before = (root / 'xray.json').read_bytes()
        invalid = json.loads(before)
        invalid['inbounds'][0]['protocol'] = 'invalid-ci-fixture'
        try:
            apply_xray_config_transaction(invalid, enable=False)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('invalid Xray candidate was accepted')
        require((root / 'xray.json').read_bytes() == before and active(),
                'invalid Xray candidate damaged working configuration')
        print('PASS real Xray invalid candidate preflight preserves active configuration', flush=True)
    finally:
        if decoy is not None and decoy.poll() is None:
            decoy.terminate()
            try:
                decoy.wait(timeout=5)
            except subprocess.TimeoutExpired:
                decoy.kill()
                decoy.wait(timeout=5)
        if os.path.lexists('/etc/systemd/system/xray.service'):
            cmd('/usr/bin/systemctl', 'stop', unit)
        cmd('/usr/sbin/ip', 'address', 'del', address + '/32', 'dev', 'lo')


def exercise_singbox_security(root, work):
    """Both product sing-box services on the fenced disposable hosted runner."""
    from portal import (
        install_singbox, ANYTLS_BINARY, ANYTLS_UNIT_CONTENT, TUIC_UNIT_CONTENT,
        ANYTLS_SERVICE, TUIC_SERVICE, anytls_users, tuic_users,
        build_anytls_config, build_tuic_config, apply_anytls_config,
        sync_anytls_users, sync_tuic_users,
    )
    address = '192.0.2.12'
    services = (ANYTLS_SERVICE, TUIC_SERVICE)
    require(not os.path.lexists(ANYTLS_BINARY), 'unexpected pre-existing sing-box binary')
    for service, filename in zip(services, ('anytls.json', 'tuic.json')):
        require(not os.path.lexists(root / filename) and
                not os.path.lexists(Path('/etc/systemd/system') / (service + '.service')),
                'unexpected existing sing-box configuration or unit')
    cmd('/usr/sbin/ip', 'address', 'add', address + '/32', 'dev', 'lo')
    try:
        ok, install_message = install_singbox()
        if not ok:
            # Log only fixed categories, not raw exception details or URLs.
            if install_message.startswith('取不到 sing-box 最新版本信息'):
                category = 'official metadata unavailable or invalid'
            elif '官方 SHA256' in install_message:
                category = 'official digest unavailable'
            elif install_message.startswith('下载 sing-box 失败'):
                category = 'download or integrity or extraction failure'
            elif '版本' in install_message:
                category = 'version validation failure'
            else:
                category = 'other installation failure'
            raise RuntimeError('official checksum-verified sing-box installation failed: ' + category)
        print('PASS sing-box verified binary installation; pinned metadata fallback=' +
              str('固定版本' in install_message), flush=True)
        ca = work / 'singbox-ca.pem'
        ca_key = work / 'singbox-ca-key.pem'
        leaf = work / 'singbox-leaf.pem'
        leaf_key = work / 'singbox-leaf-key.pem'
        csr = work / 'singbox-leaf.csr'
        ext = work / 'singbox-leaf.ext'
        name = 'singbox-ci.invalid'
        cmd('/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-subj', '/CN=isolated-singbox-ca', '-days', '1',
            '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-keyout', str(ca_key), '-out', str(ca))
        cmd('/usr/bin/openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
            '-subj', '/CN=' + name, '-keyout', str(leaf_key), '-out', str(csr))
        ext.write_text('basicConstraints=critical,CA:FALSE\n'
                       'keyUsage=critical,digitalSignature,keyEncipherment\n'
                       'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:' + name + '\n')
        cmd('/usr/bin/openssl', 'x509', '-req', '-in', str(csr),
            '-CA', str(ca), '-CAkey', str(ca_key), '-CAcreateserial',
            '-days', '1', '-extfile', str(ext), '-out', str(leaf))
        ca_key.unlink()
        cmd('/usr/bin/openssl', 'verify', '-CAfile', str(ca), '-verify_hostname', name, str(leaf))
        data = read_json(root, 'portal.json')
        # Synthetic eligible customer plus the actual test master. Do not
        # modify portal.json or the product's live customer state.
        customer = dict(data['users']['admin_master'], status='active',
                        used_bytes=0, limit_bytes=0, expires_at=None)
        from portal import user_access_allowed
        require(user_access_allowed(customer), 'synthetic sing-box customer not eligible')
        data['users']['ci_aux_customer'] = customer
        modes = {
            'anytls': (ANYTLS_SERVICE, ANYTLS_UNIT_CONTENT, anytls_users,
                       build_anytls_config, sync_anytls_users, socket.SOCK_STREAM),
            'tuic': (TUIC_SERVICE, TUIC_UNIT_CONTENT, tuic_users,
                     build_tuic_config, sync_tuic_users, socket.SOCK_DGRAM),
        }
        for protocol, (service, unit_text, users_fn, builder, _, socktype) in modes.items():
            section = {'enabled': True, 'secret': secrets.token_hex(32), 'sni': name,
                       'port': free_port(socktype, outside_hopping=True)}
            data[protocol + '_config'] = section
            users = users_fn(data)
            require(any(user['name'] == 'ci_aux_customer' for user in users),
                    'test customer not eligible for ' + protocol)
            config = builder(section, users, str(leaf), str(leaf_key))
            # Restrict fixture ingress further than the normal public unit.
            config['inbounds'][0]['listen'] = '127.0.0.1'
            unit_path = Path('/etc/systemd/system') / (service + '.service')
            unit_path.write_text(unit_text)
            unit_path.chmod(0o644)
            cmd('/usr/bin/systemctl', 'daemon-reload')
            try:
                apply_anytls_config(config, root / (protocol + '.json'), service=service)
            except Exception as error:
                raise RuntimeError(protocol + ' config transaction failed: ' +
                                   type(error).__name__) from None
            print('PASS ' + protocol + ' product configuration and real service start', flush=True)

        def active(service):
            return subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet', service],
                                  capture_output=True, timeout=5).returncode == 0

        @contextlib.contextmanager
        def client(protocol, user, *, wrong_password=False, trust=True):
            port = free_port(socket.SOCK_STREAM)
            tls = {'enabled': True, 'server_name': name}
            if trust:
                tls['certificate_path'] = str(ca)
            outbound = {'type': protocol, 'tag': 'test-out',
                        'server': '127.0.0.1',
                        'server_port': data[protocol + '_config']['port'],
                        'password': 'wrong-ci-password' if wrong_password else user['password'],
                        'tls': tls}
            if protocol == 'tuic':
                outbound.update(uuid=user['uuid'], congestion_control='bbr')
                tls['alpn'] = ['h3']
            config = {'log': {'level': 'warn'},
                      'inbounds': [{'type': 'socks', 'listen': '127.0.0.1',
                                    'listen_port': port}],
                      'outbounds': [outbound],
                      'route': {'final': 'test-out'}}
            path = work / 'singbox-client.json'
            path.write_text(json.dumps(config))
            path.chmod(0o600)
            with (work / 'singbox-client.log').open('wb') as log:
                proc = subprocess.Popen([ANYTLS_BINARY, 'run', '-c', str(path)],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                    env={'PATH': '/usr/bin:/bin', 'HOME': str(work)})
                try:
                    def ready():
                        if proc.poll() is not None:
                            raise RuntimeError(protocol + ' client exited early')
                        with socket.create_connection(('127.0.0.1', port), timeout=1):
                            return True
                    wait_for(ready, protocol + ' local SOCKS listener')
                    yield port
                    require(proc.poll() is None, protocol + ' client exited')
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=5)
                    path.unlink(missing_ok=True)

        @contextlib.contextmanager
        def request(port, destination, target_port):
            with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
                sock.sendall(b'\x05\x01\x00')
                require(sock.recv(2, socket.MSG_WAITALL) == b'\x05\x00',
                        'sing-box local SOCKS negotiation failed')
                encoded = (b'\x03\x09localhost' if destination == 'localhost'
                           else b'\x01' + socket.inet_aton(destination))
                sock.sendall(b'\x05\x01\x00' + encoded + target_port.to_bytes(2, 'big'))
                header = sock.recv(4, socket.MSG_WAITALL)
                if len(header) != 4 or header[0] != 5 or header[1] != 0:
                    yield None
                    return
                if header[3] in (1, 4):
                    size = 4 if header[3] == 1 else 16
                elif header[3] == 3:
                    raw = sock.recv(1, socket.MSG_WAITALL)
                    require(len(raw) == 1, 'missing SOCKS bound address length')
                    size = raw[0]
                else:
                    raise RuntimeError('invalid SOCKS bound address')
                require(len(sock.recv(size + 2, socket.MSG_WAITALL)) == size + 2,
                        'incomplete SOCKS bound address')
                yield sock

        def deny(port, destination, target):
            try:
                with request(port, destination, target.getsockname()[1]) as sock:
                    if sock is not None:
                        sock.sendall(b'isolated-denial-probe')
                        sock.settimeout(2)
                        try:
                            sock.recv(1)
                        except OSError:
                            pass
            except OSError:
                pass
            target.settimeout(1)
            try:
                peer, _ = target.accept()
            except TimeoutError:
                return
            peer.close()
            raise RuntimeError('denied sing-box request reached target')

        def transfer(protocol, user, target):
            with client(protocol, user) as port:
                with request(port, address, target.getsockname()[1]) as sock:
                    require(sock is not None, protocol + ' valid CONNECT rejected')
                    sock.sendall(b'aux-request')
                    target.settimeout(5)
                    try:
                        peer, _ = target.accept()
                    except TimeoutError:
                        raise RuntimeError(protocol + ' authenticated target connection timed out') from None
                    with peer:
                        peer.settimeout(5)
                        require(peer.recv(11, socket.MSG_WAITALL) == b'aux-request',
                                protocol + ' request data mismatch')
                        peer.sendall(b'aux-response')
                        require(sock.recv(12, socket.MSG_WAITALL) == b'aux-response',
                                protocol + ' response data mismatch')

        # Both services must remain active throughout independent tests.
        credentials = {}
        with socket.socket() as target:
            target.bind((address, 0))
            target.listen(4)
            for protocol, (service, _, users_fn, _, sync, _) in modes.items():
                users = {user['name']: user for user in users_fn(data)}
                credentials[protocol] = users
                user = users['ci_aux_customer']
                transfer(protocol, user, target)
                for options in ({'wrong_password': True}, {'trust': False}):
                    with client(protocol, user, **options) as port:
                        deny(port, address, target)
                with socket.socket() as protected:
                    protected.bind(('127.0.0.1', 0))
                    protected.listen(2)
                    with client(protocol, user) as port:
                        deny(port, '127.0.0.1', protected)
                        deny(port, 'localhost', protected)
                before = (root / (protocol + '.json')).read_bytes()
                invalid = json.loads(before)
                invalid['inbounds'][0]['type'] = 'invalid-ci-fixture'
                try:
                    apply_anytls_config(invalid, root / (protocol + '.json'), service=service)
                except (RuntimeError, ValueError, subprocess.SubprocessError):
                    pass
                else:
                    raise RuntimeError(protocol + ' invalid candidate accepted')
                require((root / (protocol + '.json')).read_bytes() == before and
                        all(active(unit) for unit in services),
                        'invalid candidate disturbed active sing-box services')
                print('PASS real ' + protocol + ': verified TLS, data transfer, wrong password, untrusted CA, protected destination and invalid candidate', flush=True)
            data['users']['ci_aux_customer']['status'] = 'disabled'
            for protocol, (service, _, _, _, sync, _) in modes.items():
                require(sync(root, data, force_ids=('ci_aux_customer',)),
                        protocol + ' revocation did not update configuration')
                require(all(active(unit) for unit in services),
                        'revocation interrupted another sing-box service')
                with client(protocol, credentials[protocol]['ci_aux_customer']) as port:
                    deny(port, address, target)
                transfer(protocol, credentials[protocol]['admin_master'], target)
                print('PASS real ' + protocol + ': revoked customer denied, master retained', flush=True)
    finally:
        for service in services:
            if Path('/etc/systemd/system', service + '.service').exists():
                cmd('/usr/bin/systemctl', 'stop', service)
        cmd('/usr/sbin/ip', 'address', 'del', address + '/32', 'dev', 'lo')


def exercise_portal_http(root):
    """Real local HTTP authentication and customer management acceptance."""
    portal = read_json(root, 'portal.json')
    access = read_json(root, 'portal-access.json')
    prefix = '/' + portal['token'] + '/'
    quota_path = prefix + 'gcp-traffic-quota'
    local_quota_path = prefix + 'node-traffic-quota'
    proxy_path = prefix + 'proxy-services'
    credentials = base64.b64encode(
        (access['username'] + ':' + access['password']).encode('utf-8')).decode('ascii')

    def request(method, path, *, body=None, headers=None, timeout=8):
        # The product limits ordinary web requests to 50 per rolling second.
        # This sequential functional acceptance is not a load test; allow
        # at most 20 requests per second, leaving headroom for other local
        # probes. Do not retry HTTP 429 or weaken any status assertions.
        time.sleep(0.05)
        connection = http.client.HTTPConnection('127.0.0.1', portal['port'], timeout=timeout)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            payload = response.read(2 * 1024 * 1024 + 1)
            require(len(payload) <= 2 * 1024 * 1024, 'oversized portal test response')
            return response.status, dict(response.getheaders()), payload
        finally:
            connection.close()

    for path in (quota_path, local_quota_path, proxy_path):
        code, _, _ = request('GET', path)
        require(code == 401, 'anonymous management read was not denied')
        code, _, _ = request('GET', path, headers={'Authorization': 'Basic invalid'})
        require(code == 401, 'invalid management credentials were not denied')
    code, _, _ = request('POST', quota_path, body=b'{"action":"invalid-ci-fixture"}',
                         headers={'Content-Type': 'application/json'})
    require(code == 401, 'anonymous management mutation was not denied')
    form = {'username': access['username'], 'password': 'wrong-ci-password'}
    code, headers, _ = request('POST', prefix + 'login', body=urlencode(form),
                               headers={'Content-Type': 'application/x-www-form-urlencoded'})
    require(code == 200 and 'Set-Cookie' not in headers, 'wrong login issued session')
    form['password'] = access['password']
    code, headers, _ = request('POST', prefix + 'login', body=urlencode(form),
                               headers={'Content-Type': 'application/x-www-form-urlencoded',
                                        'X-Forwarded-Proto': 'https'})
    require(code == 302 and 'Set-Cookie' in headers, 'valid portal login failed')
    cookie = headers['Set-Cookie']
    for attr in ('HttpOnly', 'SameSite=Strict', 'Secure', 'Path=' + prefix):
        require(attr in cookie, 'session cookie attribute missing')
    session = {'Cookie': cookie.split(';', 1)[0]}
    for path in (quota_path, local_quota_path, proxy_path):
        code, headers, payload = request('GET', path, headers=session)
        require(code == 200 and json.loads(payload)['ok'] is True,
                'authenticated management read failed')
        require(headers.get('Cache-Control') == 'no-store' and
                headers.get('X-Frame-Options') == 'DENY',
                'management security headers missing')
    code, _, payload = request('GET', quota_path, headers={'Authorization': 'Basic ' + credentials})
    require(code == 200, 'valid management Basic credentials rejected')
    status = json.loads(payload)['quota']
    require(status['enabled'] is False and status['billing_account_remaining_bytes'] is None
            and status['account_scope'] == 'instance_local_only',
            'fresh node misrepresented GCP account evidence')
    code, _, _ = request('POST', quota_path, body=b'{"action":"invalid-ci-fixture"}',
                         headers=dict(session, **{'Content-Type': 'application/json'}))
    require(code == 400, 'invalid management action was not rejected')
    require(not os.path.lexists(root / 'gcp-node-manager.json') and
            not os.path.lexists(root / 'gcp-node-manager-state'),
            'invalid request unexpectedly created GCP policy')
    # An unverified GCP instance cannot be enabled by bypassing the disabled UI.
    code, _, _ = request('POST', quota_path,
                         body=urlencode({'action': 'enable', 'interfaces': 'lo', 'limit_gib': '195'}),
                         headers=dict(session, **{'Content-Type': 'application/x-www-form-urlencoded'}))
    require(code == 409, 'unverified GCP activation was not refused')
    require(not os.path.lexists(root / 'gcp-node-manager.json') and
            not os.path.lexists(root / 'gcp-node-manager-state'),
            'rejected GCP activation created policy or ledger')
    # Verify actual signed update policy, including forced version dispatch.
    # Read-only version checks may fetch official upstream core metadata;
    # this assertion never requires a particular latest core version.
    from gcp_node.release_update import MANAGED
    code_before = {name: hashlib.sha256((root / name).read_bytes()).digest() for name in MANAGED}
    code, _, _ = request('POST', prefix + 'do-upgrade', body='target=portal',
                         headers=dict(session, **{'Content-Type': 'application/x-www-form-urlencoded'}))
    require(code == 409, 'signed node accepted legacy online update')
    require(code_before == {name: hashlib.sha256((root / name).read_bytes()).digest()
                           for name in MANAGED}, 'rejected update changed signed files')
    protocol_reads = ('warp-status', 'reality-status', 'vmess-status', 'vlessenc-status',
                      'anytls-status', 'tuic-status', 'cores-status', 'outbounds/list')
    for name in protocol_reads:
        code, _, _ = request('GET', prefix + name)
        require(code == 401, 'anonymous protocol status read accepted: ' + name)
        code, _, payload = request('GET', prefix + name, headers=session)
        require(code == 200, 'authenticated protocol status read failed: ' + name)
        value = json.loads(payload)
        require(isinstance(value, dict) and value.get('ok') is True,
                'invalid protocol status payload: ' + name)
        if name in ('reality-status', 'vmess-status', 'vlessenc-status', 'anytls-status', 'tuic-status'):
            require(value.get('active') is False and isinstance(value.get('config'), dict),
                    'fresh node advertises an active auxiliary protocol: ' + name)
        if name == 'warp-status':
            require(value.get('installed') is False and value.get('enabled') is False,
                    'fresh node advertises active WARP')
        if name == 'cores-status':
            core = next((item for item in value.get('cores', []) if item.get('id') == 'hysteria'), None)
            require(isinstance(core, dict) and core.get('installed') is True and core.get('state') == 'active',
                    'core status does not match actual running service')
    for name in ('manage-proxy', 'manage-warp', 'manage-amneziawg', 'manage-reality',
                 'manage-vmess', 'manage-vlessenc', 'manage-anytls', 'manage-tuic',
                 'manage-outbounds', 'install-core', 'uninstall-core'):
        code, _, _ = request('POST', prefix + name, body='action=invalid-ci-fixture',
                             headers={'Content-Type': 'application/x-www-form-urlencoded'})
        require(code == 401, 'anonymous protocol mutation accepted: ' + name)
    print('PASS real HTTP protocol status and anonymous mutation rejection', flush=True)

    # Exercise actual management mutations on the disposable current node.
    # Do not persist any fixture credentials in CI output, and do not mutate
    # the administrator or any production account.
    user_id = 'ci_web_' + secrets.token_hex(6)
    password = secrets.token_hex(24)
    before = credential_state(root)
    form_headers = dict(session, **{'Content-Type': 'application/x-www-form-urlencoded'})
    form_data = {'action': 'create', 'user_id': user_id, 'password': password,
                 'duration_days': '2', 'traffic_gb': '1', 'ip_limit': '0',
                 'note': 'isolated management acceptance'}

    def web_user(fields, expected, *, authenticated=True):
        hdr = form_headers if authenticated else {
            'Content-Type': 'application/x-www-form-urlencoded'}
        status, response_headers, _ = request('POST', prefix + 'manage-user',
                                                body=urlencode(fields), headers=hdr)
        require(status == expected,
                'unexpected web user action status: ' + str(status) +
                ' expected=' + str(expected))
        if expected == 302:
            require(response_headers.get('Location') == prefix + '#users',
                    'wrong management redirect')

    def user_record():
        record = read_json(root, 'portal.json')['users'].get(user_id)
        require(isinstance(record, dict), 'managed fixture user missing from disk')
        return record

    def user_auth(expected):
        result = json_request(portal['port'], '/auth', body={
            'auth': password, 'addr': '127.0.0.1:12347', 'tx': 0})
        require(result.get('ok') is expected, 'fixture user authentication mismatch')

    def api_user(action, fields, expected=200, *, authenticated=True):
        headers = {'Content-Type': 'application/json'}
        if authenticated:
            headers['Authorization'] = 'Bearer ' + portal['api_key']
        status, _, payload = request('POST', '/api/v1/users/' + action,
                                     body=json.dumps(fields), headers=headers)
        require(status == expected, 'unexpected user API status for ' + action +
                ': ' + str(status) + ' expected=' + str(expected))
        if expected == 200:
            data = json.loads(payload)
            require(data.get('ok') is True, 'authenticated user API mutation failed')
            return data

    web_user(form_data, 401, authenticated=False)
    require(user_id not in read_json(root, 'portal.json')['users'],
            'anonymous web mutation persisted')
    web_user(dict(form_data, user_id='placeholder'), 400)
    web_user(dict(form_data, duration_days='0'), 400)
    web_user(form_data, 302)
    created = user_record()
    require(created['password'] == password and created['status'] == 'active' and
            created['limit_bytes'] == 1024**3 and created['used_bytes'] == 0 and
            created['ip_limit'] == 0 and
            abs(created['expires_at'] - int(time.time()) - 2 * 86400) < 120,
            'web creation did not persist expected user limits')
    user_auth(True)
    web_user(dict(form_data, password=secrets.token_hex(24), traffic_gb='2'), 409)
    require(all(user_record()[key] == created[key] for key in
                ('password', 'limit_bytes', 'expires_at', 'created_at', 'status')),
            'duplicate web creation changed existing customer')

    api_user('set_status', {'user_id': user_id, 'active': False}, 401,
             authenticated=False)
    require(user_record()['status'] == 'active', 'anonymous API disabled user')
    disabled = api_user('set_status', {'user_id': user_id, 'active': False})
    require(disabled.get('access_revoked') is True and
            disabled.get('changed') is True and user_record()['status'] == 'disabled',
            'disable did not confirm revocation')
    user_auth(False)

    renewed = api_user('renew', {'user_id': user_id, 'extend_days': 1,
                                 'add_traffic_gb': 1})
    record = user_record()
    require(renewed.get('status') == 'disabled' and record['status'] == 'disabled' and
            record['expires_at'] == created['expires_at'] + 86400 and
            record['limit_bytes'] == 2 * 1024**3 and record['password'] == password and
            record['used_bytes'] >= created['used_bytes'],
            'renewal reset quota, identity or disabled status')
    user_auth(False)

    enabled = api_user('set_status', {'user_id': user_id, 'active': True})
    require(enabled.get('changed') is True and user_record()['status'] == 'active',
            'enable did not restore customer')
    user_auth(True)
    web_user({'action': 'delete', 'user_id': 'admin_master'}, 400)
    web_user({'action': 'delete', 'user_id': user_id}, 302)
    require(user_id not in read_json(root, 'portal.json')['users'],
            'deleted fixture user remains on disk')
    user_auth(False)
    web_user({'action': 'delete', 'user_id': user_id}, 404)
    require(credential_state(root) == before, 'management mutation changed node identity')
    require(json_request(portal['port'], '/auth', body={
        'auth': before['master_password'], 'addr': '127.0.0.1:12345', 'tx': 0
    }).get('ok') is True, 'management mutation affected master authentication')
    print('PASS real web customer create/conflict/delete, API disable/renew/enable, '
          'persistent state, master protection and authentication', flush=True)

    # Independent HTTP quota round trip on the fresh-current job only:
    # do not alter the historical upgrade/rollback test's planned start budget.
    if os.environ.get('HY2_CI_EXPECTED_ARCH', 'amd64') == 'amd64':
        def quota_post(fields, expected=200):
            code, _, payload = request('POST', local_quota_path, body=urlencode(fields),
                headers=dict(session, **{'Content-Type': 'application/x-www-form-urlencoded'}), timeout=50)
            require(code == expected, 'unexpected local quota HTTP status: ' + str(code))
            result = json.loads(payload)
            require(result.get('ok') is (expected == 200), 'local quota API outcome mismatch')
            return result

        def core_active():
            return subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet',
                                   'hysteria-server.service'], capture_output=True, timeout=5).returncode == 0

        def local_suspended():
            return 'local_quota' in read_json(root, 'portal.json').get('traffic_suspend', {}).get('reasons', [])

        settings = {'action': 'save', 'enabled': 'true', 'mode': 'users_total',
                    'reset_mode': 'cumulative', 'limit_gb': '1', 'calibrate_used_gb': '0.25'}
        prior = read_json(root, 'portal.json').get('node_traffic_quota')
        quota_post(dict(settings, limit_gb='0'), expected=400)
        require(read_json(root, 'portal.json').get('node_traffic_quota') == prior,
                'invalid HTTP quota changed policy')
        q = quota_post(settings)['quota']
        require(q['enabled'] is True and q['limit_bytes'] == 1024**3
                and q['used_bytes'] >= 256 * 1024**2 and core_active(),
                'valid HTTP quota calibration not reflected')
        q = quota_post(dict(settings, calibrate_used_gb='1'))['quota']
        require(q['tripped'] is True, 'HTTP quota did not trip')
        wait_for(lambda: local_suspended() and not core_active(), 'HTTP quota core stop', timeout=45)
        q = quota_post({'action': 'reset'})['quota']
        require(q['tripped'] is False, 'HTTP quota reset did not clear trip')
        wait_for(lambda: not local_suspended() and core_active(), 'HTTP quota real core recovery', timeout=45)
        quota_post(dict(settings, enabled='false', calibrate_used_gb=''))
        require(read_json(root, 'portal.json')['node_traffic_quota']['enabled'] is False
                and core_active() and not local_suspended(), 'HTTP quota disable left a hold')
        print('PASS real HTTP quota validation, calibration, core stop, reset and recovery', flush=True)

    code, _, _ = request('POST', prefix + 'logout', body=b'', headers=session)
    require(code == 302, 'portal logout failed')
    code, _, _ = request('GET', quota_path, headers=session)
    require(code == 401, 'logged-out cookie remained valid')
    print('PASS real portal HTTP login, cookie attributes, authenticated reads, invalid action, logout and session revocation', flush=True)


def exercise_portal_browser(root):
    """Real Chrome/ChromeDriver, no browser dependencies downloaded by this test.

    Run the browser and driver as the non-root hosted runner user; the parent
    can only communicate with the local driver. No browser screenshot, raw log,
    cookie, page content or fixture credential is persisted to CI artifacts.
    """
    portal = read_json(root, 'portal.json')
    access = read_json(root, 'portal-access.json')
    original = credential_state(root)
    base = 'http://127.0.0.1:' + str(portal['port']) + '/' + portal['token'] + '/'
    uid = 'ci_browser_' + secrets.token_hex(6)
    password = secrets.token_hex(24)
    runner = pwd.getpwnam(os.environ['HY2_CI_BROWSER_USER'])
    require(runner.pw_uid != 0, 'browser must not run as root')
    driver_binary = Path(os.environ['HY2_CI_CHROMEDRIVER'])
    chrome_binary = Path(os.environ['HY2_CI_CHROME'])
    for binary in (driver_binary, chrome_binary):
        require(binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK),
                'hosted browser tool missing')
    port = free_port(socket.SOCK_STREAM)
    proc = subprocess.Popen([
        '/usr/sbin/runuser', '-u', runner.pw_name, '--', str(driver_binary),
        '--port=' + str(port), '--allowed-ips=127.0.0.1', '--log-level=OFF',
    ], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': runner.pw_dir,
             'LANG': 'C.UTF-8'})
    session = None
    phase = 'driver startup'

    def call(method, path, body=None):
        connection = http.client.HTTPConnection('127.0.0.1', port, timeout=15)
        try:
            connection.request(method, path, body=None if body is None else json.dumps(body),
                               headers={'Content-Type': 'application/json'})
            response = connection.getresponse()
            raw = response.read(4 * 1024 * 1024 + 1)
            require(len(raw) <= 4 * 1024 * 1024, 'oversized WebDriver response')
            require(response.status == 200, 'WebDriver command rejected: HTTP ' + str(response.status))
            result = json.loads(raw)
            require(isinstance(result, dict) and 'value' in result, 'invalid WebDriver response')
            return result['value']
        finally:
            connection.close()

    def action(method, path, body=None):
        require(session is not None, 'browser session not initialized')
        return call(method, '/session/' + session + path, body)

    def script(source, *args):
        return action('POST', '/execute/sync', {'script': source, 'args': list(args)})

    def element(selector):
        obj = action('POST', '/element', {'using': 'css selector', 'value': selector})
        identifier = obj.get('element-6066-11e4-a52e-4f735466cecf') if isinstance(obj, dict) else None
        require(isinstance(identifier, str) and identifier and
                all(ch.isalnum() or ch in '.-_' for ch in identifier), 'invalid browser element ID')
        return '/element/' + identifier

    def click(selector):
        # Native WebDriver click still performs the interaction. Center the
        # element first and require its center to be hit-testable, so transient
        # toasts, scroll position and CSS expansion do not intercept it.
        script('const e=document.querySelector(arguments[0]); '
               'if(e) e.scrollIntoView({block:"center",inline:"nearest",behavior:"instant"});', selector)
        wait_for(lambda: script(
            'const e=document.querySelector(arguments[0]); if(!e || e.disabled) return false; '
            'const r=e.getBoundingClientRect(); if(r.width<=0 || r.height<=0) return false; '
            'const x=Math.max(0,r.left)+(Math.min(innerWidth,r.right)-Math.max(0,r.left))/2; '
            'const y=Math.max(0,r.top)+(Math.min(innerHeight,r.bottom)-Math.max(0,r.top))/2; '
            'const hit=document.elementFromPoint(x,y); return !!hit && (hit===e || e.contains(hit));',
            selector) is True, 'browser target hit test', timeout=12)
        action('POST', element(selector) + '/click', {})

    def fill(selector, value):
        path = element(selector)
        action('POST', path + '/clear', {})
        action('POST', path + '/value', {'text': value})

    def exists(selector):
        return script('return document.querySelector(arguments[0]) !== null;', selector) is True

    def visible(selector):
        return script('const e=document.querySelector(arguments[0]); '
                      'return !!e && e.getClientRects().length>0;', selector) is True

    def select_value(selector, value):
        # Set the actual select via its native option and change event, just
        # as a keyboard selection would; verify the accepted option first.
        require(script('const e=document.querySelector(arguments[0]); '
                       'if(!e || !Array.from(e.options).some(o=>o.value===arguments[1])) return false; '
                       'e.value=arguments[1]; e.dispatchEvent(new Event("change",{bubbles:true})); '
                       'return e.value===arguments[1];', selector, value) is True,
                'browser select option unavailable')

    def wait_element(selector, label):
        wait_for(lambda: exists(selector), label, timeout=30)

    def driver_ready():
        if proc.poll() is not None:
            raise RuntimeError('hosted ChromeDriver exited early')
        value = call('GET', '/status')
        return isinstance(value, dict) and value.get('ready') is True

    try:
        wait_for(driver_ready, 'local ChromeDriver', timeout=20)
        phase = 'browser session'
        value = call('POST', '/session', {'capabilities': {'alwaysMatch': {
            'browserName': 'chrome',
            'acceptInsecureCerts': False,
            'goog:loggingPrefs': {'browser': 'ALL'},
            'goog:chromeOptions': {'binary': str(chrome_binary), 'args': [
                '--headless=new', '--window-size=1440,1000', '--disable-dev-shm-usage',
                '--disable-background-networking', '--disable-sync', '--no-first-run',
                '--proxy-server=http://127.0.0.1:1', '--proxy-bypass-list=127.0.0.1',
            ]},
        }}})
        candidate = value.get('sessionId') if isinstance(value, dict) else None
        require(isinstance(candidate, str) and candidate.isascii() and candidate.isalnum(),
                'invalid WebDriver session ID')
        session = candidate
        action('POST', '/timeouts', {'pageLoad': 30000, 'script': 10000, 'implicit': 0})
        phase = 'desktop login and tab navigation'
        action('POST', '/url', {'url': base})
        wait_element('form.login-form', 'real browser login form')
        fill('#username', access['username'])
        fill('#password', access['password'])
        click('form.login-form button[type="submit"]')
        wait_element('[data-tab="users"]', 'real browser dashboard')
        require(script('return window.innerWidth >= 1000;') is True, 'desktop viewport not applied')
        click('[data-tab="users"]')
        wait_element('#pane-users.active', 'real users tab activation')

        phase = 'desktop customer creation'
        click('#pane-users details:has(form.js-user-form) > summary')
        fill('#f_uid', uid)
        fill('#f_pwd', password)
        fill('#f_days', '2')
        fill('#f_traffic', '1')
        click('form.js-user-form button[type="submit"]')
        user_button = '.btn-user-connect[data-uid="' + uid + '"]'
        wait_element(user_button, 'created user appears in browser after reload')
        user = read_json(root, 'portal.json')['users'].get(uid)
        require(isinstance(user, dict) and user['password'] == password and
                user['status'] == 'active' and user['limit_bytes'] == 1024**3,
                'browser creation did not persist customer')

        phase = 'desktop user search and status filtering'
        row = 'tr:has(' + user_button + ')'
        fill('#user-search', 'not-found-ci-fixture')
        wait_for(lambda: not visible(row), 'search excludes fixture customer')
        fill('#user-search', uid)
        wait_for(lambda: visible(row), 'search locates fixture customer')
        select_value('#user-filter', 'inactive')
        wait_for(lambda: not visible(row), 'inactive filter excludes active fixture')
        select_value('#user-filter', 'active')
        wait_for(lambda: visible(row), 'active filter restores fixture')
        select_value('#user-filter', 'all')
        action('POST', element('#user-search') + '/clear', {})
        phase = 'desktop customer connection modal'
        click(user_button)
        wait_element('#user-modal.show #um-uri', 'real asynchronous connection modal')
        require(script('return document.querySelector("#um-uri").value.startsWith("hysteria2://");')
                is True, 'browser connection link missing')
        require(exists('#user-modal.show #um-body .qr-frame svg'), 'browser QR code missing')
        click('#um-close')
        wait_for(lambda: not exists('#user-modal.show'), 'modal closes')

        phase = 'desktop node quota settings and actual service cutoff'
        def local_policy():
            return read_json(root, 'portal.json').get('node_traffic_quota', {})

        def service_state():
            return subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet',
                                   'hysteria-server.service'], capture_output=True,
                                  timeout=5).returncode == 0

        def local_hold():
            return 'local_quota' in read_json(root, 'portal.json').get('traffic_suspend', {}).get('reasons', [])

        def quota_message(kind):
            return exists('#nq-msg.' + kind) and script(
                'return !document.querySelector("#btn-nq-save").disabled && '
                '!document.querySelector("#btn-nq-reset").disabled;') is True

        require(service_state() and not local_hold(), 'unexpected initial core suspension')
        click('#btn-nq-refresh')
        wait_for(lambda: quota_message('ok'), 'quota initial read')
        phase = 'quota settings expansion'
        click('#btn-nq-toggle-settings')
        wait_for(lambda: visible('#nq-settings-panel') and script(
            'return document.querySelector("#btn-nq-toggle-settings").getAttribute("aria-expanded")==="true";')
            is True, 'quota settings accessible expansion')
        phase = 'quota enable switch'
        require(script('return document.querySelector("#nq-enabled").checked===false;') is True,
                'fixture quota must initially be disabled')
        click('label[for="nq-enabled"] .nq-switch-track')
        require(script('return document.querySelector("#nq-enabled").checked===true;') is True,
                'quota enable label did not toggle native checkbox')
        select_value('#nq-mode', 'users_total')
        select_value('#nq-reset-mode', 'cumulative')
        require(not visible('#nq-reset-day-wrap'), 'cumulative mode did not hide monthly fields')
        phase = 'quota invalid limit rejection'
        fill('#nq-limit-gb', '0')
        before_invalid = local_policy()
        click('#btn-nq-save')
        wait_for(lambda: quota_message('err'), 'zero quota UI rejection')
        require(local_policy() == before_invalid, 'invalid UI quota persisted')
        phase = 'quota valid calibration persistence'
        fill('#nq-limit-gb', '1')
        fill('#nq-calibrate-gb', '0.25')
        click('#btn-nq-save')
        wait_for(lambda: quota_message('ok') and local_policy().get('enabled') is True,
                 'valid quota settings persisted', timeout=45)
        q = local_policy()
        require(q.get('mode') == 'users_total' and q.get('reset_mode') == 'cumulative'
                and q.get('limit_bytes') == 1024**3
                and q.get('used_bytes', 0) >= 256 * 1024**2 and service_state(),
                'quota baseline or live service incorrect')
        phase = 'quota calibrated real core cutoff'
        fill('#nq-calibrate-gb', '1')
        click('#btn-nq-save')
        wait_for(lambda: quota_message('ok') and local_hold() and not service_state(),
                 'real service stopped by browser-calibrated quota', timeout=60)
        require(local_policy().get('tripped') is True, 'quota trip was not persisted')
        wait_for(lambda: visible('#nq-trip-notice'), 'browser trip notice')
        phase = 'quota reset cancellation'
        click('#btn-nq-reset')
        wait_element('#custom-confirm-modal.show', 'quota reset confirmation')
        require(script('return document.activeElement.id === "confirm-btn-cancel";') is True,
                'quota reset must initially focus cancellation')
        click('#confirm-btn-cancel')
        wait_for(lambda: not exists('#custom-confirm-modal.show'), 'quota reset cancellation')
        require(local_hold() and not service_state(), 'cancelled reset released quota hold')
        phase = 'quota confirmed reset and service recovery'
        click('#btn-nq-reset')
        wait_element('#custom-confirm-modal.show', 'repeat quota reset confirmation')
        click('#confirm-btn-ok')
        wait_for(lambda: quota_message('ok') and not local_hold() and service_state(),
                 'confirmed reset restores actual core', timeout=60)
        require(local_policy().get('tripped') is False and
                local_policy().get('used_bytes', 1024**3) < 1024**3,
                'quota reset failed to restore headroom')
        phase = 'quota disable and collapse'
        click('label[for="nq-enabled"] .nq-switch-track')
        require(script('return document.querySelector("#nq-enabled").checked===false;') is True,
                'quota disable label did not toggle native checkbox')
        click('#btn-nq-save')
        wait_for(lambda: quota_message('ok') and local_policy().get('enabled') is False,
                 'quota disable after reset', timeout=45)
        require(service_state() and not local_hold(), 'quota disable left unexpected service hold')
        click('#btn-nq-collapse-settings')
        wait_for(lambda: not visible('#nq-settings-panel'), 'quota settings collapse')
        print('PASS real browser quota validation, persisted calibration, real core cutoff, '
              'cancelled reset, confirmed recovery and disable', flush=True)

        phase = 'desktop GCP guard and all management tabs'
        click('#btn-gcp-refresh')
        wait_for(lambda: exists('#gcp-msg.ok') and script(
            'return !document.querySelector("#btn-gcp-refresh").disabled;') is True,
            'GCP status refresh')
        require(script('return document.querySelector("#gcp-used").textContent==="—" && '
                       'document.querySelector("#gcp-remaining").textContent==="—" && '
                       'document.querySelector("#btn-gcp-enable").disabled && '
                       'document.querySelector("#btn-gcp-disable").disabled && '
                       'document.querySelector("#btn-gcp-reset").disabled;') is True,
                'unverified GCP state exposed usable controls or invented usage')
        require(not os.path.lexists(root / 'gcp-node-manager.json') and
                not os.path.lexists(root / 'gcp-node-manager-state'),
                'GCP read created protection state')
        for tab in ('connect', 'proxies', 'reality', 'cores', 'cluster', 'configs'):
            click('[data-tab="' + tab + '"]')
            wait_element('#pane-' + tab + '.active', 'management tab ' + tab)
            require(visible('#pane-' + tab) and script(
                'return document.querySelectorAll(".tab-pane.active").length===1;') is True,
                'incorrect active management pane')
        phase = 'desktop signed update policy and forced refresh'
        wait_for(lambda: script(
            'return document.querySelector("#portal-ver-display").textContent.includes("完整签名发布包");') is True,
            'signed version policy displayed', timeout=50)
        require(not visible('#btn-update-portal'), 'signed node advertised blocked legacy update')
        click('#btn-recheck-update')
        wait_for(lambda: script(
            'return !document.querySelector("#btn-recheck-update").disabled;') is True,
            'forced version refresh completes', timeout=60)
        require(script(
            'return document.querySelector("#portal-ver-display").textContent.includes("完整签名发布包") && '
            'document.querySelector("#update-status-msg").textContent.includes("检测完成");') is True
            and not visible('#btn-update-portal'), 'forced refresh failed or lost signed update policy')
        click('[data-tab="users"]')
        wait_element('#pane-users.active', 'return to users tab')
        print('PASS real browser GCP unavailable controls, all seven tabs and signed update policy', flush=True)

        phase = 'mobile width and deletion cancellation'
        action('POST', '/goog/cdp/execute', {'cmd': 'Emulation.setDeviceMetricsOverride',
               'params': {'width': 390, 'height': 844, 'deviceScaleFactor': 1, 'mobile': False}})
        require(script('return window.innerWidth === 390;') is True, 'narrow viewport not applied')
        require(exists('#pane-users.active'), 'users tab lost after narrow viewport')
        delete_button = 'tr:has(' + user_button + ') form.js-confirm-delete button[type="submit"]'
        click(delete_button)
        wait_element('#custom-confirm-modal.show', 'real delete confirmation')
        require(script('return document.activeElement.id === "confirm-btn-cancel";') is True,
                'dangerous confirmation default focus is not cancel')
        click('#confirm-btn-cancel')
        wait_for(lambda: not exists('#custom-confirm-modal.show'), 'cancel closes confirmation')
        require(exists(user_button) and uid in read_json(root, 'portal.json')['users'],
                'cancelled deletion changed customer state')
        phase = 'mobile confirmed deletion'
        click(delete_button)
        wait_element('#custom-confirm-modal.show', 'repeat delete confirmation')
        click('#confirm-btn-ok')
        wait_for(lambda: exists('#pane-users.active') and not exists(user_button),
                 'confirmed deletion reflected in browser', timeout=30)
        require(uid not in read_json(root, 'portal.json')['users'], 'browser deletion did not persist')
        phase = 'browser logout and console'
        click('form[action$="/logout"] button[type="submit"]')
        wait_element('form.login-form', 'browser logout returns to login')
        action('POST', '/url', {'url': base})
        wait_element('form.login-form', 'logout prevents renewed dashboard access')
        logs = action('POST', '/log', {'type': 'browser'})
        require(isinstance(logs, list), 'invalid browser log response')
        require(not any(isinstance(item, dict) and item.get('level') == 'SEVERE' and
                        item.get('source') in ('javascript', 'security') for item in logs),
                'browser reported JavaScript or security console errors')
        require(credential_state(root) == original, 'browser flow changed node identity')
        print('PASS real Chrome desktop login/create/search/filter/connect-modal, quota recovery, '
              'all management tabs, signed policy, narrow viewport, delete cancel/confirm, logout and console',
              flush=True)
    except Exception as exc:
        # WebDriver and browser diagnostics can contain the private portal URL
        # or input values. Report only a fixed stage and exception type.
        safe_detail = ''
        # Allowlist only fixed assertion labels generated by this fixture.
        # Never emit raw WebDriver errors, page text, cookies or credentials.
        fixed = {
            'browser target hit test', 'quota initial read', 'quota settings accessible expansion',
            'zero quota UI rejection', 'valid quota settings persisted',
            'real service stopped by browser-calibrated quota', 'browser trip notice',
            'quota reset confirmation', 'quota reset cancellation', 'repeat quota reset confirmation',
            'confirmed reset restores actual core', 'quota disable after reset', 'quota settings collapse',
            'GCP status refresh', 'signed version policy displayed', 'forced version refresh completes',
            'unexpected initial core suspension', 'fixture quota must initially be disabled',
            'quota enable label did not toggle native checkbox', 'cumulative mode did not hide monthly fields',
            'invalid UI quota persisted', 'quota baseline or live service incorrect',
            'quota trip was not persisted', 'quota reset must initially focus cancellation',
            'cancelled reset released quota hold', 'quota reset failed to restore headroom',
            'quota disable label did not toggle native checkbox', 'quota disable left unexpected service hold',
            'browser select option unavailable',
        }
        if type(exc) is RuntimeError:
            label = str(exc).removeprefix('timed out: ')
            if label in fixed:
                safe_detail = ': ' + label
        raise RuntimeError('browser acceptance failed at ' + phase + ': ' +
                           type(exc).__name__ + safe_detail) from None
    finally:
        if session is not None:
            try:
                action('DELETE', '')
            except Exception:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def package(path):
    return tuple((Path(path) / name).read_bytes()
                 for name in ('manifest.json', 'bundle.zip', 'manifest.sig'))


def main():
    require(os.environ.get('GITHUB_ACTIONS') == 'true' and
            os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted' and os.geteuid() == 0,
            'authorized GitHub-hosted root runner required')
    require(len(sys.argv) == 7 and Path('/run/systemd/system').is_dir(), 'invalid CI runtime')
    repo, old_path, new_path, public_path, version, mode = sys.argv[1:]
    expected_arch = os.environ.get('HY2_CI_EXPECTED_ARCH', 'amd64')
    actual_arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(os.uname().machine)
    require(actual_arch is not None and actual_arch == expected_arch,
            'native signed lifecycle architecture mismatch')
    print('RUN native signed lifecycle architecture=' + actual_arch, flush=True)
    require(mode in ('lifecycle', 'fresh-current', 'gost-security', 'xray-security', 'singbox-security'), 'invalid test mode')
    sys.path.insert(0, str(Path(repo).resolve(strict=True)))
    from gcp_node.release_install import supervised_install, check_fresh_host, RECEIPT
    from gcp_node.release_stage import stage_release
    from gcp_node.release_update import (PortalUpdate, SystemdMaintenance, offline_validate,
                                         MAINTENANCE, JOURNAL, PROXY_HOLD)
    from gcp_node.signature import verify_signed_bundle
    from gcp_node.release_update import MANAGED
    os.umask(0o077)
    root = Path('/etc/hysteria')
    check_fresh_host()
    old, new = package(old_path), package(new_path)
    public = Path(public_path).read_bytes()
    pin = hashlib.sha256(public).hexdigest()
    old_code = verify_signed_bundle(*old, public, pin, expected_version=version)
    new_code = verify_signed_bundle(*new, public, pin, expected_version=version)
    require(any(old_code[n] != new_code[n] for n in MANAGED), 'no actual managed source change to exercise')
    # A separate early input chain prevents any new external TCP/UDP
    # connections to test listeners. Outbound package downloads are allowed;
    # the production installer's own firewall changes cannot override a
    # drop in this independent base chain. Only this dedicated runner changes.
    fence = 'hy2_lifecycle_' + secrets.token_hex(6)
    fenced = False
    phase = 'ingress isolation'
    try:
        cmd('/usr/sbin/nft', '-f', '-', input=(
            'add table inet ' + fence + '\n'
            'add chain inet ' + fence + ' inbound { type filter hook input priority -100; policy accept; }\n'
            'add rule inet ' + fence + ' inbound iifname != "lo" meta l4proto { tcp, udp } ct state != { established, related } drop\n'
        ).encode('ascii'))
        fenced = True
        with tempfile.TemporaryDirectory(prefix='hy2-live-ci-') as directory:
            work = Path(directory)
            phase = 'signed fresh installation'
            print('RUN ' + phase, flush=True)
            initial = old if mode == 'lifecycle' else new
            stage = stage_release(work, *initial, public, pin, expected_version=version)
            with (work / 'install.log').open('wb') as log:
                def execute(args, **kwargs):
                    return subprocess.run(args, **kwargs, stdin=subprocess.DEVNULL,
                                          stdout=log, stderr=subprocess.STDOUT, timeout=720)
                receipt = supervised_install(stage, initial, public, pin, version=version,
                    inherited={'HY2_CERT_TYPE': '1',
                               'HY2_PORT': str(free_port(socket.SOCK_DGRAM, outside_hopping=True)),
                               'HY2_PASSWORD': secrets.token_hex(24), 'HY2_LOG_LEVEL': 'warn'},
                    execute=execute)
            require(receipt.name == RECEIPT and read_json(stage, RECEIPT)['state'] == 'postflight_passed',
                    'real signed installer did not pass postflight')
            # Ensure the fence survived the installation before further testing.
            require(b'ct state !=' in cmd('/usr/sbin/nft', 'list', 'table', 'inet', fence),
                    'external ingress fence was lost')
            before = credential_state(root)
            test_real_connection(root, work, 'fresh install')
            updater = PortalUpdate(root, public, pin)
            maintenance = SystemdMaintenance(updater)
            if mode == 'singbox-security':
                phase = 'real AnyTLS and TUIC authentication and destination protection'
                exercise_singbox_security(root, work)
                require(b'ct state !=' in cmd('/usr/sbin/nft', 'list', 'table', 'inet', fence),
                        'external ingress fence was lost during sing-box acceptance')
                return
            if mode == 'xray-security':
                phase = 'real Xray protocol authentication and destination protection'
                exercise_xray_security(root, work)
                require(b'ct state !=' in cmd('/usr/sbin/nft', 'list', 'table', 'inet', fence),
                        'external ingress fence was lost during Xray acceptance')
                return
            if mode == 'gost-security':
                phase = 'real GOST authentication and destination protection'
                exercise_gost_security(root, work, stage)
                require(b'ct state !=' in cmd('/usr/sbin/nft', 'list', 'table', 'inet', fence),
                        'external ingress fence was lost during GOST acceptance')
                return
            if mode == 'fresh-current':
                phase = 'current fresh install: dynamic local address guard'
                exercise_local_address_guard()
                phase = 'current fresh install: simultaneous QUIC source addresses'
                exercise_client_ip_limit(root, work)
                phase = 'current fresh install: portal HTTP management'
                exercise_portal_http(root)
                phase = 'current fresh install: real browser management'
                exercise_portal_browser(root)
                phase = 'current fresh install: boot guard'
                exercise_fresh_core_guard(root, maintenance)
                return
            for label, previous, candidate in (('upgrade', old, new), ('rollback', new, old)):
                phase = label + ': reset planned test start budget'
                print('RUN signed ' + label, flush=True)
                reset_planned_lifecycle_budget(maintenance, root,
                                               ('hysteria-server.service', 'hysteria-portal.service'))
                phase = label + ': enter maintenance'
                marker = maintenance.enter()
                require(set(marker['active']) == {'hysteria-server.service', 'hysteria-portal.service'},
                        'unexpected previously active service set')
                require(maintenance.quiesced(), 'actual service quiescence failed')
                phase = label + ': verify and apply signed code'
                result = updater.apply(previous, candidate, previous_version=version,
                    candidate_version=version, quiesced=maintenance.quiesced, validate=offline_validate)
                require(result == hashlib.sha256(candidate[0]).hexdigest(), 'wrong installed release')
                phase = label + ': leave maintenance with proxy hold'
                maintenance.leave(candidate, version=version)
                require((root / PROXY_HOLD).exists(), 'proxy hold missing')
                from gcp_node.release_update import GCP_START_DROPIN, GCP_OPTIONAL_START_DATA
                boot_gate = Path('/etc/systemd/system/hysteria-server.service.d') / GCP_START_DROPIN
                if label == 'upgrade':
                    require(boot_gate.read_bytes() == GCP_OPTIONAL_START_DATA,
                            'historical core startup guard missing after signed upgrade')
                else:
                    require(not os.path.lexists(boot_gate),
                            'obsolete optional guard survived legacy rollback')
                phase = label + ': verify held start refusal'
                held_start = subprocess.run(['/usr/bin/systemctl', 'start', 'hysteria-server.service'],
                                            capture_output=True, timeout=45)
                require(held_start.returncode != 0, 'held core unexpectedly started')
                held_status = lifecycle_unit_status('hysteria-server.service')
                require(held_status['AssertResult'] == 'no' and
                        held_status['Result'] != 'start-limit-hit',
                        'held start did not fail at the systemd assertion')
                # A rejected start must not leave a queued automatic retry.
                # Do not reset or stop the unit here: that would conceal the bug.
                require(maintenance._stopped(maintenance._show('hysteria-server.service')),
                        'held core entered an automatic restart cycle')
                phase = label + ': resume portal'
                maintenance.resume_portal(candidate, version=version)
                phase = label + ': release proxy hold'
                released = maintenance.release_proxies(candidate, version=version)
                require(released['previously_active_proxies'] == ['hysteria-server.service'],
                        'unexpected proxy resumption scope')
                phase = label + ': start released core'
                cmd('/usr/bin/systemctl', 'start', 'hysteria-server.service')
                wait_for(lambda: subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet',
                         'hysteria-server.service'], capture_output=True, timeout=5).returncode == 0,
                         'core service active')
                require(not any(os.path.lexists(root / name) for name in (MAINTENANCE, JOURNAL, PROXY_HOLD)),
                        'unexpected unfinished operation')
                require(credential_state(root) == before, 'host config or credentials changed')
                phase = label + ': real connection and authentication'
                test_real_connection(root, work, label)
                phase = label + ': dynamic local address guard'
                exercise_local_address_guard()
                if label == 'upgrade':
                    if actual_arch == 'arm64':
                        phase = 'native ARM64 real portal HTTP management'
                        exercise_portal_http(root)
                    phase = 'encrypted backup and configuration recovery'
                    exercise_data_recovery(maintenance, candidate, version, root, work, before)
                    phase = 'restricted customer migration'
                    exercise_customer_migration(maintenance, candidate, version, root, work, before)
            print('PASS real signed installation, upgrade and rollback lifecycle (' + actual_arch + ')', flush=True)
            # Reinstall the current signed code before injecting an intentionally
            # unrecoverable test fault. Leave it stopped for runner disposal.
            phase = 'GCP fault acceptance: enter maintenance'
            marker = maintenance.enter()
            require(set(marker['active']) == {'hysteria-server.service', 'hysteria-portal.service'},
                    'unexpected pre-fault active service set')
            phase = 'GCP fault acceptance: signed re-upgrade'
            identifier = updater.apply(old, new, previous_version=version, candidate_version=version,
                                       quiesced=maintenance.quiesced, validate=offline_validate)
            require(identifier == hashlib.sha256(new[0]).hexdigest(), 'wrong pre-fault signed release')
            phase = 'GCP fault acceptance: leave maintenance'
            maintenance.leave(new, version=version)
            phase = 'GCP fault acceptance: resume portal'
            maintenance.resume_portal(new, version=version)
            phase = 'GCP fault acceptance: release proxy hold'
            release = maintenance.release_proxies(new, version=version)
            require(release['previously_active_proxies'] == ['hysteria-server.service'],
                    'unexpected pre-fault proxy release scope')
            unit = 'hysteria-server.service'
            require(maintenance._stopped(maintenance._show(unit)),
                    'proxy not quiescent after hold release')
            require(not any(os.path.lexists(root / n) for n in (MAINTENANCE, JOURNAL, PROXY_HOLD)),
                    'pre-fault maintenance gate remains')
            # The real installed core permits only five starts in 300 seconds.
            # Fresh install, upgrade, configuration recovery, migration and
            # rollback have deliberately exercised five healthy starts in quick
            # succession. Reset only this owned, stopped unit's rate counter
            # after authenticated release. Never reset while a hold is active
            # or retry a failed start; the earlier negative gate test is intact.
            phase = 'GCP fault acceptance: reset planned start budget'
            cmd('/usr/bin/systemctl', 'reset-failed', unit)
            require(maintenance._stopped(maintenance._show(unit)),
                    'reset-failed unexpectedly started proxy')
            phase = 'GCP fault acceptance: start released core'
            result = subprocess.run(['/usr/bin/systemctl', 'start', unit],
                                    capture_output=True, timeout=45)
            if result.returncode:
                status = cmd('/usr/bin/systemctl', 'show', '--property=ActiveState',
                             '--property=SubState', '--property=Result', unit).decode('utf-8')
                # These fixed systemd enum properties contain no credentials.
                print('core start status: ' + '; '.join(status.splitlines()), flush=True)
                raise RuntimeError('released core start failed: exit=' + str(result.returncode))
            phase = 'GCP fault acceptance: verify real baseline'
            require(credential_state(root) == before, 'pre-fault credentials changed')
            test_real_connection(root, work, 'pre-fault baseline')
            phase = 'orphaned GCP state'
            exercise_orphaned_gcp_state(root)
    except Exception as error:
        print('FAIL phase=' + phase + ' class=' + type(error).__name__, file=sys.stderr, flush=True)
        if fenced and mode == 'lifecycle':
            for unit in ('hysteria-server.service', 'hysteria-portal.service'):
                try:
                    print('systemd state ' + unit + ': ' +
                          json.dumps(lifecycle_unit_status(unit), sort_keys=True),
                          file=sys.stderr, flush=True)
                except Exception:
                    print('systemd state unavailable for ' + unit, file=sys.stderr, flush=True)
        if isinstance(error, RuntimeError):
            # Product installer raises specific sanitized errors; do not
            # expose a subprocess's stdout or credentials.
            print(str(error), file=sys.stderr, flush=True)
        raise SystemExit(1) from None
    finally:
        if fenced:
            # No uninstall or cleanup of unrelated host resources. If either
            # stop fails, retain the ingress fence until the runner is destroyed.
            units = ['hysteria-server.service', 'hysteria-portal.service']
            if mode == 'gost-security' and Path('/etc/systemd/system/gost.service').exists():
                units.insert(0, 'gost.service')
            if mode == 'xray-security' and Path('/etc/systemd/system/xray.service').exists():
                units.insert(0, 'xray.service')
            if mode == 'singbox-security':
                for auxiliary in ('hy2-anytls.service', 'hy2-tuic.service'):
                    if Path('/etc/systemd/system', auxiliary).exists():
                        units.insert(0, auxiliary)
            stopped = subprocess.run(['/usr/bin/systemctl', 'stop', *units],
                                     capture_output=True, timeout=45)
            if stopped.returncode == 0:
                cmd('/usr/sbin/nft', 'delete', 'table', 'inet', fence)
            else:
                print('CI cleanup: ingress fence retained', file=sys.stderr)


if __name__ == '__main__':
    main()
