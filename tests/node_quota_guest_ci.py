"""Ordinary-node quota acceptance, invoked inside the disposable QEMU guest."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from urllib.parse import urlencode


WORK = Path('/root/quota-ci')
NODE = Path('/etc/hysteria')
CORE = 'hysteria-server.service'
WITNESS = Path('/run/node-quota-ci-core-started')
BOOT = Path('/proc/sys/kernel/random/boot_id')
LIMIT = 4 * 1024**2


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*args, check=True):
    return subprocess.run(args, capture_output=True, timeout=45, check=check)


def load(path):
    return json.loads(path.read_bytes())


def active(unit):
    return run('systemctl', 'is-active', '--quiet', unit, check=False).returncode == 0


def wait(predicate, message):
    for _ in range(60):
        if predicate():
            return
        time.sleep(1)
    raise RuntimeError(message)


def install():
    from gcp_node.release import PRODUCT_VERSION
    from gcp_node.release_install import supervised_install
    from gcp_node.release_stage import stage_release
    package = tuple((WORK / name).read_bytes() for name in ('manifest.json', 'bundle.zip', 'manifest.sig'))
    public = (WORK / 'public.der').read_bytes()
    pin = hashlib.sha256(public).hexdigest()
    stage = stage_release(WORK, *package, public, pin, expected_version=PRODUCT_VERSION)
    with (WORK / 'install.log').open('wb') as log:
        def execute(args, **kwargs):
            return subprocess.run(args, **kwargs, stdin=subprocess.DEVNULL, stdout=log,
                                  stderr=subprocess.STDOUT, timeout=900)
        receipt = supervised_install(stage, package, public, pin, version=PRODUCT_VERSION,
                                     inherited={'HY2_CERT_TYPE': '1', 'HY2_PORT': '14453',
                                                'HY2_PASSWORD': secrets.token_hex(24), 'HY2_LOG_LEVEL': 'warn'},
                                     execute=execute)
    check(load(receipt)['state'] == 'postflight_passed', 'signed installation failed postflight')


def quota(**fields):
    data = load(NODE / 'portal.json')
    access = load(NODE / 'portal-access.json')
    auth = base64.b64encode((access['username'] + ':' + access['password']).encode()).decode()
    conn = http.client.HTTPConnection('127.0.0.1', data['port'], timeout=60)
    try:
        conn.request('POST' if fields else 'GET', '/' + data['token'] + '/node-traffic-quota',
                     body=urlencode(fields) if fields else None,
                     headers={'Authorization': 'Basic ' + auth,
                              'Content-Type': 'application/x-www-form-urlencoded'})
        response = conn.getresponse()
        check(response.status == 200, 'quota endpoint returned HTTP ' + str(response.status))
        payload = json.loads(response.read())
        check(payload['ok'] is True, 'quota operation failed')
        return payload['quota']
    finally:
        conn.close()


def arm():
    check(not (NODE / 'gcp-node-manager.json').exists(), 'fixture has a GCP policy')
    check(run('systemctl', 'is-enabled', CORE).stdout.strip() == b'enabled', 'core not enabled at boot')
    dropdir = Path('/etc/systemd/system') / (CORE + '.d')
    dropdir.mkdir(exist_ok=True)
    (dropdir / '99-quota-ci-witness.conf').write_text('[Service]\nExecStartPost=/usr/bin/touch ' + str(WITNESS) + '\n')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'restart', CORE)
    check(WITNESS.is_file() and active(CORE), 'startup witness positive control failed')
    routes = json.loads(run('ip', '-j', '-4', 'route', 'show', 'default').stdout)
    iface, = {row['dev'] for row in routes}
    nic = Path('/sys/class/net') / iface
    check((nic / 'device').exists(), 'default egress has no NIC device')
    tx = int((nic / 'statistics/tx_bytes').read_text())
    result = quota(action='save', mode='iface_tx', enabled='true', reset_mode='cumulative',
                   limit_gb=str(LIMIT / 1024**3))
    check(result['interfaces'] == [iface] and result['limit_bytes'] == LIMIT and
          result['used_bytes'] < LIMIT and not result['tripped'], 'invalid physical TX baseline')
    (WORK / 'baseline.json').write_text(json.dumps(dict(iface=iface, tx=tx, boot=BOOT.read_text())))


def suspended():
    data = load(NODE / 'portal.json')
    state = data.get('traffic_suspend', {})
    return (state.get('suspended') is True and 'local_quota' in state.get('reasons', []) and
            data['node_traffic_quota']['tripped'] is True and not active(CORE))


def verify_stop():
    wait(suspended, 'natural TX never stopped the core')
    baseline = load(WORK / 'baseline.json')
    iface = baseline['iface']
    delta = int((Path('/sys/class/net') / iface / 'statistics/tx_bytes').read_text()) - baseline['tx']
    result = quota()
    check(delta >= 8388608 and result['iface_tx_bytes'] >= LIMIT and result['tripped'],
          'guest NIC or product meter missed transfer')
    print(f"PASS {iface} TX delta={delta}, accounted={result['iface_tx_bytes']}, limit={LIMIT}")


def recover():
    check(BOOT.read_text() != load(WORK / 'baseline.json')['boot'], 'kernel did not reboot')
    # Wait until the boot-time start job has finished, even if its pre-start
    # failed and systemd has scheduled a retry.
    run('systemctl', 'is-system-running', '--wait', check=False)
    check(active('hysteria-portal') and suspended() and not WITNESS.exists(), 'boot escaped quota')
    run('systemctl', 'reset-failed', CORE)
    blocked = run('systemctl', 'start', CORE, check=False)
    check(blocked.returncode != 0 and not WITNESS.exists() and suspended(), 'explicit start escaped quota')
    check(quota()['iface_tx_bytes'] >= LIMIT, 'accounted TX lost across reboot')
    result = quota(action='reset')
    wait(lambda: active(CORE) and WITNESS.is_file(), 'explicit quota reset did not restart core')
    check(not result['tripped'] and 'local_quota' not in result['suspend_reasons'], 'stale local hold')
    print('PASS new kernel boot, core never started, manual start refused, portal reset restored core')


if __name__ == '__main__':
    check(os.geteuid() == 0 and WORK.is_dir() and
          run('systemd-detect-virt', '--vm').stdout.strip() in (b'qemu', b'kvm') and
          Path('/var/lib/cloud/data/instance-id').read_text().strip() == 'node-quota-ci',
          'requires the dedicated disposable QEMU guest')
    os.umask(0o077)
    sys.path.insert(0, str(WORK))
    {'install': install, 'arm': arm, 'suspended': verify_stop, 'recover': recover}[sys.argv[1]]()
