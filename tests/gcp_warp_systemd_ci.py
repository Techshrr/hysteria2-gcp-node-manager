"""Hosted-only real systemd test of both WARP runtime transactions.

Runs uniquely named, harmless sleep services and a timer on a disposable
GitHub-hosted runner. No WARP account, keys, tunnels, proxy, firewall, network
traffic, or production unit is used. Test failures are not retried.
"""
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from recover_warp import runtime_rollback


def ctl(*args, check=True):
    return subprocess.run(['/usr/bin/systemctl', *args], check=check,
                          capture_output=True, text=True, timeout=20)


def state(unit):
    return (ctl('is-enabled', unit, check=False).stdout.strip(),
            ctl('is-active', unit, check=False).stdout.strip())


def extract(source):
    parts = []
    for name in ('warp_private_input', 'warp_private_directory', 'warp_runtime_transaction'):
        match = re.search(r'(?m)^(?P<indent>[ \t]*)' + name +
                          r'\(\) \{\n.*?^(?P=indent)\}', source, re.S)
        if not match:
            raise RuntimeError('missing transaction helper: ' + name)
        parts.append(match.group(0))
    return '\n'.join(parts)


def scenario(source, case):
    base = 'hy2-warp-ci-' + uuid.uuid4().hex
    proxy, watchdog, timer = base + '-proxy.service', base + '-watchdog.service', base + '-watchdog.timer'
    names = (proxy, watchdog, timer)
    units = Path('/etc/systemd/system')
    unit_files = [units / n for n in names]
    for path in unit_files:
        if path.exists() or path.is_symlink():
            raise RuntimeError('fixture unit already exists')
    if any(ctl('show', '-p', 'LoadState', '--value', n, check=False).stdout.strip()
           != 'not-found' for n in names):
        raise RuntimeError('fixture name is already loaded')
    helper = extract(source)
    for original, replacement in zip(('wireproxy.service', 'hy2-warp-watchdog.service',
                                      'hy2-warp-watchdog.timer'), names):
        helper = helper.replace(original, replacement)
    helper = helper.replace('hy2-warp-watchdog.sh', base + '.sh')

    service = ('[Unit]\nDescription=Harmless CI fixture\n[Service]\nType=simple\n'
               'ExecStart=/usr/bin/sleep 600\nRestart=no\n')
    old = (service + '[Install]\nWantedBy=multi-user.target\n',
           service,
           '[Unit]\nDescription=Harmless CI timer\n[Timer]\nOnActiveSec=1h\nUnit='
           + watchdog + '\n[Install]\nWantedBy=timers.target\n')
    with tempfile.TemporaryDirectory(prefix=base + '-') as td:
        root = Path(td)
        wg, binary, templates = (root / n for n in ('wg', 'bin', 'templates'))
        for d in (wg, binary, templates):
            d.mkdir(mode=0o700)
        cfg = wg / 'wp.conf'
        script = binary / (base + '.sh')
        for i, content in enumerate(old):
            (templates / str(i)).write_text(content + '# revision new\n')
        try:
            existing = case.startswith('existing')
            active = case in ('existing-active-failure', 'existing-active-kill')
            if existing:
                cfg.write_text('old\n')
                cfg.chmod(0o600)
                script.write_text('old\n')
                script.chmod(0o755)
                for p, content in zip(unit_files, old):
                    p.write_text(content)
                    p.chmod(0o644)
                ctl('daemon-reload')
                if active:
                    for n in (proxy, timer):
                        ctl('enable', n)
                        ctl('start', n)
                    ctl('start', watchdog)
                expected = [('enabled', 'active'), ('static', 'active'), ('enabled', 'active')] if active else [
                    ('disabled', 'inactive'), ('static', 'inactive'), ('disabled', 'inactive')]
                if [state(n) for n in names] != expected:
                    raise RuntimeError('incorrect original fixture states')
            before = {p: (p.read_bytes(), p.stat().st_mode & 0o777)
                      for p in [cfg, script, *unit_files] if p.exists()}
            action = r'''
set -euo pipefail
ROOT="$1"; CASE="$2"; PROXY="$3"; WATCHDOG="$4"; TIMER="$5"; SCRIPT="$6"
change_runtime() {
    printf 'new\n' > "$ROOT/wg/wp.conf" || return 1
    chmod 600 "$ROOT/wg/wp.conf" || return 1
    printf 'new\n' > "$ROOT/bin/$SCRIPT" || return 1
    chmod 755 "$ROOT/bin/$SCRIPT" || return 1
    local i=0 unit
    for unit in "$PROXY" "$WATCHDOG" "$TIMER"; do
        install -m 644 "$ROOT/templates/$i" "/etc/systemd/system/$unit" || return 1
        i=$((i+1))
    done
    systemctl daemon-reload || return 1
    for unit in "$PROXY" "$TIMER"; do
        systemctl enable "$unit" >/dev/null 2>&1 || return 1
        systemctl restart "$unit" || return 1
        systemctl is-active --quiet "$unit" || return 1
    done
    systemctl restart "$WATCHDOG" || return 1
    printf 'ACTION_REACHED\n'
    if [[ "$CASE" == *-kill ]]; then kill -KILL "$BASHPID"; fi
    [[ "$CASE" == fresh-success ]]
}
warp_runtime_transaction "$ROOT/wg/wp.conf" /etc/systemd/system "$ROOT/bin" change_runtime
'''
            run = subprocess.run(['/bin/bash', '-c', helper + '\n' + action, 'fixture',
                                  td, case, *names, script.name], text=True, capture_output=True,
                                 timeout=120)
            if 'ACTION_REACHED' not in run.stdout:
                raise RuntimeError('actual systemd action was not reached: ' + run.stderr[-500:])
            stages = list(wg.glob('.warp-runtime.*'))
            if case == 'fresh-success':
                if run.returncode or stages or cfg.read_text() != 'new\n' or [state(n) for n in names] != [
                        ('enabled', 'active'), ('static', 'active'), ('enabled', 'active')]:
                    raise RuntimeError('fresh activation failed')
            elif case.endswith('-kill'):
                if not run.returncode or len(stages) != 1:
                    raise RuntimeError('abrupt termination did not preserve recovery stage')
                record = stages[0] / 'recovery.tsv'
                lines = record.read_text().splitlines()
                original_paths = [cfg, unit_files[0], script, unit_files[1], unit_files[2]]
                wanted = ['WARP_RUNTIME_RECOVERY_V1']
                for i, path in enumerate(original_paths):
                    if path in before:
                        payload, mode = before[path]
                        digest = hashlib.sha256(payload).hexdigest()
                        wanted.append(f'file\t{i}\tpresent\t{mode:o}\t{digest}')
                        backup = stages[0] / str(i)
                        if (backup.read_bytes(), backup.stat().st_mode & 0o777) != before[path]:
                            raise RuntimeError('abrupt termination lost original backup')
                    else:
                        wanted.append(f'file\t{i}\tabsent')
                wanted += [f'unit\t{n}\t{enabled}\t{running}'
                           for n, (enabled, running) in zip(names, expected if existing else
                                                            [('absent', 'inactive')] * 3)]
                if record.stat().st_mode & 0o777 != 0o600 or lines != wanted:
                    raise RuntimeError('abrupt termination recovery evidence invalid')
                # Recover the actual killed transaction, not a separate simulated
                # failure. Verify restored original states and archived evidence.
                recovered = runtime_rollback(stages[0], original_paths, units=names,
                    markers=(b'\n', b'[Service]', b'\n', b'[Service]', b'[Timer]'),
                    run=lambda *args: ctl(*args, check=False))
                if recovered['status'] != 'restored' or list(wg.glob('.warp-runtime.*')):
                    raise RuntimeError('explicit recovery did not resolve pending stage')
                if len(list(wg.glob('.warp-recovered.*'))) != 1:
                    raise RuntimeError('original evidence was not archived')
                for path in original_paths:
                    if path in before:
                        if (path.read_bytes(), path.stat().st_mode & 0o777) != before[path]:
                            raise RuntimeError('explicit recovery changed original bytes')
                    elif path.exists() or path.is_symlink():
                        raise RuntimeError('fresh recovery left runtime asset')
                if existing:
                    if [state(n) for n in names] != expected:
                        raise RuntimeError('explicit recovery did not restore prior unit states')
                elif any(ctl('show', '-p', 'LoadState', '--value', n, check=False).stdout.strip()
                         != 'not-found' for n in names):
                    raise RuntimeError('fresh recovery left loaded unit')
                print('PASS explicit recovery from SIGKILL: ' + case, flush=True)
            else:
                if not run.returncode or stages:
                    raise RuntimeError('rollback failed: ' + run.stderr[-500:])
                for p in [cfg, script, *unit_files]:
                    if p in before:
                        if (p.read_bytes(), p.stat().st_mode & 0o777) != before[p]:
                            raise RuntimeError('rollback changed original bytes or mode')
                    elif p.exists() or p.is_symlink():
                        raise RuntimeError('fresh rollback retained fixture file')
                if existing:
                    if [state(n) for n in names] != expected:
                        raise RuntimeError('rollback did not restore actual unit states')
                else:
                    if any(ctl('show', '-p', 'LoadState', '--value', n, check=False).stdout.strip()
                           != 'not-found' for n in names):
                        raise RuntimeError('fresh rollback retained loaded unit')
            print('PASS native systemd WARP transaction: ' + case, flush=True)
        finally:
            # Only the three unique fixture names and the known private fixture
            # directory are removed. No product service/configuration is touched.
            for n in (timer, watchdog, proxy):
                ctl('stop', n, check=False)
                if n != watchdog:
                    ctl('disable', n, check=False)
                ctl('reset-failed', n, check=False)
            for p in unit_files:
                p.unlink(missing_ok=True)
            ctl('daemon-reload')
            for n in names:
                if ctl('show', '-p', 'LoadState', '--value', n, check=False).stdout.strip() != 'not-found':
                    raise RuntimeError('fixture cleanup did not remove loaded unit')


def main():
    if (os.environ.get('GITHUB_ACTIONS') != 'true' or
            os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted' or os.geteuid() != 0 or
            not Path('/run/systemd/system').is_dir()):
        raise SystemExit('requires disposable GitHub-hosted Linux runner with real systemd and root')
    root = Path(__file__).resolve().parents[1]
    for filename in ('install.sh', 'portal.py'):
        source = (root / filename).read_text(encoding='utf-8')
        print('Testing actual transaction helper from ' + filename, flush=True)
        for case in ('fresh-success', 'fresh-failure', 'existing-active-failure',
                     'existing-disabled-failure', 'fresh-kill', 'existing-active-kill'):
            scenario(source, case)


if __name__ == '__main__':
    main()
