"""Execute the actual WARP runtime transaction with isolated files and simulated unit state."""
import os
import hashlib
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which('bash')

def helpers(source):
    bodies = []
    for name in ('warp_private_input', 'warp_private_directory', 'warp_runtime_transaction'):
        match = re.search(r'(?m)^(?P<indent>[ \t]*)' + name
                          + r'\(\) \{\n.*?^(?P=indent)\}', source, re.S)
        if not match:
            raise AssertionError(name)
        bodies.append(match.group(0))
    return '\n'.join(bodies)

FIXTURE = r'''
set -euo pipefail
ROOT="$1"; MODE="$2"
unit_path() { printf '%s/units/%s' "$ROOT" "$1"; }
systemctl() {
    local cmd="$1" unit="${@: -1}" p state
    p="$ROOT/state/$unit"
    printf '%s\n' "$*" >> "$ROOT/trace"
    case "$cmd" in
        show)
            if [[ "$3" == LoadState ]]; then
                if [[ "$MODE" == foreign && "$unit" == wireproxy.service ]]; then echo loaded
                elif [[ -f "$(unit_path "$unit")" ]]; then echo loaded
                else echo not-found; return 1; fi
            elif [[ "$3" == FragmentPath ]]; then
                if [[ "$MODE" == foreign && "$unit" == wireproxy.service ]]; then echo /usr/lib/systemd/system/wireproxy.service
                else unit_path "$unit"; echo; fi
            else return 1; fi ;;
        is-enabled) cat "$p.enabled" ;;
        is-active)
            state=$(cat "$p.active" 2>/dev/null || echo inactive)
            if [[ "$2" != --quiet ]]; then echo "$state"; fi
            [[ "$state" == active ]] ;;
        stop)
            if [[ "$MODE" == stop-fail && "$unit" == hy2-warp-watchdog.timer ]]; then return 1; fi
            echo inactive > "$p.active" ;;
        disable) echo disabled > "$p.enabled" ;;
        enable) echo enabled > "$p.enabled" ;;
        start)
            if [[ "$MODE" == restore-fail && "$unit" == wireproxy.service ]]; then return 1; fi
            echo active > "$p.active" ;;
        daemon-reload) : ;;
        *) return 1 ;;
    esac
}
sync() {
    local count
    count=$(cat "$ROOT/sync-count" 2>/dev/null || echo 0)
    count=$((count+1))
    printf '%s\n' "$count" > "$ROOT/sync-count"
    if [[ "$MODE" == sync-fail || ( "$MODE" == commit-sync-fail && "$count" == 2 ) ||
          ( "$MODE" == rollback-sync-fail && "$count" == 2 ) ]]; then return 1; fi
    command sync "$@"
}
change_runtime() {
    local recovery
    recovery=$(find "$ROOT/wg" -name recovery.tsv -type f)
    [[ -n "$recovery" && "$(stat -c %a "$recovery")" == 600 ]] || return 1
    grep -qx WARP_RUNTIME_RECOVERY_V1 "$recovery" || return 1
    cp "$recovery" "$ROOT/observed-recovery"
    printf new > "$ROOT/wg/wp.conf"
    chmod 600 "$ROOT/wg/wp.conf"
    for unit in wireproxy.service hy2-warp-watchdog.service hy2-warp-watchdog.timer; do
        printf new > "$ROOT/units/$unit"
        chmod 644 "$ROOT/units/$unit"
        echo active > "$ROOT/state/$unit.active"
        if [[ "$unit" == hy2-warp-watchdog.service ]]; then echo static; else echo enabled; fi > "$ROOT/state/$unit.enabled"
    done
    printf new > "$ROOT/bin/hy2-warp-watchdog.sh"
    chmod 755 "$ROOT/bin/hy2-warp-watchdog.sh"
    if [[ "$MODE" == signal ]]; then kill -TERM "$BASHPID"; fi
    [[ "$MODE" == fresh-success || "$MODE" == existing-success || "$MODE" == commit-sync-fail ]]
}
warp_runtime_transaction "$ROOT/wg/wp.conf" "$ROOT/units" "$ROOT/bin" change_runtime
'''

@unittest.skipUnless(BASH and os.name == 'posix', 'requires POSIX Bash')
class WarpRuntimeTransactionTests(unittest.TestCase):
    def test_cases(self):
        names = ('wireproxy.service', 'hy2-warp-watchdog.service', 'hy2-warp-watchdog.timer')
        for source in ('install.sh', 'portal.py'):
            body = helpers((ROOT / source).read_text(encoding='utf-8'))
            for mode in ('fresh-success', 'fresh-fail', 'existing-success', 'existing-fail',
                         'existing-disabled', 'restore-fail', 'stop-fail', 'foreign', 'signal', 'unsafe', 'sync-fail', 'commit-sync-fail', 'rollback-sync-fail'):
                with self.subTest(source=source, mode=mode), tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    for d in ('wg', 'units', 'bin', 'state'):
                        (root / d).mkdir(mode=0o700)
                    files = [root / 'wg/wp.conf', root / 'bin/hy2-warp-watchdog.sh'] + [root / 'units' / x for x in names]
                    if mode not in ('fresh-success', 'fresh-fail', 'signal', 'unsafe'):
                        for i, f in enumerate(files):
                            f.write_text('old')
                            f.chmod(0o600 if i == 0 else 0o644)
                        for x in names:
                            (root / 'state' / f'{x}.active').write_text('inactive' if mode == 'existing-disabled' else 'active')
                            (root / 'state' / f'{x}.enabled').write_text('static' if 'watchdog.service' in x else 'disabled' if mode == 'existing-disabled' else 'enabled')
                    if mode == 'unsafe':
                        files[0].symlink_to(root / 'absent')
                    before = {f: (f.read_bytes(), f.stat().st_mode & 0o777) for f in files if f.is_file()}
                    run = subprocess.run([BASH, '-c', body + '\n' + FIXTURE, 'fixture', td, mode],
                                         text=True, capture_output=True, timeout=15)
                    backups = list((root / 'wg').glob('.warp-runtime.*'))
                    if mode in ('fresh-success', 'existing-success'):
                        self.assertEqual(run.returncode, 0, run.stderr)
                        self.assertTrue(all(f.read_text() == 'new' for f in files))
                        self.assertEqual(backups, [])
                        record = (root / 'observed-recovery').read_text().splitlines()
                        self.assertEqual(record[0], 'WARP_RUNTIME_RECOVERY_V1')
                        self.assertEqual(len(record), 9)
                        if mode == 'fresh-success':
                            self.assertEqual(record[1:6], [f'file\t{i}\tabsent' for i in range(5)])
                            self.assertEqual(record[6:], [f'unit\t{x}\tabsent\tinactive' for x in names])
                        else:
                            digest = hashlib.sha256(b'old').hexdigest()
                            self.assertEqual(record[1:6], [f'file\t{i}\tpresent\t{600 if i == 0 else 644}\t{digest}' for i in range(5)])
                            self.assertEqual(record[6:], [f'unit\t{x}\t{"static" if i == 1 else "enabled"}\tactive' for i, x in enumerate(names)])
                    elif mode in ('restore-fail', 'stop-fail', 'rollback-sync-fail'):
                        self.assertNotEqual(run.returncode, 0)
                        self.assertEqual(len(backups), 1)
                        self.assertIn('rollback incomplete', run.stderr)
                        self.assertEqual((backups[0] / '0').read_bytes(), b'old')
                        record = backups[0] / 'recovery.tsv'
                        self.assertEqual(record.stat().st_mode & 0o777, 0o600)
                        self.assertIn('unit\twireproxy.service\tenabled\tactive', record.read_text())
                        self.assertIn(hashlib.sha256(b'old').hexdigest(), record.read_text())
                    else:
                        self.assertNotEqual(run.returncode, 0, run.stderr)
                        self.assertEqual(backups, [])
                        for f in files:
                            if f in before:
                                self.assertEqual((f.read_bytes(), f.stat().st_mode & 0o777), before[f])
                            elif mode == 'unsafe' and f == files[0]:
                                self.assertTrue(f.is_symlink())
                            else:
                                self.assertFalse(f.exists() or f.is_symlink())
                        if mode in ('existing-fail', 'existing-disabled', 'commit-sync-fail'):
                            for x in names:
                                self.assertEqual((root / 'state' / f'{x}.active').read_text().strip(),
                                                 'inactive' if mode == 'existing-disabled' else 'active')
                                if 'watchdog.service' not in x:
                                    self.assertEqual((root / 'state' / f'{x}.enabled').read_text().strip(),
                                                     'disabled' if mode == 'existing-disabled' else 'enabled')
                    if mode == 'commit-sync-fail':
                        self.assertTrue((root / 'observed-recovery').exists())
                        self.assertGreaterEqual(int((root / 'sync-count').read_text()), 5)
                    if mode == 'sync-fail':
                        self.assertFalse((root / 'observed-recovery').exists())
                        self.assertFalse(any(line.startswith(('stop ', 'disable ', 'enable ', 'start '))
                                             for line in (root / 'trace').read_text().splitlines()))
                    if mode == 'existing-success':
                        trace = (root / 'trace').read_text().splitlines()
                        self.assertLess(trace.index('stop hy2-warp-watchdog.timer'),
                                        trace.index('stop hy2-warp-watchdog.service'))

    def test_unresolved_recovery_stops_reinstallation_without_mutation(self):
        for source in ('install.sh', 'portal.py'):
            text = (ROOT / source).read_text(encoding='utf-8')
            match = re.search(r'(?m)^(?P<indent>[ \t]*)warp_require_clean_recovery\(\) \{\n'
                              r'.*?^(?P=indent)\}', text, re.S)
            self.assertIsNotNone(match, source)
            for mode in ('clean', 'credential-stage', 'runtime-stage', 'migration-backup',
                         'migration-stage', 'dependency-stage', 'dependency-done', 'dangling'):
                with self.subTest(source=source, mode=mode), tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    wg, hy, binary = root / 'wg', root / 'hy', root / 'bin'
                    wg.mkdir(mode=0o700)
                    hy.mkdir(mode=0o700)
                    binary.mkdir(mode=0o700)
                    config = hy / 'config.yaml'
                    config.write_text('original')
                    paths = {
                        'credential-stage': wg / '.wgcf-stage.old',
                        'runtime-stage': wg / '.warp-runtime.old',
                        'migration-backup': hy / 'config.yaml.rollback.old',
                        'migration-stage': hy / 'config.yaml.migrate.old',
                        'dependency-stage': binary / '.warp-deps-stage.old',
                        'dependency-done': binary / '.warp-deps-done.old',
                        'dangling': wg / '.warp-runtime.dangling',
                    }
                    pending = paths.get(mode)
                    if pending is not None:
                        if mode == 'dangling':
                            pending.symlink_to(root / 'absent')
                        else:
                            pending.write_text('recovery fixture')
                    script = match.group(0) + '\n' + r'''
set -euo pipefail
warp_require_clean_recovery "$1" "$2" "$3"
printf 'MUTATION_ALLOWED\n'
'''
                    run = subprocess.run([BASH, '-c', script, 'fixture', str(wg), str(config), str(binary)],
                                         capture_output=True, text=True, timeout=10)
                    if mode == 'clean':
                        self.assertEqual(run.returncode, 0, run.stderr)
                        self.assertIn('MUTATION_ALLOWED', run.stdout)
                    else:
                        self.assertNotEqual(run.returncode, 0)
                        self.assertNotIn('MUTATION_ALLOWED', run.stdout)
                        self.assertIn('recovery data exists', run.stderr)
                        if mode == 'dangling':
                            self.assertTrue(pending.is_symlink())
                        else:
                            self.assertEqual(pending.read_text(), 'recovery fixture')
                    self.assertEqual(config.read_text(), 'original')
            if source == 'install.sh':
                section = text[text.index('install_warp_local_proxy() {'):]
                call = 'warp_require_clean_recovery "$WGCF_DIR" "$HY2_CONFIG"'
            else:
                section = text[text.index("install_warp_sh = r'''"):]
                call = 'warp_require_clean_recovery "$WG_DIR" "$HY2_CONF"'
            self.assertLess(section.index(call), section.index('! -x "$WGCF_BIN"'))

    def test_uninstall_refuses_pending_recovery_before_stopping_any_service(self):
        source = (ROOT / 'install.sh').read_text(encoding='utf-8')
        guard = re.search(r'(?m)^warp_require_clean_recovery\(\) \{\n.*?^\}', source, re.S)
        self.assertIsNotNone(guard)
        # Execute the real uninstall prefix through the first destructive call,
        # with only fixture paths and a simulated shared lock/service operation.
        begin = source.index('uninstall_all() {')
        end = source.index('        systemctl stop hysteria-server', begin)
        prefix = source[begin:end] + '        systemctl stop hysteria-server\n    fi\n}\n'
        self.assertIn('warp_require_clean_recovery /etc/wireguard "$HY2_CONFIG"', prefix)
        for kind in ('clean', 'credential-stage', 'runtime-stage', 'migration-backup',
                     'migration-stage', 'dangling'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                wg, hy = root / 'wg', root / 'hy'
                wg.mkdir(mode=0o700)
                hy.mkdir(mode=0o700)
                config = hy / 'config.yaml'
                config.write_text('original')
                pending = {
                    'credential-stage': wg / '.wgcf-stage.old',
                    'runtime-stage': wg / '.warp-runtime.old',
                    'migration-backup': hy / 'config.yaml.rollback.old',
                    'migration-stage': hy / 'config.yaml.migrate.old',
                    'dangling': wg / '.warp-runtime.dangling',
                }.get(kind)
                if pending:
                    if kind == 'dangling':
                        pending.symlink_to(root / 'absent')
                    else:
                        pending.write_text('recovery fixture')
                script = guard.group(0) + '\n' + prefix.replace('/etc/wireguard', '"$WG_FIXTURE"') + r'''
WG_FIXTURE="$1"
HY2_CONFIG="$2"
AWG_SERVICE="$3/absent-service"
AWG_CONFIG="$3/absent-config"
acquire_installer_core_lock() { printf 'LOCK\n'; }
release_installer_core_lock() { :; }
log_info() { :; }
log_step() { :; }
systemctl() { printf 'MUTATION:%s\n' "$*"; }
uninstall_all
'''
                run = subprocess.run([BASH, '-c', script, 'fixture', str(wg), str(config), td],
                                     input='y\n', text=True, capture_output=True, timeout=10)
                self.assertIn('LOCK', run.stdout)
                self.assertEqual(config.read_text(), 'original')
                if kind == 'clean':
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertIn('MUTATION:stop hysteria-server', run.stdout)
                else:
                    self.assertNotEqual(run.returncode, 0)
                    self.assertNotIn('MUTATION:', run.stdout)
                    self.assertIn('recovery data exists', run.stderr)
                    if kind == 'dangling':
                        self.assertTrue(pending.is_symlink())
                    else:
                        self.assertEqual(pending.read_text(), 'recovery fixture')

    def test_both_installers_use_transaction(self):
        for source in ('install.sh', 'portal.py'):
            text = (ROOT / source).read_text(encoding='utf-8')
            self.assertIn('warp_runtime_transaction "$WP_CFG" /etc/systemd/system /usr/local/bin warp_write_runtime', text)

if __name__ == '__main__':
    unittest.main()
