"""Execute both actual WARP credential guards in isolated temporary paths."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which('bash')


@unittest.skipUnless(BASH and os.name == 'posix', 'requires POSIX Bash/stat')
class WarpPrivateInputTests(unittest.TestCase):
    def test_both_installers_reject_unsafe_credentials_without_touching_them(self):
        for path in ('install.sh', 'portal.py'):
            src = (ROOT / path).read_text(encoding='utf-8')
            helpers = []
            for name in ('warp_private_input', 'warp_private_directory'):
                match = re.search(r'(?m)^\s*' + name + r'\(\) \{\n.*?^\s*\}', src, re.S)
                self.assertIsNotNone(match, path)
                helpers.append(match.group(0))
            with self.subTest(path=path), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                good = root / 'good'
                good.write_bytes(b'fixture')
                good.chmod(0o600)
                weak = root / 'weak'
                weak.write_bytes(b'fixture')
                weak.chmod(0o666)
                link = root / 'link'
                link.symlink_to(good)
                dangling = root / 'dangling'
                dangling.symlink_to(root / 'missing')
                hard = root / 'hard'
                os.link(good, hard)
                safe = root / 'safe'
                safe.write_bytes(b'private')
                safe.chmod(0o600)
                fifo = root / 'fifo'
                os.mkfifo(fifo)
                directory = root / 'dir'
                directory.mkdir(mode=0o700)
                writable = root / 'writable'
                writable.mkdir()
                writable.chmod(0o777)
                alias = root / 'alias'
                alias.symlink_to(directory)
                program = '\n'.join(helpers) + '\n' + r'''
set -euo pipefail
cd "$1"
warp_private_input safe
warp_private_input missing
warp_private_directory dir
warp_private_directory missing
for path in good hard weak link dangling fifo dir; do
    if warp_private_input "$path"; then exit 9; fi
done
for path in writable alias safe dangling; do
    if warp_private_directory "$path"; then exit 10; fi
done
'''
                result = subprocess.run([BASH, '-c', program, 'fixture', tmp],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(good.read_bytes(), b'fixture')
                self.assertEqual(safe.stat().st_mode & 0o777, 0o600)
                self.assertEqual(weak.stat().st_mode & 0o777, 0o666)

    def test_both_installers_reject_unsafe_executables(self):
        for path in ('install.sh', 'portal.py'):
            src = (ROOT / path).read_text(encoding='utf-8')
            helpers = []
            for name in ('warp_private_input', 'warp_private_directory', 'warp_executable_input'):
                match = re.search(r'(?m)^\s*' + name + r'\(\) \{\n.*?^\s*\}', src, re.S)
                self.assertIsNotNone(match, path)
                helpers.append(match.group(0))
            with self.subTest(path=path), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for name, mode in (('safe', 0o755), ('weak', 0o777),
                                   ('setuid', 0o4755), ('setgid', 0o2755),
                                   ('shared', 0o755)):
                    f = root / name
                    f.write_bytes(b'fixture')
                    f.chmod(mode)
                os.link(root / 'shared', root / 'hard')
                (root / 'symlink').symlink_to(root / 'safe')
                (root / 'dangling').symlink_to(root / 'absent')
                (root / 'directory').mkdir()
                os.mkfifo(root / 'fifo')
                program = '\n'.join(helpers) + '\n' + r'''
set -euo pipefail
cd "$1"
warp_executable_input safe
warp_executable_input absent
for item in weak setuid setgid shared hard symlink dangling directory fifo; do
    if warp_executable_input "$item"; then exit 12; fi
done
'''
                result = subprocess.run([BASH, '-c', program, 'fixture', tmp],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((root / 'safe').read_bytes(), b'fixture')
                self.assertEqual((root / 'weak').stat().st_mode & 0o777, 0o777)
            start = src.index('install_warp_local_proxy() {') if path == 'install.sh' else src.index("install_warp_sh = r'''")
            section = src[start:]
            self.assertIn('in /usr /usr/local /usr/local/bin; do', section)
            guard = section.index('warp_executable_input "' + chr(36))
            self.assertLess(guard, section.index('! -x "$WGCF_BIN"'))
            self.assertLess(guard, section.index('! -x "$WP_BIN"'))

    def test_required_unit_reports_failures_in_both_installers(self):
        for path in ('install.sh', 'portal.py'):
            src = (ROOT / path).read_text(encoding='utf-8')
            match = re.search(r'(?m)^\s*warp_start_required_unit\(\) \{\n.*?^\s*\}', src, re.S)
            self.assertIsNotNone(match, path)
            for unit in ('wireproxy.service', 'hy2-warp-watchdog.timer'):
                for fail in ('none', 'daemon-reload', 'enable', 'reset-failed', 'restart', 'is-active'):
                    with self.subTest(path=path, unit=unit, fail=fail):
                        program = match.group(0) + '\n' + r'''
set -euo pipefail
systemctl() {
    printf '%s\n' "$1" >> "$TRACE"
    [[ "$1" != "$FAIL" ]]
}
export TRACE="$1" FAIL="$2"
warp_start_required_unit "$3"
'''
                        with tempfile.TemporaryDirectory() as tmp:
                            trace = Path(tmp) / 'calls'
                            result = subprocess.run(
                                [BASH, '-c', program, 'fixture', str(trace), fail, unit],
                                capture_output=True, text=True, timeout=10)
                            stages = ['daemon-reload', 'enable', 'reset-failed', 'restart', 'is-active']
                            if fail in ('none', 'reset-failed'):
                                self.assertEqual(result.returncode, 0, result.stderr)
                                expected = stages
                            else:
                                self.assertNotEqual(result.returncode, 0)
                                expected = stages[:stages.index(fail) + 1]
                            self.assertEqual(trace.read_text().splitlines(), expected)
            start = src.index('install_warp_local_proxy() {') if path == 'install.sh' else src.index("install_warp_sh = r'''")
            section = src[start:]
            self.assertLess(section.index('warp_start_required_unit wireproxy.service'),
                            section.index('warp_start_required_unit hy2-warp-watchdog.timer'))
            if path == 'install.sh':
                self.assertLess(section.index('warp_start_required_unit hy2-warp-watchdog.timer'),
                                section.index('warp_migrate_legacy_outbound'))

    def test_credentials_staging_and_rollback(self):
        for path in ('install.sh', 'portal.py'):
            src = (ROOT / path).read_text(encoding='utf-8')
            helpers = []
            for name in ('warp_private_input', 'warp_private_directory', 'warp_prepare_credentials'):
                match = re.search(r'(?m)^[ \t]*' + name + r'\(\) \{\n.*?^[ \t]*\}', src, re.S)
                self.assertIsNotNone(match, path)
                helpers.append(match.group(0))
            for mode in ('fresh', 'existing', 'complete', 'register-fail', 'generate-fail',
                         'empty-account', 'empty-profile', 'account-link', 'profile-link',
                         'account-mutated', 'publish-fail', 'foreign-profile', 'missing-account',
                         'empty-existing-account', 'register-missing', 'generate-missing',
                         'signal-after-profile', 'sync-stage-fail', 'sync-publish-fail'):
                with self.subTest(path=path, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    account, profile = root / 'wgcf-account.toml', root / 'wgcf.conf'
                    foreign, binary, trace = root / 'foreign', root / 'fake-wgcf', root / 'trace'
                    foreign.write_text('foreign')
                    foreign.chmod(0o600)
                    if mode in ('existing', 'complete', 'account-mutated', 'empty-existing-account'):
                        account.write_text('' if mode == 'empty-existing-account' else 'existing')
                        account.chmod(0o600)
                    if mode in ('complete', 'missing-account'):
                        profile.write_text('prior')
                        profile.chmod(0o600)
                    binary.write_text(r'''#!/bin/bash
set -eu
printf '%s\n' "$3" >> "$TRACE"
if [[ "$3" == register ]]; then
    case "$MODE" in
        account-link) ln -s "$FOREIGN" "$2" ;;
        empty-account) : > "$2" ;;
        register-missing) : ;;
        *) printf account > "$2" ;;
    esac
    echo 'SECRET' >&2
    [[ "$MODE" != register-fail ]]
else
    case "$MODE" in
        profile-link) ln -s "$FOREIGN" wgcf-profile.conf ;;
        empty-profile) : > wgcf-profile.conf ;;
        generate-missing) : ;;
        account-mutated) printf changed > "$2"; printf profile > wgcf-profile.conf ;;
        *) printf profile > wgcf-profile.conf ;;
    esac
    echo 'SECRET' >&2
    [[ "$MODE" != generate-fail ]]
fi
''')
                    binary.chmod(0o755)
                    before = {p: p.read_bytes() for p in (account, profile) if p.exists()}
                    program = '\n'.join(helpers) + '\n' + r'''
set -euo pipefail
SYNC_CALLS=0
sync() {
    SYNC_CALLS=$((SYNC_CALLS+1))
    if [[ ( "$MODE" == sync-stage-fail && "$SYNC_CALLS" == 1 ) || ( "$MODE" == sync-publish-fail && "$SYNC_CALLS" == 2 ) ]]; then return 1; fi
    command sync "$@"
}
ln() {
    if [[ "$MODE" == publish-fail && "$4" == */wgcf.conf ]]; then return 1; fi
    if [[ "$MODE" == foreign-profile && "$4" == */wgcf.conf ]]; then printf foreign > "$4"; fi
    command ln "$@" || return 1
    if [[ "$MODE" == signal-after-profile && "$4" == */wgcf.conf ]]; then kill -TERM "$BASHPID"; fi
    return 0
}
warp_prepare_credentials "$1" "$1/wgcf-account.toml" "$1/wgcf.conf" "$1/fake-wgcf"
'''
                    result = subprocess.run(
                        [BASH, '-c', program, 'fixture', str(root)],
                        env=dict(os.environ, MODE=mode, TRACE=str(trace), FOREIGN=str(foreign)),
                        capture_output=True, text=True, timeout=10)
                    self.assertNotIn('SECRET', result.stdout + result.stderr)
                    self.assertEqual(list(root.glob('.wgcf-stage.*')), [])
                    self.assertEqual(foreign.read_text(), 'foreign')
                    if mode in ('fresh', 'existing', 'complete'):
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(account.read_text(), 'account' if mode == 'fresh' else 'existing')
                        self.assertEqual(profile.read_text(), 'prior' if mode == 'complete' else 'profile')
                        for file in (account, profile):
                            self.assertEqual(file.stat().st_nlink, 1)
                            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        for file in (account, profile):
                            if file in before:
                                self.assertEqual(file.read_bytes(), before[file])
                            elif file == profile and mode == 'foreign-profile':
                                self.assertEqual(file.read_text(), 'foreign')
                            else:
                                self.assertFalse(file.exists() or file.is_symlink())

    def test_registration_logs_not_exposed_and_generated_profiles_rechecked(self):
        sh = (ROOT / 'install.sh').read_text(encoding='utf-8')
        sh = sh[sh.index('install_warp_local_proxy() {'):sh.index('\n# 安装 gost 入站代理引擎')]
        py = (ROOT / 'portal.py').read_text(encoding='utf-8')
        py = py[py.index("install_warp_sh = r'''"):]
        py = py[:py.index("\n'''")]
        for src, log, directory in ((sh, '_wgcf_log', 'WGCF_DIR'), (py, 'WGCF_LOG', 'WG_DIR')):
            self.assertNotIn('$' + log, src)
            self.assertIn('register --accept-tos >/dev/null 2>&1', src)
            self.assertIn('generate >/dev/null 2>&1', src)
            self.assertIn('$' + directory + '/wgcf-profile.conf', src)
            self.assertIn('warp_private_input "$WGCF_CONF" && [[ -s "$WGCF_CONF" ]]', src)
            self.assertIn('warp_private_input "$WGCF_ACCT" && [[ -s "$WGCF_ACCT" ]]', src)
            self.assertNotIn('chmod 600 "$WGCF_CONF" 2>/dev/null || true', src)


if __name__ == '__main__':
    unittest.main()
