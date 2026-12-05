"""菜单装 WARP 时只在确实有旧版 40000 出站时才改配置、重启 Hysteria（2026-11-13 修）。

旧实现无条件 `systemctl restart hysteria-server`：新装机的配置里根本没有 127.0.0.1:40000，
装一次 WARP 就把所有在线用户断开一次。这里执行 install_warp_local_proxy 中健康检查之后的实际迁移调用。
"""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / 'install.sh').read_text(encoding='utf-8').replace('\r\n', '\n')


def fn(name):
    return re.search(r'^%s\(\) \{\n.*?^\}' % name, SRC, re.S | re.M).group(0)


def migration_step():
    body = fn('install_warp_local_proxy')
    start = body.index('    if ! warp_migrate_legacy_outbound ')
    end = body.index('\n    fi', start) + len('\n    fi')
    step = body[start:end]
    return fn('warp_migrate_legacy_outbound') + '\n' + step


@unittest.skipUnless(shutil.which('bash'), 'requires bash')
class WarpMenuRestartTest(unittest.TestCase):
    def run_step(self, config_text):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / 'config.yaml'
            config.write_text(config_text, encoding='utf-8')
            script = '\n'.join([
                'HY2_CONFIG="$1"; WARP_SOCKS_ADDR=127.0.0.1:19898',
                'systemctl() { echo "SYSTEMCTL $*"; }',
                'log_err() { echo "$*" >&2; }',
                'run_migration() {',
                migration_step(), '}', 'run_migration'])
            run = subprocess.run([shutil.which('bash'), '-c', script, 'bash', str(config)],
                                 capture_output=True, text=True, encoding='utf-8', timeout=30)
            self.assertEqual(run.returncode, 0, run.stderr)
            return run.stdout, config.read_text(encoding='utf-8')

    def test_current_config_is_left_alone(self):
        text = 'outbounds:\n  - name: warp\n    socks5:\n      addr: 127.0.0.1:19898\n'
        out, after = self.run_step(text)
        self.assertNotIn('restart hysteria-server', out, '配置没变也重启了 Hysteria，在线用户全部断开')
        self.assertEqual(after, text)

    def test_legacy_outbound_is_migrated_and_core_restarted(self):
        out, after = self.run_step('outbounds:\n  - name: warp\n    socks5:\n      addr: 127.0.0.1:40000\n')
        self.assertIn('addr: 127.0.0.1:19898', after)
        self.assertNotIn('127.0.0.1:40000', after)
        calls = [line for line in out.splitlines() if line.startswith('SYSTEMCTL')]
        self.assertEqual(calls, ['SYSTEMCTL is-active --quiet hysteria-server', 'SYSTEMCTL reset-failed hysteria-server', 'SYSTEMCTL restart hysteria-server', 'SYSTEMCTL is-active --quiet hysteria-server'])


    def test_migration_rollback_and_backup_retention(self):
        old = 'outbounds:\n  - name: warp\n    socks5:\n      addr: 127.0.0.1:40000\n'
        for mode in ('success', 'restart', 'inactive', 'both', 'restore-fail', 'stopped', 'nochange', 'same-address'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                config = Path(tmp) / 'config.yaml'
                original = old.replace('40000', '19898') if mode == 'nochange' else old
                config.write_text(original, encoding='utf-8')
                config.chmod(0o640)
                script = fn('warp_migrate_legacy_outbound') + '\n' + r'''
set -euo pipefail
HY2_CONFIG="$1"; MODE="$2"; RESTARTS=0
log_err() { echo "$*" >&2; }
systemctl() {
    echo "SYSTEMCTL $*"
    if [[ "$1" == restart ]]; then
        RESTARTS=$((RESTARTS+1))
        if [[ "$MODE" == both || ( "$MODE" == restart && "$RESTARTS" == 1 ) || "$MODE" == restore-fail ]]; then return 1; fi
    fi
    if [[ "$1" == is-active && ( ( "$MODE" == inactive && "$RESTARTS" == 1 ) || "$MODE" == stopped ) ]]; then return 1; fi
    return 0
}
cp() {
    if [[ "$MODE" == restore-fail && "$3" == */original ]]; then return 1; fi
    command cp "$@"
}
addr=127.0.0.1:19898
[[ "$MODE" != same-address ]] || addr=127.0.0.1:40000
warp_migrate_legacy_outbound "$addr"
'''
                run = subprocess.run([shutil.which('bash'), '-c', script, 'fixture', str(config), mode],
                                     capture_output=True, text=True, timeout=10)
                if mode in ('restart', 'inactive', 'both'):
                    self.assertNotEqual(run.returncode, 0)
                    self.assertEqual(config.read_text(encoding='utf-8'), old)
                    self.assertEqual(config.stat().st_mode & 0o777, 0o640)
                    self.assertEqual(run.stdout.count('SYSTEMCTL restart hysteria-server'), 2)
                    if mode == 'both':
                        backups = list(Path(tmp).glob('*.rollback.*/original'))
                        self.assertEqual(len(backups), 1)
                        self.assertEqual(backups[0].read_text(encoding='utf-8'), old)
                        record = backups[0].parent / 'migration.tsv'
                        self.assertTrue(record.is_file())
                        self.assertEqual(record.stat().st_mode & 0o777, 0o600)
                    else:
                        self.assertEqual(list(Path(tmp).iterdir()), [config])
                elif mode == 'stopped':
                    self.assertNotEqual(run.returncode, 0)
                    self.assertEqual(config.read_text(encoding='utf-8'), old)
                    self.assertNotIn('SYSTEMCTL restart', run.stdout)
                    self.assertEqual(list(Path(tmp).iterdir()), [config])
                elif mode == 'restore-fail':
                    self.assertNotEqual(run.returncode, 0)
                    backups = list(Path(tmp).glob('*.rollback.*/original'))
                    self.assertEqual(len(backups), 1)
                    self.assertEqual(backups[0].read_text(encoding='utf-8'), old)
                    self.assertEqual(backups[0].parent.stat().st_mode & 0o777, 0o700)
                    self.assertIn(str(backups[0]), run.stderr)
                else:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertEqual(config.read_text(encoding='utf-8'),
                                     old if mode == 'same-address' else old.replace('40000', '19898'))
                    self.assertEqual(list(Path(tmp).iterdir()), [config])
                    if mode != 'success':
                        self.assertEqual(run.stdout, '')


if __name__ == '__main__':
    unittest.main()
