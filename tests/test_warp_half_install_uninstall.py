"""WARP 安装中途失败后，完整卸载仍清掉本工具下载的 wgcf / wireproxy（2026-11-04 修）。

所有权标记在 wgcf 注册之前就写了；注册失败时 wireproxy.service 还没写，旧卸载条件要求
二者同时存在，二进制与账户文件永久残留。摘出 uninstall_all 里真实的 WARP 判定段执行。
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which('bash')
SRC = (ROOT / 'install.sh').read_text(encoding='utf-8').replace('\r\n', '\n')


def block():
    body = re.search(r'^uninstall_all\(\) \{\n.*?^\}', SRC, re.S | re.M).group(0)
    start = body.index('        local managed_wireproxy=0 preserve_warp_assets=0\n')
    end = body.index('        # 证书自愈单元', start)
    return body[start:end]


@unittest.skipUnless(BASH, 'requires bash')
class WarpHalfInstallUninstallTests(unittest.TestCase):
    def run_block(self, with_unit, unsafe=None, watchdog=False):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            for d in ('hy', 'bin', 'units', 'wg'):
                (t / d).mkdir()
            (t / 'hy' / '.hy2-warp-owned').write_text('')
            for b in ('wireproxy', 'wgcf'):
                (t / 'bin' / b).write_text('x')
            if with_unit:
                (t / 'units' / 'wireproxy.service').write_text(
                    'ExecStart=/usr/local/bin/wireproxy -c /etc/wireguard/wp.conf\n')
            if watchdog:
                (t / 'units/hy2-warp-watchdog.service').write_text(
                    'ExecStart=/usr/local/bin/hy2-warp-watchdog.sh\n')
                (t / 'units/hy2-warp-watchdog.timer').write_text(
                    'Unit=hy2-warp-watchdog.service\n')
            marker = t / 'hy' / '.hy2-warp-owned'
            if unsafe == 'marker-link':
                marker.unlink()
                marker.symlink_to(t / 'bin/wgcf')
            elif unsafe == 'marker-hardlink':
                os.link(marker, t / 'other')
            elif unsafe == 'marker-writable':
                marker.chmod(0o666)
            elif unsafe == 'unit-link':
                unit = t / 'units/wireproxy.service'
                unit.unlink()
                unit.symlink_to(t / 'absent')
            elif unsafe == 'foreign-unit':
                (t / 'units/wireproxy.service').write_text('ExecStart=/opt/other\n')
            elif unsafe == 'unsafe-directory':
                (t / 'wg').chmod(0o777)
            elif unsafe == 'credential-fifo':
                os.mkfifo(t / 'wg/wgcf-account.toml')
            elif unsafe == 'foreign-watchdog':
                (t / 'units/hy2-warp-watchdog.service').write_text('ExecStart=/opt/other\n')
            code = (block().replace('/usr/local/bin', str(t / 'bin'))
                    .replace('/etc/systemd/system', str(t / 'units'))
                    .replace('/etc/wireguard', str(t / 'wg'))
                    .replace('ExecStart=%s/wireproxy -c %s/wp.conf' % (t / 'bin', t / 'wg'),
                             'ExecStart=/usr/local/bin/wireproxy -c /etc/wireguard/wp.conf')
                    .replace('ExecStart=%s/hy2-warp-watchdog.sh' % (t / 'bin'),
                             'ExecStart=/usr/local/bin/hy2-warp-watchdog.sh'))
            systemctl = 'echo "STOP:$*"; '
            if unsafe == 'stop-failure':
                systemctl += 'return 1'
            elif unsafe == 'watchdog-stop-failure':
                systemctl += '[[ "$3" != hy2-warp-watchdog.timer ]]'
            else:
                systemctl += 'return 0'
            script = 'HY2_DIR=%s\nsystemctl() { %s; }\nlog_err() { :; }\nf() {\n%s\necho "M=$managed_wireproxy P=$preserve_warp_assets"\n}\nf' % (t / 'hy', systemctl, code)
            result = subprocess.run([BASH, '-c', script], capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            out = result.stdout
            if unsafe:
                self.assertTrue(marker.exists() or marker.is_symlink())
            left = sorted(p.name for p in (t / 'bin').iterdir())
        return out, left

    def test_half_install_binaries_are_removed(self):
        out, left = self.run_block(with_unit=False)
        self.assertIn('M=1', out)
        self.assertEqual(left, [])

    def test_full_install_still_removed(self):
        out, left = self.run_block(with_unit=True)
        self.assertIn('M=1', out)
        self.assertEqual(left, [])

    def test_unsafe_evidence_or_stop_failure_preserves_warp(self):
        for unsafe in ('marker-link', 'marker-hardlink', 'marker-writable',
                       'unit-link', 'foreign-unit', 'unsafe-directory',
                       'credential-fifo', 'stop-failure'):
            with self.subTest(unsafe=unsafe):
                out, left = self.run_block(with_unit=True, unsafe=unsafe)
                self.assertIn('M=0 P=1', out)
                self.assertEqual(left, ['wgcf', 'wireproxy'])

    def test_watchdog_stops_before_wireproxy(self):
        out, left = self.run_block(with_unit=True, watchdog=True)
        self.assertEqual([line for line in out.splitlines() if line.startswith('STOP:')],
                         ['STOP:disable --now hy2-warp-watchdog.timer',
                          'STOP:disable --now hy2-warp-watchdog.service',
                          'STOP:disable --now wireproxy.service'])
        self.assertIn('M=1 P=0', out)
        self.assertEqual(left, [])

    def test_watchdog_failure_or_foreign_service_preserves_files(self):
        for unsafe in ('watchdog-stop-failure', 'foreign-watchdog'):
            with self.subTest(unsafe=unsafe):
                out, left = self.run_block(with_unit=True, unsafe=unsafe, watchdog=True)
                self.assertIn('M=0 P=1', out)
                self.assertNotIn('STOP:disable --now wireproxy.service', out)
                self.assertEqual(left, ['wgcf', 'wireproxy'])


if __name__ == '__main__':
    unittest.main()
