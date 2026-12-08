"""wireproxy 配置要带上 wgcf 下发的 IPv6 地址与 ::/0（2026-11-03 修）。

旧配置写死 Address = 172.16.0.2/32、AllowedIPs = 0.0.0.0/0：走 WARP 的域名一旦
解析到 IPv6 就连不上。SE 上用真 wgcf 2.2.29 + wireproxy 1.0.9 实测：旧配置
访问 ipv6.icanhazip.com 失败，双栈配置返回 WARP 的 IPv6 出口。
这里执行 install.sh 与门户网页安装脚本里生成 wp.conf 的那一段。
"""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
BASH = shutil.which('bash')
INSTALL = (ROOT / 'install.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
PORTAL = (ROOT / 'portal.py').read_text(encoding='utf-8').replace('\r\n', '\n')

PROFILE = """[Interface]
PrivateKey = cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MDA=
Address = 172.16.0.2/32, 2606:4700:110:8ccb:b874:3f07:779:12e2/128
DNS = 1.1.1.1
MTU = 1280
[Peer]
PublicKey = bmotDqhyzQIHWaEFEvzKfmb5TG93/eY8L1uZzvVe1JQ=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = engage.cloudflareclient.com:2408
"""


def bash_path(path):
    cygpath = shutil.which('cygpath')
    if cygpath:
        return subprocess.run([cygpath, '-u', str(path)], capture_output=True, text=True).stdout.strip()
    return Path(path).as_posix()


@unittest.skipUnless(BASH, 'requires bash')
class WireproxyDualStackTests(unittest.TestCase):
    def render(self, snippet, extra='', profile=PROFILE):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / 'wgcf.conf').write_text(profile, encoding='utf-8', newline='\r\n')
            script = 'WGCF_CONF="%s"\nWP_CFG="%s"\nWARP_SOCKS_PORT=40000\nWARP_SOCKS_ADDR=127.0.0.1:40000\n%s\n%s\n' % (
                bash_path(td / 'wgcf.conf'), bash_path(td / 'wp.conf'), extra, snippet)
            result = subprocess.run([BASH, '-c', script], capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            return (td / 'wp.conf').read_bytes().decode('utf-8')

    def check(self, conf):
        self.assertIn('Address = 172.16.0.2/32, 2606:4700:110:8ccb:b874:3f07:779:12e2/128\n', conf)
        self.assertIn('AllowedIPs = 0.0.0.0/0, ::/0\n', conf)
        self.assertNotIn('\r', conf)

    def snippet(self, source, begin, end):
        # Extract the real profile parsing plus only the configuration-writing
        # prefix of the runtime action. Close and invoke that function, without
        # installing any units or contacting the network.
        section = source[source.index(begin):]
        match = re.search(r'(?m)^[ \t]*WG_PRIV=\$\(awk .*?'
                          r'^[ \t]*warp_write_runtime\(\) \{\n'
                          r'.*?^[ \t]*\) \|\| return 1\n', section, re.S)
        self.assertIsNotNone(match, end)
        return match.group(0) + '\n}\nwarp_write_runtime\n'

    def test_install_sh(self):
        snippet = self.snippet(INSTALL, 'install_warp_local_proxy() {', 'terminal renderer')
        self.check(self.render(snippet))

    def test_portal_web_install(self):
        snippet = self.snippet(PORTAL, "install_warp_sh = r'''", 'web renderer')
        self.check(self.render(snippet, extra='claim_warp_assets() { :; }'))

    def test_ipv4_only_does_not_add_ipv6_route(self):
        ipv4 = PROFILE.replace(', 2606:4700:110:8ccb:b874:3f07:779:12e2/128', '')
        for source, begin in ((INSTALL, 'install_warp_local_proxy() {'),
                              (PORTAL, "install_warp_sh = r'''")):
            with self.subTest(begin=begin):
                snippet = self.snippet(source, begin, 'IPv4 renderer')
                conf = self.render(snippet, extra='claim_warp_assets() { :; }', profile=ipv4)
                self.assertIn('Address = 172.16.0.2/32\n', conf)
                self.assertIn('AllowedIPs = 0.0.0.0/0\n', conf)
                self.assertNotIn('::/0', conf)


if __name__ == '__main__':
    unittest.main()
