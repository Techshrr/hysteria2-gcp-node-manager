from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess

from gcp_node.release_install import check_fresh_host, installer_environment, handoff, main

ROOT = Path(__file__).resolve().parents[1]


class FreshInstallTests(unittest.TestCase):
    def test_existing_node_and_nonroot_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'etc').mkdir()
            (root/'etc/os-release').write_text('ID=debian\n')
            check_fresh_host(root=root, uid=0)
            with self.assertRaises(PermissionError):
                check_fresh_host(root=root, uid=1000)
            (root/'usr/local/bin').mkdir(parents=True)
            (root/'usr/local/bin/xray').write_text('existing core')
            with self.assertRaisesRegex(ValueError, 'existing'):
                check_fresh_host(root=root, uid=0)
            (root/'usr/local/bin/xray').unlink()
            (root/'etc/hysteria').symlink_to('missing')
            with self.assertRaisesRegex(ValueError, 'existing'):
                check_fresh_host(root=root, uid=0)

    def test_unsupported_os_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'etc').mkdir()
            (root/'etc/os-release').write_text('ID=alpine\n')
            with self.assertRaisesRegex(ValueError, 'Debian'):
                check_fresh_host(root=root, uid=0)

    def test_environment_filters_execution_overrides(self):
        env = installer_environment({'BASH_ENV': '/evil', 'LD_PRELOAD': 'evil',
                                     'PYTHONPATH': '/evil', 'PATH': '/evil',
                                     'HY2_PRODUCT_BUNDLE_ONLY': '0',
                                     'HY2_CERT_TYPE': '3', 'HY2_DOMAIN': 'node.example.com',
                                     'HY2_CF_TOKEN': 'fixture-token'})
        for key in ('BASH_ENV', 'LD_PRELOAD', 'PYTHONPATH'):
            self.assertNotIn(key, env)
        self.assertNotEqual(env['PATH'], '/evil')
        self.assertEqual(env['HY2_PRODUCT_BUNDLE_ONLY'], '1')
        self.assertEqual(env['HY2_CERT_TYPE'], '3')
        self.assertEqual(env['HY2_CF_TOKEN'], 'fixture-token')

    def test_local_installer_handoff(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'install.sh'
            path.write_bytes(b'fixture')
            path.chmod(0o600)
            with patch('gcp_node.release_install.check_fresh_host') as check, \
                 patch('gcp_node.release_install.os.chdir') as chdir, \
                 patch('gcp_node.release_install.os.execve') as execute:
                handoff(d, inherited={})
                check.assert_called_once_with()
                chdir.assert_called_once_with(Path(d).resolve())
                args = execute.call_args.args
                self.assertEqual(args[:2], ('/bin/bash', ['/bin/bash', str(path.resolve()), 'install']))
                self.assertEqual(args[2]['HY2_PRODUCT_BUNDLE_ONLY'], '1')
                path.chmod(0o644)
                execute.reset_mock()
                with self.assertRaisesRegex(ValueError, 'unsafe'):
                    handoff(d, inherited={})
                execute.assert_not_called()

    def test_default_and_failed_verification_never_execute(self):
        argv = []
        for name in ('manifest', 'archive', 'signature', 'public-key', 'key-sha256', 'version', 'parent'):
            argv.extend(['--'+name, 'fixture'])
        with patch('gcp_node.release_install.read_regular', return_value=b'x'), \
             patch('gcp_node.release_install.stage_release', return_value=Path('/fixture/stage')), \
             patch('gcp_node.release_install.handoff') as run, \
             patch('gcp_node.release_install.check_fresh_host'):
            self.assertEqual(main(argv), 0)
            run.assert_not_called()
            main(argv+['--apply-fresh'])
            run.assert_called_once_with(Path('/fixture/stage'))
        with patch('gcp_node.release_install.read_regular', return_value=b'x'), \
             patch('gcp_node.release_install.stage_release', side_effect=ValueError('bad signature')), \
             patch('gcp_node.release_install.handoff') as run, \
             patch('gcp_node.release_install.check_fresh_host'):
            with self.assertRaises(SystemExit) as error:
                main(argv+['--apply-fresh'])
            self.assertEqual(error.exception.code, 1)
            run.assert_not_called()

    def test_missing_signed_bundle_files_do_not_fetch_network(self):
        source = (ROOT/'install.sh').read_text(encoding='utf-8')
        for func in ('portal_ensure_py', 'awg_ensure_ctl'):
            with self.subTest(func=func), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                body = source.split(func+'() {', 1)[1].split('\n}\n', 1)[0]
                # Both real functions are extracted, then a deliberately empty
                # local directory is used. A network attempt fails the test.
                script = '''HY2_PRODUCT_BUNDLE_ONLY=1
HY2_DIR="$PWD"
AWG_CTL_BIN="$PWD/awgctl"
log_err() { printf '%s\\n' "$*" >&2; }
log_warn() { :; }
portal_fetch_py() { touch "$PWD/network-attempt"; return 1; }
awg_fetch_ctl() { touch "$PWD/network-attempt"; return 1; }
''' + func+'() {'+body+'\n}\n'+func+'\n'
                path = root/'test.sh'
                path.write_text(script, encoding='utf-8')
                result = subprocess.run(['/bin/bash', str(path)], cwd=root, capture_output=True,
                                        text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertIn('拒绝回退到网络源码', result.stderr)
                self.assertFalse((root/'network-attempt').exists())


if __name__ == '__main__':
    unittest.main()


class ProductSourceSeparationTests(unittest.TestCase):
    def test_product_source_is_distinct_from_awg_binary_release_source(self):
        install = (ROOT/'install.sh').read_text(encoding='utf-8')
        portal = (ROOT/'portal.py').read_text(encoding='utf-8')
        awg = (ROOT/'awgctl.sh').read_text(encoding='utf-8')
        self.assertIn('PRODUCT_REPO="Techshrr/hysteria2-gcp-node-manager"', install)
        self.assertIn("PRODUCT_REPO = 'Techshrr/hysteria2-gcp-node-manager'", portal)
        self.assertNotIn('AWG_REPO="Techshrr/hysteria2-gcp-node-manager"', install)
        self.assertNotIn("AWG_REPO = 'Techshrr/hysteria2-gcp-node-manager'", portal)
        self.assertIn('AWG_REPO="${AWG_REPO:-yys9253462-gif/hysteria2-installer}"', awg)


if __name__ == '__main__':
    unittest.main()
