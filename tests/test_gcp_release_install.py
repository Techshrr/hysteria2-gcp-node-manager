from pathlib import Path
import fcntl
import os
import tempfile
import unittest
from unittest.mock import patch
import subprocess

from gcp_node.release_install import (check_fresh_host, installer_environment, handoff, main,
                                     supervised_install, RECEIPT, CORE_UNIT)

ROOT = Path(__file__).resolve().parents[1]


class FreshInstallTests(unittest.TestCase):
    def test_uninstall_cleans_only_known_overrides_of_removed_units(self):
        from gcp_node.release_update import DROPIN, PROXY_DROPIN_DATA, remove_uninstalled_unit_gates
        with tempfile.TemporaryDirectory() as d:
            parent = Path(d) / 'gost.service.d'
            parent.mkdir()
            gate = parent / DROPIN
            gate.write_bytes(PROXY_DROPIN_DATA)
            gate.chmod(0o644)
            def status(*args):
                return subprocess.CompletedProcess(args, 0, stdout=state)
            state = 'loaded'
            remove_uninstalled_unit_gates(Path(d), status)
            self.assertTrue(gate.exists())
            state = 'not-found'
            foreign = parent / 'operator.conf'
            foreign.touch()
            gate.write_bytes(b'custom override')
            with self.assertRaises(ValueError):
                remove_uninstalled_unit_gates(Path(d), status)
            self.assertTrue(gate.exists())
            gate.write_bytes(PROXY_DROPIN_DATA)
            remove_uninstalled_unit_gates(Path(d), status)
            self.assertEqual(list(parent.iterdir()), [foreign])

    def test_uninstall_residue_is_reusable_only_with_safe_uncontended_lock(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            node = root / 'etc/hysteria'
            node.mkdir(mode=0o700, parents=True)
            (root / 'etc/os-release').write_text('ID=debian\n')
            lock = node / '.core-operation.lock'
            lock.touch(mode=0o600)
            original = lock.stat()
            check_fresh_host(root=root, uid=0)
            with lock.open('rb') as owner:
                fcntl.flock(owner, fcntl.LOCK_EX)
                with self.assertRaisesRegex(ValueError, 'existing'):
                    check_fresh_host(root=root, uid=0)
                check_fresh_host(root=root, uid=0, inherited_lock=owner.fileno())
                (node / 'portal.json').touch()
                with self.assertRaisesRegex(ValueError, 'existing'):
                    check_fresh_host(root=root, uid=0, inherited_lock=owner.fileno())
            self.assertTrue(os.path.samestat(original, lock.stat()))
            (node / 'portal.json').unlink()
            lock.chmod(0o644)
            with self.assertRaisesRegex(ValueError, 'existing'):
                check_fresh_host(root=root, uid=0)
            lock.unlink()
            lock.symlink_to(root / 'etc/os-release')
            with self.assertRaisesRegex(ValueError, 'existing'):
                check_fresh_host(root=root, uid=0)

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
             patch('gcp_node.release_install.supervised_install') as run, \
             patch('gcp_node.release_install.check_fresh_host'):
            self.assertEqual(main(argv), 0)
            run.assert_not_called()
            main(argv+['--apply-fresh'])
            run.assert_called_once_with(Path('/fixture/stage'), (b'x', b'x', b'x'), b'x', 'fixture', version='fixture')
        with patch('gcp_node.release_install.read_regular', return_value=b'x'), \
             patch('gcp_node.release_install.stage_release', side_effect=ValueError('bad signature')), \
             patch('gcp_node.release_install.supervised_install') as run, \
             patch('gcp_node.release_install.check_fresh_host'):
            with self.assertRaises(SystemExit) as error:
                main(argv+['--apply-fresh'])
            self.assertEqual(error.exception.code, 1)
            run.assert_not_called()

    def test_supervised_install_records_failures_and_success(self):
        import json
        from types import SimpleNamespace
        checks = {'signed_source_verified': True, 'portal_http_healthy': True,
                  'active_services': ['hysteria-portal.service', CORE_UNIT]}
        for exit_code, postflight, expected in ((17, {}, 'failed_or_interrupted'),
                (0, {}, 'failed_or_interrupted'), (0, checks, 'postflight_passed')):
            with self.subTest(exit_code=exit_code, expected=expected), tempfile.TemporaryDirectory() as d:
                stage = Path(d)
                package = (b'{"commit":"fixture"}', b'archive', b'signature')
                with patch('gcp_node.release_install._fresh_install_lock'), \
                     patch('gcp_node.release_install.check_fresh_host'), \
                     patch('gcp_node.release_install._systemd_preflight'), \
                     patch('gcp_node.release_install._verify_stage', return_value={}):
                    def execute(*args, **kwargs):
                        self.assertEqual(json.loads((stage / RECEIPT).read_bytes())['state'],
                                         'installation_started')
                        return SimpleNamespace(returncode=exit_code)
                    args = dict(version='fixture', execute=execute, postflight=lambda *a: postflight)
                    if expected == 'postflight_passed':
                        supervised_install(stage, package, b'key', 'pin', **args)
                    else:
                        with self.assertRaises(RuntimeError):
                            supervised_install(stage, package, b'key', 'pin', **args)
                    receipt = json.loads((stage / RECEIPT).read_bytes())
                    self.assertEqual(receipt['state'], expected)
                    self.assertEqual(receipt['installer_exit_code'], exit_code)
                    self.assertEqual((stage / RECEIPT).stat().st_mode & 0o777, 0o600)
                    if expected == 'postflight_passed':
                        self.assertFalse(receipt['postflight']['protocol_connectivity_verified'])

    def test_stage_reverification_detects_changed_or_extra_files(self):
        import hashlib
        from gcp_node.release_install import _verify_stage
        from gcp_node.release_stage import stage_release
        from test_gcp_release_bundle import VERSION
        from test_gcp_release_update import PortalUpdateTests
        fixture = PortalUpdateTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        public = (fixture.root / 'public.der').read_bytes()
        pin = hashlib.sha256(public).hexdigest()
        stage = stage_release(fixture.root, *fixture.new, public, pin, expected_version=VERSION)
        self.assertEqual(_verify_stage(stage, fixture.new, public, pin, VERSION), fixture.new_files)
        path = stage / 'install.sh'
        path.write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError, 'source mismatch'):
            _verify_stage(stage, fixture.new, public, pin, VERSION)
        path.write_bytes(fixture.new_files['install.sh'])
        (stage / 'extra').write_bytes(b'unknown')
        with self.assertRaisesRegex(ValueError, 'unexpected'):
            _verify_stage(stage, fixture.new, public, pin, VERSION)

    def test_fresh_install_lock_refuses_concurrent_run(self):
        from gcp_node.release_install import _fresh_install_lock
        with tempfile.TemporaryDirectory() as d:
            lock = Path(d) / 'lock'
            with _fresh_install_lock(lock):
                with self.assertRaises(BlockingIOError):
                    with _fresh_install_lock(lock):
                        self.fail('concurrent lock acquired')
            with _fresh_install_lock(lock):
                self.assertEqual(lock.stat().st_mode & 0o777, 0o600)

    def test_fresh_preflight_rejects_optional_protocol_runtime_dropin(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'etc').mkdir()
            (root/'etc/os-release').write_text('ID=ubuntu\n')
            (root/'run/systemd/system/hy2-tuic.service.d').mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, 'existing'):
                check_fresh_host(root=root, uid=0)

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
