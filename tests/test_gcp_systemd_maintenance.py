from pathlib import Path
from types import SimpleNamespace
import unittest
import json
import hashlib
from unittest.mock import patch

from gcp_node.release_update import (
    DROPIN, DROPIN_DATA, PROXY_DROPIN_DATA, PROXY_HOLD, JOURNAL, MAINTENANCE,
    PORTAL_UNIT, UNITS, SystemdMaintenance, GCP_START_DROPIN, GCP_START_DATA,
    GCP_OPTIONAL_START_DATA,
    SELFHEAL_UNIT, SELFHEAL_EXEC, LEGACY_PROXY_DROPIN_DATA,
)
import test_gcp_release_update as fixtures
from test_gcp_release_bundle import VERSION


class SystemdMaintenanceTests(unittest.TestCase):
    ssl = fixtures.PortalUpdateTests.ssl
    package = fixtures.PortalUpdateTests.package
    args = fixtures.PortalUpdateTests.args
    assert_code = fixtures.PortalUpdateTests.assert_code

    def setUp(self):
        fixtures.PortalUpdateTests.setUp(self)
        self.systemd = self.root / 'systemd'
        self.systemd.mkdir(mode=0o755)
        self.states = {}
        self.loaded = False
        self.commands = []
        self.fail_stop = None
        self.extra_dropin = None
        marker = self.node / '.hy2-installer-owned'
        marker.write_bytes(b'')
        marker.chmod(0o600)
        for name in ('hysteria-portal.service', 'hysteria-server.service', 'hy2-tuic.service'):
            self.states[name] = 'active' if name != 'hy2-tuic.service' else 'inactive'
            path = self.systemd / name
            path.write_text('[Service]\nExecStart=' + UNITS[name] + '\n')
            path.chmod(0o644)
        self.maintenance = SystemdMaintenance(self.updater, systemd_root=self.systemd,
                                               run=self.run_systemctl)

    def run_systemctl(self, *args):
        self.commands.append(args)
        if args[0] == 'daemon-reload':
            self.loaded = True
        elif args[0] == 'stop':
            if args[1] == self.fail_stop:
                return SimpleNamespace(returncode=1, stdout='')
            self.states[args[1]] = 'inactive'
        elif args[0] == 'start':
            if args[1] != PORTAL_UNIT:
                raise AssertionError('proxy start is not authorized')
            self.states[args[1]] = 'active'
        elif args[0] == 'show':
            name = args[-1]
            present = name in self.states
            gate = self.systemd / (name + '.d') / DROPIN
            paths = [str(gate)] if self.loaded and present and gate.is_file() else []
            startup = gate.parent / GCP_START_DROPIN
            if self.loaded and present and startup.is_file():
                paths.append(str(startup))
            if name == 'hysteria-server.service' and self.extra_dropin:
                paths.append(self.extra_dropin)
            info = dict(LoadState='loaded' if present else 'not-found',
                        FragmentPath=str(self.systemd / name) if present else '',
                        ActiveState=self.states.get(name, 'inactive'), SubState='dead',
                        DropInPaths=' '.join(paths), NeedDaemonReload='no', Job='0')
            return SimpleNamespace(returncode=0, stdout=''.join(k+'='+v+'\n' for k,v in info.items()))
        else:
            raise AssertionError('unexpected systemctl operation: ' + repr(args))
        return SimpleNamespace(returncode=0, stdout='')

    def test_certificate_selfheal_is_gated_and_stopped_during_maintenance(self):
        self.states[SELFHEAL_UNIT] = 'active'
        path = self.systemd / SELFHEAL_UNIT
        path.write_text('[Service]\nType=oneshot\nExecStart=' + SELFHEAL_EXEC + '\n')
        path.chmod(0o644)
        marker = self.maintenance.enter()
        self.assertNotIn(SELFHEAL_UNIT, marker['units'])
        gate = self.systemd / (SELFHEAL_UNIT + '.d') / DROPIN
        self.assertEqual(gate.read_bytes(), DROPIN_DATA)
        self.assertEqual(self.states[SELFHEAL_UNIT], 'inactive')
        self.assertTrue(self.maintenance.quiesced())
        self.states[SELFHEAL_UNIT] = 'active'
        self.assertFalse(self.maintenance.quiesced())
        self.maintenance.enter()
        self.assertTrue(self.maintenance.quiesced())
        self.assertEqual(self.states[SELFHEAL_UNIT], 'inactive')

    def test_foreign_certificate_selfheal_refuses_maintenance(self):
        self.states[SELFHEAL_UNIT] = 'inactive'
        path = self.systemd / SELFHEAL_UNIT
        path.write_text('[Service]\nExecStart=/usr/bin/true\n')
        path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'foreign certificate self-heal'):
            self.maintenance.enter()
        self.assertFalse((self.node / MAINTENANCE).exists())
        self.assertFalse(any(c[0] == 'stop' for c in self.commands))

    def test_enter_apply_leave_preserves_data_and_does_not_start_services(self):
        marker = self.maintenance.enter()
        self.assertEqual(marker['active'], ['hysteria-portal.service', 'hysteria-server.service'])
        self.assertTrue(self.maintenance.quiesced())
        self.assertEqual([c[1] for c in self.commands if c[0] == 'stop'][-1],
                         'hysteria-portal.service')
        for name in self.states:
            gate = self.systemd / (name + '.d') / DROPIN
            self.assertEqual(gate.read_bytes(), DROPIN_DATA if name == PORTAL_UNIT else PROXY_DROPIN_DATA)
            self.assertEqual(gate.stat().st_mode & 0o777, 0o644)
        self.updater.apply(self.old, self.new, **self.args(quiesced=self.maintenance.quiesced))
        self.assert_code(self.new_files)
        self.assertTrue((self.node / MAINTENANCE).exists())
        result = self.maintenance.leave(self.new, version=VERSION, validate=lambda _: True)
        self.assertEqual(result['services_started'], [])
        self.assertFalse((self.node / MAINTENANCE).exists())
        self.assertTrue((self.node / PROXY_HOLD).exists())
        self.assertTrue(all(s == 'inactive' for s in self.states.values()))
        self.assertFalse(any(c[0] in ('start', 'restart', 'enable') for c in self.commands))

    def test_failed_stop_retains_persistent_marker_and_retry(self):
        self.fail_stop = 'hysteria-server.service'
        with self.assertRaises(RuntimeError):
            self.maintenance.enter()
        self.assertTrue((self.node / MAINTENANCE).exists())
        self.assertFalse(self.maintenance.quiesced())
        self.fail_stop = None
        original = self.maintenance.enter()
        self.assertIn('hysteria-server.service', original['active'])
        self.assertTrue(self.maintenance.quiesced())

    def test_foreign_unit_or_override_is_not_modified(self):
        path = self.systemd / 'hysteria-server.service'
        path.write_text('[Service]\nExecStart=/foreign/service\n')
        with self.assertRaisesRegex(ValueError, 'foreign'):
            self.maintenance.enter()
        self.assertFalse((self.node / MAINTENANCE).exists())
        self.assertFalse(any(c[0] == 'stop' for c in self.commands))
        path.write_text('[Service]\nExecStart=' + UNITS[path.name] + '\n')
        self.extra_dropin = '/etc/systemd/system/foreign.conf'
        with self.assertRaisesRegex(ValueError, 'override'):
            self.maintenance.enter()
        self.assertFalse(any(c[0] == 'stop' for c in self.commands))

    def test_journal_and_restarted_proxy_prevent_release(self):
        self.maintenance.enter()
        journal = self.node / JOURNAL
        journal.write_bytes(b'pending')
        with self.assertRaisesRegex(RuntimeError, 'unfinished'):
            self.maintenance.leave(self.old, version=VERSION, validate=lambda _: True)
        journal.unlink()
        self.states['hy2-tuic.service'] = 'active'
        self.assertFalse(self.maintenance.quiesced())
        with self.assertRaisesRegex(RuntimeError, 'not quiescent'):
            self.maintenance.leave(self.old, version=VERSION, validate=lambda _: True)
        self.assertTrue((self.node / MAINTENANCE).exists())

    def test_removed_gate_prevents_update_and_leave(self):
        self.maintenance.enter()
        (self.systemd / ('hysteria-server.service.d') / DROPIN).unlink()
        self.assertFalse(self.maintenance.quiesced())
        with self.assertRaisesRegex(RuntimeError, 'not quiesced'):
            self.updater.apply(self.old, self.new, **self.args(quiesced=self.maintenance.quiesced))
        self.assert_code(self.old_files)

    def test_foreign_dropin_not_overwritten(self):
        gate = self.systemd / 'hysteria-server.service.d' / DROPIN
        gate.parent.mkdir()
        gate.write_bytes(b'foreign')
        gate.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'foreign maintenance'):
            self.maintenance.enter()
        self.assertEqual(gate.read_bytes(), b'foreign')

    def test_product_loglevel_override_is_accepted(self):
        log = self.systemd / 'hysteria-server.service.d' / 'loglevel.conf'
        log.parent.mkdir()
        log.write_text('[Service]\nEnvironment=HYSTERIA_LOG_LEVEL=info\n')
        log.chmod(0o644)
        self.extra_dropin = str(log)
        self.assertTrue(self.maintenance.enter()['units'])
        self.assertTrue(self.maintenance.quiesced())

    def test_offline_validation_imports_real_portal(self):
        from gcp_node.release_update import offline_validate
        self.assertTrue(offline_validate(Path(__file__).resolve().parents[1]))

    def test_local_address_guard_is_idempotent_and_persists_on_rollback(self):
        from gcp_node.release_update import LOCAL_FIB_COMMANDS
        unit = 'hysteria-server.service'
        path = self.systemd / unit
        path.write_text('[Unit]\nDescription=Hysteria 2 Server Service\n'
                        '[Service]\nType=simple\nUser=root\nWorkingDirectory=/etc/hysteria\n'
                        'ExecStart=' + UNITS[unit] + '\n')
        self.maintenance.enter()
        source = Path(__file__).resolve().parents[1] / 'gcp_node' / 'release_update.py'
        candidate = {'gcp_node/release_update.py': source.read_bytes()}
        with patch('gcp_node.release_update.os.access', return_value=True):
            self.maintenance._migrate_startup_guards(candidate)
            installed = path.read_bytes()
            self.assertEqual(installed.count(LOCAL_FIB_COMMANDS), 1)
            self.assertIn(b'After=nftables.service\n', installed)
            path.write_bytes(installed.replace(b'output priority -150;', b'output priority 10;'))
            self.maintenance._migrate_startup_guards(candidate)
            self.assertEqual(path.read_bytes(), installed)
            self.maintenance._migrate_startup_guards(candidate)
            self.maintenance._migrate_startup_guards({})
        self.assertEqual(path.read_bytes(), installed)
        self.assertTrue(self.maintenance.quiesced())
        self.assertEqual(self.states[unit], 'inactive')

    def leave_to_hold(self):
        self.maintenance.enter()
        self.maintenance.leave(self.old, version=VERSION, validate=lambda _: True)
        self.config.write_text(json.dumps({'port': 12345, 'users': {},
                                           'traffic_suspend': {'suspended': False},
                                           'node_traffic_quota': {'enabled': False}}))
        self.ledger.unlink()

    def test_portal_health_then_explicit_proxy_release(self):
        self.leave_to_hold()
        result = self.maintenance.resume_portal(self.old, version=VERSION,
                                                probe=lambda port: port == 12345,
                                                sleep=lambda _: None)
        self.assertTrue(result['portal_healthy'])
        self.assertTrue((self.node / PROXY_HOLD).exists())
        result = self.maintenance.release_proxies(self.old, version=VERSION, probe=lambda _: True)
        self.assertEqual(result['previously_active_proxies'], ['hysteria-server.service'])
        self.assertFalse((self.node / PROXY_HOLD).exists())
        self.assertEqual([c[1] for c in self.commands if c[0] == 'start'], [PORTAL_UNIT])

    def test_unhealthy_portal_is_stopped_and_hold_persists(self):
        self.leave_to_hold()
        with self.assertRaisesRegex(RuntimeError, 'HTTP health'):
            self.maintenance.resume_portal(self.old, version=VERSION, probe=lambda _: False,
                                            sleep=lambda _: None)
        self.assertEqual(self.states[PORTAL_UNIT], 'inactive')
        self.assertTrue((self.node / PROXY_HOLD).exists())
        marker = self.maintenance.enter()
        self.assertIn(PORTAL_UNIT, marker['active'])
        self.assertTrue(self.maintenance.quiesced())

    def test_proxy_release_refuses_active_or_uncertain_policy(self):
        self.leave_to_hold()
        self.maintenance.resume_portal(self.old, version=VERSION, probe=lambda _: True)
        for change in ({'traffic_suspend': {'suspended': True}},
                       {'traffic_suspend': 'corrupt'},
                       {'node_traffic_quota': {'enabled': True}},
                       {'node_traffic_quota': {'enabled': False, 'tripped': True}}):
            obj = {'port': 12345, 'traffic_suspend': {'suspended': False},
                   'node_traffic_quota': {'enabled': False}} | change
            self.config.write_text(json.dumps(obj))
            with self.assertRaisesRegex(RuntimeError, 'proxy hold retained'):
                self.maintenance.release_proxies(self.old, version=VERSION, probe=lambda _: True)
            self.assertTrue((self.node / PROXY_HOLD).exists())

    def test_gcp_release_checks_live_policy_and_retains_hold_on_failure(self):
        from unittest.mock import patch
        from gcp_node.runtime import save_config, initialize_state, load_config, read_status
        from gcp_node.release_update import PREVIOUS_REQUIRED
        from test_gcp_runtime import make_config, sample, IDENTITY, TIER
        runtime = (Path(__file__).resolve().parents[1] / 'gcp_node/runtime.py').read_bytes()
        self.old, self.old_files = self.package('c', PREVIOUS_REQUIRED,
                                                overrides={'gcp_node/runtime.py': runtime})
        for name, data in self.old_files.items():
            if name in fixtures.MANAGED:
                (self.node / name).write_bytes(data)
        self.leave_to_hold()
        self.maintenance.resume_portal(self.old, version=VERSION, probe=lambda _: True)
        config = make_config(limit=100)
        save_config(self.ledger, config)
        state_dir = self.node / 'gcp-node-manager-state'
        initialize_state(config, state_dir, sample_reader=lambda _: sample(100))
        evidence = {'enabled': True, 'prospective_used_bytes': 20, 'limit_bytes': 100}
        from gcp_node.runtime import poll_once as real_poll
        def advance(path, directory, callback, **kwargs):
            return real_poll(path, directory, callback,
                             sample_reader=lambda _: sample(120, 1001), **kwargs)
        with patch('gcp_node.discovery.discover', return_value=IDENTITY), \
             patch('gcp_node.compute_api.read_network_tier', side_effect=AssertionError('cloud lookup forbidden')), \
             patch('gcp_node.runtime.poll_once', side_effect=advance), \
             patch('gcp_node.runtime.startup_check', side_effect=RuntimeError('unsafe')):
            with self.assertRaisesRegex(RuntimeError, 'unsafe'):
                self.maintenance.release_gcp_proxies(self.old, version=VERSION, probe=lambda _: True)
        self.assertTrue((self.node / PROXY_HOLD).exists())
        self.assertEqual(read_status(self.ledger, state_dir)['used_bytes'], 20)
        with patch('gcp_node.discovery.discover', return_value=IDENTITY), \
             patch('gcp_node.compute_api.read_network_tier', side_effect=AssertionError('cloud lookup forbidden')), \
             patch('gcp_node.runtime.poll_once', side_effect=advance), \
             patch('gcp_node.runtime.startup_check', return_value=evidence):
            result = self.maintenance.release_gcp_proxies(self.old, version=VERSION, probe=lambda _: True)
        self.assertTrue(result['gcp_startup_guard_installed'])
        self.assertFalse(result['quota_reset'])
        self.assertFalse((self.node / PROXY_HOLD).exists())
        self.assertTrue(load_config(self.ledger)['enabled'])
        self.assertEqual(read_status(self.ledger, state_dir)['used_bytes'], 20)
        for name in self.states:
            gate = self.systemd / (name + '.d') / GCP_START_DROPIN
            if name == PORTAL_UNIT:
                self.assertFalse(gate.exists())
            else:
                self.assertEqual(gate.read_bytes(), GCP_START_DATA)
        self.assertEqual([c[1] for c in self.commands if c[0] == 'start'], [PORTAL_UNIT])

    def _install_fixture_startup_guards(self):
        self.maintenance.enter()
        for unit in self.states:
            if unit == PORTAL_UNIT:
                continue
            path = self.systemd / (unit + '.d') / GCP_START_DROPIN
            path.write_bytes(GCP_START_DATA)
            path.chmod(0o644)
        self.assertTrue(self.maintenance.quiesced())

    def test_legacy_release_removes_only_owned_obsolete_guards_while_held(self):
        self._install_fixture_startup_guards()
        self.config.write_text(json.dumps({'port': 12345, 'traffic_suspend': {'suspended': False},
                                           'node_traffic_quota': {'enabled': False}}))
        from gcp_node.runtime import save_config
        from test_gcp_runtime import make_config
        save_config(self.ledger, make_config(enabled=False))
        before = self.ledger.read_bytes()
        result = self.maintenance.leave(self.old, version=VERSION, validate=lambda _: True)
        self.assertEqual(result['obsolete_startup_guards_removed'],
                         ['hy2-tuic.service', 'hysteria-server.service'])
        self.assertEqual(self.ledger.read_bytes(), before)
        self.assertTrue((self.node / PROXY_HOLD).exists())
        self.assertFalse(any(c[0] == 'start' for c in self.commands))
        for unit in self.states:
            self.assertFalse((self.systemd / (unit + '.d') / GCP_START_DROPIN).exists())
            self.assertTrue((self.systemd / (unit + '.d') / DROPIN).exists())

    def test_legacy_release_refuses_enabled_or_missing_config_with_ledger(self):
        from gcp_node.runtime import save_config, initialize_state
        from test_gcp_runtime import make_config, sample
        self._install_fixture_startup_guards()
        self.config.write_text(json.dumps({'port': 12345, 'traffic_suspend': {'suspended': False},
                                           'node_traffic_quota': {'enabled': False}}))
        config = make_config(enabled=True)
        save_config(self.ledger, config)
        state_dir = self.node / 'gcp-node-manager-state'
        initialize_state(config, state_dir, sample_reader=lambda _: sample(100))
        before = (state_dir / 'ledger.json').read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'gcp_quota_enabled'):
            self.maintenance.leave(self.old, version=VERSION, validate=lambda _: True)
        self.ledger.unlink()
        with self.assertRaisesRegex(RuntimeError, 'ledger without configuration'):
            self.maintenance.leave(self.old, version=VERSION, validate=lambda _: True)
        self.assertEqual((state_dir / 'ledger.json').read_bytes(), before)
        self.assertTrue((self.node / MAINTENANCE).exists())
        self.assertFalse((self.node / PROXY_HOLD).exists())
        self.assertTrue((self.systemd / 'hysteria-server.service.d' / GCP_START_DROPIN).exists())

    def test_upgrade_provisions_optional_guards_and_safe_rollback_removes_them(self):
        from gcp_node.release_bundle import REQUIRED
        runtime = (Path(__file__).resolve().parents[1] / 'gcp_node/runtime.py').read_bytes()
        self.new, self.new_files = self.package('b', REQUIRED,
                                               overrides={'gcp_node/runtime.py': runtime})
        self.old, self.old_files = self.package('a', REQUIRED)
        for name in fixtures.MANAGED:
            path = self.node / name
            path.write_bytes(self.old_files[name])
            path.chmod(0o600 if name == 'portal.py' else 0o644)
        self.ledger.unlink()
        self.config.write_text(json.dumps({'port': 12345, 'traffic_suspend': {'suspended': False},
                                           'node_traffic_quota': {'enabled': False}}))
        before = self.config.read_bytes()
        self.maintenance.enter()
        self.updater.apply(self.old, self.new, **self.args(quiesced=self.maintenance.quiesced))
        self.maintenance.leave(self.new, version=VERSION, validate=lambda _: True)
        self.assertTrue((self.node / PROXY_HOLD).exists())
        for name in self.states:
            gate = self.systemd / (name + '.d') / GCP_START_DROPIN
            if name == PORTAL_UNIT:
                self.assertFalse(gate.exists())
            else:
                self.assertEqual(gate.read_bytes(), GCP_OPTIONAL_START_DATA)
        gate = self.systemd / 'hysteria-server.service.d' / GCP_START_DROPIN
        gate.unlink()
        with self.assertRaisesRegex(RuntimeError, 'required GCP startup guard missing'):
            self.maintenance.resume_portal(self.new, version=VERSION, probe=lambda _: True)
        self.assertTrue((self.node / PROXY_HOLD).exists())
        self.maintenance.enter()
        self.maintenance.leave(self.new, version=VERSION, validate=lambda _: True)
        self.assertEqual(gate.read_bytes(), GCP_OPTIONAL_START_DATA)
        self.maintenance.enter()
        self.updater.apply(self.new, self.old, **self.args(quiesced=self.maintenance.quiesced))
        result = self.maintenance.leave(self.old, version=VERSION, validate=lambda _: True)
        self.assertEqual(result['obsolete_startup_guards_removed'],
                         ['hy2-tuic.service', 'hysteria-server.service'])
        self.assertTrue((self.node / PROXY_HOLD).exists())
        self.assertEqual(self.config.read_bytes(), before)
        self.assertFalse(self.ledger.exists())
        self.assertFalse(any(c[0] == 'start' for c in self.commands))

    def test_legacy_proxy_gate_is_upgraded(self):
        path = self.systemd / 'hysteria-server.service.d' / DROPIN
        path.parent.mkdir()
        for old_gate in (DROPIN_DATA, LEGACY_PROXY_DROPIN_DATA):
            with self.subTest(old_gate=old_gate):
                path.write_bytes(old_gate)
                path.chmod(0o644)
                self.maintenance.enter()
                self.assertEqual(path.read_bytes(), PROXY_DROPIN_DATA)
                self.assertTrue(self.maintenance.quiesced())

    def test_wrong_selected_package_refused(self):
        self.leave_to_hold()
        with self.assertRaisesRegex(ValueError, 'selected release differs'):
            self.maintenance.resume_portal(self.new, version=VERSION, probe=lambda _: True)
        self.assertTrue((self.node / PROXY_HOLD).exists())

    def snapshot_fixture(self):
        from gcp_node.release_update import SNAPSHOT_REQUIRED
        for name in SNAPSHOT_REQUIRED:
            path = self.node / name
            path.write_text('{}')
            path.chmod(0o600)
        self.config.write_text(json.dumps({'port': 12345, 'users': {'u': {'password': 'fixture'}},
                                           'token': 'fixture', 'auth_hash': 'fixture'}))
        self.ledger.unlink()
        self.output = self.root / 'snapshots'
        self.output.mkdir(mode=0o700)
        self.maintenance.enter()

    def test_data_snapshot_and_stage_preserve_bytes_without_live_changes(self):
        from gcp_node.release_update import create_data_snapshot, stage_data_snapshot, verify_data_snapshot
        self.snapshot_fixture()
        before = self.config.read_bytes()
        result = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        snapshot = Path(result['directory'])
        digest = result['manifest_sha256']
        self.assertEqual(verify_data_snapshot(snapshot, digest)['files']['portal.json']['size'], len(before))
        restored = Path(stage_data_snapshot(snapshot, digest, self.output)['directory'])
        self.assertEqual((restored / 'portal.json').read_bytes(), before)
        self.assertEqual((restored / 'portal.json').stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertNotEqual(snapshot, restored)

    def test_data_snapshot_tampering_and_wrong_digest_fail_closed(self):
        from gcp_node.release_update import create_data_snapshot, stage_data_snapshot, verify_data_snapshot
        self.snapshot_fixture()
        result = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        snapshot = Path(result['directory'])
        with self.assertRaisesRegex(ValueError, 'untrusted'):
            verify_data_snapshot(snapshot, '0' * 64)
        (snapshot / 'portal.json').write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError, 'integrity'):
            stage_data_snapshot(snapshot, result['manifest_sha256'], self.output)
        self.assertEqual(list(self.output.iterdir()), [snapshot])

    def test_data_snapshot_refuses_missing_state_and_symlink(self):
        from gcp_node.release_update import create_data_snapshot
        self.snapshot_fixture()
        target = self.node / 'config.yaml'
        target.unlink()
        with self.assertRaisesRegex(ValueError, 'missing'):
            create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        target.symlink_to(self.config)
        with self.assertRaises(OSError):
            create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        self.assertEqual(list(self.output.iterdir()), [])

    def configuration_restore_fixture(self):
        from gcp_node.release_update import create_data_snapshot
        self.snapshot_fixture()
        config = self.node / 'config.yaml'
        config.write_text('listen: :443\n')
        previous = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        config.write_text('listen: :8443\n')
        candidate = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        config.write_text('listen: :443\n')
        return dict(version=VERSION, before=previous['directory'],
                    before_sha256=previous['manifest_sha256'], candidate=candidate['directory'],
                    candidate_sha256=candidate['manifest_sha256'])

    def test_configuration_restore_applies_only_allowed_files_and_retains_hold(self):
        from gcp_node.release_update import restore_configuration
        args = self.configuration_restore_fixture()
        portal_before = self.config.read_bytes()
        result = restore_configuration(self.maintenance, self.old, **args)
        self.assertEqual(result['changed_files'], ['config.yaml'])
        self.assertEqual((self.node / 'config.yaml').read_text(), 'listen: :8443\n')
        self.assertEqual(self.config.read_bytes(), portal_before)
        self.assertTrue(self.maintenance.quiesced())
        self.assertTrue((self.node / JOURNAL).exists())
        self.assertTrue(result['review_pending'])
        self.assertFalse(result['host_configuration_validated_by_tool'])
        with self.assertRaises(PermissionError):
            restore_configuration(self.maintenance, self.old, commit=True, **args)
        with self.assertRaisesRegex(RuntimeError, 'unfinished'):
            self.maintenance.leave(self.old, version=VERSION, validate=lambda _: True)
        result = restore_configuration(self.maintenance, self.old, commit=True, reviewed=True, **args)
        self.assertFalse(result['review_pending'])
        self.assertTrue(result['operator_review_acknowledged'])
        self.assertFalse((self.node / JOURNAL).exists())
        self.assertFalse(any(c[0] == 'start' for c in self.commands))

    def test_configuration_restore_refuses_live_cas_and_protected_data_changes(self):
        from gcp_node.release_update import restore_configuration, create_data_snapshot
        args = self.configuration_restore_fixture()
        self.config.write_text(json.dumps({'port': 12345, 'users': {},
                                           'token': 'fixture', 'auth_hash': 'fixture'}))
        with self.assertRaisesRegex(ValueError, 'unexpected live data'):
            restore_configuration(self.maintenance, self.old, **args)
        candidate = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        args.update(candidate=candidate['directory'], candidate_sha256=candidate['manifest_sha256'])
        with self.assertRaisesRegex(ValueError, 'protected'):
            restore_configuration(self.maintenance, self.old, **args)
        self.assertFalse((self.node / JOURNAL).exists())

    def test_configuration_restore_interruption_recovers_and_blocks_leave(self):
        from unittest.mock import patch
        from gcp_node.release_update import restore_configuration, _replace
        args = self.configuration_restore_fixture()
        def interrupt(path, payload, mode):
            _replace(path, payload, mode)
            if path == self.node / 'config.yaml':
                raise KeyboardInterrupt
        with patch('gcp_node.release_update._replace', side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                restore_configuration(self.maintenance, self.old, **args)
        self.assertEqual((self.node / 'config.yaml').read_text(), 'listen: :8443\n')
        self.assertTrue((self.node / JOURNAL).exists())
        with self.assertRaisesRegex(RuntimeError, 'unfinished'):
            self.maintenance.leave(self.old, version=VERSION, validate=lambda _: True)
        restore_configuration(self.maintenance, self.old, recover=True, **args)
        self.assertEqual((self.node / 'config.yaml').read_text(), 'listen: :443\n')
        self.assertFalse((self.node / JOURNAL).exists())
        self.assertTrue(self.maintenance.quiesced())

    def test_configuration_restore_failure_rolls_back_and_refuses_unknown_state(self):
        from unittest.mock import patch
        from gcp_node.release_update import restore_configuration, _replace
        args = self.configuration_restore_fixture()
        target = self.node / 'config.yaml'
        def fail(path, payload, mode):
            if path == target and payload == b'listen: :8443\n':
                raise OSError('fixture failure')
            _replace(path, payload, mode)
        with patch('gcp_node.release_update._replace', side_effect=fail):
            with self.assertRaisesRegex(OSError, 'fixture failure'):
                restore_configuration(self.maintenance, self.old, **args)
        self.assertEqual(target.read_text(), 'listen: :443\n')
        self.assertFalse((self.node / JOURNAL).exists())
        def interrupt(path, payload, mode):
            _replace(path, payload, mode)
            if path == target:
                raise KeyboardInterrupt
        with patch('gcp_node.release_update._replace', side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                restore_configuration(self.maintenance, self.old, **args)
        target.write_text('foreign edit\n')
        with self.assertRaisesRegex(RuntimeError, 'not completely restored'):
            restore_configuration(self.maintenance, self.old, commit=True, reviewed=True, **args)
        with self.assertRaisesRegex(ValueError, 'unexpected live data'):
            restore_configuration(self.maintenance, self.old, recover=True, **args)
        self.assertEqual(target.read_text(), 'foreign edit\n')
        self.assertTrue((self.node / JOURNAL).exists())

    def migration_fixture(self):
        from gcp_node.release_update import create_data_snapshot
        self.snapshot_fixture()
        customer = {'password': 'customer-secret', 'used_bytes': 80, 'limit_bytes': 100,
                    'ip_limit': 2, 'expires_at': 2000000000, 'status': 'active'}
        source = {'port': 12345, 'token': 'source-token', 'auth_hash': 'source-hash',
                  'users': {'customer': customer, 'admin_master': {'password': 'source-master'}},
                  'usage_meter': {'totals': {'customer': {'hysteria': 100}},
                                  'adjustments': {'customer': -20},
                                  'sources': {'hysteria': {'epoch': 'source-epoch', 'counters': {}}}}}
        self.config.write_text(json.dumps(source))
        src = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        dest = {'port': 23456, 'token': 'target-token', 'auth_hash': 'target-hash',
                'users': {'admin_master': {'password': 'target-master', 'used_bytes': 7}},
                'usage_meter': {'totals': {'admin_master': {'hysteria': 7}},
                                'sources': {'hysteria': {'epoch': 'target-epoch', 'counters': {}}}}}
        self.config.write_text(json.dumps(dest))
        dst = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        return src, dst, customer, dest

    def test_offline_migration_preserves_usage_and_target_identity(self):
        from gcp_node.release_update import prepare_customer_migration, verify_data_snapshot
        src, dst, customer, dest = self.migration_fixture()
        before = self.config.read_bytes()
        result = prepare_customer_migration(src['directory'], src['manifest_sha256'],
            dst['directory'], dst['manifest_sha256'], self.output)
        root = Path(result['directory'])
        verify_data_snapshot(root, result['manifest_sha256'])
        data = json.loads((root / 'portal.json').read_bytes())
        self.assertEqual(data['users']['customer'], customer)
        self.assertEqual(data['users']['admin_master'], dest['users']['admin_master'])
        self.assertEqual(data['token'], 'target-token')
        self.assertEqual(data['auth_hash'], 'target-hash')
        self.assertEqual(data['port'], 23456)
        self.assertEqual(data['usage_meter']['totals']['customer']['hysteria'], 100)
        self.assertEqual(data['usage_meter']['adjustments']['customer'], -20)
        self.assertEqual(data['usage_meter']['sources']['hysteria']['epoch'], 'target-epoch')
        self.assertFalse(result['activation_supported'])
        self.assertFalse(result['source_final_usage_verified'])
        self.assertEqual(self.config.read_bytes(), before)

    def test_offline_migration_refuses_customer_collision_and_usage_mismatch(self):
        from gcp_node.release_update import prepare_customer_migration, create_data_snapshot
        src, dst, customer, dest = self.migration_fixture()
        dest['users']['existing'] = customer
        self.config.write_text(json.dumps(dest))
        occupied = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        with self.assertRaisesRegex(ValueError, 'existing customers'):
            prepare_customer_migration(src['directory'], src['manifest_sha256'],
                occupied['directory'], occupied['manifest_sha256'], self.output)
        data = json.loads((Path(src['directory']) / 'portal.json').read_bytes())
        data['users']['customer']['used_bytes'] = 81
        self.config.write_text(json.dumps(data))
        inconsistent = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        with self.assertRaisesRegex(ValueError, 'differs from ledger'):
            prepare_customer_migration(inconsistent['directory'], inconsistent['manifest_sha256'],
                dst['directory'], dst['manifest_sha256'], self.output)

    def test_offline_migration_refuses_gcp_ledger_and_auxiliary_protocol(self):
        from gcp_node.release_update import prepare_customer_migration, create_data_snapshot
        from gcp_node.runtime import save_config, initialize_state
        from test_gcp_runtime import make_config, sample
        src, dst, _, dest = self.migration_fixture()
        config = make_config()
        save_config(self.ledger, config)
        initialize_state(config, self.node / 'gcp-node-manager-state',
                         sample_reader=lambda _: sample(100))
        guarded = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        with self.assertRaisesRegex(ValueError, 'GCP ledger'):
            prepare_customer_migration(src['directory'], src['manifest_sha256'],
                guarded['directory'], guarded['manifest_sha256'], self.output)
        self.ledger.unlink()
        (self.node / 'gcp-node-manager-state' / 'ledger.json').unlink()
        dest['anytls_config'] = {'enabled': True}
        self.config.write_text(json.dumps(dest))
        auxiliary = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        with self.assertRaisesRegex(ValueError, 'auxiliary protocols'):
            prepare_customer_migration(src['directory'], src['manifest_sha256'],
                auxiliary['directory'], auxiliary['manifest_sha256'], self.output)

    def test_offline_migration_legacy_usage_is_not_reset(self):
        from gcp_node.release_update import prepare_customer_migration, create_data_snapshot
        src, dst, _, _ = self.migration_fixture()
        data = json.loads((Path(src['directory']) / 'portal.json').read_bytes())
        data.pop('usage_meter')
        self.config.write_text(json.dumps(data))
        legacy = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        result = prepare_customer_migration(legacy['directory'], legacy['manifest_sha256'],
            dst['directory'], dst['manifest_sha256'], self.output)
        new = json.loads((Path(result['directory']) / 'portal.json').read_bytes())
        self.assertEqual(new['users']['customer']['used_bytes'], 80)
        self.assertEqual(new['usage_meter']['adjustments']['customer'], 80)
        self.assertNotIn('customer', new['usage_meter']['totals'])
        self.assertFalse(result['source_shutdown_verified'])

    def migration_apply_fixture(self):
        from gcp_node.release_update import prepare_customer_migration
        # The destination has no auxiliary units (even stopped ones).
        unit = 'hy2-tuic.service'
        self.states.pop(unit)
        (self.systemd / unit).unlink()
        src, dst, customer, dest = self.migration_fixture()
        candidate = prepare_customer_migration(src['directory'], src['manifest_sha256'],
            dst['directory'], dst['manifest_sha256'], self.output)
        args = dict(version=VERSION, source=src['directory'], source_sha256=src['manifest_sha256'],
                    destination=dst['directory'], destination_sha256=dst['manifest_sha256'],
                    candidate=candidate['directory'], candidate_sha256=candidate['manifest_sha256'],
                    migration_at=candidate['migration_at'])
        return args, customer

    def test_customer_migration_apply_requires_review_and_stays_held(self):
        from gcp_node.release_update import apply_customer_migration
        args, customer = self.migration_apply_fixture()
        before = self.config.read_bytes()
        with self.assertRaises(PermissionError):
            apply_customer_migration(self.maintenance, self.old, **args)
        self.assertEqual(self.config.read_bytes(), before)
        result = apply_customer_migration(self.maintenance, self.old, source_isolated=True, **args)
        self.assertEqual(result['migration_state'], 'review_pending')
        self.assertFalse(result['source_shutdown_verified'])
        data = json.loads(self.config.read_bytes())
        self.assertEqual(data['users']['customer'], customer)
        self.assertEqual(data['token'], 'target-token')
        self.assertEqual(data['usage_meter']['adjustments']['customer'], -20)
        self.assertTrue((self.node / JOURNAL).exists())
        with self.assertRaisesRegex(RuntimeError, 'unfinished'):
            self.maintenance.leave(self.old, version=VERSION, validate=lambda _: True)
        with self.assertRaises(PermissionError):
            apply_customer_migration(self.maintenance, self.old, commit=True, source_isolated=True, **args)
        result = apply_customer_migration(self.maintenance, self.old, commit=True,
            source_isolated=True, target_reviewed=True, **args)
        self.assertEqual(result['migration_state'], 'committed_held')
        self.assertFalse((self.node / JOURNAL).exists())
        self.assertTrue(self.maintenance.quiesced())
        self.assertFalse(any(c[0] == 'start' for c in self.commands))

    def test_customer_migration_interrupt_and_recover_preserves_target(self):
        from unittest.mock import patch
        from gcp_node.release_update import apply_customer_migration, _replace
        args, _ = self.migration_apply_fixture()
        before = self.config.read_bytes()
        def interrupted(path, payload, mode):
            _replace(path, payload, mode)
            if path == self.config:
                raise KeyboardInterrupt
        with patch('gcp_node.release_update._replace', side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                apply_customer_migration(self.maintenance, self.old, source_isolated=True, **args)
        self.assertTrue((self.node / JOURNAL).exists())
        self.assertNotEqual(self.config.read_bytes(), before)
        result = apply_customer_migration(self.maintenance, self.old, recover=True, **args)
        self.assertEqual(result['migration_state'], 'rolled_back')
        self.assertEqual(self.config.read_bytes(), before)
        self.assertTrue(self.maintenance.quiesced())
        self.assertFalse((self.node / JOURNAL).exists())

    def test_customer_migration_refuses_wrong_candidate_and_changed_live_state(self):
        from gcp_node.release_update import apply_customer_migration, create_data_snapshot
        args, _ = self.migration_apply_fixture()
        before = self.config.read_bytes()
        data = json.loads((Path(args['candidate']) / 'portal.json').read_bytes())
        data['token'] = 'changed-token'
        self.config.write_text(json.dumps(data))
        forged = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        self.config.write_bytes(before)
        altered = dict(args, candidate=forged['directory'], candidate_sha256=forged['manifest_sha256'])
        with self.assertRaisesRegex(ValueError, 'differs from reproducible'):
            apply_customer_migration(self.maintenance, self.old, source_isolated=True, **altered)
        self.config.write_text(json.dumps(dict(json.loads(before), token='concurrent-change')))
        with self.assertRaisesRegex(ValueError, 'unexpected live data'):
            apply_customer_migration(self.maintenance, self.old, source_isolated=True, **args)
        self.assertFalse((self.node / JOURNAL).exists())

    def test_customer_migration_refuses_auxiliary_service_even_if_stopped(self):
        from gcp_node.release_update import apply_customer_migration, prepare_customer_migration
        src, dst, _, _ = self.migration_fixture()
        candidate = prepare_customer_migration(src['directory'], src['manifest_sha256'],
            dst['directory'], dst['manifest_sha256'], self.output)
        with self.assertRaisesRegex(RuntimeError, 'auxiliary services'):
            apply_customer_migration(self.maintenance, self.old, version=VERSION,
                source=src['directory'], source_sha256=src['manifest_sha256'],
                destination=dst['directory'], destination_sha256=dst['manifest_sha256'],
                candidate=candidate['directory'], candidate_sha256=candidate['manifest_sha256'],
                migration_at=candidate['migration_at'], source_isolated=True)
        self.assertFalse((self.node / JOURNAL).exists())

    def test_snapshot_rejects_enabled_gcp_without_ledger(self):
        from gcp_node.release_update import create_data_snapshot
        from gcp_node.runtime import save_config
        from test_gcp_runtime import make_config
        self.snapshot_fixture()
        save_config(self.ledger, make_config(enabled=True))
        with self.assertRaisesRegex(ValueError, 'no ledger'):
            create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        self.assertEqual(list(self.output.iterdir()), [])

    def encryption_fixture(self):
        from gcp_node.release_update import create_data_snapshot, encrypt_data_snapshot
        self.snapshot_fixture()
        cert = self.root / 'recipient.pem'
        key = self.root / 'recipient-key.pem'
        self.ssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj',
                 '/CN=ephemeral-test-recipient', '-days', '1', '-keyout', str(key), '-out', str(cert))
        key.chmod(0o600)
        cert.chmod(0o644)
        fingerprint = hashlib.sha256(cert.read_bytes()).hexdigest()
        snapshot = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        encrypted = encrypt_data_snapshot(snapshot['directory'], snapshot['manifest_sha256'],
                                          certificate=cert, certificate_sha256=fingerprint,
                                          parent=self.output)
        return snapshot, encrypted, cert, key, fingerprint

    def test_encrypted_snapshot_roundtrip_and_wrong_digest(self):
        from gcp_node.release_update import decrypt_data_snapshot
        snapshot, encrypted, cert, key, fingerprint = self.encryption_fixture()
        ciphertext = Path(encrypted['file'])
        self.assertEqual(ciphertext.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b'fixture', ciphertext.read_bytes())
        args = dict(certificate=cert, certificate_sha256=fingerprint, private_key=key,
                    parent=self.output)
        result = decrypt_data_snapshot(ciphertext, encrypted['ciphertext_sha256'],
                                       snapshot['manifest_sha256'], **args)
        self.assertEqual((Path(result['directory']) / 'portal.json').read_bytes(),
                         self.config.read_bytes())
        self.assertEqual((Path(result['directory']) / 'portal.json').stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(ValueError, 'embedded snapshot manifest'):
            decrypt_data_snapshot(ciphertext, encrypted['ciphertext_sha256'], '0' * 64, **args)
        with self.assertRaisesRegex(ValueError, 'untrusted encrypted'):
            decrypt_data_snapshot(ciphertext, '0' * 64, snapshot['manifest_sha256'], **args)

    def test_encrypted_snapshot_tampering_key_and_recipient_pin(self):
        from gcp_node.release_update import decrypt_data_snapshot, encrypt_data_snapshot
        snapshot, encrypted, cert, key, fingerprint = self.encryption_fixture()
        ciphertext = Path(encrypted['file'])
        before = set(self.output.iterdir())
        with self.assertRaisesRegex(ValueError, 'untrusted recipient'):
            encrypt_data_snapshot(snapshot['directory'], snapshot['manifest_sha256'],
                                  certificate=cert, certificate_sha256='0' * 64, parent=self.output)
        key.chmod(0o644)
        args = dict(certificate=cert, certificate_sha256=fingerprint, private_key=key,
                    parent=self.output)
        with self.assertRaisesRegex(ValueError, 'mode 0600'):
            decrypt_data_snapshot(ciphertext, encrypted['ciphertext_sha256'], snapshot['manifest_sha256'], **args)
        key.chmod(0o600)
        other = self.root / 'wrong-key.pem'
        self.ssl('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', str(other))
        other.chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'cryptographic operation failed'):
            decrypt_data_snapshot(ciphertext, encrypted['ciphertext_sha256'], snapshot['manifest_sha256'],
                                  **(args | {'private_key': other}))
        raw = ciphertext.read_bytes()
        tampered = raw[:-1] + bytes([raw[-1] ^ 1])
        ciphertext.write_bytes(tampered)
        with self.assertRaisesRegex(ValueError, 'cryptographic operation failed'):
            decrypt_data_snapshot(ciphertext, hashlib.sha256(tampered).hexdigest(),
                                  snapshot['manifest_sha256'], **args)
        self.assertEqual(set(self.output.iterdir()), before)

    def test_encrypted_recovery_cli_is_independent_of_live_node(self):
        import subprocess
        import sys
        snapshot, encrypted, cert, key, fingerprint = self.encryption_fixture()
        process = subprocess.run([sys.executable, '-m', 'gcp_node.release_update',
                                  'decrypt-data', '--ciphertext', encrypted['file'],
                                  '--ciphertext-sha256', encrypted['ciphertext_sha256'],
                                  '--manifest-sha256', snapshot['manifest_sha256'],
                                  '--certificate', str(cert), '--certificate-sha256', fingerprint,
                                  '--private-key', str(key), '--parent', str(self.output)],
                                 cwd=Path(__file__).resolve().parents[1],
                                 capture_output=True, text=True, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr)
        result = json.loads(process.stdout)
        self.assertFalse(result['live_data_modified'])
        self.assertEqual((Path(result['directory']) / 'portal.json').read_bytes(),
                         self.config.read_bytes())

    def test_encrypted_payload_rejects_truncated_and_trailing_bytes(self):
        from gcp_node.release_update import create_data_snapshot, _pack_snapshot, _unpack_snapshot
        self.snapshot_fixture()
        snapshot = create_data_snapshot(self.maintenance, self.old, version=VERSION, parent=self.output)
        digest = snapshot['manifest_sha256']
        payload = _pack_snapshot(snapshot['directory'], digest)
        for invalid in (payload[:-1], payload + b'extra'):
            with self.assertRaises(ValueError):
                _unpack_snapshot(invalid, digest)

    def test_gate_has_boot_conditions_and_dangling_symlink_checks(self):
        for name in (MAINTENANCE, JOURNAL):
            self.assertIn(('ConditionPathExists=!/etc/hysteria/' + name).encode(), DROPIN_DATA)
            self.assertIn(('ExecStartPre=/usr/bin/test ! -L /etc/hysteria/' + name).encode(), DROPIN_DATA)
        self.assertNotIn(PROXY_HOLD.encode(), DROPIN_DATA)
        unit_section, service_section = PROXY_DROPIN_DATA.split(b'[Service]\n', 1)
        for check in ('AssertPathExists', 'AssertPathIsSymbolicLink'):
            assertion = (check + '=!/etc/hysteria/' + PROXY_HOLD).encode()
            self.assertIn(assertion, unit_section)
            self.assertNotIn(assertion, service_section)
        self.assertIn(('ExecStartPre=/usr/bin/test ! -e /etc/hysteria/' + PROXY_HOLD).encode(), PROXY_DROPIN_DATA)
        self.assertIn(('ExecStartPre=/usr/bin/test ! -L /etc/hysteria/' + PROXY_HOLD).encode(), PROXY_DROPIN_DATA)


if __name__ == '__main__':
    unittest.main()
