"""Behavior tests for the read-only recovery inspection tool."""
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / 'tools' / 'inspect_warp_recovery.py'
spec = importlib.util.spec_from_file_location('warp_recovery_inspector', TOOL)
inspector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inspector)


@unittest.skipUnless(os.name == 'posix', 'requires Linux/POSIX file semantics')
class RecoveryInspectionTests(unittest.TestCase):
    def test_evidence_cases(self):
        for case in ('fresh', 'existing', 'tamper', 'mode', 'missing', 'extra', 'link',
                     'hardlink', 'fifo', 'unsafe-dir', 'wrong-unit', 'duplicate', 'partial',
                     'record-mode', 'directory-link', 'wrong-state'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                root.chmod(0o700)
                fresh = case == 'fresh'
                rows = ['WARP_RUNTIME_RECOVERY_V1']
                for i in range(5):
                    if fresh:
                        rows.append(f'file\t{i}\tabsent')
                        continue
                    payload = b'PRIVATE_FIXTURE_' + str(i).encode()
                    mode = 0o600 if i == 0 else 0o644
                    f = root / str(i)
                    f.write_bytes(payload)
                    f.chmod(mode)
                    rows.append(f'file\t{i}\tpresent\t{mode:o}\t{hashlib.sha256(payload).hexdigest()}')
                for i, unit in enumerate(inspector.UNITS):
                    enabled, active = ('absent', 'inactive') if fresh else (
                        'static' if i == 1 else 'enabled', 'active')
                    rows.append(f'unit\t{unit}\t{enabled}\t{active}')
                record = root / 'recovery.tsv'
                if case == 'wrong-unit':
                    rows[-1] = 'unit\tforeign.timer\tenabled\tactive'
                if case == 'duplicate':
                    rows[2] = rows[1]
                if case == 'wrong-state':
                    rows[-1] = 'unit\thy2-warp-watchdog.timer\tabsent\tinactive'
                record.write_text('\n'.join(rows) + ('' if case == 'partial' else '\n'))
                record.chmod(0o600)
                path = root
                if case == 'tamper':
                    (root / '0').write_bytes(b'changed')
                if case == 'mode':
                    (root / '0').chmod(0o644)
                if case == 'missing':
                    (root / '0').unlink()
                if case == 'extra':
                    (root / 'extra').touch()
                if case == 'link':
                    (root / '0').unlink()
                    (root / '0').symlink_to(root / '1')
                if case == 'hardlink':
                    os.link(root / '0', root / 'extra')
                if case == 'fifo':
                    (root / '0').unlink()
                    os.mkfifo(root / '0')
                if case == 'unsafe-dir':
                    root.chmod(0o755)
                if case == 'record-mode':
                    record.chmod(0o644)
                if case == 'directory-link':
                    path = root / 'alias'
                    path.symlink_to(root)
                before = record.read_bytes()
                result = subprocess.run([sys.executable, str(TOOL), str(path)], text=True,
                                        capture_output=True, timeout=5)
                self.assertNotIn('PRIVATE_FIXTURE', result.stdout + result.stderr)
                self.assertEqual(record.read_bytes(), before)
                if case in ('fresh', 'existing'):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    report = inspector.inspect(path)
                    self.assertEqual(report['backup_integrity'], 'verified')
                    self.assertFalse(report['authenticity_verified'])
                    self.assertFalse(report['restore_authorized'])
                    self.assertFalse(report['live_state_verified'])
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, '')


if __name__ == '__main__':
    unittest.main()
