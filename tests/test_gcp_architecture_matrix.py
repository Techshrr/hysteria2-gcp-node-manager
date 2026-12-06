"""Regression guards for architecture selection and native CI matrix boundaries."""
import unittest
from pathlib import Path
from unittest.mock import patch

from gcp_node import signature as sig

ROOT = Path(__file__).resolve().parents[1]


class ArchitectureMatrixTests(unittest.TestCase):
    def test_supported_native_aliases_and_unsupported_machine(self):
        for expected, aliases in (
                ('amd64', ('x86_64', 'amd64')),
                ('arm64', ('aarch64', 'arm64')),
                ('armv7', ('armv7l', 'armv7', 'armhf'))):
            for alias in aliases:
                with self.subTest(alias=alias), patch.object(sig.platform, 'machine', return_value=alias):
                    self.assertEqual(sig.warp_native_arch(), expected)
        for alias in ('i686', 'armv6l', 'riscv64', 's390x', ''):
            with self.subTest(alias=alias), patch.object(sig.platform, 'machine', return_value=alias):
                with self.assertRaises(ValueError):
                    sig.warp_native_arch()

    def test_native_matrix_separates_emulation_from_real_runner(self):
        live = (ROOT / '.github/workflows/gcp-live-lifecycle.yml').read_text(encoding='utf-8')
        awg = (ROOT / '.github/workflows/build-awg.yml').read_text(encoding='utf-8')
        for workflow in (live, awg):
            self.assertIn('runner: ubuntu-24.04-arm', workflow)
            self.assertIn('arch: arm64', workflow)
            self.assertIn('HY2_CI_EXPECTED_ARCH=', workflow)
        self.assertIn('--expected-arch arm64 --native-only', live)
        self.assertIn('python3 -I -B tests/gcp_armv7_smoke_ci.py "$work/stage"', awg)
        self.assertIn('needs: [package, service-acceptance]', awg)
        service = (ROOT / 'tests/gcp_awg_service_ci.sh').read_text(encoding='utf-8')
        self.assertIn('amneziawg-linux-$native_arch-awg$line.tar.gz', service)
        self.assertIn('native_arch" == "${HY2_CI_EXPECTED_ARCH:-amd64}', service)


if __name__ == '__main__':
    unittest.main()
