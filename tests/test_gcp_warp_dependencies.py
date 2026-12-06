"""Pinned WARP acquisition: test actual validation/publication, no network."""
import hashlib
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from gcp_node import signature as sig


def elf(machine=62, cls=2):
    return b'\x7fELF' + bytes((cls, 1, 1)) + b'\0' * 9 + b'\x02\0' + machine.to_bytes(2, 'little') + b'\0' * 44


def archive(payload, names=('wireproxy',)):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w:gz') as tf:
        for name in names:
            item = tarfile.TarInfo(name)
            item.size = len(payload)
            tf.addfile(item, io.BytesIO(payload))
    return out.getvalue()


def pins(wg, wp):
    return {'amd64': {'wgcf': ('wgcf-fixture', len(wg), hashlib.sha256(wg).hexdigest()),
                      'wireproxy': ('wireproxy-fixture.tar.gz', len(wp), hashlib.sha256(wp).hexdigest())}}


@unittest.skipUnless(os.name == 'posix', 'requires POSIX filesystem')
class PinnedWarpTests(unittest.TestCase):
    def test_asset_verification_and_no_mutation_on_failure(self):
        wg = elf()
        wp = archive(wg + b'wireproxy')
        with patch.object(sig, 'WARP_PINS', pins(wg, wp)), tempfile.TemporaryDirectory() as td:
            root = Path(td)
            node, target = root / 'node', root / 'bin'
            node.mkdir(mode=0o700)
            target.mkdir(mode=0o700)
            calls = []
            def download(kind, arch):
                calls.append(kind)
                return wg if kind == 'wgcf' else wp
            self.assertTrue(sig.ensure_warp_dependencies(node, target, 'amd64', download=download))
            self.assertEqual(calls, ['wgcf', 'wireproxy'])
            self.assertEqual((target / 'wgcf').read_bytes(), wg)
            self.assertEqual((target / 'wireproxy').read_bytes(), wg + b'wireproxy')
            self.assertEqual((target / 'wireproxy').stat().st_mode & 0o777, 0o755)
            calls.clear()
            self.assertFalse(sig.ensure_warp_dependencies(node, target, 'amd64', download=download))
            self.assertEqual(calls, ['wireproxy'])
            (target / 'wireproxy').write_bytes(b'foreign')
            with self.assertRaises(ValueError):
                sig.ensure_warp_dependencies(node, target, 'amd64', download=download)
            self.assertEqual((target / 'wireproxy').read_bytes(), b'foreign')
            for p in target.iterdir():
                p.unlink()
            with self.assertRaises(ValueError):
                sig.ensure_warp_dependencies(node, target, 'amd64',
                    download=lambda kind, arch: wg if kind == 'wgcf' else b'bad')
            self.assertEqual(list(target.iterdir()), [])
            local = node / 'warp-dependencies'
            local.mkdir(mode=0o700)
            (local / 'wgcf-fixture').write_bytes(wg)
            with self.assertRaises(OSError):
                sig.ensure_warp_dependencies(node, target, 'amd64', download=lambda *_: self.fail('network fallback'))
            self.assertEqual(list(target.iterdir()), [])
            (local / 'wireproxy-fixture.tar.gz').write_bytes(wp)
            self.assertTrue(sig.ensure_warp_dependencies(node, target, 'amd64', download=lambda *_: self.fail('network fallback')))
            self.assertEqual((target / 'wireproxy').read_bytes(), wg + b'wireproxy')

    def test_wrong_arch_unsafe_tar_and_corruption(self):
        wg = elf()
        for case, wp in [('wrong-arch', archive(elf(183))), ('duplicate', archive(wg, ('wireproxy', 'wireproxy'))),
                         ('traversal', archive(wg, ('../other', 'wireproxy'))), ('missing', archive(wg, ('other',)))]:
            with self.subTest(case=case), patch.object(sig, 'WARP_PINS', pins(wg, wp)):
                with self.assertRaises(ValueError):
                    sig.verify_warp_asset('wireproxy', 'amd64', wp)
        wp = archive(wg)
        with patch.object(sig, 'WARP_PINS', pins(wg, wp)):
            with self.assertRaises(ValueError):
                sig.verify_warp_asset('wgcf', 'amd64', wg[:-1] + b'x')
            with self.assertRaises(ValueError):
                sig.verify_warp_asset('wireproxy', 'amd64', wp[:-1])

    def test_symlink_and_hardlink_existing_binary_refused(self):
        wg, wp = elf(), archive(elf())
        with patch.object(sig, 'WARP_PINS', pins(wg, wp)), tempfile.TemporaryDirectory() as td:
            root = Path(td)
            node, target = root / 'node', root / 'bin'
            node.mkdir(mode=0o700)
            target.mkdir(mode=0o700)
            outside = root / 'outside'
            outside.write_bytes(wg)
            outside.chmod(0o755)
            for kind in ('link', 'hardlink'):
                with self.subTest(kind=kind):
                    p = target / 'wgcf'
                    if kind == 'link':
                        p.symlink_to(outside)
                    else:
                        os.link(outside, p)
                    with self.assertRaises((ValueError, OSError)):
                        sig.ensure_warp_dependencies(node, target, 'amd64',
                                                    download=lambda *_: self.fail('unexpected download'))
                    self.assertEqual(outside.read_bytes(), wg)
                    p.unlink()
            self.assertEqual(list(target.iterdir()), [])

    def test_publication_rolls_back_owned_binaries_and_marker(self):
        wg, wp = elf(), archive(elf())
        with patch.object(sig, 'WARP_PINS', pins(wg, wp)), tempfile.TemporaryDirectory() as td:
            root = Path(td)
            node, target = root / 'node', root / 'bin'
            node.mkdir(mode=0o700)
            target.mkdir(mode=0o700)
            original = os.link
            def fail_second(src, dst, **kwargs):
                if Path(dst).name == 'wireproxy':
                    raise OSError('simulated publication failure')
                return original(src, dst, **kwargs)
            with patch.object(sig.os, 'link', side_effect=fail_second):
                with self.assertRaises(OSError):
                    sig.ensure_warp_dependencies(node, target, 'amd64',
                        download=lambda kind, arch: wg if kind == 'wgcf' else wp)
            self.assertEqual(list(target.iterdir()), [])
            self.assertFalse((node / '.hy2-warp-owned').exists())

    def test_fixed_reviewed_selection_has_six_distinct_assets(self):
        self.assertEqual(set(sig.WARP_PINS), {'amd64', 'arm64', 'armv7'})
        values = [item for items in sig.WARP_PINS.values() for item in items.values()]
        self.assertEqual(len({item[2] for item in values}), 6)
        self.assertEqual(sig.WARP_RELEASES['wireproxy'][0], 'windtf/wireproxy')


if __name__ == '__main__':
    unittest.main()
