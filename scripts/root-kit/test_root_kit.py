"""Small, synthetic images only. No network, device access, signing material or project checkout."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import build_root
import restore_root
import root_image as ri


class SyntheticTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.out = self.base / 'export'
        self.merged = self.base / 'reconstructed.img'
        self.data = [bytes([i]) * (4096 * (i + 1)) for i in range(1, 4)]
        self.tables = [b''.join(hashlib.sha256(d[j:j + 4096]).digest() for j in range(0, len(d), 4096))
                       for d in self.data]
        self.enterContext(patch.object(ri, 'PINS', tuple(map(ri.sha, self.data))))
        self.enterContext(patch.object(ri, 'PART', 3 * ri.MIB))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.rows, self.total = ri.row_plan(list(map(len, self.data)), list(map(ri.sha, self.tables)))
        self.raw = self.base / 'input.img'
        self.make_fixture()
        self.initial_hash = ri.file_sha(self.raw)
        self.addCleanup(self.assert_input_intact)

    def assert_input_intact(self):
        self.assertEqual(ri.file_sha(self.raw), self.initial_hash)

    def make_fixture(self):
        header = bytearray(4096)
        struct.pack_into('<8sIIQ', header, 0, b'SHNGROOT', 2, 6, self.total)
        with self.raw.open('wb') as output:
            output.truncate(self.total)
            for i, data in enumerate(self.data + self.tables):
                name = ri.NAMES[i % 3] + ('.vroot' if i >= 3 else '')
                offset = (i + 1) * ri.MIB
                struct.pack_into('<32sQQII32s40s', header, 24 + 128 * i, name.encode(), offset, len(data),
                                 512 if i < 3 else 4096, 1 if i < 3 else 3, hashlib.sha256(data).digest(), bytes(40))
                output.seek(offset)
                output.write(data)
            header[-32:] = hashlib.sha256(header[:-32]).digest()
            output.seek(0)
            output.write(header)

    @staticmethod
    def paths(ctx):
        root = ctx.work / 'userdata'
        return root, root / 'userdata-root.img', root / 'userdata-root.json'

    def build(self, ctx):
        root, image, report = self.paths(ctx)
        root.mkdir()
        shutil.copyfile(self.raw, image)
        facts = dict(image_bytes=self.total, image_sha256=self.initial_hash,
                     windows=self.rows[:3], objects=self.rows[3:], partition='unixnu',
                     userdata_bytes=ri.CAPACITY, local_only='DO_NOT_EXPORT')
        with image.open('rb') as stream:
            facts['manifest_sha256'] = ri.sha(stream.read(4096))
        report.write_text(json.dumps(facts))
        return image

    def package(self):
        cli = SimpleNamespace(userdata=self, cmd_build=self.build)
        return build_root.package(SimpleNamespace(work=self.base), cli, self.out, self.rows, self.total)

    def test_roundtrip(self):
        meta = self.package()
        self.assertEqual([p['raw_bytes'] for p in meta['parts']], [3 * ri.MIB, 3 * ri.MIB, ri.MIB])
        self.assertEqual(sorted(p.name for p in self.out.iterdir()),
                         ['root-000.zst', 'root-001.zst', 'root-002.zst', 'root.json'])
        self.assertNotIn('DO_NOT_EXPORT', (self.out / 'root.json').read_text())
        restore_root.restore(self.out, self.merged, ri.file_sha(self.out / 'root.json'))
        self.assertEqual(ri.file_sha(self.merged), self.initial_hash)
        with self.assertRaisesRegex(ValueError, 'already exists'):
            restore_root.restore(self.out, self.merged)
        with self.assertRaisesRegex(ValueError, 'absent or empty'):
            self.package()

    @unittest.skipUnless(shutil.which('zstd'), 'No external zstd')
    def test_zstd_executable_roundtrip(self):
        with patch.object(ri, 'zstd', None):
            self.test_roundtrip()

    def test_tampering_and_untrusted_names(self):
        meta = self.package()
        with self.assertRaisesRegex(ValueError, 'root.json digest'):
            restore_root.restore(self.out, self.merged, '00' * 32)
        first = self.out / meta['parts'][0]['name']
        with first.open('r+b') as stream:
            stream.write(b'FAIL')
        with self.assertRaisesRegex(ValueError, 'Compressed SHA-256'):
            restore_root.restore(self.out, self.merged)
        self.assertFalse(self.merged.exists())
        meta['parts'][0]['name'] = '../file.zst'
        (self.out / 'root.json').write_text(json.dumps(meta))
        with self.assertRaisesRegex(ValueError, 'Invalid metadata'):
            restore_root.restore(self.out, self.merged)
        self.assertFalse(self.merged.exists())

    def test_header_and_body_damage(self):
        for position in (10, 4095, 9000, ri.MIB, 4 * ri.MIB, self.total - 1):
            with self.subTest(position=position):
                other = self.base / 'broken.img'
                shutil.copyfile(self.raw, other)
                with other.open('r+b') as stream:
                    stream.seek(position)
                    value = stream.read(1)[0]
                    stream.seek(position)
                    stream.write(bytes([value ^ 1]))
                with self.assertRaises(ValueError):
                    ri.verify_image(other, self.rows, self.total)

    def test_policy_headers(self):
        headers = [bytes([i]) * 544 for i in (1, 2, 3)]
        bundle = self.base / 'root-policies.bin'
        table = b''.join(struct.pack('<QQ', 80 + 544 * i, 544) for i in range(3))
        bundle.write_bytes(struct.pack('<8sQQQ', b'VROOTB01', 1, 3, 80 + 3 * 544) + table + b''.join(headers))
        build_root.check_bundle(bundle, headers)
        with self.assertRaisesRegex(ValueError, 'boot policy'):
            build_root.check_bundle(bundle, headers[::-1])

    def test_size_guard_and_space_failure(self):
        self.assertEqual(ri.LIMIT, 20396900352)
        with self.assertRaisesRegex(ValueError, 'overlap'):
            ri.row_plan([ri.LIMIT] * 3, list(map(ri.sha, self.tables)))
        with patch.object(shutil, 'disk_usage', return_value=SimpleNamespace(free=1024)):
            with self.assertRaisesRegex(ValueError, 'Insufficient free'):
                self.package()
        self.assertFalse(self.out.exists())

    def test_compression_error_discards_only_scratch(self):
        with patch.object(ri, 'compress_chunk', side_effect=OSError('synthetic failure')):
            with self.assertRaisesRegex(OSError, 'synthetic failure'):
                self.package()
        self.assertEqual(list(self.base.iterdir()), [self.raw])


if __name__ == '__main__':
    unittest.main()
