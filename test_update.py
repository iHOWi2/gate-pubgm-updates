import base64
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import update


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        self.library = self.directory / 'libgate.so'
        content = bytearray(128)
        content[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<HH', content, 16, 3, 183)
        self.library.write_bytes(content)
        (self.directory / 'patches.txt').write_text('glDrawElements,0\neglQuerySurface,1\n')

    def test_config_round_trip_and_layout(self):
        files = update.prepare(self.library, '1.0.0', self.directory)
        key = update.derive([-85, -3, 46, 93, -67, 87, -26, 51,
                             -57, 23, -94, -106, 76, 71, 125, -56])
        iv = update.derive([99, 104, -11, 29, 45, 112, -78, -64,
                            -96, 35, -83, 106, -29, 112, 84, 105])
        plaintext = subprocess.run(
            ['openssl', 'enc', '-d', '-aes-128-cbc', '-K', key.hex(), '-iv', iv.hex()],
            input=base64.b64decode(files['cfg.txt']), capture_output=True, check=True,
        ).stdout
        self.assertEqual(plaintext, files['cfg.plain.txt'])
        lines = plaintext.decode().splitlines()
        self.assertEqual(lines[0], update.RAW_BASE + '/versions/1.0.0/libgate.so')
        self.assertEqual(lines[1], '')
        self.assertEqual(lines[2], update.BANGJO_URL)
        self.assertEqual(lines[3], '')
        self.assertEqual(files['libgate.so'], files['versions/1.0.0/libgate.so'])

    def test_invalid_versions(self):
        for version in ['../x', 'bad version', '', '.', '..', '-1', '1\n2']:
            with self.subTest(version=version), self.assertRaises(ValueError):
                update.prepare(self.library, version, self.directory)

    def test_invalid_library(self):
        self.library.write_bytes(b'not an ELF')
        with self.assertRaises(ValueError):
            update.prepare(self.library, '1.0.0', self.directory)

    def test_invalid_patch(self):
        (self.directory / 'patches.txt').write_text('bad,9\n')
        with self.assertRaises(ValueError):
            update.prepare(self.library, '1.0.0', self.directory)

    def test_existing_version_is_not_overwritten(self):
        responses = [
            {'object': {'sha': 'parent'}},
            {'tree': {'sha': 'tree'}},
            {'tree': [{'path': 'versions/1.0.0/libgate.so'}]},
        ]
        with patch.object(update, 'api', side_effect=responses) as api:
            with self.assertRaisesRegex(ValueError, 'already exists'):
                update.publish({}, '1.0.0', 'fake-token')
            self.assertEqual(api.call_count, 3)
            self.assertTrue(all(len(call.args) == 2 for call in api.call_args_list))

    def test_branch_changes_once_and_last(self):
        calls = []

        def api(token, path, method='GET', body=None):
            calls.append((path, method, body))
            if path.endswith('/git/ref/heads/main'):
                return {'object': {'sha': 'parent'}}
            if '/git/commits/parent' in path:
                return {'tree': {'sha': 'old-tree'}}
            if '?recursive=1' in path:
                return {'tree': []}
            return {'sha': 'test-sha'}

        with patch.object(update, 'api', side_effect=api):
            update.publish({'libgate.so': b'elf', 'versions/1.0.0/libgate.so': b'elf',
                            'cfg.txt': b'config'}, '1.0.0', 'fake-token')
        patches = [call for call in calls if call[1] == 'PATCH']
        self.assertEqual(len(patches), 1)
        self.assertEqual(calls[-1], patches[0])
        self.assertFalse(patches[0][2]['force'])
        self.assertEqual(sum(path.endswith('/git/blobs') for path, _, _ in calls), 2)


if __name__ == '__main__':
    unittest.main()
