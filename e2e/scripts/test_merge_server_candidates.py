import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from live_join import file_sha256
from fetch_server_bundle import ASSET
from merge_server_candidates import merge


class MergeCandidatesTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.rows = [dict(id=f'{loader}-1.21-linux-x64', loader=loader, minecraft='1.21', scope='client', os='linux', loaderVersion='latest-stable') for loader in ('fabric', 'quilt')]
        self.targets = self.root/'targets.json'
        self.targets.write_text(json.dumps({'targets': self.rows}))
        self.sources = []
        for row in self.rows:
            source = self.root/row['id']; source.mkdir()
            with zipfile.ZipFile(source/'server.zip', 'w') as archive:
                archive.writestr('server.jar', 'format-only fixture')
            entry = dict(loader=row['loader'], minecraft=row['minecraft'], loaderVersion='0.20.1', file='server.zip', sha256=file_sha256(source/'server.zip'), serverEntry='server.jar')
            (source/ASSET).write_text(json.dumps({'schema': 'launcher.compatibility-server/0.52.4', 'targets': {row['id']: entry}}))
            self.sources.append(source)
        self.out = self.root/'out'

    def test_merge_and_verify_complete(self):
        digest, missing = merge(self.targets, self.sources, self.out, require_all_modded=True)
        self.assertEqual(missing, [])
        self.assertEqual(file_sha256(self.out/ASSET), digest)
        for target, entry in json.loads((self.out/ASSET).read_text())['targets'].items():
            self.assertEqual(entry['file'], target+'.zip')
            self.assertEqual(file_sha256(self.out/entry['file']), entry['sha256'])

    def test_partial_is_explicit(self):
        _, missing = merge(self.targets, self.sources[:1], self.out)
        self.assertEqual(missing, [self.rows[1]['id']])

    def test_missing_blocks_when_required(self):
        with self.assertRaisesRegex(RuntimeError, 'Missing modded'):
            merge(self.targets, self.sources[:1], self.out, require_all_modded=True)
        self.assertFalse(self.out.exists())

    def test_duplicate_blocks(self):
        with self.assertRaisesRegex(RuntimeError, 'duplicate'):
            merge(self.targets, self.sources[:1]*2, self.out)
        self.assertFalse(self.out.exists())

    def test_tampering_blocks(self):
        (self.sources[0]/'server.zip').write_bytes(b'tampered')
        with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
            merge(self.targets, self.sources, self.out)
        self.assertFalse(self.out.exists())

    def test_target_identity_mismatch_blocks(self):
        pins = self.sources[0]/ASSET
        manifest = json.loads(pins.read_text())
        manifest['targets'][self.rows[0]['id']]['minecraft'] = '1.20'
        pins.write_text(json.dumps(manifest))
        with self.assertRaises(RuntimeError):
            merge(self.targets, self.sources, self.out)
        self.assertFalse(self.out.exists())


if __name__ == '__main__':
    unittest.main()
