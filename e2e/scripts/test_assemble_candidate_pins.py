import json
from pathlib import Path
import tempfile
import unittest

from assemble_candidate_pins import assemble
from fetch_server_bundle import ASSET
from live_join import file_sha256


class AssemblePinsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.target = 'fabric-1.21-linux-x64'
        self.targets = self.root / 'targets.json'
        self.targets.write_text(json.dumps({'targets': [{'id': self.target, 'loader': 'fabric', 'minecraft': '1.21', 'scope': 'client', 'os': 'linux', 'arch': 'x86_64', 'loaderVersion': 'latest-stable'}]}))
        self.spec = self.root / 'spec.json'
        self.spec.write_text(json.dumps({self.target: {'image': 'itzg/minecraft-server@sha256:' + 'b'*64, 'loaderVersion': '0.20.1', 'serverEntry': 'server.jar'}}))
        self.pins = self.root / 'pins'; self.pins.mkdir()
        self.folder = self.pins / ('server-candidate-pin-' + self.target); self.folder.mkdir()
        self.entry = dict(loader='fabric', minecraft='1.21', loaderVersion='0.20.1', file=self.target+'.zip', sha256='a'*64, serverEntry='server.jar')
        self.out = self.root / ASSET

    def write_pin(self):
        (self.folder / ASSET).write_text(json.dumps({'schema': 'launcher.compatibility-server/0.52.4', 'targets': {self.target: self.entry}}))

    def test_exact_plan_aggregation(self):
        self.write_pin()
        digest = assemble(self.targets, self.spec, self.pins, self.out)
        self.assertEqual(digest, file_sha256(self.out))
        self.assertEqual(json.loads(self.out.read_text())['targets'], {self.target: self.entry})

    def test_automatic_entry_must_resolve_to_recognized_concrete_launcher(self):
        spec = json.loads(self.spec.read_text())
        spec[self.target]['serverEntry'] = 'auto'
        self.spec.write_text(json.dumps(spec))
        for invalid in ('auto', 'server.jar', '../fabric-server-launch.jar'):
            self.entry['serverEntry'] = invalid
            self.write_pin()
            with self.assertRaisesRegex(RuntimeError, 'does not match acquisition plan'):
                assemble(self.targets, self.spec, self.pins, self.out)
        self.entry['serverEntry'] = 'fabric-server-launch.jar'
        self.write_pin()
        assemble(self.targets, self.spec, self.pins, self.out)
        self.assertEqual(json.loads(self.out.read_text())['targets'][self.target]['serverEntry'], 'fabric-server-launch.jar')

    def test_reviewed_historical_jar_requires_exact_vanilla_entry(self):
        rows = json.loads(self.targets.read_text())
        row = rows['targets'][0]
        row.update(loader='vanilla', minecraft='1.2.2', loaderVersion='')
        self.targets.write_text(json.dumps(rows))
        self.spec.write_text(json.dumps({self.target: {'releaseTag': 'historical-reviewed',
            'jarAsset': 'historical.jar', 'jarSha256': 'b'*64}}))
        self.entry.update(loader='vanilla', minecraft='1.2.2', loaderVersion='')
        for entry in ('other.jar', 'run.sh'):
            self.entry['serverEntry'] = entry
            self.write_pin()
            with self.assertRaisesRegex(RuntimeError, 'does not match acquisition plan'):
                assemble(self.targets, self.spec, self.pins, self.out)
        self.entry['serverEntry'] = 'server.jar'; self.write_pin()
        assemble(self.targets, self.spec, self.pins, self.out)
        self.assertEqual(json.loads(self.out.read_text())['targets'][self.target], self.entry)

    def test_historical_archive_requires_canonical_entry(self):
        old = self.folder
        self.target = 'vanilla-1.2.2-linux-x64'
        self.folder = self.pins / ('server-candidate-pin-' + self.target)
        old.rename(self.folder)
        rows = json.loads(self.targets.read_text())
        rows['targets'][0].update(id=self.target, loader='vanilla', minecraft='1.2.2', loaderVersion='')
        self.targets.write_text(json.dumps(rows))
        self.spec.write_text(json.dumps({self.target: {'historicalArchive': 'betacraft'}}))
        self.entry.update(loader='vanilla', minecraft='1.2.2', loaderVersion='', file=self.target+'.zip', serverEntry='other.jar')
        self.write_pin()
        with self.assertRaisesRegex(RuntimeError, 'does not match acquisition plan'):
            assemble(self.targets, self.spec, self.pins, self.out)
        self.entry['serverEntry'] = 'server.jar'; self.write_pin()
        assemble(self.targets, self.spec, self.pins, self.out)
        self.assertEqual(json.loads(self.out.read_text())['targets'], {self.target: self.entry})

    def test_missing_and_unexpected_artifacts(self):
        self.folder.rmdir()
        with self.assertRaisesRegex(RuntimeError, 'exact acquisition plan'):
            assemble(self.targets, self.spec, self.pins, self.out)
        self.folder.mkdir(); self.write_pin(); (self.pins / 'unrelated').mkdir()
        with self.assertRaisesRegex(RuntimeError, 'exact acquisition plan'):
            assemble(self.targets, self.spec, self.pins, self.out)
        self.assertFalse(self.out.exists())

    def test_wrong_version_and_hash(self):
        for field, value in [('loaderVersion', '0.20.2'), ('sha256', 'not-a-digest'), ('file', 'other.zip')]:
            with self.subTest(field=field):
                original = self.entry[field]
                self.entry[field] = value; self.write_pin()
                with self.assertRaisesRegex(RuntimeError, 'does not match acquisition plan'):
                    assemble(self.targets, self.spec, self.pins, self.out)
                self.entry[field] = original
        self.assertFalse(self.out.exists())


if __name__ == '__main__':
    unittest.main()
