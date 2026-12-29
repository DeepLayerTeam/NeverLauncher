import json
from pathlib import Path
import tempfile
import unittest
import zipfile
from unittest.mock import Mock

from fetch_server_bundle import ASSET
from live_join import file_sha256
from preserve_server_candidates import preserve


class PreserveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = 'DeepLayerTeam/NeverLauncher'
        self.targets = self.root / 'targets.json'
        self.sources = self.root / 'sources.json'
        self.out = self.root / 'release'
        self.rows = [dict(id=f'{loader}-1.21-linux-x64', loader=loader, minecraft='1.21',
                          loaderVersion='latest-stable', scope='client', os='linux', required=True)
                     for loader in ('fabric', 'forge')]
        self.targets.write_text(json.dumps({'targets': self.rows}))
        self.entries, self.manifests, self.bundles = {}, {}, {}
        sources = []
        for i, row in enumerate(self.rows, 1):
            target = row['id']; run = str(i)
            folder = self.root / run; folder.mkdir()
            bundle = folder / (target + '.zip')
            with zipfile.ZipFile(bundle, 'w') as archive:
                archive.writestr('server.jar', 'fixture only')
            entry = dict(loader=row['loader'], minecraft=row['minecraft'], loaderVersion='1.2.3',
                         file=bundle.name, sha256=file_sha256(bundle), serverEntry='server.jar')
            pin = folder / ASSET
            pin.write_text(json.dumps({'schema':'launcher.compatibility-server/0.52.4', 'targets':{target:entry}}))
            self.entries[target] = entry; self.manifests[run] = pin; self.bundles[target] = bundle
            sources.append(dict(runId=run, manifestSha256=file_sha256(pin)))
        self.sources.write_text(json.dumps(sources))
        self.verify_run = Mock(); self.calls = []
        self.fail_target = None

    def download(self, repo, run, artifact, folder):
        self.assertEqual(repo, self.repo)
        self.calls.append(artifact)
        if artifact == 'server-candidate-manifest':
            p = self.manifests[run]
        else:
            target = artifact.removeprefix('unapproved-server-')
            if target == self.fail_target:
                raise RuntimeError('interrupted download')
            p = self.bundles[target]
        (folder/p.name).write_bytes(p.read_bytes())

    def run_preserve(self):
        return preserve(self.targets, self.sources, self.repo, self.out, downloader=self.download, verify_run=self.verify_run)

    def test_exact_pins_and_bytes(self):
        digest, count = self.run_preserve()
        self.assertEqual(count, 2)
        self.assertEqual(digest, file_sha256(self.out / ASSET))
        self.assertEqual(json.loads((self.out / ASSET).read_text())['targets'], self.entries)
        for target, entry in self.entries.items():
            self.assertEqual(file_sha256(self.out / entry['file']), entry['sha256'])
        with self.assertRaisesRegex(RuntimeError, 'Output already exists'):
            self.run_preserve()

    def test_interrupted_download_resumes_verified_assets(self):
        self.fail_target = self.rows[1]['id']
        with self.assertRaisesRegex(RuntimeError, 'interrupted'):
            self.run_preserve()
        self.assertFalse(self.out.exists())
        self.assertFalse((self.root/'release.partial'/'files'/ASSET).exists())
        self.fail_target = None; self.calls.clear()
        self.run_preserve()
        self.assertEqual(self.calls, ['unapproved-server-' + self.rows[1]['id']])
        self.assertEqual(self.verify_run.call_count, 4)

    def test_tampered_bundle_rejected(self):
        self.bundles[self.rows[0]['id']].write_bytes(b'changed')
        with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
            self.run_preserve()
        self.assertFalse(self.out.exists())

    def test_missing_coverage_rejected_before_bundle_download(self):
        self.sources.write_text(json.dumps(json.loads(self.sources.read_text())[:1]))
        with self.assertRaisesRegex(RuntimeError, 'Missing required modded targets'):
            self.run_preserve()
        self.assertEqual(self.calls, ['server-candidate-manifest'])
        self.assertFalse(self.out.exists())

    def test_tampered_manifest_rejected(self):
        self.manifests['1'].write_text('{}')
        with self.assertRaisesRegex(RuntimeError, 'SHA-256 mismatch'):
            self.run_preserve()
        self.assertFalse(self.out.exists())

    def test_tampered_resume_cache_rejected(self):
        self.fail_target = self.rows[1]['id']
        with self.assertRaisesRegex(RuntimeError, 'interrupted'):
            self.run_preserve()
        self.fail_target = None
        (self.root/'release.partial'/'source-pins'/'1.json').write_text('{}')
        with self.assertRaisesRegex(RuntimeError, 'SHA-256 mismatch'):
            self.run_preserve()
        self.assertFalse(self.out.exists())


if __name__ == '__main__':
    unittest.main()
