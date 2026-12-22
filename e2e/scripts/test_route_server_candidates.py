import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from fetch_server_bundle import ASSET
from live_join import file_sha256
from route_server_candidates import acquisition_batches, route


class RouteServerCandidatesTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = 'DeepLayerTeam/NeverLauncher'
        self.fabric = dict(id='fabric-1.21-linux-x64', loader='fabric', minecraft='1.21', loaderVersion='latest-stable', scope='client', os='linux')
        self.forge = dict(id='forge-1.21-linux-x64', loader='forge', minecraft='1.21', loaderVersion='latest-stable', scope='client', os='linux')
        self.vanilla = dict(id='vanilla-1.21-linux-x64', loader='vanilla', minecraft='1.21', loaderVersion='', scope='client', os='linux')
        self.matrix = {'include': [self.fabric, self.forge, self.vanilla]}
        self.verify = Mock()
        self.download = Mock(side_effect=lambda repo, run, name, folder: (folder/ASSET).write_bytes((self.root/run).read_bytes()))

    def source(self, run, row, **overrides):
        entry = dict(loader=row['loader'], minecraft=row['minecraft'], loaderVersion='1.2.3', file=row['id']+'.zip', sha256='a'*64, serverEntry='server.jar')
        entry.update(overrides)
        path = self.root/run
        path.write_text(json.dumps({'schema':'launcher.compatibility-server/0.52.4', 'targets': {row['id']:entry}}))
        return {'runId':run, 'manifestSha256':file_sha256(path)}

    def run_route(self, sources):
        return route(self.matrix, sources, self.repo, verify_run=self.verify, downloader=self.download)

    def test_multiple_independently_approved_batches_route_without_dropping_targets(self):
        a, b = self.source('123', self.fabric), self.source('456', self.forge)
        result = self.run_route([a, b])
        self.assertEqual(len(result['include']), 3)
        self.assertEqual(result['include'][0], {**self.fabric, 'serverCandidateRun':'123','serverPinsSha256':a['manifestSha256']})
        self.assertEqual(result['include'][1]['serverCandidateRun'], '456')
        self.assertEqual(result['include'][2], self.vanilla)
        self.assertEqual(self.verify.call_count, 2)
        self.assertEqual(self.matrix['include'][0], self.fabric)

    def test_mixed_durable_release_and_candidate_run(self):
        release = self.source('release-v1', self.fabric)
        release = {'releaseTag': 'release-v1', 'manifestSha256': release['manifestSha256']}
        run = self.source('456', self.forge)
        fetch_release = Mock(side_effect=lambda repo, tag, name, folder: (folder/ASSET).write_bytes((self.root/tag).read_bytes()))
        result = route(self.matrix, [release, run], self.repo, verify_run=self.verify,
                       downloader=self.download, release_downloader=fetch_release)
        self.assertEqual(result['include'][0]['serverReleaseTag'], 'release-v1')
        self.assertEqual(result['include'][0]['serverPinsSha256'], release['manifestSha256'])
        self.assertEqual(result['include'][1]['serverCandidateRun'], '456')
        self.assertEqual(acquisition_batches(result), [])
        fetch_release.assert_called_once()
        self.verify.assert_called_once_with(self.repo, '456')
        for invalid in ({**release, 'runId': '456'}, {**release, 'releaseTag': '../unsafe'}, {**release, 'manifestSha256': '0'*64}):
            with self.assertRaises(RuntimeError):
                route(self.matrix, [invalid], self.repo, verify_run=self.verify,
                      downloader=self.download, release_downloader=fetch_release)

    def test_partial_and_empty_preserve_every_target(self):
        self.assertEqual(self.run_route([]), self.matrix)
        self.verify.assert_not_called()
        result = self.run_route([self.source('123', self.fabric)])
        self.assertEqual(result['include'][1:], self.matrix['include'][1:])

    def test_acquisition_batches_only_unrouted_modded_clients(self):
        result = self.run_route([self.source('123', self.fabric)])
        self.assertEqual(acquisition_batches(result), [dict(loader_family='forge', target_ids_json=[self.forge['id']])])
        self.assertEqual(len(result['include']), 3)

    def test_acquisition_batches_respect_dispatch_limit(self):
        rows = [dict(self.fabric, id=f'fabric-{i:02}-linux-x64') for i in range(65)]
        rows.extend([dict(self.forge, scope='integration'), dict(self.forge, matchingServer=True), self.vanilla])
        batches = acquisition_batches({'include': rows})
        self.assertEqual([len(x['target_ids_json']) for x in batches], [32, 32, 1])
        self.assertEqual([t for b in batches for t in b['target_ids_json']], [r['id'] for r in rows[:65]])

    def test_tampered_manifest_is_rejected(self):
        a = self.source('123', self.fabric)
        (self.root/'123').write_text('{}')
        with self.assertRaisesRegex(RuntimeError, 'SHA-256 mismatch'):
            self.run_route([a])

    def test_duplicate_target_or_run_rejected(self):
        a, b = self.source('123', self.fabric), self.source('456', self.fabric)
        with self.assertRaisesRegex(RuntimeError, 'duplicate approved target'):
            self.run_route([a,b])
        with self.assertRaisesRegex(RuntimeError, 'duplicate candidate run'):
            self.run_route([a,a])

    def test_wrong_version_scope_and_platform_fail_closed(self):
        for field in ({'loader':'quilt'}, {'loaderVersion':'latest-stable'}, {'serverEntry':'run.bat'}, {'file':'../server.zip'}, {'sha256':'bad'}):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.run_route([self.source('123', self.fabric, **field)])
        self.fabric['scope']='integration'
        with self.assertRaisesRegex(RuntimeError, 'scope'):
            self.run_route([self.source('123', self.fabric)])

    def test_failed_candidate_run_does_not_download(self):
        self.verify.side_effect = RuntimeError('failed candidate run')
        with self.assertRaisesRegex(RuntimeError, 'failed candidate run'):
            self.run_route([self.source('123', self.fabric)])
        self.download.assert_not_called()


if __name__ == '__main__':
    unittest.main()
