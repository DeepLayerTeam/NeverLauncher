import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from fetch_server_bundle import ASSET, fetch, fetch_artifact, resolve_client_selector


class FetchServerBundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        self.target = 'fabric-1.21-linux-x64'
        with zipfile.ZipFile(self.source / 'server.zip', 'w') as archive:
            archive.writestr('server.jar', b'negative test fixture, not a runnable server')
        self.entry = dict(loader='fabric', minecraft='1.21', loaderVersion='0.16.14',
                          file='server.zip', sha256=self.digest(self.source / 'server.zip'))
        self.calls = []

    @staticmethod
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def pins(self):
        path = self.source / ASSET
        path.write_text(json.dumps(dict(schema='launcher.compatibility-server/0.52.4', targets={self.target: self.entry})), encoding='utf-8')
        return self.digest(path)

    def download(self, repo, tag, name, directory):
        self.calls.append(name)
        (directory / name).write_bytes((self.source / name).read_bytes())

    def run_fetch(self, digest):
        return fetch('DeepLayerTeam/NeverLauncher', 'ci-server-pins', digest, self.target,
                     self.root / 'output', downloader=self.download)

    def test_approved_pin_overrides_mutable_selector(self):
        digest = self.pins()
        for selector in ('latest', 'latest-stable', 'stable', 'recommended', '0.16.14'):
            with self.subTest(selector=selector):
                self.assertEqual(resolve_client_selector(self.source / ASSET, digest, self.target,
                                                        'fabric', '1.21', selector), '0.16.14')
        with self.assertRaisesRegex(RuntimeError, 'conflicts'):
            resolve_client_selector(self.source / ASSET, digest, self.target, 'fabric', '1.21', '0.16.15')

    def test_approved_selection_fails_closed(self):
        digest = self.pins()
        for sha, loader, mc in (('', 'fabric', '1.21'), ('a'*64, 'fabric', '1.21'),
                                (digest, 'quilt', '1.21'), (digest, 'fabric', '1.20')):
            with self.subTest(sha=sha, loader=loader, mc=mc), self.assertRaises(RuntimeError):
                resolve_client_selector(self.source / ASSET, sha, self.target, loader, mc, 'latest-stable')
        for version in ('LATEST', 'latest-stable', '0.16.14\nmalicious'):
            self.entry['loaderVersion'] = version
            with self.subTest(version=version), self.assertRaisesRegex(RuntimeError, 'not exact'):
                resolve_client_selector(self.source / ASSET, self.pins(), self.target,
                                        'fabric', '1.21', 'latest-stable')

    def test_verified_download(self):
        pins, directory = self.run_fetch(self.pins())
        self.assertEqual(self.calls, [ASSET, 'server.zip'])
        self.assertEqual(self.digest(pins), self.digest(self.source / ASSET))
        self.assertEqual(self.digest(directory / 'server.zip'), self.entry['sha256'])

    def test_official_vanilla_without_entry_downloads_only_manifest(self):
        digest = self.pins()
        pins, directory = fetch('DeepLayerTeam/NeverLauncher', 'ci-server-pins', digest,
                                'vanilla-1.21-linux-x64', self.root / 'output', downloader=self.download)
        self.assertEqual(self.calls, [ASSET])
        self.assertEqual(self.digest(pins), digest)
        self.assertFalse((directory / 'server.zip').exists())

    def test_missing_modded_entry_is_blocked(self):
        with self.assertRaisesRegex(RuntimeError, 'No approved server bundle'):
            fetch('DeepLayerTeam/NeverLauncher', 'ci-server-pins', self.pins(),
                  'quilt-1.21-linux-x64', self.root / 'output', downloader=self.download)

    def test_unapproved_manifest_cannot_select_download(self):
        self.pins()
        with self.assertRaisesRegex(RuntimeError, 'manifest SHA-256'):
            self.run_fetch('a' * 64)
        self.assertEqual(self.calls, [ASSET])

    def test_tampered_zip_rejected(self):
        digest = self.pins()
        (self.source / 'server.zip').write_bytes(b'tampered')
        with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
            self.run_fetch(digest)

    def test_path_escape_rejected_before_download(self):
        self.entry['file'] = '../server.zip'
        with self.assertRaisesRegex(RuntimeError, 'Unsafe'):
            self.run_fetch(self.pins())
        self.assertEqual(self.calls, [ASSET])

    def artifact_fetch(self, digest, *, target=None, verifier=None):
        def download(repo, run, artifact, directory):
            self.calls.append(artifact)
            if artifact == 'server-candidate-manifest':
                (directory / ASSET).write_bytes((self.source / ASSET).read_bytes())
            else:
                # A per-target manifest may differ: it must never overwrite the
                # independently approved aggregate manifest.
                (directory / ASSET).write_text('unapproved per-target metadata')
                (directory / 'server.zip').write_bytes((self.source / 'server.zip').read_bytes())
        return fetch_artifact('DeepLayerTeam/NeverLauncher', '123', digest, target or self.target,
                              self.root / 'output', downloader=download, verify_run=verifier or (lambda *_: None))

    def test_artifact_transport_checks_approved_manifest_and_zip(self):
        digest = self.pins()
        pins, directory = self.artifact_fetch(digest)
        self.assertEqual(self.digest(pins), digest)
        self.assertEqual(self.digest(directory / 'server.zip'), self.entry['sha256'])
        self.assertEqual(self.calls, ['server-candidate-manifest', 'unapproved-server-' + self.target])

    def test_artifact_tampering_blocks(self):
        digest = self.pins()
        (self.source / 'server.zip').write_bytes(b'tampered')
        with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
            self.artifact_fetch(digest)

    def test_artifact_unapproved_manifest_blocks_before_zip(self):
        self.pins()
        with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
            self.artifact_fetch('b'*64)
        self.assertEqual(self.calls, ['server-candidate-manifest'])

    def test_artifact_run_rejected_before_download(self):
        def reject(*_):
            raise RuntimeError('invalid run')
        with self.assertRaisesRegex(RuntimeError, 'invalid run'):
            self.artifact_fetch(self.pins(), verifier=reject)
        self.assertEqual(self.calls, [])

    def test_artifact_official_vanilla_without_pin(self):
        digest = self.pins()
        self.artifact_fetch(digest, target='vanilla-1.21-linux-x64')
        self.assertEqual(self.calls, ['server-candidate-manifest'])


if __name__ == '__main__':
    unittest.main()
