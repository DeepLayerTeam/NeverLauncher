import json
from pathlib import Path
import tempfile
import unittest

from live_join import file_sha256
from plan_server_candidates import plan


class PlanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.row = dict(id='fabric-1.21-linux-x64', loader='fabric', minecraft='1.21',
                        scope='client', os='linux', arch='x86_64', javaMajor=21, loaderVersion='latest-stable')
        self.commit = 'a' * 40
        self.run_id = '46602208560'
        self.image = 'itzg/minecraft-server@sha256:' + 'b'*64
        self.targets = self.root/'targets.json'
        self.images = self.root/'images.json'
        self.overrides = self.root/'overrides.json'
        self.write(self.targets, {'targets': [self.row]})
        self.write(self.images, {'21': {'image': self.image, 'serverEntries': {'fabric': 'server.jar'}}})
        self.write(self.overrides, {})
        self.artifacts = self.root/'artifacts'
        folder = self.artifacts/('compatibility-'+self.row['id'])/'e2e'/'runtime'
        folder.mkdir(parents=True)
        self.lock = folder/'fabric-resolution-lock.json'
        self.result = folder/'compatibility-result.json'
        self.write(self.lock, {'selector': 'latest-stable', 'resolvedVersion': '0.20.1', 'reproducibilitySha256': 'c'*64})
        self.data = dict(schemaVersion='1.0', productVersion='1.3.0', runId=self.run_id, commit=self.commit,
            targetId=self.row['id'], minecraftVersion='1.21', loader='fabric', loaderSelector='latest-stable',
            os='linux', arch='x86_64', javaMajor=21, scope='client', matchingServer=False,
            status='failed', resolvedLoaderVersion='0.20.1', resolutionLockSha256=file_sha256(self.lock),
            resolutionSourceSha256='d'*64, reproducibilitySha256='c'*64,
            checks={k: True for k in ('materialized', 'packageVerified', 'loaderPinned', 'reproducibleResolution', 'platformMatched', 'jreCertified')},
            evidence={'sha256': {self.lock.name: file_sha256(self.lock)}})
        self.write(self.result, self.data)

    @staticmethod
    def write(path, data):
        path.write_text(json.dumps(data), encoding='utf-8')

    def run_plan(self):
        return plan(self.targets, self.artifacts, self.images, self.overrides, self.run_id, self.commit, '1.3.0')

    def test_failed_gameplay_can_supply_verified_resolution_but_not_approval(self):
        specs, missing = self.run_plan()
        self.assertEqual(missing, {})
        self.assertEqual(specs, {self.row['id']: {'image': self.image, 'serverEntry': 'server.jar', 'loaderVersion': '0.20.1'}})

    def test_modified_lock_is_not_used(self):
        self.lock.write_text('{}')
        specs, missing = self.run_plan()
        self.assertFalse(specs)
        self.assertIn('digest mismatch', missing[self.row['id']])

    def test_wrong_commit_and_unverified_result(self):
        self.data['commit'] = 'f'*40
        self.write(self.result, self.data)
        self.assertIn('identity mismatch', self.run_plan()[1][self.row['id']])
        self.data['commit'] = self.commit
        self.data['checks']['packageVerified'] = False
        self.write(self.result, self.data)
        self.assertIn('Verified materialization', self.run_plan()[1][self.row['id']])

    def test_no_unpinned_installer(self):
        self.write(self.images, {'21': {'image': 'itzg/minecraft-server:latest', 'serverEntries': {'fabric': 'server.jar'}}})
        self.assertIn('pinned', self.run_plan()[1][self.row['id']])

    def test_explicit_override_is_validated(self):
        self.write(self.overrides, {self.row['id']: {'image': self.image, 'serverEntry': 'server.jar', 'loaderVersion': '0.20.2'}})
        self.assertEqual(self.run_plan()[0][self.row['id']]['loaderVersion'], '0.20.2')
        self.write(self.overrides, {self.row['id']: {'image': self.image, 'serverEntry': '../server.jar', 'loaderVersion': '0.20.2'}})
        with self.assertRaises(RuntimeError):
            self.run_plan()

    def test_missing_evidence_and_native_target_visible(self):
        self.result.unlink()
        native = {**self.row, 'id': 'fabric-1.21-windows-x64', 'os': 'windows'}
        self.write(self.targets, {'targets': [self.row, native]})
        specs, missing = self.run_plan()
        self.assertFalse(specs)
        self.assertIn('exactly one', missing[self.row['id']])
        self.assertIn('Native', missing[native['id']])


if __name__ == '__main__':
    unittest.main()
