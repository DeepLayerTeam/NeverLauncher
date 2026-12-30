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

    def test_approved_effective_selector_requires_matching_lock_and_digest(self):
        lock = json.loads(self.lock.read_text())
        lock['selector'] = '0.20.1'
        self.write(self.lock, lock)
        self.data.update(effectiveLoaderSelector='0.20.1', approvedServerManifestSha256='e'*64,
                         resolutionLockSha256=file_sha256(self.lock))
        self.data['evidence']['sha256'][self.lock.name] = file_sha256(self.lock)
        self.write(self.result, self.data)
        self.assertEqual(self.run_plan()[1], {})
        self.data['approvedServerManifestSha256'] = ''
        self.write(self.result, self.data)
        self.assertIn('Invalid approved loader selection', self.run_plan()[1][self.row['id']])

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

    def test_replayed_attempt_is_not_used(self):
        self.data['runAttempt'] = 1
        self.write(self.result, self.data)
        specs, missing = plan(self.targets, self.artifacts, self.images, self.overrides,
                              self.run_id, self.commit, '1.3.0', 2)
        self.assertFalse(specs)
        self.assertIn('attempt mismatch', missing[self.row['id']])

    def test_missing_official_vanilla_server_can_be_planned_but_not_approved(self):
        row = {**self.row, 'id': 'vanilla-1.2.3-linux-x64', 'loader': 'vanilla',
               'minecraft': '1.2.3', 'loaderVersion': '', 'javaMajor': 8}
        self.write(self.targets, {'targets': [row]})
        self.write(self.images, {'8': {'image': self.image, 'serverEntries': {'vanilla': 'server.jar'}}})
        folder = self.artifacts / ('compatibility-' + row['id'])
        folder.mkdir()
        log = folder / 'live-server-execution.log'
        log.write_text('В version.json отсутствуют проверяемые сведения downloads.server', encoding='utf-8')
        result = {**self.data, 'targetId': row['id'], 'minecraftVersion': row['minecraft'],
                  'loader': 'vanilla', 'loaderSelector': '', 'javaMajor': 8,
                  'checks': {**self.data['checks'], 'liveMultiplayerJoin': False},
                  'evidence': {'sha256': {log.name: file_sha256(log)}}}
        self.write(folder / 'compatibility-result.json', result)
        specs, missing = self.run_plan()
        self.assertEqual(missing, {})
        self.assertEqual(specs[row['id']], {'image': self.image, 'serverEntry': 'server.jar', 'loaderVersion': ''})
        log.write_text('other error', encoding='utf-8')
        specs, missing = self.run_plan()
        self.assertFalse(specs)
        self.assertIn('digest mismatch', missing[row['id']])
        result['evidence']['sha256'][log.name] = file_sha256(log)
        self.write(folder / 'compatibility-result.json', result)
        self.assertEqual(self.run_plan(), ({}, {}))

    def test_loader_family_batches_do_not_silently_accept_unselected_overrides(self):
        other = {**self.row, 'id': 'quilt-1.21-linux-x64', 'loader': 'quilt'}
        self.write(self.targets, {'targets': [self.row, other]})
        args = (self.targets, self.artifacts, self.images, self.overrides, self.run_id, self.commit, '1.3.0')
        specs, missing = plan(*args, loader_family='fabric')
        self.assertEqual(list(specs), [self.row['id']])
        self.assertEqual(missing, {})
        self.assertIn(other['id'], plan(*args, loader_family='all')[1])
        self.write(self.overrides, {other['id']: {'image': self.image, 'loaderVersion': '0.20.2', 'serverEntry': 'server.jar'}})
        with self.assertRaises(RuntimeError):
            plan(*args, loader_family='fabric')
        with self.assertRaises(RuntimeError):
            plan(*args, loader_family='unknown')

    def test_explicit_target_batch_selects_exact_ids(self):
        other = {**self.row, 'id': 'fabric-1.21.1-linux-x64', 'minecraft': '1.21.1'}
        self.write(self.targets, {'targets': [self.row, other]})
        args = (self.targets, self.artifacts, self.images, self.overrides, self.run_id, self.commit, '1.3.0')
        specs, missing = plan(*args, loader_family='fabric', target_ids=[self.row['id']])
        self.assertEqual(list(specs), [self.row['id']])
        self.assertEqual(missing, {})
        self.assertIn(other['id'], plan(*args, target_ids=[])[1])
        for invalid in ([self.row['id'], self.row['id']], ['unknown-id'], ['../unsafe'], 'all', [None]):
            with self.subTest(invalid=invalid), self.assertRaises(RuntimeError):
                plan(*args, target_ids=invalid)
        with self.assertRaises(RuntimeError):
            plan(*args, loader_family='forge', target_ids=[self.row['id']])
        self.write(self.overrides, {other['id']: {'image': self.image, 'serverEntry': 'server.jar', 'loaderVersion': '0.20.1'}})
        with self.assertRaises(RuntimeError):
            plan(*args, target_ids=[self.row['id']])

    def test_selected_missing_artifact_is_reported(self):
        self.result.unlink()
        args = (self.targets, self.artifacts, self.images, self.overrides, self.run_id, self.commit, '1.3.0')
        specs, missing = plan(*args, target_ids=[self.row['id']])
        self.assertFalse(specs)
        self.assertIn(self.row['id'], missing)

    def test_explicit_override_is_validated(self):
        self.write(self.overrides, {self.row['id']: {'image': self.image, 'serverEntry': 'server.jar', 'loaderVersion': '0.20.2'}})
        self.assertEqual(self.run_plan()[0][self.row['id']]['loaderVersion'], '0.20.2')
        self.write(self.overrides, {self.row['id']: {'image': self.image, 'serverEntry': '../server.jar', 'loaderVersion': '0.20.2'}})
        with self.assertRaises(RuntimeError):
            self.run_plan()

    def test_native_candidate_requires_native_evidence_and_explicit_entry(self):
        native = {**self.row, 'id': 'fabric-1.21-windows-x64', 'os': 'windows'}
        self.write(self.targets, {'targets': [native]})
        folder = self.artifacts / ('compatibility-' + native['id'])
        folder.mkdir()
        (folder / self.lock.name).write_bytes(self.lock.read_bytes())
        self.write(folder / self.result.name, {**self.data, 'targetId': native['id'], 'os': 'windows'})
        specs, missing = self.run_plan()
        self.assertFalse(specs)
        self.assertIn('explicit OS-specific', missing[native['id']])
        self.write(self.images, {'21': {'image': self.image, 'serverEntries': {'fabric': {'linux': 'run.sh', 'windows': 'run.bat'}}}})
        specs, missing = self.run_plan()
        self.assertEqual(missing, {})
        self.assertEqual(specs[native['id']]['serverEntry'], 'run.bat')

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
