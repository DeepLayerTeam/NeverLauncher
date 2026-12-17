import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import inputs_guard as guard

class InputsGuardTests(unittest.TestCase):
    def test_real_frozen_checkout_matches(self):
        baseline=json.loads(guard.BASELINE.read_text())
        guard.verify(baseline, guard.record())
    def test_frozen_baseline_is_the_running_release(self):
        baseline=json.loads(guard.BASELINE.read_text())
        self.assertEqual(baseline['release'], (guard.ROOT/'VERSION').read_text().strip())
        self.assertIn('reproducibility/primary-payload.json',baseline['files'])
        self.assertIn('cli/cmd/launcher/release_supported_platform_1000.go',baseline['files'])
        self.assertIn('cli/cmd/launcher/templates/production.zip',baseline['files'])
        self.assertIn('cli/internal/dbmigrate/catalog.zip',baseline['files'])
        self.assertIn('prestarter/cmd/installer/embedded.bundle.zip',baseline['files'])
        self.assertIn('services/api/internal/dbmigrate/sql/0115_imported_file_mirrors.sql',baseline['files'])
        self.assertIn('scripts/release/independent_current.py',baseline['files'])
        for path in ('e2e/scripts/assemble_candidate_pins.py', 'e2e/scripts/test_assemble_candidate_pins.py',
                     'e2e/scripts/test_fetch_server_bundle.py', 'e2e/scripts/run-vanilla-certification-case.sh',
                     'e2e/scripts/test_staged_matching.py',
                     'e2e/docker-compose.federation-ha.override.yml',
                     'e2e/scripts/run-federation-postgres-e2e.sh',
                     'scripts/ga/verify_java_ga.py',
                     'cli/internal/lanmdns/multicast_unix.go',
                     'cli/internal/lanmdns/multicast_windows.go',
                     'cli/internal/lanmdns/listen_darwin.go',
                     'cli/internal/lanmdns/listen_darwin_test.go',
                     'scripts/compatibility/honest_validation_trust.py',
                     'scripts/compatibility/durable_boundaries.py',
                     'scripts/compatibility/test_historical_trust_gates.py',
                     'cli/internal/lanmdns/listen_other.go',
                     'e2e/scripts/run-guard-migration-e2e.sh',
                     'e2e/scripts/migration_catalog.py',
                     'e2e/scripts/test_migration_catalog.py',
                     'e2e/scripts/run-serverbridge-v2-migration-e2e.sh',
                     'scripts/certification/run_integration_variant2.py',
                     'scripts/certification/test_integration_variant2.py',
                     'scripts/certification/run_lan_security.py',
                     'scripts/certification/test_lan_security.py',
                     'e2e/scripts/bridge_probe.py',
                     'e2e/scripts/minecraft-login-probe.py',
                     'serverbridge/live_matrix.py',
                     'serverbridge/tests/test_live_matrix.py',
                     'scripts/acceptance/guard_device_bridge_real.py',
                     'scripts/acceptance/test_guard_device_bridge_real.py',
                     'services/api/internal/dbmigrate/migration_names.json'):
            self.assertIn(path, baseline['files'])
    def test_version_change_fails_closed(self):
        baseline=json.loads(guard.BASELINE.read_text())
        current=json.loads(json.dumps(baseline))
        current['release']='999.0.0'
        with self.assertRaisesRegex(ValueError, 'Неизвестная исходная база'):
            guard.verify(baseline,current)
    def test_modified_lockfile_fails_closed(self):
        baseline=json.loads(guard.BASELINE.read_text())
        mutated=json.loads(json.dumps(baseline))
        path='apps/desktop/package-lock.json'
        mutated['files'][path]['sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'Изменились входные файлы'):
            guard.verify(baseline,mutated)
    def test_addition_or_deletion_of_input_fails_closed(self):
        baseline=json.loads(guard.BASELINE.read_text())
        mutated=json.loads(json.dumps(baseline))
        mutated['files'].pop('services/api/go.mod')
        with self.assertRaisesRegex(ValueError,'Изменились входные файлы'):
            guard.verify(baseline,mutated)

if __name__=='__main__':unittest.main()
