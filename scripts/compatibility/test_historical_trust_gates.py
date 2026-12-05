import unittest
from unittest.mock import patch

import durable_boundaries as durable
import honest_validation_trust as honest


class HistoricalTrustGatesTests(unittest.TestCase):
    def test_current_checkout(self):
        honest.validate(False)
        durable.validate()

    def assert_rejected(self, module, validator, path, old, new):
        read = module.text
        self.assertIn(old, read(path))

        def modified(p):
            value = read(p)
            return value.replace(old, new) if p == path else value

        with patch.object(module, 'text', side_effect=modified):
            with self.assertRaises(SystemExit):
                validator()

    def test_forged_remote_hardware_default_rejected(self):
        self.assert_rejected(honest, honest.validate_trust_boundaries,
            'services/api/internal/trustbaseline/evaluate.go',
            'RemoteHardwareProvenance: "not-verified"', 'RemoteHardwareProvenance: "verified"')

    def test_missing_session_epoch_check_rejected(self):
        self.assert_rejected(honest, honest.validate_trust_boundaries,
            'services/api/internal/httpapi/hardware_attestation.go',
            'evidence.BindingEpoch != session.BindingEpoch', 'false')

    def test_attestation_response_cannot_elevate(self):
        self.assert_rejected(honest, honest.validate_trust_boundaries,
            'services/api/internal/httpapi/device_attestation.go',
            '"hardwareProvenance":', '"hardwareProvenanceRemoved":')

    def test_unready_sandbox_cannot_be_isolated(self):
        self.assert_rejected(honest, honest.validate_trust_boundaries,
            'services/api/internal/extensionhost/host.go',
            'if st.sandbox != nil && st.sandboxReady {\n\t\tstatus.ExecutionTrust = "os-isolated"',
            'if st.sandbox != nil {\n\t\tstatus.ExecutionTrust = "os-isolated"')

    def test_rollback_cannot_bypass_durable_publication(self):
        self.assert_rejected(durable, durable.validate,
            'services/api/internal/httpapi/rollback_durable.go',
            's.validatePublishEvidenceContext0213(ctx, lookup)', 'nil')

    def test_worker_must_start_on_worker_role(self):
        self.assert_rejected(durable, durable.validate,
            'services/api/cmd/launcher-api/main.go',
            'server.StartDurableControlPlaneWithReadiness0455(context.Background(), &workerLastSuccess)',
            'noWorker()')

    def test_smoke_contract_does_not_claim_runtime_execution(self):
        self.assert_rejected(honest, honest.validate_migration_and_contract,
            'schemas/openapi.yaml', 'never launches Minecraft', 'launches Minecraft')


if __name__ == '__main__':
    unittest.main()
