#!/usr/bin/env python3
"""Exercise the CI signer through the real package writer and trust verifier."""
import base64
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ci_component_trust import create_fixture, main
from component_set_sign import signed_set, sign_delegated_set
from test_final_update_delivery import linux, release, fake_elf

VERSION = (Path(__file__).resolve().parents[2] / 'VERSION').read_text().strip()


class CIComponentTrustTests(unittest.TestCase):
    def test_signed_packages_both_architectures(self):
        for arch, machine in (('x64', 62), ('arm64', 183)):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                env = create_fixture(root)
                policy = json.loads(Path(env['LAUNCHER_COMPONENT_TRUST_POLICY_FILE']).read_text())
                payload = base64.b64decode(policy['payload'], validate=True)
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(env['LAUNCHER_COMPONENT_TRUST_ROOT_PUBLIC_KEY'])).verify(
                    bytes.fromhex(policy['rootSignature']), b'Launcher-Trust-Policy-v1\n' + payload)
                header = bytearray(fake_elf())
                struct.pack_into('<H', header, 18, machine)
                # Synthetic ELF headers exercise packaging, not native execution.
                for name, (pattern, _) in linux.COMPONENTS.items():
                    (root / pattern.format(arch=arch)).write_bytes(header + name.encode())
                with patch.dict(os.environ, env, clear=True):
                    linux.write_package(root, VERSION, arch)
                    members = release.unpack(root / f'launcher-linux-{arch}-{VERSION}.tar.gz')
                    manifest = json.loads(members['launcher/LINUX_PACKAGE_MANIFEST.json'])
                    release.verify_update_payload_0410(members, manifest, 'linux', arch, VERSION)
                    self.assertEqual(json.loads(members['launcher/COMPONENT_UPDATE_MANIFEST.json'])['securityGeneration'], 1)
                    self.assertIn('launcher/COMPONENT_SET_SIGNATURE_V2.json', members)
                    self.assertIn('launcher/COMPONENT_TRUST_POLICY.json', members)
                    # A validly re-signed update manifest still cannot authorize
                    # a forged Guard sidecar (its separate domain must verify).
                    forged = dict(members)
                    sidecar = 'launcher/LINUX_PACKAGE_MANIFEST.json.ed25519'
                    forged[sidecar] = b'0' * 128 + b'\n'
                    update = json.loads(forged['launcher/COMPONENT_UPDATE_MANIFEST.json'])
                    row = next(r for r in update['supportFiles'] if r['component'] == 'guard-manifest-signature')
                    row['sha256'] = hashlib.sha256(forged[sidecar]).hexdigest()
                    raw, sig = signed_set(update)
                    v2, policy_bytes = sign_delegated_set(raw)
                    forged.update({'launcher/COMPONENT_UPDATE_MANIFEST.json': raw,
                                   'launcher/COMPONENT_SET_SIGNATURE.json': sig,
                                   'launcher/COMPONENT_SET_SIGNATURE_V2.json': v2,
                                   'launcher/COMPONENT_TRUST_POLICY.json': policy_bytes})
                    with self.assertRaises(release.Blocked):
                        release.verify_update_payload_0410(forged, manifest, 'linux', arch, VERSION)
                    # Even a complete CI fixture cannot authenticate a package
                    # against another trusted root.
                    other = create_fixture(root)
                    with patch.dict(os.environ, {'LAUNCHER_COMPONENT_TRUST_ROOT_PUBLIC_KEY': other['LAUNCHER_COMPONENT_TRUST_ROOT_PUBLIC_KEY']}):
                        with self.assertRaises(release.Blocked):
                            release.verify_update_payload_0410(members, manifest, 'linux', arch, VERSION)

    def test_refuse_non_ci_workflow(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'true', 'GITHUB_WORKFLOW_REF': 'org/repo/.github/workflows/github-release-delivery.yml@refs/heads/main'}, clear=True):
            with self.assertRaisesRegex(SystemExit, 'CI-only'):
                main()

    def test_refuse_overwrite_trust(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'true', 'GITHUB_WORKFLOW_REF': 'org/repo/.github/workflows/ci.yml@refs/heads/main', 'LAUNCHER_COMPONENT_SECURITY_GENERATION': '14'}, clear=True):
            with self.assertRaisesRegex(SystemExit, 'Refusing'):
                main()


if __name__ == '__main__':
    unittest.main()
