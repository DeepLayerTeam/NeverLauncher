#!/usr/bin/env python3
"""Ephemeral component trust for CI package verification only, never release delivery."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def create_fixture(directory: Path) -> dict[str, str]:
    component, root, delegated = (Ed25519PrivateKey.generate() for _ in range(3))

    def public(key):
        return key.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw).hex()

    def seed(key):
        return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption()).hex()

    now = datetime.now(timezone.utc)
    start = (now - timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%SZ')
    end = (now + timedelta(hours=8)).strftime('%Y-%m-%dT%H:%M:%SZ')
    key_id = 'ci-ephemeral-component'
    payload = json.dumps({'schemaVersion': '1.0', 'domain': 'launcher.trust.v1',
                          'epoch': 1, 'issuedAt': start, 'expiresAt': end,
                          'keys': [{'id': key_id, 'role': 'component', 'status': 'active',
                                    'publicKey': public(delegated), 'notBefore': start}]},
                         sort_keys=True, separators=(',', ':')).encode()
    policy = {'schemaVersion': '1.0', 'payload': base64.b64encode(payload).decode('ascii'),
              'rootSignature': root.sign(b'Launcher-Trust-Policy-v1\n' + payload).hex()}
    # Only the public policy is written to the filesystem. The root seed is
    # never exported; the two short-lived signing seeds are job-scoped.
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=directory,
                                     prefix='ci-component-policy-', suffix='.json', delete=False) as f:
        json.dump(policy, f, sort_keys=True)
        policy_path = f.name
    return {'LAUNCHER_COMPONENT_SECURITY_GENERATION': '1',
            'LAUNCHER_COMPONENT_SET_ED25519_SEED': seed(component),
            'LAUNCHER_COMPONENT_SET_ED25519_PUBLIC_KEY': public(component),
            'LAUNCHER_COMPONENT_TRUST_ROOT_PUBLIC_KEY': public(root),
            'LAUNCHER_COMPONENT_TRUST_POLICY_FILE': policy_path,
            'LAUNCHER_COMPONENT_DELEGATED_ED25519_SEED': seed(delegated),
            'LAUNCHER_COMPONENT_DELEGATED_KEY_ID': key_id}


def main() -> None:
    workflow = os.environ.get('GITHUB_WORKFLOW_REF', '').split('@', 1)[0].split('/.github/workflows/')[-1]
    if os.environ.get('GITHUB_ACTIONS') != 'true' or workflow not in {'ci.yml', 'production-release-candidate.yml'}:
        raise SystemExit('CI-only fixture: not authorized for release delivery')
    # Never overwrite real release credentials, even when this helper is
    # called from the wrong workflow configuration.
    names = ('LAUNCHER_COMPONENT_SECURITY_GENERATION', 'LAUNCHER_COMPONENT_SET_ED25519_SEED',
             'LAUNCHER_COMPONENT_SET_ED25519_PUBLIC_KEY', 'LAUNCHER_COMPONENT_TRUST_ROOT_PUBLIC_KEY',
             'LAUNCHER_COMPONENT_TRUST_POLICY_FILE', 'LAUNCHER_COMPONENT_DELEGATED_ED25519_SEED',
             'LAUNCHER_COMPONENT_DELEGATED_KEY_ID')
    if any(os.environ.get(name, '').strip() for name in names):
        raise SystemExit('Refusing to overwrite configured component trust')
    values = create_fixture(Path(os.environ['RUNNER_TEMP']))
    for key, value in values.items():
        if key.endswith('_SEED'):
            print('::add-mask::' + value, flush=True)
        if '\n' in value or '\r' in value:
            raise ValueError('Unsafe environment value')
    with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as stream:
        for key, value in values.items():
            stream.write(f'{key}={value}\n')
    print('Ephemeral CI component trust generated (not release credentials)')


if __name__ == '__main__':
    main()
