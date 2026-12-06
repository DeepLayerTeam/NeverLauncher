#!/usr/bin/env python3
"""Run the real LAN gate, accounting for macOS hosted CI local-network privacy.

Only the two real multicast tests need the macOS system permission. Never
change TCC databases, elevate the application, or replace network evidence.
"""
from __future__ import annotations

import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = './internal/lanmdns'
LIVE_NAMES = ('TestLiveLANPublishDiscoverAndPinnedTLS0429', 'TestDarwinMDNSSocketUsesJoinedMulticastInterface')
LIVE_PATTERN = '^(' + '|'.join(LIVE_NAMES) + ')$'


def checked(command, required=()):
    result = subprocess.run(command, cwd=ROOT / 'cli', stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, check=False)
    sys.stdout.buffer.write(result.stdout)
    sys.stdout.buffer.flush()
    if result.returncode:
        return result.returncode
    if b'--- SKIP:' in result.stdout or b'[no tests to run]' in result.stdout:
        return 1
    for name in required:
        if not re.search(rb'(?m)^--- PASS: ' + name.encode('ascii') + rb' \(', result.stdout):
            print(f'LAN certification: missing PASS for required test {name}', file=sys.stderr)
            return 1
    return 0


def run():
    if os.environ.get('LAUNCHER_LAN_E2E') != '1':
        print('LAN certification requires LAUNCHER_LAN_E2E=1', file=sys.stderr)
        return 2
    hosted_darwin = (platform.system() == 'Darwin' and
                     os.environ.get('GITHUB_ACTIONS') == 'true' and
                     os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted')
    if not hosted_darwin:
        required = LIVE_NAMES if platform.system() == 'Darwin' else LIVE_NAMES[:1]
        return checked(['go', 'test', '-v', '-race', '-count=1', '-timeout=2m', PACKAGE], required)
    # Build and run all non-live tests as the normal runner user. Only run the
    # fixed, compiled live tests with root's macOS local-network permission.
    with tempfile.TemporaryDirectory(prefix='nl-lan-cert-') as tmp:
        binary = str(Path(tmp) / 'lanmdns.test')
        rc = checked(['go', 'test', '-c', '-race', '-o', binary, PACKAGE])
        if rc:
            return rc
        rc = checked([binary, '-test.v', '-test.count=1', '-test.timeout=2m', '-test.skip=' + LIVE_PATTERN])
        if rc:
            return rc
        return checked(['/usr/bin/sudo', '-n', '/usr/bin/env', 'LAUNCHER_LAN_E2E=1',
                        binary, '-test.v', '-test.count=1', '-test.timeout=2m',
                        '-test.run=' + LIVE_PATTERN], LIVE_NAMES)


if __name__ == '__main__':
    raise SystemExit(run())
