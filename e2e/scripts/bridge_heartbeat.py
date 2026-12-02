#!/usr/bin/env python3
"""Recognize the actual authenticated heartbeat logged by Java ServerBridge.

This is only the log gate; it does not replace signed node state, JVM health,
join/revocation observations or the independent acceptance checks.
"""
from __future__ import annotations

import argparse
import re
import sys


def has_heartbeat(lines, service: str, node: str) -> bool:
    if not re.fullmatch(r'[A-Za-z0-9_-]+', service) or not re.fullmatch(r'[A-Za-z0-9_-]+', node):
        raise ValueError('Invalid service or node identifier')
    # Bukkit/proxy families use Bridge:; modloader families use ServerBridge:.
    # Bind the successful marker to the exact expected platform and node.
    pattern = re.compile(
        r'\bLauncher\s+(?i:' + re.escape(service) +
        r')\s+(?:Server)?Bridge:\s+[^\r\n]*?\bheartbeat=true\s+serverId=' +
        re.escape(node) + r'(?=\s|$)'
    )
    found = False
    # Drain stdin even after a match: with pipefail an early exit causes Docker
    # Compose to receive SIGPIPE and can turn a valid heartbeat into a failure.
    for line in lines:
        if pattern.search(line.rstrip('\r\n')):
            found = True
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--service', required=True)
    parser.add_argument('--node', required=True)
    args = parser.parse_args()
    return 0 if has_heartbeat(sys.stdin, args.service, args.node) else 1


if __name__ == '__main__':
    raise SystemExit(main())
