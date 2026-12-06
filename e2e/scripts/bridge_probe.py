#!/usr/bin/env python3
"""Shared, fail-closed wire probe and JVM log contract for ServerBridge evidence.
The probe is transport evidence only; it cannot substitute for real JVM log markers.
"""
from __future__ import annotations

import re

# Probe output was localized without changing the recorder. Accept only the
# complete, known wire-evidence formats (including historical English output),
# never a substring embedded in another line or an unrelated endpoint.
PROBE_ENDPOINT = re.compile(
    r"(?:probe host=(?P<en_host>[^\s]+) port=(?P<en_port>[0-9]+) username=(?P<en_user>[A-Za-z0-9_]{3,16})"
    r"|Проверка: узел=(?P<ru_host>[^\s]+) порт=(?P<ru_port>[0-9]+) пользователь=(?P<ru_user>[A-Za-z0-9_]{3,16})) "
)
PROBE_BASIC = re.compile(r"responseBytes=([0-9]{1,4}) terminal=(response|eof|timeout|reset)")
PROBE_CONFIG = re.compile(
    r"mode=configuration loginAcknowledged=(true|false) packetsSeen=([0-9]+) "
    r"compressionThreshold=(?:disabled|[0-9]+) loginWireBytes=([0-9]+) "
    r"configurationBytes=([0-9]+) configurationPackets=([0-9]+) "
    r"configurationPongs=([0-9]+) knownPacksResponses=([0-9]+) terminal=([a-z-]+)"
)
CONFIG_TERMINALS = frozenset(("configuration-eof", "configuration-reset", "configuration-hold", "configuration-disconnect"))
LOGIN_TERMINALS = frozenset(("login-eof", "login-reset", "login-disconnect"))


def probe_matches(data: str, port: int, player: str) -> bool:
    # The runner always uses the explicit loopback endpoint. The socket probe
    # does not itself establish allow/deny; independent JVM log markers do.
    if len(data) > 4096:
        return False
    data = data.rstrip("\r\n")
    endpoint = PROBE_ENDPOINT.match(data)
    if not endpoint:
        return False
    host = endpoint.group("en_host") or endpoint.group("ru_host")
    actual_port = endpoint.group("en_port") or endpoint.group("ru_port")
    username = endpoint.group("en_user") or endpoint.group("ru_user")
    if host != "127.0.0.1" or actual_port != str(port) or username != player:
        return False
    payload = data[endpoint.end():]
    basic = PROBE_BASIC.fullmatch(payload)
    if basic:
        size = int(basic.group(1))
        return (0 < size <= 4096) if basic.group(2) == "response" else size == 0
    config = PROBE_CONFIG.fullmatch(payload)
    if not config:
        return False
    acknowledged, seen, wire, config_bytes, config_packets, pongs, packs, terminal = config.groups()
    if acknowledged == "true":
        return (int(seen) > 0 and int(wire) > 0 and terminal in CONFIG_TERMINALS
                and int(pongs) + int(packs) <= int(config_packets))
    return terminal in LOGIN_TERMINALS and all(int(value) == 0 for value in (config_bytes, config_packets, pongs, packs))


def join_sequence(log: str, player: str, require_real_join: bool = False) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9_]{3,16}", player):
        return False
    exact = re.escape(player) + r"(?![A-Za-z0-9_])"
    allow = re.search(r"\blauncher\.join\.allowed username=" + exact, log)
    if not allow:
        return False
    after = log[allow.end():]
    if require_real_join:
        joined = re.search(r"(?<![A-Za-z0-9_])" + re.escape(player) + r" joined the game\b", after)
        if not joined:
            return False
        after = after[joined.end():]
    return re.search(r"\blauncher\.join\.denied username=" + exact, after) is not None

