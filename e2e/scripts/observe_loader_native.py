#!/usr/bin/env python3
"""Observe an actual loader client concurrently through the private server RCON.

A JVM timeout remains inconclusive on its own. Only two online observations with
advancing game ticks, while the actual client process lives, establish a witness.
No RCON password or raw command response is exported.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
import time
from pathlib import Path

from live_join import PLAYER, atomically_write, read_json, run_binding
from process_group import group_flags, kill_tree
from staged_matching import Rcon, parse_gametime, player_online, file_sha256


def online(query):
    # Forge can decorate list output with team/display names. A targeted
    # vanilla selector is an independent, exact-name RCON observation, not
    # a fallback to the historical "joined" line in a server log.
    if player_online(query('list'), PLAYER):
        return True
    response = query(f'execute if entity @a[name={PLAYER},limit=1]').strip()
    return re.fullmatch(r'Test passed, count: 1', response) is not None


# An exact, server-side selector makes the tick observation independent of
# the textual representation of player names and of the standalone `execute`
# success message. In particular Forge can return different RCON feedback
# than Vanilla. A failed selector cannot run the nested time command.
CONDITIONAL_TIME = re.compile(r'(?:The time is|Game time is)\s+(\d+)\s*', re.IGNORECASE)


def online_tick(query, diagnostic=None):
    command = f'execute if entity @a[name={PLAYER},limit=1] run time query gametime'
    reply = query(command).strip()
    match = CONDITIONAL_TIME.fullmatch(reply)
    if match:
        return int(match.group(1))
    if diagnostic is not None:
        # Do not log raw RCON output (which may contain other player names).
        diagnostic['conditional_tick_unrecognized'] = diagnostic.get('conditional_tick_unrecognized', 0) + 1
    # Keep the older explicit online check as a fail-closed compatibility path.
    if not online(query):
        if diagnostic is not None:
            diagnostic['no_online_confirmation'] = diagnostic.get('no_online_confirmation', 0) + 1
        return None
    return parse_gametime(query('time query gametime'))


def observe(client, query, sleep=time.sleep, diagnostic=None):
    if client.poll() is not None:
        return None
    before = online_tick(query, diagnostic)
    if before is None:
        return None
    sleep(1.2)
    if client.poll() is not None:
        return None
    after = online_tick(query, diagnostic)
    if after is None or client.poll() is not None or after <= before:
        if diagnostic is not None and after is not None and after <= before:
            diagnostic['ticks_not_advanced'] = diagnostic.get('ticks_not_advanced', 0) + 1
        return None
    return {'username': PLAYER, 'playerOnlineViaRcon': True,
            'tickBefore': before, 'tickAfter': after}


def verify(client_path, witness_path, profile, java, port):
    client = read_json(client_path)
    witness = read_json(witness_path)
    if not (witness.get('schema') == 'launcher.loader-native-witness/1'
            and all(witness.get(k) == v for k, v in run_binding().items())
            and isinstance(profile, str) and bool(profile)
            and type(port) is int and 1 <= port <= 65535
            and witness.get('profileId') == profile
            and isinstance(witness.get('containerId'), str)
            and re.fullmatch(r'[0-9a-f]{12,64}', witness['containerId'])
            and witness.get('username') == PLAYER
            and witness.get('playerOnlineViaRcon') is True
            and type(witness.get('tickBefore')) is int
            and type(witness.get('tickAfter')) is int
            and 0 <= witness['tickBefore'] < witness['tickAfter']
            and witness.get('clientEvidenceSha256') == file_sha256(client_path)):
        raise ValueError('Нативный клиент: отсутствует связанное наблюдение RCON и игровых тиков')
    if not (client.get('status') in ('passed', 'inconclusive')
            and client.get('minecraftVersion') == profile
            and client.get('requiredJavaMajor') == client.get('detectedJavaMajor') == java
            and client.get('matchingServer') == '127.0.0.1'
            and client.get('matchingServerPort') == port
            and type(client.get('classpathEntries')) is int and client['classpathEntries'] > 0
            and type(client.get('runtimeSeconds')) is int and client['runtimeSeconds'] >= 15
            and ((client.get('timedOut') is True and client.get('success') is False
                  and 'exitCode' in client and client['exitCode'] is None)
                 or (client.get('timedOut') is False and client.get('success') is True and client.get('exitCode') == 0))):
        raise ValueError('Нативный клиент: ошибочное завершение или несовпадение профиля запуска')
    return witness


def container_rcon(container, env_file, inspect=subprocess.run):
    """Connect to the actual dedicated container's private bridge address.

    Unlike rcon-cli, this preserves the authenticated response payload exactly,
    including Forge's multiline RCON replies. No host RCON port is published.
    The generated fixture secret is read locally, not passed on the command line.
    """
    if not re.fullmatch(r'[0-9a-f]{12,64}', container):
        raise ValueError('Недопустимый ID контейнера')
    if not env_file.is_file() or env_file.is_symlink() or env_file.stat().st_size > 1024 * 1024:
        raise ValueError('Недопустимый файл изолированного окружения')
    prefix = 'LAUNCHER_E2E_RCON_PASSWORD='
    passwords = [line[len(prefix):] for line in env_file.read_text(encoding='utf-8').splitlines()
                 if line.startswith(prefix)]
    if len(passwords) != 1 or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', passwords[0]):
        raise ValueError('Недопустимый пароль изолированного RCON')
    result = inspect(['docker', 'inspect', '--format', '{{json .NetworkSettings.Networks}}', container],
                     capture_output=True, text=True, timeout=10, check=True)
    networks = json.loads(result.stdout)
    if not isinstance(networks, dict) or len(networks) != 1:
        raise ValueError('Ожидается единственная изолированная сеть сервера')
    network = next(iter(networks.values()))
    host = ipaddress.IPv4Address(network['IPAddress'])
    if not any(host in ipaddress.IPv4Network(cidr) for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError('RCON должен использовать приватный адрес Docker')
    return Rcon(25575, passwords[0], host=str(host))


def run(args):
    if not re.fullmatch(r'[0-9a-f]{12,64}', args.container):
        raise ValueError('Недопустимый ID контейнера')
    if not args.command or not 15 <= args.seconds <= 900:
        raise ValueError('Недопустимая команда или время наблюдения')
    if args.witness.exists() or args.witness.is_symlink():
        raise ValueError('Устаревшее наблюдение нативного клиента')

    # Direct Source RCON keeps server identity and authentication while removing
    # the intermediary CLI's output formatting from the evidence path.
    query = container_rcon(args.container, args.env_file).query

    witness = None
    attempts = 0
    observation_errors = {}
    observation_diagnostics = {}
    with args.client.open('xb') as output:
        proc = subprocess.Popen(args.command, stdin=subprocess.DEVNULL, stdout=output, **group_flags())
        try:
            deadline = time.monotonic() + args.seconds + 180
            while proc.poll() is None and time.monotonic() < deadline:
                if witness is None:
                    attempts += 1
                    try:
                        witness = observe(proc, query, diagnostic=observation_diagnostics)
                    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                        name = type(exc).__name__
                        observation_errors[name] = observation_errors.get(name, 0) + 1
                time.sleep(.35)
            if proc.poll() is None:
                raise TimeoutError('Внешний лимит запуска клиента истёк')
            if proc.returncode != 0:
                raise RuntimeError('Команда запуска нативного клиента завершилась ошибкой')
        finally:
            if proc.poll() is None:
                kill_tree(proc)
                proc.wait(timeout=15)
    if witness is None:
        print(f'[loader-native] RCON attempts={attempts}, errors={observation_errors}, observations={observation_diagnostics}', file=sys.stderr)
        raise RuntimeError('Нет одновременного наблюдения реального игрока и игровых тиков')
    atomically_write(args.witness, {'schema': 'launcher.loader-native-witness/1', **run_binding(),
                                    **witness, 'profileId': args.profile,
                                    'containerId': args.container,
                                    'clientEvidenceSha256': file_sha256(args.client)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--container', required=True)
    parser.add_argument('--profile', required=True)
    parser.add_argument('--env-file', required=True, type=Path)
    parser.add_argument('--seconds', required=True, type=int)
    parser.add_argument('--client', required=True, type=Path)
    parser.add_argument('--witness', required=True, type=Path)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command[:1] == ['--']:
        args.command = args.command[1:]
    try:
        run(args)
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'[loader-native] наблюдение заблокировано: {type(exc).__name__}', file=sys.stderr)
        return 3


if __name__ == '__main__':
    sys.exit(main())
