#!/usr/bin/env python3
"""Задержать рукопожатие мультиплеера 1.17.1, пока настоящий клиент не построит атлас блоков.

Это TCP-перенаправитель только для localhost с передачей байтов без изменений, а не имитация клиента
или обход сертификации. Сервер обязан зафиксировать настоящий вход игрока, Runtime — оставаться
работоспособным, а свидетельства — доказывать открытие шлюза.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import sys
import tempfile
import threading
import time

ATLAS_READY = re.compile(
    rb"Created:\s*\d+x\d+(?:x\d+)?\s+(?:minecraft:textures/atlas/blocks\.png-atlas|textures-atlas)\b"
)
FINAL_ATLAS_READY = re.compile(
    rb"Created:\s*\d+x\d+(?:x\d+)?\s+(?:minecraft:textures/atlas/mob_effects\.png-atlas|textures/mob_effect-atlas)\b"
)
PROFILE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
MAX_READ_BYTES = 256 * 1024


def write_atomic(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".resource-ready-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def atlas_ready(logs: Path, minecraft: str = "1.17.1", profile: str | None = None) -> bool:
    profile = profile or minecraft
    if not PROFILE_ID.fullmatch(profile):
        return False
    if not logs.is_dir() or logs.is_symlink():
        return False
    # Проверяйте только журналы, созданные под этим изолированным корнем сертификации.
    for path in logs.glob(f"runtime-vanilla-certification-{profile}-*.log"):
        if (not re.fullmatch(r"runtime-vanilla-certification-" + re.escape(profile) + r"-\d+\.log", path.name)
                or path.is_symlink() or not path.is_file()):
            continue
        with path.open("rb") as stream:
            stream.seek(max(0, path.stat().st_size - MAX_READ_BYTES))
            data = stream.read(MAX_READ_BYTES)
            if ATLAS_READY.search(data) and (profile == minecraft or FINAL_ATLAS_READY.search(data)):
                return True
    return False


def serve(args: argparse.Namespace) -> None:
    if not re.fullmatch(r"1\.(?:14|15|16|17|18|19)(?:\.\d+)?", args.minecraft):
        raise ValueError("Unsupported resource gate version")
    if not (1 <= args.backend_port <= 65535) or not (0 <= args.listen_port <= 65535):
        raise ValueError("Недопустимый порт")
    profile = args.profile or args.minecraft
    if not PROFILE_ID.fullmatch(profile):
        raise ValueError("Invalid exact certification profile")
    evidence = {
        "profileId": profile,
        "schemaVersion": "1.0",
        "status": "failed",
        "backendHost": "127.0.0.1",
        "backendPort": args.backend_port,
        "listenHost": "127.0.0.1",
        "listenPort": 0,
        "minecraftVersion": args.minecraft,
        "resourceGate": "minecraft:textures/atlas/blocks.png-atlas",
        "atlasReady": False,
        "backendConnected": False,
        "acceptedConnections": 0,
        "upstreamAttempts": 0,
        "upstreamFailures": 0,
        "closedBeforeReady": 0,
    }

    def report() -> None:
        write_atomic(args.evidence, json.dumps(evidence, sort_keys=True) + "\n")

    # Minecraft can open a status connection before the actual login. Keep the
    # same bounded gateway alive for both, and observe resource readiness even
    # if the client never reaches the network. Only a real upstream connection
    # marks the gateway released; RCON still independently proves login/ticks.
    if not 1 <= args.timeout <= 600:
        raise ValueError('Недопустимый срок барьера ресурсов')
    ready = threading.Event()
    stop = threading.Event()
    lock = threading.Lock()
    workers = []
    deadline = time.monotonic() + args.timeout

    def request_stop(_signum, _frame):
        # The shell normally terminates the proxy once the client exits.
        # Preserve the final *failed* diagnostic instead of losing the cause
        # to an unconditional SIGTERM. This is not a successful release.
        stop.set()
        ready.set()

    def relay(client):
        try:
            with client:
                while not ready.is_set() and not stop.is_set() and time.monotonic() < deadline:
                    readable, _, _ = select.select([client], [], [], 0.15)
                    if readable:
                        # Do not consume any handshake bytes before the gate;
                        # a socket already at EOF has no live client to relay.
                        if not client.recv(1, socket.MSG_PEEK):
                            with lock:
                                evidence['closedBeforeReady'] += 1
                                report()
                            return
                        ready.wait(0.15)
                if not ready.is_set() or stop.is_set():
                    return
                with lock:
                    evidence['upstreamAttempts'] += 1
                    report()
                try:
                    upstream_socket = socket.create_connection(('127.0.0.1', args.backend_port), timeout=5)
                except OSError:
                    with lock:
                        evidence['upstreamFailures'] += 1
                        report()
                    return
                with upstream_socket as upstream:
                    with lock:
                        if not evidence['backendConnected']:
                            evidence['backendConnected'] = True
                            evidence['status'] = 'released'
                            report()
                    client.settimeout(3)
                    upstream.settimeout(3)
                    sockets = (client, upstream)
                    while not stop.is_set() and time.monotonic() < deadline:
                        readable, _, _ = select.select(sockets, [], [], 0.5)
                        for source in readable:
                            data = source.recv(65536)
                            if not data:
                                return
                            destination = upstream if source is client else client
                            destination.sendall(data)
        except (OSError, ValueError):
            # A status ping can disconnect independently of the actual login.
            # Do not destroy the listener or claim gameplay success here.
            return

    # CLI calls serve in the main thread. Keep this handler scoped to the
    # proxy process; tests also exercise the actual signal path.
    previous_term = signal.signal(signal.SIGTERM, request_stop)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', args.listen_port))
        listener.listen(8)
        listener.settimeout(0.15)
        evidence['listenPort'] = listener.getsockname()[1]
        report()
        write_atomic(args.port_file, str(evidence['listenPort']) + '\n')
        try:
            while not stop.is_set() and time.monotonic() < deadline:
                if not ready.is_set() and atlas_ready(args.logs, args.minecraft, profile):
                    with lock:
                        evidence['atlasReady'] = True
                        report()
                    ready.set()
                workers = [worker for worker in workers if worker.is_alive()]
                try:
                    client, _ = listener.accept()
                except socket.timeout:
                    continue
                if len(workers) >= 8:
                    client.close()
                    continue
                with lock:
                    evidence['acceptedConnections'] += 1
                    report()
                worker = threading.Thread(target=relay, args=(client,), daemon=True)
                workers.append(worker)
                worker.start()
        finally:
            stop.set()
            ready.set()  # wake workers waiting for readiness; stop prevents forwarding
            for worker in workers:
                worker.join(timeout=6)
            signal.signal(signal.SIGTERM, previous_term)
        if not evidence['backendConnected']:
            evidence['reason'] = ('no-client-connection' if not evidence['acceptedConnections'] else
                                  'atlas-not-ready' if not evidence['atlasReady'] else
                                  'upstream-connect-failed' if evidence['upstreamFailures'] else
                                  'client-closed-or-stopped-before-upstream')
            report()
            raise TimeoutError(evidence['reason'])


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--minecraft", default="1.17.1")
    p.add_argument("--profile", help="Exact installed Runtime profile ID; defaults to Minecraft version")
    p.add_argument("--listen-port", type=int, default=0)
    p.add_argument("--backend-port", type=int, required=True)
    p.add_argument("--logs", type=Path, required=True)
    p.add_argument("--port-file", type=Path, required=True)
    p.add_argument("--evidence", type=Path, required=True)
    p.add_argument("--timeout", type=int, default=45)
    args = p.parse_args()
    try:
        serve(args)
        return 0
    except (OSError, TimeoutError, ValueError) as exc:
        # Никаких сырых данных клиента, токенов, стеков исключений или путей.
        print(f"[Прокси проверки готовности ресурсов 1.17.1] {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
