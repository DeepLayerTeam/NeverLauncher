#!/usr/bin/env python3
"""Записать свидетельства из *работающей* Docker JVM и настоящих аутентифицированных игровых проверок.

Это не симулятор: вызов без Docker, живой JVM, настоящего вывода проверок и маркеров журнала
ServerBridge блокируется.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
from pathlib import Path

from bridge_heartbeat import has_heartbeat

PROBE = re.compile(r"\bprobe host=\S+ port=(\d+) username=([^ ]+) ")
SHA = re.compile(r"[0-9a-f]{64}\Z")


def run(*argv: str) -> str:
    result = subprocess.run(
        argv, check=True, capture_output=True, text=True, timeout=30
    )
    return result.stdout.strip()


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def record(
    service: str,
    node: str,
    port: int,
    player: str,
    runtime: Path,
    cid: str,
    version: str,
    require_real_join: bool = False,
    artifact: Path | None = None,
    source_commit: str = "",
) -> dict:
    if (
        artifact is None
        or not artifact.is_file()
        or artifact.is_symlink()
        or artifact.stat().st_size == 0
    ):
        raise ValueError(f"{service}: требуется точный собранный JAR плагина")
    # Тест Runtime должен быть привязан к фактическим байтам плагина, а не к
    # имени файла или декларации в сгенерированном манифесте сборки.
    jar_digest = digest(artifact)
    if version == "0.42.0" and not re.fullmatch(
        r"[a-f0-9]{40}|[a-f0-9]{64}", source_commit
    ):
        raise ValueError(
            "Для реальной сертификации 0.42.0 требуется точный коммит исходников"
        )
    # Независимое наблюдение: не выводите наличие процесса только из heartbeat HTTP.
    inspect = json.loads(run("docker", "inspect", "--type", "container", cid))
    if len(inspect) != 1:
        raise ValueError("Docker должен однозначно определить один контейнер Runtime")
    entry = inspect[0]
    state = entry.get("State") or {}
    health = state.get("Health") or {}
    if not (
        state.get("Running") is True
        and health.get("Status") == "healthy"
        and int(state.get("Pid") or 0) > 1
    ):
        raise ValueError(f"{service}: контейнер не работает или находится в неисправном состоянии")
    image = entry.get("Image")
    if not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError(f"{service}: отсутствует неизменяемый идентификатор образа Docker")
    top = run("docker", "top", cid, "-eo", "pid,comm")
    java_pids = []
    for row in top.splitlines()[1:]:
        fields = row.split()
        if (
            len(fields) == 2
            and fields[0].isdigit()
            and fields[1] in ("java", "java.exe")
        ):
            java_pids.append(int(fields[0]))
    if len(java_pids) != 1:
        raise ValueError(f"{service}: ожидался один активный процесс Java, получено: {java_pids}")
    # java -version выводит в stderr; сохраняйте лишь основную версию, без приватных аргументов.
    proc = subprocess.run(
        ["docker", "exec", cid, "java", "-version"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    first_line = (proc.stderr or proc.stdout).splitlines()[0]
    match = re.search(r'\bversion "(\d+)', first_line)
    if not match or int(match.group(1)) < 21:
        raise ValueError(f"{service}: используется неверная JVM: {first_line}")
    logs = runtime / f"live-{service}-04113.log"
    log_proc = subprocess.run(
        ["docker", "logs", cid], check=True, capture_output=True, text=True, timeout=30
    )
    logs.write_text(log_proc.stdout + log_proc.stderr, encoding="utf-8")
    log_data = logs.read_text(encoding="utf-8")
    if not has_heartbeat(log_data.splitlines(), service, node):
        raise ValueError(f"{service}: в журнале JVM отсутствует реальный сигнал работоспособности ServerBridge")
    allow = f"launcher.join.allowed username={player}"
    deny = f"launcher.join.denied username={player}"
    if (
        allow not in log_data
        or deny not in log_data
        or log_data.index(deny) <= log_data.index(allow)
    ):
        raise ValueError(
            f"{service}: платформа не подтвердила последовательность разрешения и отказа после отзыва"
        )
    probes = {}
    for outcome in ("allow", "deny"):
        name = (
            (
                "runtime-launch-minecraft.json"
                if outcome == "allow"
                else "probe-paper-deny.txt"
            )
            if require_real_join
            else f"probe-{node}-{outcome}.txt"
        )
        probe_path = runtime / name
        data = probe_path.read_text(encoding="utf-8")
        if require_real_join and outcome == "allow":
            launch = json.loads(data)
            if launch.get("success") is not True and launch.get("timedOut") is not True:
                raise ValueError("Реальная JVM клиента не запустилась")
        else:
            match = PROBE.search(data)
            if not match or int(match.group(1)) != port or match.group(2) != player:
                raise ValueError(
                    f"{service}: результат сетевой проверки {outcome} не соответствует Runtime"
                )
        probes[outcome] = {"path": probe_path.name, "sha256": digest(probe_path)}
    if require_real_join:
        if f"{player} joined the game" not in log_data:
            raise ValueError(f"{service}: в игровом журнале отсутствует реальное подключение игрока")
    return {
        "schemaVersion": "1.0",
        "productVersion": version,
        "service": service,
        "nodeId": node,
        "minecraftPort": port,
        "bridgeJarSha256": jar_digest,
        "sourceCommit": source_commit,
        "observedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
        "runtime": {
            "containerId": entry["Id"],
            "imageId": image,
            "hostJavaPid": java_pids[0],
            "javaMajor": int(re.search(r'\bversion "(\d+)', first_line).group(1)),
            "startedAt": state.get("StartedAt"),
            "health": "healthy",
        },
        "observations": {
            "signedBridgeHeartbeat": True,
            "allowAfterNetworkProbe": True,
            "denyAfterRevocation": True,
            "actualClientJoin": bool(require_real_join),
        },
        "probes": probes,
        "log": {"path": logs.name, "sha256": digest(logs)},
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--service", required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--player", required=True)
    parser.add_argument("--container", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--require-real-join", action="store_true")
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--source-commit", default="")
    args = parser.parse_args()
    try:
        proof = record(
            args.service,
            args.node,
            args.port,
            args.player,
            args.runtime,
            args.container,
            args.version,
            args.require_real_join,
            args.artifact,
            args.source_commit,
        )
    except (
        OSError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        ValueError,
        KeyError,
        IndexError,
        json.JSONDecodeError,
    ) as exc:
        parser.exit(1, f"[live] не удалось сертифицировать {args.service}: {exc}\n")
    target = args.runtime / f"live-{args.service}-04113.json"
    # Атомарная запись, чтобы сбой не раскрывал частичную сертификацию.
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    tmp.replace(target)
    print(f"[live] обнаружены JVM и подтверждённый вход/отзыв доступа: {args.service}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
