#!/usr/bin/env python3
"""Сертификация *работающего* ServerBridge 0.41.13 с блокировкой при неопределённости.

Читаются свидетельства, записанные во время работы настоящей Docker JVM, отдельно сохранённые
сетевые проверки и неизменённые журналы Runtime. Сертификация только сборки, модульных тестов или
одного клиента этому шлюзу не удовлетворяет.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "e2e/scripts"))
from bridge_probe import probe_matches, join_sequence
from bridge_heartbeat import has_heartbeat

DEFAULT_PLAYER = "E2EOwner"  # fixed offline fixture used by run-minecraft-e2e.sh
# Эти Runtime выполняются скриптом run-minecraft-e2e.sh в полном режиме. Остальные
# обязательные ID платформ не сертифицированы до выдачи столь же убедительных
# доказательств настоящим интеграционным раннером сервера/прокси. НЕ приравнивайте
# совместимость API к живому тесту.
CORE = {
    "velocity": ("velocity-e2e-p3", 25570),
    "bungeecord": ("bungeecord-e2e-p3", 25575),
    "waterfall": ("waterfall-e2e-p3", 25576),
    "spigot": ("spigot-e2e-p3", 25573),
    "paper": ("paper-e2e-p3", 25571),
    "purpur": ("purpur-e2e-p3", 25572),
    "folia": ("folia-e2e-p3", 25574),
    "fabric": ("fabric-e2e-p3", 25577),
    "forge": ("forge-e2e-p3", 25578),
    "neoforge": ("neoforge-e2e-p3", 25579),
}
ADDITIONAL = {"quilt": ("quilt-e2e-p3", 25581)}
LIVE_TARGETS = CORE | ADDITIONAL
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def validate_compose_control_pins(text: str) -> None:
    """Check each live bridge's explicit Compose environment, not a string count.

    This is an offline source check for the repository's block-style Compose file.
    Unsupported layouts fail closed; actual Compose/JVM checks are still required.
    """
    services: dict[str, list[str]] = {}
    in_services = False
    seen_services = False
    service = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_services = line == "services:"
            if in_services:
                if seen_services:
                    raise ValueError("Duplicate Compose services section")
                seen_services = True
            service = None
            continue
        if not in_services:
            continue
        match = re.fullmatch(r"  ([A-Za-z0-9_-]+):", line)
        if match:
            service = match[1]
            if service in services:
                raise ValueError(f"Duplicate Compose service: {service}")
            services[service] = []
        elif service is not None:
            services[service].append(line)
    observed = set()
    pin = "LAUNCHER_CONTROL_BACKEND_PUBLIC_KEY"
    for name, lines in services.items():
        env: dict[str, str] = {}
        in_env = False
        seen_env = False
        for line in lines:
            if re.match(r"^    \S", line):
                in_env = line == "    environment:"
                if in_env:
                    if seen_env:
                        raise ValueError(f"Duplicate environment: {name}")
                    seen_env = True
                continue
            if not in_env:
                continue
            match = re.fullmatch(r"      ([A-Z][A-Z0-9_]*): (.*)", line)
            if not match:
                raise ValueError(f"Unsupported environment layout: {name}")
            key, value = match.groups()
            if key in env:
                raise ValueError(f"Duplicate environment key: {name}/{key}")
            env[key] = value
        if name not in LIVE_TARGETS and not ({"LAUNCHER_SERVER_ID", "LAUNCHER_BACKEND_URL", pin} & env.keys()):
            continue
        observed.add(name)
        if name not in LIVE_TARGETS:
            raise ValueError(f"Unregistered Compose bridge: {name}")
        if env.get("LAUNCHER_SERVER_ID") != LIVE_TARGETS[name][0]:
            raise ValueError(f"Wrong bridge node identity: {name}")
        if env.get("LAUNCHER_BACKEND_URL") != "http://launcher-api:8080":
            raise ValueError(f"Wrong bridge backend: {name}")
        if not re.fullmatch(r"\$\{LAUNCHER_E2E_CONTROL_PUBLIC_KEY:\?[^}]+\}", env.get(pin, "")):
            raise ValueError(f"Missing required control signing key: {name}")
    if observed != set(LIVE_TARGETS):
        raise ValueError(f"Missing Compose bridges: {sorted(set(LIVE_TARGETS) - observed)}")


def read_json(path: Path):
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"{path.name}:: ожидается объект JSON")
    return obj


def checksum(path: Path, expected: str) -> None:
    if not isinstance(expected, str) or not HEX64.fullmatch(expected):
        raise ValueError(f"{path.name}:: некорректное ожидаемое значение SHA-256")
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f"{path.name}:: свидетельство отсутствует или изменено")


def verify_runtime(
    service: str,
    target: dict,
    runtime: Path,
    version: str,
    player: str,
    root: Path | None = None,
) -> dict:
    if service not in LIVE_TARGETS:
        raise ValueError(
            "Нет нативного исполнителя для живых серверных проверок (клиентские тесты и компиляция не подходят)"
        )
    node_id, port = LIVE_TARGETS[service]
    proof = read_json(runtime / f"live-{service}-04113.json")
    if proof.get("schemaVersion") != "1.0" or proof.get("productVersion") != version:
        raise ValueError("Версия продукта не совпадает")
    if (proof.get("service"), proof.get("nodeId"), proof.get("minecraftPort")) != (
        service,
        node_id,
        port,
    ):
        raise ValueError("Не совпадают идентификаторы сервера, узла или порта")
    jar = ROOT if root is None else root  # использовать запрошенную рабочую копию исходников
    jar = jar / "artifacts/plugins" / f"launcher-{service}-bridge-{version}.jar"
    observed_digest = proof.get("bridgeJarSha256")
    if not isinstance(observed_digest, str) or not HEX64.fullmatch(observed_digest):
        raise ValueError("Отсутствует точная контрольная сумма развёрнутого JAR ServerBridge")
    if jar.is_symlink() or not jar.is_file() or jar.stat().st_size == 0:
        raise ValueError("Отсутствует собранный JAR ServerBridge нужной версии")
    checksum(jar, observed_digest)
    meta = proof.get("runtime") or {}
    if (
        not isinstance(meta.get("containerId"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", meta["containerId"])
        or not isinstance(meta.get("imageId"), str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", meta["imageId"])
        or type(meta.get("hostJavaPid")) is not int
        or meta["hostJavaPid"] < 2
        or type(meta.get("javaMajor")) is not int
        or meta["javaMajor"] < 21
        or meta.get("health") != "healthy"
        or not isinstance(meta.get("startedAt"), str)
        or not meta["startedAt"]
    ):
        raise ValueError("Отсутствует идентификатор реального контейнера или процесса JVM")
    observations = proof.get("observations") or {}
    if not all(
        observations.get(field) is True
        for field in (
            "signedBridgeHeartbeat",
            "allowAfterNetworkProbe",
            "denyAfterRevocation",
        )
    ):
        raise ValueError(
            "Нет данных наблюдения за платформой после реального входа в сеть или отзыва доступа"
        )
    if service == "paper" and observations.get("actualClientJoin") is not True:
        raise ValueError("Не подтверждено реальное подключение клиента Mojang на JVM к серверу Paper")
    log_ref = proof.get("log") or {}
    log_file = log_ref.get("path")
    if log_file != f"live-{service}-04113.log":
        raise ValueError("Не совпадает ссылка на журнал среды выполнения")
    checksum(runtime / log_file, log_ref.get("sha256"))
    log = (runtime / log_file).read_text(encoding="utf-8")
    if (not has_heartbeat(log.splitlines(), service, node_id)
            or not join_sequence(log, player, service == "paper")):
        raise ValueError(
            "Журнал платформы Bridge не подтверждает вход и последующий отзыв доступа"
        )
    probes = proof.get("probes") or {}
    for kind in ("allow", "deny"):
        ref = probes.get(kind) or {}
        path = (
            (
                "runtime-launch-minecraft.json"
                if kind == "allow"
                else "probe-paper-deny.txt"
            )
            if service == "paper"
            else f"probe-{node_id}-{kind}.txt"
        )
        if ref.get("path") != path:
            raise ValueError(f"{kind}:: неверная ссылка на проверку")
        checksum(runtime / path, ref.get("sha256"))
        actual_probe = (runtime / path).read_text(encoding="utf-8")
        if service == "paper" and kind == "allow":
            launch = json.loads(actual_probe)
            if launch.get("success") is not True and launch.get("timedOut") is not True:
                raise ValueError("Клиент Mojang для Paper фактически не запускался")
        elif not probe_matches(actual_probe, port, player):
            raise ValueError(f"{kind}:: неверная сетевая проверка")
    # Нативные журналы, проверки здоровья и пробы взаимно подтверждают друг друга.
    # Одного поля status НИКОГДА недостаточно как доказательства настоящего запуска
    # JVM/платформы.
    return {
        "status": "passed",
        "kind": "real-jvm-and-game-protocol",
        "serverVersion": target.get("minecraft"),
        "containerId": meta["containerId"],
        "imageId": meta["imageId"],
        "javaMajor": meta["javaMajor"],
        "bridgeJarSha256": observed_digest,
        "evidenceFile": f"live-{service}-04113.json",
    }


def certify(
    root: Path, runtime: Path, scope: str = "all", player: str = DEFAULT_PLAYER
) -> dict:
    if scope not in {"all", "core", "quilt"}:
        raise ValueError("Неизвестная область живой сертификации")
    version = (root / "VERSION").read_text(encoding="utf-8").strip()
    targets = read_json(root / "serverbridge/targets.json")
    if targets.get("productVersion") != version:
        raise ValueError("Версия целевых платформ не совпадает")
    ids = [r["id"] for r in targets.get("targets") or []]
    if (
        len(ids) != 14
        or len(set(ids)) != 14
        or set(ids) != set(LIVE_TARGETS) | {"bukkit", "sponge", "vanilla"}
    ):
        raise ValueError("Неожиданная или неполная матрица целевых платформ ServerBridge")
    outcome = {
        "productVersion": version,
        "schemaVersion": "1.0",
        "scope": scope,
        "targetCount": len(ids),
        "cases": {},
        "status": "incomplete",
    }
    result = None
    try:
        result = read_json(runtime / "result.json")
        if (
            result.get("version") != version
            or result.get("mode") != "full"
            or result.get("status") != "passed"
        ):
            raise ValueError(
                "Результат полного E2E Minecraft отсутствует или неуспешен"
            )
    except (OSError, ValueError) as exc:
        result = None
        outcome["e2eError"] = str(exc)
    for target in targets["targets"]:
        name = target["id"]
        if (scope == "core" and name not in CORE) or (scope == "quilt" and name not in ADDITIONAL):
            outcome["cases"][name] = {
                "status": "not-certified",
                "reason": "Не входит в основной набор проверок среды выполнения",
            }
            continue
        if result is None:
            outcome["cases"][name] = {
                "status": "not-certified",
                "reason": "Полная E2E-проверка не пройдена",
            }
            continue
        try:
            outcome["cases"][name] = verify_runtime(
                name, target, runtime, version, player, root
            )
        except (ValueError, KeyError, OSError, TypeError) as exc:
            outcome["cases"][name] = {"status": "not-certified", "reason": str(exc)}
    needed = list(CORE) if scope == "core" else list(ADDITIONAL) if scope == "quilt" else ids
    if result is not None and all(
        outcome["cases"][name]["status"] == "passed" for name in needed
    ):
        outcome["status"] = (
            "passed" if scope == "all" else f"{scope}-passed-not-full-matrix"
        )
    outcome["passedCount"] = sum(
        c["status"] == "passed" for c in outcome["cases"].values()
    )
    return outcome


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--runtime", type=Path, default=ROOT / "e2e/runtime")
    parser.add_argument("--scope", choices=("all", "core", "quilt"), default="all")
    parser.add_argument("--player", default=DEFAULT_PLAYER)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    result = certify(args.root, args.runtime, args.scope, args.player)
    output = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        tmp = args.out.with_suffix(".tmp")
        tmp.write_text(output, encoding="utf-8")
        tmp.replace(args.out)
    print(output)
    return 0 if result["status"] in ("passed", "core-passed-not-full-matrix", "quilt-passed-not-full-matrix") else 1


if __name__ == "__main__":
    sys.exit(main())
