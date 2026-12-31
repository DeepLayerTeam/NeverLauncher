#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ALLOWED_LOADERS = {"fabric", "quilt", "forge", "neoforge"}
ALLOWED_OS = {"linux", "windows", "macos"}
ALLOWED_ARCH = {"x86_64", "aarch64"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def fail(message: str) -> None:
    raise SystemExit(f"loader-platform: {message}")


def load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"Не удалось прочитать {path}: {exc}")
    if not isinstance(value, dict):
        fail(f"Файл {path} должен содержать объект")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Проверить нативную материализацию пакета загрузчика для одной ОС/архитектуры"
    )
    parser.add_argument("--install", type=Path, required=True)
    parser.add_argument("--certification", type=Path, required=True)
    parser.add_argument("--live-join", type=Path)
    parser.add_argument("--loader", required=True)
    parser.add_argument("--os", dest="os_name", required=True)
    parser.add_argument("--arch", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    loader = args.loader.strip().lower()
    os_name = args.os_name.strip().lower()
    arch = args.arch.strip().lower()
    if loader not in ALLOWED_LOADERS:
        fail(f"Неподдерживаемый загрузчик {loader!r}")
    if os_name not in ALLOWED_OS:
        fail(f"неподдерживаемая операционная система {os_name!r}")
    if arch not in ALLOWED_ARCH:
        fail(f"Неподдерживаемая архитектура {arch!r}")

    install = load(args.install)
    cert = load(args.certification)
    if (
        install.get("status") != "installed-and-verified"
        or install.get("loader") != loader
    ):
        fail("Свидетельство установки загрузчика не подтверждает состояние «установлен и проверен»")
    resource_required = (os_name == "linux" and loader in ("fabric", "quilt")
                         and isinstance(install.get("minecraftVersion"), str)
                         and (re.fullmatch(r"1\.(14|15|16|17|18)(\.\d+)?", install["minecraftVersion"])
                              or install["minecraftVersion"] == "1.19"))
    resource_required = resource_required or (os_name == "linux" and loader == "forge"
                         and install.get("minecraftVersion") in ("1.14.2", "1.14.3"))
    if cert.get("status") != "passed" or resource_required:
        live = load(args.live_join) if args.live_join else {}
        client_port = live.get("serverPort")
        if resource_required:
            if not args.live_join:
                fail("Отсутствует свидетельство барьера ресурсов")
            proxy_path = args.live_join.parent / "resource-ready-proxy.json"
            proxy = load(proxy_path)
            if not (proxy.get("schemaVersion") == "1.0" and proxy.get("status") == "released"
                    and proxy.get("profileId") == cert.get("minecraftVersion")
                    and proxy.get("minecraftVersion") == install.get("minecraftVersion")
                    and proxy.get("atlasReady") is True and proxy.get("backendConnected") is True
                    and proxy.get("listenHost") == proxy.get("backendHost") == "127.0.0.1"
                    and proxy.get("backendPort") == live.get("serverPort")
                    and type(proxy.get("listenPort")) is int and 1 <= proxy["listenPort"] <= 65535
                    and proxy["listenPort"] != proxy.get("backendPort")
                    and proxy["listenPort"] == live.get("clientConnectPort")
                    and live.get("resourceGateSha256") == hashlib.sha256(proxy_path.read_bytes()).hexdigest()):
                fail("Недействительное свидетельство барьера ресурсов")
            client_port = proxy["listenPort"]
        if not (
            cert.get("status") in ("passed", "inconclusive")
            and (cert.get("success") is True or cert.get("timedOut") is True)
            and live.get("schema") == "launcher.compatibility-live-join/0.52.4"
            and live.get("status") == "passed"
            and live.get("loader") == loader
            and live.get("loaderVersion") == install.get("loaderVersion")
            and live.get("minecraftVersion") == install.get("minecraftVersion")
            and live.get("profileId") == cert.get("minecraftVersion")
            and live.get("javaMajor") == cert.get("detectedJavaMajor")
            and cert.get("requiredJavaMajor") == cert.get("detectedJavaMajor")
            and cert.get("matchingServer") == "127.0.0.1"
            and client_port == cert.get("matchingServerPort")
            and live.get("playerJoined") is True
            and live.get("playerOnlineViaRcon") is True
            and live.get("worldTicksAdvanced") is True
            and live.get("clientCertificationSha256") == hashlib.sha256(args.certification.read_bytes()).hexdigest()
        ):
            fail("Сертификация Runtime не пройдена")

    vanilla = install.get("vanilla")
    if (
        not isinstance(vanilla, dict)
        or vanilla.get("status") != "installed-and-verified"
    ):
        fail("Отсутствует свидетельство подготовки встроенного Vanilla")
    internal_os = "osx" if os_name == "macos" else os_name
    targets = vanilla.get("targets")
    if not isinstance(targets, list):
        fail("Отсутствует свидетельство целевой конфигурации Vanilla")
    expected_target = {"os": internal_os, "arch": arch}
    normalized_targets = [
        {"os": str(row.get("os", "")), "arch": str(row.get("arch", ""))}
        for row in targets
        if isinstance(row, dict)
    ]
    if normalized_targets != [expected_target]:
        fail(
            f"Несоответствие целевой платформы: получено={normalized_targets!r}, ожидалось={[expected_target]!r}"
        )

    files = vanilla.get("files")
    if not isinstance(files, list):
        fail("Отсутствует свидетельство файла Vanilla")
    prefix = f"natives/{internal_os}/{arch}/"
    native_rows: list[dict[str, Any]] = []
    for row in files:
        if not isinstance(row, dict) or row.get("kind") != "native":
            continue
        path = str(row.get("path", "")).replace("\\", "/")
        if not path.startswith(prefix):
            fail(
                f"в пакете для одной целевой платформы обнаружен посторонний путь к нативной библиотеке: {path!r}; ожидаемый префикс: {prefix!r}"
            )
        sha = str(row.get("sha256", "")).lower()
        if not SHA256_RE.fullmatch(sha):
            fail(f"У нативного файла {path!r} недопустимый SHA-256")
        native_rows.append(
            {"path": path, "size": int(row.get("size") or 0), "sha256": sha}
        )
    if not native_rows:
        fail(f"В каталоге {prefix} не найдены подготовленные нативные файлы")

    expected_suffix = f"/natives/{internal_os}/{arch}".lower()
    actual_natives = (
        str(cert.get("nativesDirectory") or "").replace("\\", "/").rstrip("/").lower()
    )
    if not actual_natives.endswith(expected_suffix):
        fail(
            f"Runtime выбрал nativesDirectory={actual_natives!r}; ожидаемый суффикс: {expected_suffix!r}"
        )
    if int(cert.get("classpathEntries") or 0) <= 0:
        fail("Путь классов Runtime пуст")

    native_rows.sort(key=lambda row: row["path"])
    identity = hashlib.sha256()
    for row in native_rows:
        identity.update(row["path"].encode("utf-8"))
        identity.update(b"\0")
        identity.update(str(row["size"]).encode("ascii"))
        identity.update(b"\0")
        identity.update(row["sha256"].encode("ascii"))
        identity.update(b"\n")

    payload = {
        "schemaVersion": "1.0",
        "status": "passed",
        "loader": loader,
        "minecraftVersion": str(install.get("minecraftVersion") or ""),
        "resolvedLoaderVersion": str(install.get("loaderVersion") or ""),
        "targetOS": os_name,
        "targetArch": arch,
        "materializerOS": internal_os,
        "materializerTargets": normalized_targets,
        "nativeDirectory": str(cert.get("nativesDirectory") or ""),
        "nativeFileCount": len(native_rows),
        "nativeTreeSha256": identity.hexdigest(),
        "clientMainClass": str(cert.get("mainClass") or ""),
        "classpathEntries": int(cert.get("classpathEntries") or 0),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
