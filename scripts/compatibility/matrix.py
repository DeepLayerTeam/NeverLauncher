#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ALLOWED_LOADERS = {"vanilla", "fabric", "quilt", "forge", "neoforge"}
ALLOWED_OS = {"linux", "windows", "macos"}
ALLOWED_ARCH = {"x86_64", "aarch64"}
ALLOWED_SCOPES = {"client", "integration"}
ALLOWED_JAVA_MAJORS = {8, 16, 17, 21, 25}
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,95}$")
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$")
MUTABLE_SELECTORS = {"latest", "latest-stable", "stable", "recommended"}
ROOT = Path(__file__).resolve().parents[2]
PRODUCT_VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()

VANILLA_BASELINE_II: dict[str, tuple[int, str]] = {
    "1.7.10": (8, "client"),
    "1.12.2": (8, "client"),
    "1.16.5": (8, "client"),
    "1.17.1": (16, "client"),
    "1.18.2": (17, "client"),
    "1.20.4": (17, "client"),
    "1.20.6": (21, "client"),
    "1.21.1": (21, "integration"),
}

LEGACY_VANILLA_JAVA8_0163: tuple[str, ...] = (
    "1.7.10",
    "1.8.9",
    "1.9.4",
    "1.10.2",
    "1.11.2",
    "1.12.2",
    "1.13.2",
    "1.14.4",
    "1.15.2",
    "1.16.5",
)

LEGACY_VANILLA_PRE17_0164: tuple[str, ...] = (
    "1.0",
    "1.1",
    "1.2.5",
    "1.3.2",
    "1.4.7",
    "1.5.2",
    "1.6.4",
    "1.7.10",
)

JAVA16_17_VANILLA_0166: dict[str, int] = {
    "1.17.1": 16,
    "1.18.2": 17,
    "1.19.4": 17,
    "1.20.1": 17,
    "1.20.2": 17,
    "1.20.4": 17,
}

JAVA16_17_VANILLA_0170V2: dict[str, int] = {
    "1.17": 16,
    "1.18": 17,
    "1.18.1": 17,
    "1.19": 17,
    "1.19.1": 17,
    "1.19.2": 17,
    "1.19.3": 17,
    "1.20": 17,
    "1.20.3": 17,
}

JAVA21_25_VANILLA_0170V3: dict[str, int] = {
    "1.21.11": 21,
    "26.2": 25,
}

JAVA21_VANILLA_0167: tuple[str, ...] = (
    "1.20.5",
    "1.20.6",
    "1.21",
    "1.21.1",
    "1.21.2",
    "1.21.3",
    "1.21.4",
    "1.21.5",
    "1.21.6",
    "1.21.7",
    "1.21.8",
    "1.21.9",
    "1.21.10",
)

JAVA25_VANILLA_0168: tuple[str, ...] = (
    "26.1",
    "26.1.1",
    "26.1.2",
    "26.3",
)

LEGACY_VANILLA_0170V1: tuple[str, ...] = (
    "1.2.1",
    "1.2.2",
    "1.2.3",
    "1.2.4",
    "1.3.1",
    "1.4.2",
    "1.4.4",
    "1.4.5",
    "1.4.6",
    "1.5",
    "1.5.1",
    "1.6.1",
    "1.6.2",
    "1.7.2",
    "1.7.3",
    "1.7.4",
    "1.7.5",
    "1.7.6",
    "1.7.7",
    "1.7.8",
    "1.7.9",
    "1.8",
    "1.8.1",
    "1.8.2",
    "1.8.3",
    "1.8.4",
    "1.8.5",
    "1.8.6",
    "1.8.7",
    "1.8.8",
    "1.9",
    "1.9.1",
    "1.9.2",
    "1.9.3",
    "1.10",
    "1.10.1",
    "1.11",
    "1.11.1",
    "1.12",
    "1.12.1",
    "1.13",
    "1.13.1",
    "1.14",
    "1.14.1",
    "1.14.2",
    "1.14.3",
    "1.15",
    "1.15.1",
    "1.16",
    "1.16.1",
    "1.16.2",
    "1.16.3",
    "1.16.4",
)

CROSS_PLATFORM_VANILLA_0169: tuple[tuple[str, str], ...] = (
    ("linux", "x86_64"),
    ("linux", "aarch64"),
    ("windows", "x86_64"),
    ("windows", "aarch64"),
    ("macos", "x86_64"),
    ("macos", "aarch64"),
)

ACTUAL_CLIENT_E2E_II_01610: dict[str, int] = {
    "1.7.10": 8,
    "1.17.1": 16,
    "1.20.4": 17,
    "1.21.10": 21,
    "26.3": 25,
}

COMPATIBILITY_II_GA_MIN_UNIQUE_VANILLA = 104
COMPATIBILITY_II_GA_MIN_REQUIRED_VANILLA_TARGETS = 109
COMPATIBILITY_II_GA_JAVA_MAJORS = {8, 16, 17, 21, 25}

FABRIC_COMPATIBILITY_II_0171: dict[str, int] = {
    "1.14": 8,
    "1.14.1": 8,
    "1.14.2": 8,
    "1.14.3": 8,
    "1.14.4": 8,
    "1.15": 8,
    "1.15.1": 8,
    "1.15.2": 8,
    "1.16": 8,
    "1.16.1": 8,
    "1.16.2": 8,
    "1.16.3": 8,
    "1.16.4": 8,
    "1.16.5": 8,
    "1.17": 16,
    "1.17.1": 16,
    "1.18": 17,
    "1.18.1": 17,
    "1.18.2": 17,
    "1.19": 17,
    "1.19.1": 17,
    "1.19.2": 17,
    "1.19.3": 17,
    "1.19.4": 17,
    "1.20": 17,
    "1.20.1": 17,
    "1.20.2": 17,
    "1.20.3": 17,
    "1.20.4": 17,
    "1.20.5": 21,
    "1.20.6": 21,
    "1.21": 21,
    "1.21.1": 21,
    "1.21.2": 21,
    "1.21.3": 21,
    "1.21.4": 21,
    "1.21.5": 21,
    "1.21.6": 21,
    "1.21.7": 21,
    "1.21.8": 21,
    "1.21.9": 21,
    "1.21.10": 21,
    "1.21.11": 21,
    "26.1": 25,
    "26.1.1": 25,
    "26.1.2": 25,
    "26.2": 25,
    "26.3": 25,
}


# Quilt Meta v3 возвращает HTTP 404 для этих версий Minecraft; объявлять их
# обязательными означало бы ложно подтверждать наличие загрузчика у издателя.
UPSTREAM_BLOCKED_QUILT = frozenset({"1.14", "1.14.1", "1.14.2", "1.14.3"})
UPSTREAM_BLOCKED_NEOFORGE = frozenset(
    {"1.20.3", "1.20.5", "1.21.2", "1.21.6", "1.21.7", "1.21.9", "26.1", "26.1.1"}
)
BLOCKED_UPSTREAM_REASONS = {
    ("quilt", version): "upstream-missing" for version in UPSTREAM_BLOCKED_QUILT
} | {
    ("neoforge", version): "upstream-prerelease-only"
    for version in UPSTREAM_BLOCKED_NEOFORGE
}

# Сохраняйте неподдерживаемые исторические версии в каталоге, но без сертификата.
QUILT_COMPATIBILITY_II_0172: dict[str, int] = {
    version: java
    for version, java in FABRIC_COMPATIBILITY_II_0171.items()
    if version not in UPSTREAM_BLOCKED_QUILT
}


# Forge Modern 0.17.3 сертифицирует официальную линейку Forge с
# процессорным установщиком. Forge перешёл на эту модель с Minecraft
# 1.13.2; версии выбираются по каталогу стабильных выпусков Forge.
FORGE_MODERN_0173: dict[str, int] = {
    "1.13.2": 8,
    "1.14.2": 8,
    "1.14.3": 8,
    "1.14.4": 8,
    "1.15": 8,
    "1.15.1": 8,
    "1.15.2": 8,
    "1.16.1": 8,
    "1.16.2": 8,
    "1.16.3": 8,
    "1.16.4": 8,
    "1.16.5": 8,
    "1.17.1": 16,
    "1.18": 17,
    "1.18.1": 17,
    "1.18.2": 17,
    "1.19": 17,
    "1.19.1": 17,
    "1.19.2": 17,
    "1.19.3": 17,
    "1.19.4": 17,
    "1.20": 17,
    "1.20.1": 17,
    "1.20.2": 17,
    "1.20.3": 17,
    "1.20.4": 17,
    "1.20.6": 21,
    "1.21": 21,
    "1.21.1": 21,
    "1.21.3": 21,
    "1.21.4": 21,
    "1.21.5": 21,
    "1.21.6": 21,
    "1.21.7": 21,
    "1.21.8": 21,
    "1.21.9": 21,
    "1.21.10": 21,
    "1.21.11": 21,
    "26.1": 25,
    "26.1.1": 25,
    "26.1.2": 25,
    "26.2": 25,
    "26.3": 25,
}

FORGE_LEGACY_1122_0174: dict[str, int] = {"1.12.2": 8}
FORGE_LEGACY_1710_0175: dict[str, int] = {"1.7.10": 8}

# Проверка совместимости NeoForge II 0.17.6 сертифицирует все стабильные выпуски NeoForge
# от исходных 1.20.x до текущей стабильной линейки 26.2. Версия 26.3 намеренно
# исключена до появления стабильной сборки net.neoforged:neoforge.
NEOFORGE_COMPATIBILITY_II_0176: dict[str, int] = {
    "1.20.1": 17,
    "1.20.2": 17,
    "1.20.4": 17,
    "1.20.6": 21,
    "1.21": 21,
    "1.21.1": 21,
    "1.21.3": 21,
    "1.21.4": 21,
    "1.21.5": 21,
    "1.21.8": 21,
    "1.21.10": 21,
    "1.21.11": 21,
    "26.1.2": 25,
    "26.2": 25,
}

# Проверка кроссплатформенных загрузчиков 0.17.9 сертифицирует настоящий современный
# клиент каждого семейства загрузчиков для каждой поддерживаемой пары
# ОС и архитектуры. Linux x86_64 уже является широким контрольным
# вариантом; остальные пять — дополнительные обязательные сертификации.
CROSS_PLATFORM_LOADERS_0179: dict[str, tuple[str, int]] = {
    "fabric": ("26.3", 25),
    "quilt": ("26.3", 25),
    "forge": ("26.3", 25),
    "neoforge": ("26.2", 25),
}
CROSS_PLATFORM_LOADER_PLATFORMS_0179: tuple[tuple[str, str], ...] = (
    CROSS_PLATFORM_VANILLA_0169
)

# Loader Hardening 0.17.10 повторно использует контрольные современные загрузчики, но добавляет
# к каждому семейству детерминированную проверку восстановления Linux/x86_64. Новые строки
# целей не создаются: существующие кроссплатформенные проверки усиливаются на месте.
LOADER_HARDENING_01710: dict[str, tuple[str, int]] = dict(CROSS_PLATFORM_LOADERS_0179)


def die(message: str) -> None:
    raise SystemExit(message)


def semver_core(value: str) -> tuple[int, int, int]:
    core = value.split("-", 1)[0].split("+", 1)[0]
    parts = core.split(".")
    if len(parts) < 3:
        return (0, 0, 0)
    try:
        return tuple(int(part) for part in parts[:3])  # type: ignore[return-value]
    except ValueError:
        return (0, 0, 0)


def vanilla_baseline_ii_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 16, 2)


def legacy_vanilla_java8_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 16, 3)


def legacy_vanilla_pre17_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 16, 4)


def java16_17_vanilla_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 16, 6)


def java21_vanilla_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 16, 7)


def java25_vanilla_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 16, 8)


def cross_platform_vanilla_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 16, 9)


def actual_client_e2e_ii_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 16, 10)


def compatibility_ii_ga_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 0)


def legacy_vanilla_0170v1_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 0)


def java16_17_vanilla_0170v2_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 0)


def java21_25_vanilla_0170v3_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 0)


def fabric_compatibility_ii_0171_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 1)


def quilt_compatibility_ii_0172_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 2)


def forge_modern_0173_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 3)


def forge_legacy_1122_0174_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 4)


def forge_legacy_1710_0175_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 5)


def neoforge_compatibility_ii_0176_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 6)


def loader_resolution_pinning_0177_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 7)


def loader_native_e2e_0178_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 8)


def cross_platform_loaders_0179_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 9)


def loader_hardening_01710_required() -> bool:
    return semver_core(PRODUCT_VERSION) >= (0, 17, 10)


def is_loader_hardening_target(target: dict[str, Any]) -> bool:
    anchor = LOADER_HARDENING_01710.get(str(target.get("loader", "")))
    if anchor is None:
        return False
    minecraft, java_major = anchor
    return (
        bool(target.get("required"))
        and target.get("minecraft") == minecraft
        and target.get("javaMajor") == java_major
        and target.get("scope") == "client"
        and target.get("os") == "linux"
        and target.get("arch") == "x86_64"
    )


def is_cross_platform_loader_target(target: dict[str, Any]) -> bool:
    anchor = CROSS_PLATFORM_LOADERS_0179.get(str(target.get("loader", "")))
    if anchor is None:
        return False
    minecraft, _ = anchor
    return (
        bool(target.get("required"))
        and target.get("minecraft") == minecraft
        and (target.get("os"), target.get("arch"))
        in set(CROSS_PLATFORM_LOADER_PLATFORMS_0179)
    )


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        die(f"{path}: недопустимый JSON: {exc}")


def validate_baseline_ii(targets: list[dict[str, Any]]) -> None:
    if not vanilla_baseline_ii_required():
        return
    required_loaders = {target["loader"] for target in targets if target["required"]}
    missing_loaders = sorted(ALLOWED_LOADERS - required_loaders)
    if missing_loaders:
        die(
            "В совместимости 0.16.2+ отсутствуют обязательные семейства загрузчиков: "
            + ", ".join(missing_loaders)
        )
    required_vanilla = {
        target["minecraft"]: target
        for target in targets
        if target["loader"] == "vanilla" and target["required"]
    }
    for minecraft, (java_major, scope) in VANILLA_BASELINE_II.items():
        target = required_vanilla.get(minecraft)
        if target is None:
            die(
                f"Для базовой проверки совместимости Vanilla II отсутствует обязательная версия Minecraft {minecraft}"
            )
        if target["javaMajor"] != java_major:
            die(f"Vanilla {minecraft}: для Baseline II требуется Java {java_major}")
        if target["scope"] != scope:
            die(f"Vanilla {minecraft}: для Baseline II требуется scope={scope}")
    java_coverage = {target["javaMajor"] for target in required_vanilla.values()}
    required_java = {8, 16, 17, 21}
    if not required_java.issubset(java_coverage):
        die(
            f"Для базовой совместимости Vanilla II необходимо покрытие Java {sorted(required_java)}"
        )
    if legacy_vanilla_java8_required():
        for minecraft in LEGACY_VANILLA_JAVA8_0163:
            target = required_vanilla.get(minecraft)
            if target is None:
                die(f"Для ранних версий Vanilla 0.16.3 отсутствует обязательная версия Minecraft {minecraft}")
            if target["javaMajor"] != 8 or target["scope"] != "client":
                die(f"Ранние версии Vanilla {minecraft}: для 0.16.3 требуется Java 8 с scope=client")
    if legacy_vanilla_pre17_required():
        for minecraft in LEGACY_VANILLA_PRE17_0164:
            target = required_vanilla.get(minecraft)
            if target is None:
                die(f"Ранние версии Vanilla 0.16.4: отсутствует обязательная версия Minecraft {minecraft}")
            if target["javaMajor"] != 8 or target["scope"] != "client":
                die(f"Ранние версии Vanilla {minecraft}: для 0.16.4 требуется Java 8 с scope=client")
    if java16_17_vanilla_required():
        for minecraft, java_major in JAVA16_17_VANILLA_0166.items():
            target = required_vanilla.get(minecraft)
            if target is None:
                die(f"Java 16/17 Vanilla 0.16.6: отсутствует обязательная версия Minecraft {minecraft}")
            if target["javaMajor"] != java_major or target["scope"] != "client":
                die(
                    f"Java 16/17 Vanilla {minecraft}: для 0.16.6 требуется Java {java_major} scope=client"
                )
    if java21_vanilla_required():
        for minecraft in JAVA21_VANILLA_0167:
            target = required_vanilla.get(minecraft)
            if target is None:
                die(f"Java 21 Vanilla 0.16.7: отсутствует обязательная версия Minecraft {minecraft}")
            expected_scope = "integration" if minecraft == "1.21.1" else "client"
            if target["javaMajor"] != 21 or target["scope"] != expected_scope:
                die(
                    f"Java 21 Vanilla {minecraft}: для 0.16.7 требуется Java 21 с scope={expected_scope}"
                )
    if java25_vanilla_required():
        for minecraft in JAVA25_VANILLA_0168:
            target = required_vanilla.get(minecraft)
            if target is None:
                die(f"Java 25 Vanilla 0.16.8: отсутствует обязательная версия Minecraft {minecraft}")
            if target["javaMajor"] != 25 or target["scope"] != "client":
                die(
                    f"Java 25 Vanilla {minecraft}: для 0.16.8 требуется Java 25 с scope=client"
                )
    if cross_platform_vanilla_required():
        platform_targets = {
            (target["os"], target["arch"]): target
            for target in targets
            if target["loader"] == "vanilla"
            and target["required"]
            and target["minecraft"] == "26.3"
        }
        for os_name, arch in CROSS_PLATFORM_VANILLA_0169:
            target = platform_targets.get((os_name, arch))
            if target is None:
                die(
                    f"Кроссплатформенная Vanilla 0.16.9: отсутствует обязательная целевая платформа Minecraft 26.3 {os_name}/{arch}"
                )
            if target["javaMajor"] != 25 or target["scope"] != "client":
                die(
                    f"Кроссплатформенная Vanilla 26.3 {os_name}/{arch}: для 0.16.9 требуется Java 25 с scope=client"
                )
    if actual_client_e2e_ii_required():
        for minecraft, java_major in ACTUAL_CLIENT_E2E_II_01610.items():
            matching = [
                target
                for target in targets
                if target["required"]
                and target["loader"] == "vanilla"
                and target["minecraft"] == minecraft
                and target["os"] == "linux"
                and target["arch"] == "x86_64"
                and target.get("matchingServer") is True
            ]
            if len(matching) != 1:
                die(
                    f"Для реальных E2E-проверок клиента II 0.16.10 требуется одна цель с соответствующим сервером Minecraft {minecraft}"
                )
            target = matching[0]
            if target["javaMajor"] != java_major or target["scope"] != "client":
                die(
                    f"Реальная E2E-проверка клиента II, Minecraft {minecraft}: требуется Java {java_major} с scope=client на linux/x86_64"
                )
    if legacy_vanilla_0170v1_required():
        for minecraft in LEGACY_VANILLA_0170V1:
            target = required_vanilla.get(minecraft)
            if target is None:
                die(f"Ранние версии Vanilla 0.17.0v1: отсутствует обязательная версия Minecraft {minecraft}")
            if target["javaMajor"] != 8 or target["scope"] != "client":
                die(
                    f"Ранние версии Vanilla {minecraft}: для 0.17.0v1 требуется Java 8 с scope=client"
                )
    if java16_17_vanilla_0170v2_required():
        for minecraft, java_major in JAVA16_17_VANILLA_0170V2.items():
            target = required_vanilla.get(minecraft)
            if target is None:
                die(
                    f"Java 16/17 Vanilla 0.17.0v2: отсутствует обязательная версия Minecraft {minecraft}"
                )
            if (
                target["javaMajor"] != java_major
                or target["scope"] != "client"
                or target["os"] != "linux"
                or target["arch"] != "x86_64"
            ):
                die(
                    f"Java 16/17 Vanilla {minecraft}: для 0.17.0v2 требуется Java {java_major} с scope=client на linux/x86_64"
                )
    if java21_25_vanilla_0170v3_required():
        for minecraft, java_major in JAVA21_25_VANILLA_0170V3.items():
            target = required_vanilla.get(minecraft)
            if target is None:
                die(
                    f"Java 21/25 Vanilla 0.17.0v3: отсутствует обязательная версия Minecraft {minecraft}"
                )
            if (
                target["javaMajor"] != java_major
                or target["scope"] != "client"
                or target["os"] != "linux"
                or target["arch"] != "x86_64"
            ):
                die(
                    f"Java 21/25 Vanilla {minecraft}: для 0.17.0v3 требуется Java {java_major} с scope=client на linux/x86_64"
                )
    if compatibility_ii_ga_required():
        required_vanilla_rows = [
            target
            for target in targets
            if target["loader"] == "vanilla" and target["required"]
        ]
        unique_versions = {target["minecraft"] for target in required_vanilla_rows}
        java_majors = {target["javaMajor"] for target in required_vanilla_rows}
        if (
            len(required_vanilla_rows)
            < COMPATIBILITY_II_GA_MIN_REQUIRED_VANILLA_TARGETS
        ):
            die(
                f"Для Minecraft Compatibility II GA требуется не менее {COMPATIBILITY_II_GA_MIN_REQUIRED_VANILLA_TARGETS} обязательных целей Vanilla"
            )
        if len(unique_versions) < COMPATIBILITY_II_GA_MIN_UNIQUE_VANILLA:
            die(
                f"Для Minecraft Compatibility II GA требуется не менее {COMPATIBILITY_II_GA_MIN_UNIQUE_VANILLA} отдельных выпусков Vanilla"
            )
        if not COMPATIBILITY_II_GA_JAVA_MAJORS.issubset(java_majors):
            die(
                f"Для Minecraft Compatibility II GA требуется покрытие JRE {sorted(COMPATIBILITY_II_GA_JAVA_MAJORS)}"
            )
    if fabric_compatibility_ii_0171_required():
        required_fabric_rows = [
            target
            for target in targets
            if target["loader"] == "fabric"
            and target["required"]
            and target["os"] == "linux"
            and target["arch"] == "x86_64"
        ]
        actual_versions = {target["minecraft"] for target in required_fabric_rows}
        expected_versions = set(FABRIC_COMPATIBILITY_II_0171)
        if actual_versions != expected_versions:
            missing = sorted(expected_versions - actual_versions)
            extra = sorted(actual_versions - expected_versions)
            die(
                f"Fabric Compatibility II 0.17.1 матрица релизов: несоответствие — отсутствуют={missing} лишние={extra}"
            )
        if len(required_fabric_rows) != len(FABRIC_COMPATIBILITY_II_0171):
            die(
                "Для Fabric Compatibility II 0.17.1 нужна ровно одна обязательная цель для каждого стабильного выпуска Minecraft"
            )
        for target in required_fabric_rows:
            minecraft = target["minecraft"]
            expected_java = FABRIC_COMPATIBILITY_II_0171[minecraft]
            expected_scope = "integration" if minecraft == "1.21.1" else "client"
            if (
                target["javaMajor"] != expected_java
                or target["scope"] != expected_scope
            ):
                die(
                    f"Fabric {minecraft}: для 0.17.1 требуется Java {expected_java} scope={expected_scope}"
                )
            if target["os"] != "linux" or target["arch"] != "x86_64":
                die(
                    f"Fabric {minecraft}: для 0.17.1 требуется цель сертификации linux/x86_64"
                )
            if target["loaderVersion"] != "latest-stable":
                die(
                    f"Fabric {minecraft}: для 0.17.1 требуется loaderVersion=latest-stable с доказательством неизменяемого разрешения версии"
                )
        fabric_java = {target["javaMajor"] for target in required_fabric_rows}
        if not COMPATIBILITY_II_GA_JAVA_MAJORS.issubset(fabric_java):
            die(
                f"Для Fabric Compatibility II 0.17.1 необходимо покрытие JRE {sorted(COMPATIBILITY_II_GA_JAVA_MAJORS)}"
            )

    if quilt_compatibility_ii_0172_required():
        required_quilt_rows = [
            target
            for target in targets
            if target["loader"] == "quilt"
            and target["required"]
            and target["os"] == "linux"
            and target["arch"] == "x86_64"
        ]
        actual_versions = {target["minecraft"] for target in required_quilt_rows}
        expected_versions = set(QUILT_COMPATIBILITY_II_0172)
        if actual_versions != expected_versions:
            missing = sorted(expected_versions - actual_versions)
            extra = sorted(actual_versions - expected_versions)
            die(
                f"Совместимость Quilt II 0.17.2 матрица релизов: несоответствие — отсутствуют={missing} лишние={extra}"
            )
        if len(required_quilt_rows) != len(QUILT_COMPATIBILITY_II_0172):
            die(
                "Для проверки совместимости Quilt II 0.17.2 нужна ровно одна обязательная цель для каждого стабильного выпуска Minecraft"
            )
        for target in required_quilt_rows:
            minecraft = target["minecraft"]
            expected_java = QUILT_COMPATIBILITY_II_0172[minecraft]
            expected_scope = "integration" if minecraft == "1.21.1" else "client"
            if (
                target["javaMajor"] != expected_java
                or target["scope"] != expected_scope
            ):
                die(
                    f"Quilt {minecraft}: для 0.17.2 требуется Java {expected_java} scope={expected_scope}"
                )
            if target["os"] != "linux" or target["arch"] != "x86_64":
                die(
                    f"Quilt {minecraft}: для 0.17.2 требуется цель сертификации linux/x86_64"
                )
            if target["loaderVersion"] != "latest-stable":
                die(
                    f"Quilt {minecraft}: для 0.17.2 требуется loaderVersion=latest-stable с доказательством неизменяемого разрешения версии"
                )
        quilt_java = {target["javaMajor"] for target in required_quilt_rows}
        if not COMPATIBILITY_II_GA_JAVA_MAJORS.issubset(quilt_java):
            die(
                f"Для проверки совместимости Quilt II 0.17.2 необходимо покрытие JRE {sorted(COMPATIBILITY_II_GA_JAVA_MAJORS)}"
            )

    if forge_modern_0173_required():
        all_required_forge_rows = [
            target
            for target in targets
            if target["loader"] == "forge" and target["required"]
        ]
        required_forge_rows = [
            target
            for target in all_required_forge_rows
            if target["minecraft"] in FORGE_MODERN_0173
            and target["os"] == "linux"
            and target["arch"] == "x86_64"
        ]
        actual_versions = {target["minecraft"] for target in required_forge_rows}
        expected_versions = set(FORGE_MODERN_0173)
        if actual_versions != expected_versions:
            missing = sorted(expected_versions - actual_versions)
            extra = sorted(actual_versions - expected_versions)
            die(
                f"Forge Сетка релизов Modern 0.17.3 не совпадает: отсутствуют={missing}, лишние={extra}"
            )
        if len(required_forge_rows) != len(FORGE_MODERN_0173):
            die(
                "Для Forge Modern 0.17.3 нужна ровно одна обязательная цель для каждого выпуска Forge на основе процессора"
            )
        for target in required_forge_rows:
            minecraft = target["minecraft"]
            expected_java = FORGE_MODERN_0173[minecraft]
            expected_scope = "integration" if minecraft == "1.21.1" else "client"
            if (
                target["javaMajor"] != expected_java
                or target["scope"] != expected_scope
            ):
                die(
                    f"Forge {minecraft}: для 0.17.3 требуется Java {expected_java} scope={expected_scope}"
                )
            if target["os"] != "linux" or target["arch"] != "x86_64":
                die(
                    f"Forge {minecraft}: для 0.17.3 требуется цель сертификации linux/x86_64"
                )
            if target["loaderVersion"] != "latest-stable":
                die(
                    f"Forge {minecraft}: для 0.17.3 требуется loaderVersion=latest-stable с доказательством неизменяемого разрешения версии"
                )
        forge_java = {target["javaMajor"] for target in required_forge_rows}
        if not COMPATIBILITY_II_GA_JAVA_MAJORS.issubset(forge_java):
            die(
                f"Для Forge Modern 0.17.3 необходимо покрытие JRE {sorted(COMPATIBILITY_II_GA_JAVA_MAJORS)}"
            )
        allowed_extra = set()
        if forge_legacy_1122_0174_required():
            allowed_extra.add("1.12.2")
        if forge_legacy_1710_0175_required():
            allowed_extra.add("1.7.10")
        unexpected = sorted(
            {
                target["minecraft"]
                for target in all_required_forge_rows
                if target["minecraft"] not in FORGE_MODERN_0173
                and target["minecraft"] not in allowed_extra
            }
        )
        if unexpected:
            die(f"Forge Modern 0.17.3: неожиданные обязательные цели: {unexpected}")

    if forge_legacy_1122_0174_required():
        legacy_rows = [
            target
            for target in targets
            if target["loader"] == "forge"
            and target["required"]
            and target["minecraft"] == "1.12.2"
        ]
        if len(legacy_rows) != 1:
            die(
                f"Forge Legacy 1.12.2 0.17.4: требуется ровно одна обязательная цель, получено {len(legacy_rows)}"
            )
        target = legacy_rows[0]
        if target["javaMajor"] != 8 or target["scope"] != "client":
            die("Для Forge Legacy 1.12.2 0.17.4 требуется Java 8 с scope=client")
        if target["os"] != "linux" or target["arch"] != "x86_64":
            die("Для Forge Legacy 1.12.2 0.17.4 требуется цель сертификации linux/x86_64")
        if target["loaderVersion"] != "latest-stable":
            die(
                "Для Forge Legacy 1.12.2 0.17.4 требуется loaderVersion=latest-stable с доказательством неизменяемого разрешения версии"
            )

    if forge_legacy_1710_0175_required():
        legacy_rows = [
            target
            for target in targets
            if target["loader"] == "forge"
            and target["required"]
            and target["minecraft"] == "1.7.10"
        ]
        if len(legacy_rows) != 1:
            die(
                f"Forge Legacy 1.7.10 0.17.5: требуется ровно одна обязательная цель, получено {len(legacy_rows)}"
            )
        target = legacy_rows[0]
        if target["javaMajor"] != 8 or target["scope"] != "client":
            die("Для Forge Legacy 1.7.10 0.17.5 требуется Java 8 с scope=client")
        if target["os"] != "linux" or target["arch"] != "x86_64":
            die("Для Forge Legacy 1.7.10 0.17.5 требуется цель сертификации linux/x86_64")
        if target["loaderVersion"] != "latest-stable":
            die(
                "Для Forge Legacy 1.7.10 0.17.5 требуется loaderVersion=latest-stable с доказательством неизменяемого разрешения версии"
            )

    if neoforge_compatibility_ii_0176_required():
        required_rows = [
            target
            for target in targets
            if target["loader"] == "neoforge"
            and target["required"]
            and target["os"] == "linux"
            and target["arch"] == "x86_64"
        ]
        actual_versions = {target["minecraft"] for target in required_rows}
        expected_versions = set(NEOFORGE_COMPATIBILITY_II_0176)
        if actual_versions != expected_versions:
            missing = sorted(expected_versions - actual_versions)
            extra = sorted(actual_versions - expected_versions)
            die(
                f"Совместимость NeoForge II 0.17.6 матрица релизов: несоответствие — отсутствуют={missing} лишние={extra}"
            )
        if len(required_rows) != len(NEOFORGE_COMPATIBILITY_II_0176):
            die(
                "Для проверки совместимости NeoForge II 0.17.6 нужна ровно одна обязательная цель для каждого стабильного выпуска Minecraft с NeoForge"
            )
        for target in required_rows:
            minecraft = target["minecraft"]
            expected_java = NEOFORGE_COMPATIBILITY_II_0176[minecraft]
            expected_scope = "integration" if minecraft == "1.21.1" else "client"
            if (
                target["javaMajor"] != expected_java
                or target["scope"] != expected_scope
            ):
                die(
                    f"NeoForge {minecraft}: для 0.17.6 требуется Java {expected_java} scope={expected_scope}"
                )
            if target["os"] != "linux" or target["arch"] != "x86_64":
                die(
                    f"NeoForge {minecraft}: для 0.17.6 требуется цель сертификации linux/x86_64"
                )
            if target["loaderVersion"] != "latest-stable":
                die(
                    f"NeoForge {minecraft}: для 0.17.6 требуется loaderVersion=latest-stable с доказательством неизменяемого разрешения версии"
                )
        if 25 not in {target["javaMajor"] for target in required_rows}:
            die("Для проверки совместимости NeoForge II 0.17.6 требуется покрытие Java 25 для Minecraft 26.x")

    if cross_platform_loaders_0179_required():
        expected_platforms = set(CROSS_PLATFORM_LOADER_PLATFORMS_0179)
        for loader, (minecraft, java_major) in CROSS_PLATFORM_LOADERS_0179.items():
            rows = [
                target
                for target in targets
                if target["required"]
                and target["loader"] == loader
                and target["minecraft"] == minecraft
            ]
            actual_platforms = {(target["os"], target["arch"]) for target in rows}
            if (
                len(rows) != len(expected_platforms)
                or actual_platforms != expected_platforms
            ):
                missing = sorted(expected_platforms - actual_platforms)
                extra = sorted(actual_platforms - expected_platforms)
                die(
                    f"Кроссплатформенные загрузчики 0.17.9 {loader} {minecraft}: матрица релизов не совпадает — отсутствуют={missing}, лишние={extra}, строк={len(rows)}"
                )
            for target in rows:
                if target["javaMajor"] != java_major or target["scope"] != "client":
                    die(
                        f"Для кроссплатформенных загрузчиков 0.17.9 {loader} {minecraft} требуется Java {java_major} с scope=client на каждой платформе"
                    )
                if target["loaderVersion"] != "latest-stable":
                    die(
                        f"Для кроссплатформенных загрузчиков 0.17.9 {loader} {minecraft} требуется loaderVersion=latest-stable с неизменяемым разрешением версии"
                    )


def load_targets(path: Path) -> dict[str, Any]:
    payload = load_json(path)
    if not isinstance(payload, dict):
        die("Документ целей должен быть объектом")
    if payload.get("schemaVersion") != "1.0":
        die("Значение targets schemaVersion должно быть 1.0")
    declared_version = str(payload.get("productVersion", "")).strip()
    if declared_version and declared_version != PRODUCT_VERSION:
        die(
            f"targets productVersion {declared_version!r}: не совпадает с VERSION={PRODUCT_VERSION}"
        )
    rows = payload.get("targets")
    if not isinstance(rows, list) or not rows:
        die("Поле targets должно содержать непустой массив")
    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    allowed_target_keys = {
        "id",
        "minecraft",
        "loader",
        "loaderVersion",
        "os",
        "arch",
        "javaMajor",
        "scope",
        "matchingServer",
        "required",
        "unavailableReason",
    }
    for index, raw in enumerate(rows):
        if not isinstance(raw, dict):
            die(f"Целевая конфигурация №{index + 1} должна быть объектом")
        unknown = sorted(set(raw) - allowed_target_keys)
        if unknown:
            die(
                f"Целевая конфигурация №{index + 1}: неизвестные поля запрещены: {', '.join(unknown)}"
            )
        target_id = str(raw.get("id", "")).strip()
        minecraft = str(raw.get("minecraft", "")).strip()
        loader = str(raw.get("loader", "")).strip().lower()
        selector = str(raw.get("loaderVersion", "")).strip()
        os_name = str(raw.get("os", "")).strip().lower()
        arch = str(raw.get("arch", "")).strip().lower()
        scope = str(raw.get("scope", "")).strip().lower()
        java_major = raw.get("javaMajor")
        required = raw.get("required")
        matching_server = raw.get("matchingServer", False)
        unavailable_reason = raw.get("unavailableReason")
        if not ID_RE.fullmatch(target_id):
            die(f"target #{index + 1}: недопустимый идентификатор {target_id!r}")
        if target_id in seen:
            die(f"Повторяющийся идентификатор цели: {target_id}")
        seen.add(target_id)
        if not VERSION_RE.fullmatch(minecraft):
            die(f"{target_id}: недопустимая версия Minecraft")
        if loader not in ALLOWED_LOADERS:
            die(f"{target_id}: неподдерживаемый загрузчик {loader}")
        if loader == "vanilla" and selector:
            die(f"{target_id}: для цели Vanilla нельзя задавать loaderVersion")
        if loader != "vanilla" and not selector:
            die(f"{target_id}: необходимо указать loaderVersion")
        if selector and not VERSION_RE.fullmatch(selector):
            die(f"{target_id}: недопустимое значение loaderVersion")
        if os_name not in ALLOWED_OS:
            die(f"{target_id}: неподдерживаемая ОС CI {os_name}")
        if arch not in ALLOWED_ARCH:
            die(f"{target_id}: неподдерживаемая архитектура CI {arch}")
        if (
            not isinstance(java_major, int)
            or isinstance(java_major, bool)
            or java_major not in ALLOWED_JAVA_MAJORS
        ):
            die(f"{target_id}: javaMajor должен быть одним из {sorted(ALLOWED_JAVA_MAJORS)}")
        if scope not in ALLOWED_SCOPES:
            die(f"{target_id}: scope должен быть одним из {sorted(ALLOWED_SCOPES)}")
        client_loader_allowed = (
            loader == "vanilla"
            or (loader == "fabric" and fabric_compatibility_ii_0171_required())
            or (loader == "quilt" and quilt_compatibility_ii_0172_required())
            or (loader == "forge" and forge_modern_0173_required())
            or (loader == "neoforge" and neoforge_compatibility_ii_0176_required())
        )
        if scope == "client" and not client_loader_allowed:
            die(
                f"{target_id}: область client не включена для загрузчика {loader} in VERSION={PRODUCT_VERSION}"
            )
        if not isinstance(required, bool):
            die(f"{target_id}: required должен быть логическим значением")
        expected_blocker = (
            BLOCKED_UPSTREAM_REASONS.get((loader, minecraft))
            if (os_name, arch) == ("linux", "x86_64")
            else None
        )
        if expected_blocker is None:
            if unavailable_reason is not None:
                die(f"{target_id}: неподтверждённая блокировка исходного проекта запрещена")
        elif required or unavailable_reason != expected_blocker:
            die(
                f"{target_id}: upstream {expected_blocker} требуются required=false и соответствующее unavailableReason"
            )
        if not required and expected_blocker is None and unavailable_reason is None:
            die(f"{target_id}: для необязательных целей требуется проверенное unavailableReason")
        if not isinstance(matching_server, bool):
            die(f"{target_id}: matchingServer должен быть логическим значением")
        if matching_server and not (
            loader == "vanilla"
            and scope == "client"
            and os_name == "linux"
            and arch == "x86_64"
        ):
            die(
                f"{target_id}: matchingServer требует Vanilla client на linux/x86_64"
            )
        normalized.append(
            {
                "id": target_id,
                "minecraft": minecraft,
                "loader": loader,
                "loaderVersion": selector,
                "os": os_name,
                "arch": arch,
                "javaMajor": java_major,
                "scope": scope,
                "matchingServer": matching_server,
                "required": required,
                **(
                    {"unavailableReason": unavailable_reason}
                    if unavailable_reason is not None
                    else {}
                ),
            }
        )
    # Исторические версии, недоступные у издателя, остаются в неизменяемом
    # каталоге совместимости. Отклоняйте исчезнувшие или дублированные
    # элементы вместо молчаливого сокращения перечня либо фиктивных PASS.
    expected_blocked_java: dict[tuple[str, str], int] = {
        **{("quilt", mc): 8 for mc in UPSTREAM_BLOCKED_QUILT},
        **{
            ("neoforge", mc): java
            for mc, java in {
                "1.20.3": 17,
                "1.20.5": 21,
                "1.21.2": 21,
                "1.21.6": 21,
                "1.21.7": 21,
                "1.21.9": 21,
                "26.1": 25,
                "26.1.1": 25,
            }.items()
        },
    }
    for (loader, minecraft), java in expected_blocked_java.items():
        blocked_rows = [
            target
            for target in normalized
            if target["loader"] == loader
            and target["minecraft"] == minecraft
            and target["os"] == "linux"
            and target["arch"] == "x86_64"
        ]
        feature = (
            "Совместимость Quilt II 0.17.2"
            if loader == "quilt"
            else "Совместимость NeoForge II 0.17.6"
        )
        if len(blocked_rows) != 1:
            die(
                f"{feature} требуется ровно одна цель каталога для недоступной исходной версии Minecraft {minecraft}"
            )
        target = blocked_rows[0]
        if (
            target["javaMajor"] != java
            or target["scope"] != "client"
            or target["loaderVersion"] != "latest-stable"
        ):
            die(
                f"{feature} upstream-unavailable {minecraft} должно сохранять Java {java} объявление client/latest-stable"
            )
    validate_baseline_ii(normalized)
    if loader_native_e2e_0178_required():
        for loader in ("fabric", "quilt", "forge", "neoforge"):
            native = [
                target
                for target in normalized
                if target.get("required") is True
                and target.get("loader") == loader
                and target.get("minecraft") == "1.21.1"
                and target.get("scope") == "integration"
                and target.get("os") == "linux"
                and target.get("arch") == "x86_64"
            ]
            if len(native) != 1:
                die(
                    f"Для Loader-native E2E 0.17.8 требуется ровно одна {loader} интеграционная цель 1.21.1 на linux/x86_64"
                )
            if (
                native[0].get("javaMajor") != 21
                or native[0].get("loaderVersion") != "latest-stable"
            ):
                die(
                    f"Loader-native E2E {loader} для 1.21.1 необходимы Java 21 и loaderVersion=latest-stable"
                )

    return {
        "schemaVersion": "1.0",
        "productVersion": PRODUCT_VERSION,
        "targets": normalized,
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def command_validate(args: argparse.Namespace) -> int:
    payload = load_targets(args.targets)
    vanilla = [target for target in payload["targets"] if target["loader"] == "vanilla"]
    java = sorted({target["javaMajor"] for target in vanilla})
    print(
        f"Цели совместимости проверены: {len(payload['targets'])} целей для версии {payload['productVersion']}; Vanilla={len(vanilla)}; Java={java}"
    )
    return 0


def runner_for_target(target: dict[str, Any]) -> str:
    key = (target["os"], target["arch"])
    runners = {
        ("linux", "x86_64"): "ubuntu-24.04",
        ("linux", "aarch64"): "ubuntu-24.04-arm",
        ("windows", "x86_64"): "windows-2025",
        ("windows", "aarch64"): "windows-11-arm",
        ("macos", "x86_64"): "macos-15-intel",
        ("macos", "aarch64"): "macos-15",
    }
    try:
        return runners[key]
    except KeyError:
        die(f"Нет соответствия среде выполнения GitHub-hosted для {key[0]}/{key[1]}")


def java_distribution_for_target(target: dict[str, Any]) -> str:
    # Microsoft OpenJDK публикует Windows ARM64 для Java 25; в остальных случаях
    # по умолчанию используется Temurin. Это относится только к сертификации CI.
    if (
        target["os"] == "windows"
        and target["arch"] == "aarch64"
        and target["javaMajor"] in {21, 25}
    ):
        return "microsoft"
    return "temurin"


def command_plan(args: argparse.Namespace) -> int:
    payload = load_targets(args.targets)
    include = []
    for target in payload["targets"]:
        if not target["required"]:
            # Явно неподдерживаемые издателем цели остаются в публикуемых
            # свидетельствах, но не расходуют CI-агенты и не порождают фиктивные PASS.
            continue
        row = dict(target)
        row["runner"] = runner_for_target(target)
        row["javaDistribution"] = java_distribution_for_target(target)
        include.append(row)
    print(json.dumps({"include": include}, separators=(",", ":")))
    return 0


def discover_results(
    root: Path,
) -> tuple[dict[str, tuple[Path, dict[str, Any]]], list[str]]:
    found: dict[str, tuple[Path, dict[str, Any]]] = {}
    errors: list[str] = []
    for path in sorted(root.rglob("compatibility-result.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{path}: недопустимый JSON результата: {exc}")
            continue
        if not isinstance(payload, dict):
            errors.append(f"{path}: результат должен быть объектом")
            continue
        target_id = str(payload.get("targetId", "")).strip()
        if not ID_RE.fullmatch(target_id):
            errors.append(f"{path}: недопустимый targetId")
            continue
        if target_id in found:
            errors.append(f"Повторяющийся результат совместимости для {target_id}")
            continue
        found[target_id] = (path, payload)
    return found, errors


def verify_result(
    target: dict[str, Any], result: dict[str, Any], *, commit: str, run_id: str
) -> list[str]:
    errors: list[str] = []
    expected = {
        "schemaVersion": "1.0",
        "targetId": target["id"],
        "minecraftVersion": target["minecraft"],
        "loader": target["loader"],
        "os": target["os"],
        "arch": target["arch"],
        "javaMajor": target["javaMajor"],
        "detectedJavaMajor": target["javaMajor"],
        "scope": target["scope"],
        "matchingServer": target.get("matchingServer", False),
        "commit": commit,
        "runId": run_id,
    }
    if semver_core(PRODUCT_VERSION) >= (0, 52, 1):
        attempt = result.get('runAttempt')
        if type(attempt) is not int or attempt < 1:
            errors.append('runAttempt: требуется положительный номер попытки запуска CI')
    for key, value in expected.items():
        if str(result.get(key, "")) != str(value):
            errors.append(f"{key}: ожидалось {value!r}, получено {result.get(key)!r}")
    selector = str(result.get("loaderSelector", ""))
    if selector != target["loaderVersion"]:
        errors.append(f"Несовпадение loaderSelector: {selector!r}")
    resolved = str(result.get("resolvedLoaderVersion", ""))
    if target["loader"] == "vanilla":
        if resolved:
            errors.append("Результат Vanilla не должен содержать resolvedLoaderVersion")
    elif not resolved or resolved.lower() in MUTABLE_SELECTORS:
        errors.append("Не удалось определить конкретную неизменяемую версию загрузчика")
    effective = result.get("effectiveLoaderSelector", selector)
    approved = result.get("approvedServerManifestSha256", "")
    if approved:
        if not (isinstance(approved, str) and EVIDENCE_HASH.fullmatch(approved)
                and target["scope"] == "client" and target["loader"] != "vanilla"
                and isinstance(effective, str) and VERSION_RE.fullmatch(effective)
                and effective.lower() not in MUTABLE_SELECTORS and effective == resolved
                and (selector.lower() in MUTABLE_SELECTORS or selector == effective)):
            errors.append("Некорректная закреплённая версия загрузчика серверного комплекта")
    elif approved != "" or effective != selector:
        errors.append("Выбор версии загрузчика изменён без утверждённого SHA-256")
    if target["loader"] != "vanilla" and loader_resolution_pinning_0177_required():
        for key in (
            "resolutionLockSha256",
            "resolutionSourceSha256",
            "reproducibilitySha256",
        ):
            value = str(result.get(key, "")).lower()
            if not re.fullmatch(r"[0-9a-f]{64}", value):
                errors.append(f"{key} отсутствует или некорректен")

    checks = result.get("checks")
    mandatory = (
        [
            "materialized",
            "packageVerified",
            "runtimeResolved",
            "javaMatched",
            "platformMatched",
            "actualClient",
        ]
        if target["scope"] == "client"
        else [
            "actualClient",
            "packageVerified",
            "signedManifest",
            "cleanSync",
            "paperJoin",
            "integrationChannelVerified",
            "sessionRevokeDeny",
            "paperHealthy",
            "javaMatched",
            "platformMatched",
        ]
    )
    if target["scope"] == "client" and semver_core(PRODUCT_VERSION) >= (0, 52, 4):
        mandatory = list(mandatory) + ["liveMultiplayerJoin"]
    if target.get("matchingServer") is True:
        mandatory = list(mandatory) + [
            "matchingServer",
            "serverVersionMatched",
            "serverHealthy",
            "clientJoinedServer",
        ]
    if compatibility_ii_ga_required():
        mandatory = list(mandatory) + ["jreCertified"]
    if target["loader"] != "vanilla" and loader_resolution_pinning_0177_required():
        mandatory = list(mandatory) + ["loaderPinned", "reproducibleResolution"]
    if (
        target["loader"] != "vanilla"
        and target["scope"] == "integration"
        and loader_native_e2e_0178_required()
    ):
        mandatory = list(mandatory) + [
            "loaderNativeServer",
            "loaderVersionMatched",
            "loaderServerHealthy",
            "loaderNativeClientJoin",
        ]
    if cross_platform_loaders_0179_required() and is_cross_platform_loader_target(
        target
    ):
        mandatory = list(mandatory) + [
            "loaderPlatformMaterialized",
            "loaderNativesResolved",
            "loaderPlatformLaunch",
        ]
    if loader_hardening_01710_required() and is_loader_hardening_target(target):
        mandatory = list(mandatory) + ["loaderCacheVerified", "loaderUpstreamRecovery"]
        if target["loader"] in {"forge", "neoforge"}:
            mandatory = list(mandatory) + [
                "loaderInstallerRecovery",
                "loaderProcessorRecovery",
            ]
    if not isinstance(checks, dict):
        errors.append("Отсутствует checks")
    else:
        for key in mandatory:
            if checks.get(key) is not True:
                errors.append(f"проверка {key} не прошла")
    if result.get("exitCode") != 0:
        errors.append(f"код завершения: {result.get('exitCode')!r}")

    evidence = result.get("evidence")
    if not isinstance(evidence, dict):
        errors.append("Отсутствуют доказательства")
    else:
        if str(evidence.get("manifestLoader", "")) != target["loader"]:
            errors.append("Несовпадение manifestLoader в подтверждении")
        runtime = evidence.get("javaRuntime")
        if (
            not isinstance(runtime, dict)
            or runtime.get("matched") is not True
            or runtime.get("detectedMajor") != target["javaMajor"]
        ):
            errors.append("Несовпадение javaRuntime в подтверждении")
        if compatibility_ii_ga_required():
            if not isinstance(runtime, dict) or runtime.get("certified") is not True:
                errors.append("Отсутствует сертификация JRE в доказательстве")
            else:
                sha = str(runtime.get("executableSha256", ""))
                vendor = str(runtime.get("vendor", "")).strip()
                runtime_version = str(runtime.get("runtimeVersion", "")).strip()
                java_home = str(runtime.get("javaHome", "")).strip()
                vm_name = str(runtime.get("vmName", "")).strip()
                if not re.fullmatch(r"[0-9a-f]{64}", sha):
                    errors.append("Некорректный executableSha256 JRE в доказательстве")
                if not vendor or not runtime_version or not java_home or not vm_name:
                    errors.append("Неполная идентификация JRE в доказательстве")
                if (
                    runtime.get("detectedOS") != target["os"]
                    or runtime.get("detectedArch") != target["arch"]
                ):
                    errors.append("Несовпадение ОС или архитектуры JRE в доказательстве")
                if str(result.get("jreVendor", "")).strip() != vendor:
                    errors.append("Несовпадение jreVendor")
                if str(result.get("jreRuntimeVersion", "")).strip() != runtime_version:
                    errors.append("Несовпадение jreRuntimeVersion")
                if str(result.get("jreExecutableSha256", "")).strip() != sha:
                    errors.append("Несовпадение jreExecutableSha256")
        platform_runtime = evidence.get("platformRuntime")
        if (
            not isinstance(platform_runtime, dict)
            or platform_runtime.get("matched") is not True
            or platform_runtime.get("detectedOS") != target["os"]
            or platform_runtime.get("detectedArch") != target["arch"]
        ):
            errors.append("Несовпадение platformRuntime в подтверждении")
        files = evidence.get("files")
        if target["scope"] == "client":
            if target["loader"] in {"fabric", "quilt", "forge", "neoforge"}:
                install_file = f"{target['loader']}-install.json"
                certification_file = f"{target['loader']}-certification.json"
            else:
                install_file = "vanilla-install.json"
                certification_file = "vanilla-certification.json"
            mandatory_files = {
                "client-package.json",
                "materialized-client-verify.json",
                install_file,
                certification_file,
                "platform-runtime.json",
            }
        else:
            mandatory_files = {
                "result.json",
                "materialized-client-verify.json",
                "manifest.json",
                "runtime-verify.json",
                "runtime-sync.json",
                "runtime-launch-minecraft.json",
                "health-paper.json",
                "bridge-diagnostics.json",
                "platform-runtime.json",
            }
        if target["scope"] == "client" and semver_core(PRODUCT_VERSION) >= (0, 52, 4):
            mandatory_files = set(mandatory_files) | {
                "live-join.json", "live-server-ready.json", "live-server-witness.json", "live-server-stopped.json",
                "matching-server.log", "live-server-execution.log"
            }
        if target["scope"] == "client" and target["os"] == "linux" and ((target["loader"] == "vanilla" and re.fullmatch(r"1\.(14|15|16|17|18|19)(\.\d+)?", target["minecraft"])) or (target["loader"] in ("fabric", "quilt") and re.fullmatch(r"1\.(14|15|16|17|18)(\.\d+)?", target["minecraft"])) or (target["loader"] in ("fabric", "quilt") and target["minecraft"] == "1.19") or (target["loader"] == "forge" and target["minecraft"] in ("1.14.2", "1.14.3"))):
            mandatory_files = set(mandatory_files) | {"resource-ready-proxy.json"}
        if target.get("matchingServer") is True:
            mandatory_files = set(mandatory_files) | {
                "vanilla-server-install.json",
                "matching-server.json",
                "matching-server.log",
            }
        if compatibility_ii_ga_required():
            mandatory_files = set(mandatory_files) | {"java-runtime.json"}
        if target["loader"] != "vanilla" and loader_resolution_pinning_0177_required():
            mandatory_files = set(mandatory_files) | {
                f"{target['loader']}-resolution-lock.json"
            }
        if (
            target["loader"] != "vanilla"
            and target["scope"] == "integration"
            and loader_native_e2e_0178_required()
        ):
            mandatory_files = set(mandatory_files) | {
                "loader-native-server.json",
                "loader-native-client.json",
                "loader-native-witness.json",
                "loader-native-server.log",
                "loader-native-server-artifacts.txt",
                "loader-native-server-process.txt",
                "health-loader-native.json",
            }
        if cross_platform_loaders_0179_required() and is_cross_platform_loader_target(
            target
        ):
            mandatory_files = set(mandatory_files) | {"loader-platform.json"}
        if loader_hardening_01710_required() and is_loader_hardening_target(target):
            mandatory_files = set(mandatory_files) | {
                "loader-hardening.json",
                "loader-hardening-package.json",
            }
        if semver_core(PRODUCT_VERSION) >= (0, 52, 1):
            mandatory_files = set(mandatory_files) | {'compatibility-execution.log'}
        if not isinstance(files, list) or not mandatory_files.issubset(
            {str(value) for value in files}
        ):
            errors.append("Неполный набор файлов доказательств")
    if result.get("status") != "passed":
        errors.append(f"состояние: {result.get('status')!r}")
    return errors


# Runner загружает e2e/compatibility-result и e2e/runtime как соседние каталоги.
# Агрегатор может видеть распакованный корень артефактов или исходное дерево CI. Никогда
# не следуйте путям из доказательств: разрешён только точный набор базовых имён,
# объявленных runner и обязательных в определении цели.
EVIDENCE_HASH = re.compile(r"^[0-9a-f]{64}$")
EVIDENCE_MAX_BYTES = 128 * 1024 * 1024


def verify_evidence_files(result_path: Path, result: dict[str, Any]) -> list[str]:
    evidence = result.get("evidence")
    if not isinstance(evidence, dict):
        return ["Отсутствует объект доказательства"]
    files = evidence.get("files")
    hashes = evidence.get("sha256")
    if not isinstance(files, list) or not isinstance(hashes, dict):
        return ["Требуются файлы доказательств и sha256"]
    if (
        not files
        or len(files) != len(set(map(str, files)))
        or any(
            not isinstance(name, str)
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", name)
            or name in (".", "..")
            for name in files
        )
    ):
        return ["Недопустимое, повторяющееся или небезопасное имя файла доказательства"]
    if set(hashes) != set(files):
        return ["Поле sha256 доказательства не охватывает точно набор предоставленных файлов"]
    evidence_root = result_path.parent
    if evidence_root.name == "compatibility-result":
        runtime_root = evidence_root.parent / "runtime"
    else:
        runtime_root = evidence_root / "runtime"
    errors: list[str] = []
    for name in files:
        digest = hashes.get(name)
        if not isinstance(digest, str) or not EVIDENCE_HASH.fullmatch(digest):
            errors.append(f"Недопустимый хеш доказательства для {name}")
            continue
        base = (
            evidence_root
            if name in ("java-runtime.json", "platform-runtime.json", "compatibility-execution.log")
            else runtime_root
        )
        file = base / name
        try:
            if file.is_symlink() or not file.is_file():
                errors.append(f"Артефакт доказательства отсутствует или небезопасен: {name}")
                continue
            if file.stat().st_size > EVIDENCE_MAX_BYTES:
                errors.append(f"Артефакт доказательства превышает допустимый размер: {name}")
                continue
            if sha256_file(file) != digest:
                errors.append(f"Несовпадение sha256 артефакта доказательства: {name}")
        except OSError as exc:
            errors.append(f"Не удалось проверить артефакт доказательства {name}: {exc}")
    return errors


def render_markdown(
    product_version: str,
    targets: list[dict[str, Any]],
    records: dict[str, dict[str, Any]],
    commit: str,
    run_id: str,
    repository: str,
) -> str:
    lines = [
        f"# Launcher {product_version} — матрица совместимости CI",
        "",
        "> Матрица сгенерирована автоматически из фактических E2E-результатов. Статусы PASS не хранятся и не редактируются вручную.",
        "",
        "| Цель | Minecraft | Загрузчик | Java | Сборка JRE | Область | Реальный клиент | Совпадающий сервер | Подключение к Paper | Результат |",
        "|---|---|---|---:|---|---|---:|---:|---:|---:|",
    ]
    for target in targets:
        record = records.get(target["id"], {})
        checks = record.get("checks") if isinstance(record.get("checks"), dict) else {}
        status = (
            ("⚪ НЕ СЕРТИФИЦИРОВАНО — " + str(target["unavailableReason"]))
            if not target["required"] and record.get("status") == "unsupported"
            else ("✅ ПРОЙДЕНО" if record.get("status") == "passed" else "❌ НЕ ПРОЙДЕНО")
        )
        paper = (
            "—"
            if target["scope"] == "client"
            else ("✅" if checks.get("paperJoin") is True else "❌")
        )
        matching = (
            "✅"
            if target.get("matchingServer") is True
            and checks.get("matchingServer") is True
            else ("—" if not target.get("matchingServer") else "❌")
        )
        runtime = (
            (record.get("evidence") or {}).get("javaRuntime")
            if isinstance(record.get("evidence"), dict)
            else {}
        )
        jre_build = "—"
        if isinstance(runtime, dict) and runtime.get("certified") is True:
            vendor = str(runtime.get("vendor", "")).strip() or "неизвестен"
            runtime_version = (
                str(runtime.get("runtimeVersion", "")).strip() or "неизвестна"
            )
            jre_build = f"`{vendor} {runtime_version}`"
        lines.append(
            f"| `{target['id']}` | `{target['minecraft']}` | `{target['loader']}` | `{target['javaMajor']}` | {jre_build} | `{target['scope']}` | "
            f"{'✅' if checks.get('actualClient') is True else '❌'} | {matching} | {paper} | {status} |"
        )
    lines += [
        "",
        f"Коммит: `{commit}`  ",
        f"Запуск GitHub Actions: `{run_id}`  ",
        f"Репозиторий: `{repository}`",
        "",
        "Проверка клиента: получение проверенных файлов Mojang/Fabric/Quilt/Forge → контроль целостности локального пакета → точная версия Java → привязка к ОС и архитектуре хоста → разрешение зависимостей механизмом совместимости → реальный процесс Minecraft (Xvfb в Linux; нативный запуск на Windows/macOS). Для целей Vanilla с совпадающим сервером дополнительно требуется проверенный server.jar Mojang той же версии Minecraft и фактическое подключение клиента.",
        "Интеграционная проверка (изолированный канал dev): загрузка через канонический API → подписанный неизменяемый релиз → чистая синхронизация Runtime → реальный клиент → подключение к Paper → отзыв/отказ в доступе и проверки состояния. Публикация stable не сертифицируется этой матрицей; она требует отдельной независимой аттестации.",
        "",
    ]
    return "\n".join(lines)


def build_ga_jre_base(
    targets: list[dict[str, Any]], records: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    if not compatibility_ii_ga_required():
        return []
    builds: dict[tuple[Any, ...], dict[str, Any]] = {}
    for target in targets:
        if not target.get("required"):
            continue
        record = records.get(target["id"], {})
        evidence = (
            record.get("evidence") if isinstance(record.get("evidence"), dict) else {}
        )
        runtime = evidence.get("javaRuntime") if isinstance(evidence, dict) else {}
        if not isinstance(runtime, dict) or runtime.get("certified") is not True:
            continue
        key = (
            target["javaMajor"],
            target["os"],
            target["arch"],
            str(runtime.get("vendor", "")),
            str(runtime.get("runtimeVersion", "")),
            str(runtime.get("executableSha256", "")),
        )
        row = builds.setdefault(
            key,
            {
                "javaMajor": target["javaMajor"],
                "os": target["os"],
                "arch": target["arch"],
                "vendor": key[3],
                "runtimeVersion": key[4],
                "executableSha256": key[5],
                "targetCount": 0,
            },
        )
        row["targetCount"] += 1
    return sorted(
        builds.values(),
        key=lambda row: (
            row["javaMajor"],
            row["os"],
            row["arch"],
            row["vendor"],
            row["runtimeVersion"],
            row["executableSha256"],
        ),
    )


def command_aggregate(args: argparse.Namespace) -> int:
    targets_doc = load_targets(args.targets)
    targets = targets_doc["targets"]
    results, discovery_errors = discover_results(args.results_root)
    errors: list[str] = list(discovery_errors)
    records: dict[str, dict[str, Any]] = {}
    allowed_ids = {target["id"] for target in targets}
    extras = sorted(set(results) - allowed_ids)
    if extras:
        errors.append("Неожиданные целевые результаты: " + ", ".join(extras))
    for target in targets:
        target_id = target["id"]
        if target_id not in results:
            if target["required"]:
                errors.append(f"Отсутствует обязательный результат: {target_id}")
            records[target_id] = (
                {
                    "status": "unsupported",
                    "checks": {},
                    "unavailableReason": target["unavailableReason"],
                }
                if not target["required"]
                else {"status": "missing", "checks": {}}
            )
            continue
        if not target["required"]:
            errors.append(
                f"{target_id}: недоступная исходная цель неожиданно предоставила доказательства сертификации"
            )
            records[target_id] = {"status": "invalid", "checks": {}}
            continue
        path, result = results[target_id]
        product_version = str(result.get("productVersion", ""))
        if product_version != targets_doc["productVersion"]:
            errors.append(
                f"{target_id}: ожидалось значение productVersion {targets_doc['productVersion']}, получено {product_version}"
            )
        result_errors = verify_result(
            target, result, commit=args.commit, run_id=args.run_id
        )
        if semver_core(PRODUCT_VERSION) >= (0, 52, 1) and args.attempt is not None:
            if result.get('runAttempt') != args.attempt:
                result_errors.append('Попытка CI не совпадает с фактическим запуском рабочего процесса')
        result_errors.extend(verify_evidence_files(path, result))
        result = dict(result)
        if result_errors:
            errors.extend(f"{target_id}: {message}" for message in result_errors)
            result["status"] = "invalid"
            result["validationErrors"] = result_errors
        result["evidenceSha256"] = sha256_file(path)
        records[target_id] = result

    generated_at = (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    matrix = {
        "schemaVersion": "1.0",
        "productVersion": targets_doc["productVersion"],
        "generatedAt": generated_at,
        "repository": args.repository,
        "commit": args.commit,
        "runId": args.run_id,
        "status": "passed" if not errors else "failed",
        "targets": [records[target["id"]] for target in targets],
        "jreBase": build_ga_jre_base(targets, records),
        "errors": errors,
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.output_dir / "matrix.json"
    md_path = args.output_dir / "matrix.md"
    json_path.write_text(
        json.dumps(matrix, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    md_path.write_text(
        render_markdown(
            targets_doc["productVersion"],
            targets,
            records,
            args.commit,
            args.run_id,
            args.repository,
        ),
        encoding="utf-8",
    )
    print(md_path.read_text(encoding="utf-8"))
    if errors:
        print("Проверка матрицы совместимости завершилась ошибкой:", file=sys.stderr)
        for message in errors:
            print(f"- {message}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser("validate")
    validate.add_argument(
        "--targets", type=Path, default=Path("compatibility/targets.json")
    )
    validate.set_defaults(func=command_validate)

    plan = sub.add_parser("plan")
    plan.add_argument(
        "--targets", type=Path, default=Path("compatibility/targets.json")
    )
    plan.set_defaults(func=command_plan)

    aggregate = sub.add_parser("aggregate")
    aggregate.add_argument(
        "--targets", type=Path, default=Path("compatibility/targets.json")
    )
    aggregate.add_argument("--results-root", type=Path, required=True)
    aggregate.add_argument("--output-dir", type=Path, required=True)
    aggregate.add_argument("--commit", required=True)
    aggregate.add_argument("--run-id", required=True)
    aggregate.add_argument("--attempt", type=int, default=None)
    aggregate.add_argument("--repository", required=True)
    aggregate.set_defaults(func=command_aggregate)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
