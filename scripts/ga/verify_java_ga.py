#!/usr/bin/env python3
"""Шлюз GA Launcher 0.31.0 с блокировкой при неопределённости и независимым одобрением Ed25519.

Оператор подписывает *точный* кроссплатформенный JSON-обзор, выданный CI, а не недоверенный флаг
успеха от пользователя. Это шлюз одобрения выпуска, а не доказательство полной бинарной
совместимости со всеми upstream JAR Gravit.
"""

from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import sys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/certification"))
from review_integration_variant2 import review, REVISION


def verify(evidence: Path, revision: str, public_key: Path, signature: Path) -> dict:
    if not REVISION.fullmatch(revision):
        raise ValueError("revision: требуется «полный SHA коммита Git в нижнем регистре»")
    if (ROOT / "VERSION").read_text(encoding="utf8").strip() != "0.31.0":
        raise ValueError("Одобрение GA распространяется только на VERSION 0.31.0")
    if not evidence.is_dir() or evidence.is_symlink():
        raise ValueError("Некорректное значение: каталог подтверждающих данных")
    for p in (public_key, signature):
        if p.is_symlink() or not p.is_file() or p.stat().st_size > 65536:
            raise ValueError(f"Данные одобрения релиза отсутствуют или некорректны: {p}")
        if p.resolve().is_relative_to(ROOT.resolve()):
            raise ValueError(
                "Доверенные якоря и подписи утверждения должны находиться вне дерева исходников"
            )
    reports = sorted(evidence.rglob("integration-0310.json"))
    summary = review(reports, revision)
    payload = (json.dumps(summary, indent=2) + "\n").encode("utf8")
    try:
        key = serialization.load_pem_public_key(public_key.read_bytes())
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Для подтверждения выпуска требуется открытый ключ Ed25519")
        key.verify(signature.read_bytes(), payload)
    except InvalidSignature as exc:
        raise ValueError("Некорректное значение: «подпись утверждения выпуска»") from exc
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--signature", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = verify(args.evidence, args.revision, args.public_key, args.signature)
    except (ValueError, OSError, subprocess.CalledProcessError, TypeError) as e:
        parser.exit(1, f"ПРОВЕРКА GA LAUNCHER ЗАБЛОКИРОВАНА: {e}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
