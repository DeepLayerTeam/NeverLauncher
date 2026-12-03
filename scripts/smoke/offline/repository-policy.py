#!/usr/bin/env python3
from __future__ import annotations

import hashlib
from embedded_resources import resource_read_text
import zipfile
import json
import re
import subprocess
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = Path(__file__).resolve().parents[3]
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
errors: list[str] = []


def fail(message: str) -> None:
    errors.append(message)


def read(rel: str) -> str:
    if rel.startswith("cli/internal/dbmigrate/sql/"):
        return resource_read_text(ROOT, rel)
    return (ROOT / rel).read_text(encoding="utf-8")


# 1. VERSION — единственный редактируемый источник версии. Обязательные
# package/Cargo/Tauri/env metadata синхронизируются scripts/version/manage.py,
# а исполняемый код получает version через build/runtime integration.
version_check = subprocess.run(
    [sys.executable, str(ROOT / "scripts/version/manage.py"), "check"],
    cwd=ROOT,
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
)
if version_check.returncode != 0:
    fail("Расхождение метаданных версии: " + version_check.stdout.strip())

dynamic_version_expectations = {
    "cli/cmd/launcher/main.go": 'var version = "dev"',
    "services/api/cmd/launcher-api/main.go": 'var version = "dev"',
    "apps/admin/src/admin/AdminApp.tsx": "const TOOL_VERSION = __LAUNCHER_VERSION__;",
    "apps/desktop/src/main.tsx": "const DESKTOP_VERSION = __LAUNCHER_VERSION__;",
    "apps/admin/vite.config.ts": "../../VERSION",
    "apps/desktop/vite.config.ts": "../../VERSION",
    "plugins/bridge-common/src/main/java/ru/launcher/bridge/common/BridgeDefaults.java": "BridgeVersion.VERSION",
    "plugins/bridge-common/build.gradle.kts": "generated/sources/version/java",
    "plugins/proxy-family-common/build.gradle.kts": 'version = rootProject.file("VERSION").readText().trim()',
    "plugins/bungee-family-common/build.gradle.kts": 'version = rootProject.file("VERSION").readText().trim()',
    "plugins/bukkit-family-common/build.gradle.kts": 'version = rootProject.file("VERSION").readText().trim()',
    "plugins/velocity-bridge/build.gradle.kts": "archiveVersion.set(project.version.toString())",
    "plugins/bungeecord-bridge/build.gradle.kts": "archiveVersion.set(project.version.toString())",
    "plugins/waterfall-bridge/build.gradle.kts": "archiveVersion.set(project.version.toString())",
    "plugins/bukkit-bridge/build.gradle.kts": "archiveVersion.set(project.version.toString())",
    "plugins/spigot-bridge/build.gradle.kts": "archiveVersion.set(project.version.toString())",
    "plugins/paper-bridge/build.gradle.kts": "archiveVersion.set(project.version.toString())",
    "plugins/purpur-bridge/build.gradle.kts": "archiveVersion.set(project.version.toString())",
    "plugins/folia-bridge/build.gradle.kts": "archiveVersion.set(project.version.toString())",
    "plugins/fabric-bridge/build.gradle.kts": 'version = rootProject.file("VERSION").readText().trim()',
    "e2e/scripts/run-minecraft-e2e.sh": '< "$ROOT/VERSION"',
    "e2e/scripts/run-federation-postgres-e2e.sh": '< "$ROOT/VERSION"',
    "scripts/compatibility/matrix.py": 'PRODUCT_VERSION = (ROOT / "VERSION")',
    "scripts/contracts/generate_openapi.py": 'PRODUCT_VERSION = (ROOT / "VERSION")',
}
for rel, expected in dynamic_version_expectations.items():
    path = ROOT / rel
    if not path.is_file():
        fail(f"отсутствует интеграция версии: {rel}")
    elif expected not in read(rel):
        fail(f"{rel}: отсутствует использование канонического файла VERSION")

for rel in (
    "plugins/velocity-bridge/src/main/resources/velocity-plugin.json",
    "plugins/bungeecord-bridge/src/main/resources/bungee.yml",
    "plugins/waterfall-bridge/src/main/resources/bungee.yml",
    "plugins/bukkit-bridge/src/main/resources/plugin.yml",
    "plugins/spigot-bridge/src/main/resources/plugin.yml",
    "plugins/paper-bridge/src/main/resources/plugin.yml",
    "plugins/purpur-bridge/src/main/resources/plugin.yml",
    "plugins/folia-bridge/src/main/resources/plugin.yml",
    "plugins/fabric-bridge/src/main/resources/fabric.mod.json",
):
    if "${version}" not in read(rel):
        fail(f"{rel}: дескриптор плагина должен получать версию из Gradle")

if '"productVersion"' in read("compatibility/targets.json"):
    fail("compatibility/targets.json: productVersion не должен дублировать VERSION")

# 1.1 Backend auto-migrate и `nl db migrate apply` обязаны содержать одну и ту же
# immutable migration chain. Иначе manual production install может считаться
# успешным, оставив схему старее той, которую требует Backend.
api_migrations = ROOT / "services/api/internal/dbmigrate/sql"
api_files = {p.name: p for p in api_migrations.glob("*.sql")}
with zipfile.ZipFile(ROOT / "cli/internal/dbmigrate/catalog.zip") as cli_catalog:
    cli_files = {info.filename.removeprefix("sql/"): cli_catalog.read(info)
                 for info in cli_catalog.infolist()}
migration_names = json.loads((api_migrations.parent / "migration_names.json").read_text(encoding="utf-8"))
canonical_api_files = {migration_names.get(name, name): path for name, path in api_files.items()}
if set(canonical_api_files) != set(cli_files):
    missing_cli = sorted(set(canonical_api_files) - set(cli_files))
    missing_api = sorted(set(cli_files) - set(canonical_api_files))
    fail(
        f"Расхождение цепочки миграций: отсутствует в CLI={missing_cli}, отсутствует в API={missing_api}"
    )
else:
    for name in sorted(canonical_api_files):
        api_digest = hashlib.sha256(canonical_api_files[name].read_bytes()).digest()
        cli_digest = hashlib.sha256(cli_files[name]).digest()
        if api_digest != cli_digest:
            fail(f"Несовпадение контрольной суммы миграции Backend и CLI: {name}")
if "0011_auth_federation_release.sql" not in api_files:
    fail("Отсутствует «миграция выпуска федеративной авторизации 0.12.0»")
release_migration = api_files["0011_auth_federation_release.sql"].read_text(
    encoding="utf-8"
)
for required in [
    "trg_users_require_local_identity",
    "trg_auth_identities_preserve_local",
    "auth_identities_provider_canonical_check",
]:
    if required not in release_migration:
        fail(f"В проверке «миграция выпуска федерации 0.12.0» отсутствует обязательный инвариант: {required}")
if "0012_device_trust_core.sql" not in api_files:
    fail("Отсутствует «миграция ядра доверия к устройствам 0.12.1»")
device_migration = api_files["0012_device_trust_core.sql"].read_text(
    encoding="utf-8"
)
for required in [
    "trusted_devices",
    "device_challenges",
    "trusted_device_id",
    "device_trust_state",
    "auth_sessions_trusted_device_fk",
]:
    if required not in device_migration:
        fail(f"В проверке «миграция доверия к устройствам 0.12.1» отсутствует обязательный инвариант: {required}")
if "0014_challenge_response_attestation.sql" not in api_files:
    fail("Отсутствует «миграция аттестации с запросом и ответом 0.12.4»")
attestation_migration = api_files[
    "0014_challenge_response_attestation.sql"
].read_text(encoding="utf-8")
for required in [
    "attestation_state",
    "attestation_method",
    "attestation_expires_at",
    "challenge-response-attested",
    "'attest'",
]:
    if required not in attestation_migration:
        fail(f"В проверке «миграция аттестации 0.12.4» отсутствует обязательный инвариант: {required}")

# 2. Исторические milestone-версии 4.x-8.x запрещены как schemaVersion в CLI.
legacy_schema_patterns = [
    re.compile(r'"schemaVersion"\s*:\s*"([4-8]\.\d+(?:\.\d+)?)"'),
    re.compile(r'\bSchemaVersion\s*:\s*"([4-8]\.\d+(?:\.\d+)?)"'),
    re.compile(r'\["schemaVersion"\]\s*=\s*"([4-8]\.\d+(?:\.\d+)?)"'),
]
for path in sorted((ROOT / "cli/cmd/launcher").glob("*.go")):
    text = path.read_text(encoding="utf-8")
    for pattern in legacy_schema_patterns:
        for match in pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            fail(
                f"{path.relative_to(ROOT)}:{line}: запрещён исторический schemaVersion {match.group(1)}"
            )

main_go = read("cli/cmd/launcher/main.go")
if 'const cliSchemaVersion = "1.0"' not in main_go:
    fail('cli/cmd/launcher/main.go: отсутствует canonical cliSchemaVersion = "1.0"')

# Документация Markdown необязательна; проверяйте согласование версий только в работающем интерфейсе.
# Точка входа Admin лишь монтирует модульный AdminApp. Проверяйте исполняемый
# компонент, а не требуйте код версии непосредственно в исходнике точки входа.
if "<AdminApp" not in read("apps/admin/src/main.tsx"):
    fail("Файл apps/admin/src/main.tsx должен отображать канонический AdminApp с указанной версией")
ui_files = ["apps/admin/src/admin/AdminApp.tsx", "apps/desktop/src/main.tsx"]
for rel in ui_files:
    text = read(rel)
    if "__LAUNCHER_VERSION__" not in text:
        fail(f"{rel}: UI должен получать версию из Vite define, связанного с VERSION")
    for match in re.finditer(r"(?<![0-9.])\d+\.\d+\.\d+(?!\.\d)(?:-[A-Za-z0-9.-]+)?", text):
        if text[text.rfind("\n", 0, match.start()) + 1:match.start()].lstrip().startswith("//"):
            continue
        line = text.count("\n", 0, match.start()) + 1
        fail(
            f"{rel}:{line}: UI содержит ручной литерал версии продукта {match.group(0)}"
        )

# Документация Markdown не является обязательным входом CI или выпуска.

# 5. Явно запрещаем известные англоязычные UI-регрессии.
forbidden_ui = {
    "apps/admin/src/main.tsx": [
        "Product Package Pipeline / Operator Experience",
        ">Validate</button>",
        ">Publish</button>",
        ">Upload file</button>",
        'placeholder="password"',
        'placeholder="admin email"',
    ],
    "apps/desktop/src/main.tsx": [
        ">Launch plan<",
        ">Launch result<",
        ">Launch history<",
        ">Repair</button>",
        ">Refresh</button>",
        "Product Desktop Launcher",
        "Desktop 0.10.0",
    ],
}
for rel, forbidden in forbidden_ui.items():
    text = read(rel)
    for needle in forbidden:
        if needle in text:
            fail(f"{rel}: запрещён устаревший/англоязычный UI-текст: {needle}")


# 6. P3.2v3 усиление защиты промышленной среды: авторизация, хранилище, резервное копирование и CORS должны безопасно отказывать.
config_go = read("services/api/internal/config/config.go")
admin_handlers = read("services/api/internal/httpapi/admin_handlers.go")
api_main = read("services/api/cmd/launcher-api/main.go")
server_go = read("services/api/internal/httpapi/server.go")
routes_operations = read("services/api/internal/httpapi/routes_operations.go")
backup_go = read("services/api/internal/httpapi/operations_backup.go")
compose = read("deploy/production/docker-compose.yml")
preflight = read("scripts/release/preflight.sh")
ci = read(".github/workflows/ci.yml")
production_release_workflow = read(".github/workflows/production-release-candidate.yml")
compatibility_workflow = read(".github/workflows/compatibility.yml")
if (
    "group: launcher-compatibility-${{ github.ref }}-${{ github.event_name }}"
    not in compatibility_workflow
):
    fail("Параллельное выполнение проверок совместимости должно изолировать push от плановой сертификации")
if "needs.compatibility-e2e.result != 'cancelled'" not in compatibility_workflow:
    fail(
        "Публикация данных совместимости не должна превращать отменённую матрицу в неуспешную проверку"
    )

for forbidden in [
    "AdminPassword",
    "AdminEmail",
    "LAUNCHER_ADMIN_PASSWORD",
    "LAUNCHER_ADMIN_EMAIL",
]:
    if forbidden in config_go or forbidden in admin_handlers or forbidden in compose:
        fail(
            f"промышленная авторизация содержит запрещённый резервный вход по паролю или электронной почте: {forbidden}"
        )
for rel in [
    "scripts/install/production-setup.sh",
    "scripts/test/admin-crud-smoke.sh",
    "scripts/test/package-product-smoke.sh",
]:
    text = read(rel)
    if "LAUNCHER_ADMIN_PASSWORD" in text or "LAUNCHER_ADMIN_EMAIL" in text:
        fail(f"{rel}: устаревшие учётные данные администратора среды исполнения запрещены")
admin_ui = read("apps/admin/src/main.tsx")
if "useState('admin@launcher.local')" in admin_ui or "useState('admin')" in admin_ui:
    fail("Интерфейс Admin не должен предзаполнять промышленные учётные данные")
if "req.Password == s.Config." in admin_handlers:
    fail("вход администратора допускает резервный пароль из конфигурации")
if (
    "используется локальное хранилище" in api_main
    or "return storage.NewLocalStorage(cfg.StorageLocalPath)"
    in api_main.split('case "s3", "s3-compatible":', 1)[-1].split("default:", 1)[0]
):
    fail("инициализация S3 не должна переключаться на локальное хранилище")
if 'Access-Control-Allow-Origin", "*"' in server_go:
    fail("подстановочный символ CORS запрещён")
for required in ["BackupRoot", "CORSAllowedOrigins", "ValidateProduction"]:
    if required not in config_go:
        fail(f"config: отсутствует усиление промышленной конфигурации {required}")
for required in ["LAUNCHER_BACKUP_ROOT", "LAUNCHER_CORS_ALLOWED_ORIGINS"]:
    if required not in compose:
        fail(f"промышленная конфигурация Compose: отсутствует {required}")
if 'POST /api/v1/operations/backups/{backupId}/restore"' not in routes_operations:
    fail("реальный маршрут восстановления резервной копии отсутствует")
for required in [
    "pg_dump",
    "pg_restore",
    "restoreStorageObjects880",
    "extractAndVerifyOperationsBackup880",
]:
    if required not in backup_go:
        fail(f"Неполная реализация «промышленная реализация резервного копирования»: {required}")
for legacy in [
    "release_manager.go",
    "client_package.go",
    "package_pipeline.go",
    "loader_handlers.go",
    "operations_observability.go",
]:
    if (ROOT / "services/api/internal/httpapi" / legacy).exists():
        fail(f"устаревший обработчик должен быть удалён из промышленных исходников: {legacy}")
if "compatibility-matrix" not in preflight:
    fail("Предварительная проверка не запускает тесты определения и усиления защиты матрицы совместимости")
if (
    "federation-e2e" not in preflight
    or "scripts/test/federation-e2e.py" not in preflight
):
    fail("Предварительная проверка не запускает обязательную сквозную проверку федерации перед выпуском")
if "LAUNCHER_PREFLIGHT_FEDERATION_POSTGRES" not in preflight:
    fail("строгая предварительная проверка не умеет запускать сквозной тест федерации с несколькими экземплярами PostgreSQL")
federation_routes = read("services/api/internal/httpapi/routes_auth.go")
federation_registry = read("services/api/internal/httpapi/sql_connector_113.go")
for required in [
    "/api/v1/auth/providers/{providerId}/link/begin",
    "/api/v1/auth/providers/{providerId}/link/complete",
    "/api/v1/admin/auth/federation/status",
]:
    if required not in federation_routes:
        fail(f"В проверке «маршрут федеративной авторизации 0.12.0» отсутствует обязательный компонент: {required}")
for required in ["func NewFederationCore(", "conformance.Run(ctx, local)"]:
    if required not in federation_registry:
        fail(f"В проверке «канонический реестр федерации 0.12.0» отсутствует обязательный компонент: {required}")
auth_session_postgres = read("services/api/internal/httpapi/auth_core_postgres_111.go")
if "INSERT INTO auth_identities" in auth_session_postgres:
    fail(
        "0.12.0 Выдача сессий не должна создавать фиктивные локальные учётные записи; их жизненный цикл управляется основными операциями с пользователями и паролями"
    )
passkey_handlers = read("services/api/internal/httpapi/webauthn_handlers_117.go")
if (
    '"local", "identity-local-"+user.ID' in passkey_handlers
    or 'firstNonEmpty(provider, "local")' in passkey_handlers
):
    fail("0.12.0: вход по passkey без пароля не должен выдавать себя за идентификатор локального провайдера")
device_routes = read("services/api/internal/httpapi/routes_auth.go")
device_trust = read("services/api/internal/httpapi/device_trust.go")
device_repo = read("services/api/internal/repository/devices.go")
for required in [
    "/api/v1/auth/devices/register/begin",
    "/api/v1/auth/devices/register/complete",
    "/api/v1/auth/devices/{deviceId}/verify/complete",
    "/api/v1/auth/device-trust",
    "/api/v1/admin/auth/devices",
]:
    if required not in device_routes:
        fail(f"В проверке «маршрут проверки доверия к устройству 0.12.1» отсутствует обязательный компонент: {required}")
for required in [
    "ed25519.Verify",
    "ConsumeDeviceChallenge",
    "bindTrustedDevice121",
    "deviceProofPayload0121",
]:
    if required not in device_trust:
        fail(f"В проверке «обработка подтверждения доверия к устройству 0.12.1» отсутствует обязательный компонент: {required}")
for required in [
    "key_fingerprint",
    "status='revoked'",
    "device_challenges",
    "trusted_device_id",
]:
    if required not in device_repo:
        fail(f"Неполная реализация «хранение данных и отзыв доверия к устройству 0.12.1»: {required}")
if not (ROOT / "services/api/internal/httpapi/device_trust_test.go").is_file():
    fail("Отсутствует «сквозной HTTP-тест доверия к устройству 0.12.1»")
# В 0.12.2 официальный Desktop должен полностью управлять жизненным циклом закрытого
# ключа устройства. Закрытый seed допустим лишь внутри нативной границы Tauri/keyring;
# React получает только публичные метаданные и подписи, никогда секретный ключ.
desktop_device_keys = read("apps/desktop/src-tauri/src/device_keys.rs")
desktop_tauri = read("apps/desktop/src-tauri/src/main.rs")
desktop_ui = read("apps/desktop/src/main.tsx")
for required in [
    "SigningKey::generate",
    "keyring::v1::Entry::new",
    "private_seed_hex",
    "secret.zeroize()",
    "private_key_exposed_to_frontend: false",
    "sign_device_payload",
]:
    if required not in desktop_device_keys:
        fail(
            f"0.12.2 Не реализовано защищённое хранение ключа устройства Desktop: {required}"
        )
for required in [
    "ensure_device_key",
    "sign_device_payload",
    "bind_device_key",
    "reset_device_key",
]:
    if required not in desktop_tauri:
        fail(f"В проверке «команда Tauri для ключа устройства 0.12.2» отсутствует обязательный компонент: {required}")
for required in [
    "ensureDesktopDeviceTrust",
    "/api/v1/auth/devices/register/begin",
    "/verify/begin",
    "privateKeyExposedToFrontend",
]:
    if required not in desktop_ui:
        fail(f"В проверке «автоматическая проверка доверия к устройству в Desktop 0.12.2» отсутствует обязательный компонент: {required}")
for forbidden in [
    "privateSeed",
    "private_seed",
    "localStorage.setItem('launcher.device",
]:
    if forbidden in desktop_ui:
        fail(
            f"0.12.2 Закрытый ключ устройства попал в React/localStorage: {forbidden}"
        )
if "device-key-storage.py" not in preflight:
    fail("Предварительная проверка не запускает обязательную проверку ключа устройства и защищённого хранилища ОС 0.12.2")
if "scripts/smoke/offline/device-key-storage.py" not in ci:
    fail("CI не запускает обязательную проверку ключа устройства и защищённого хранилища ОС 0.12.2")
if "cargo test --manifest-path src-tauri/Cargo.toml" not in ci:
    fail("CI не запускает модульные тесты ключа устройства в Tauri")

# В 0.12.3 аппаратные идентичности используют настоящий неэкспортируемый P-256-ключ
# платформы с явным переходом на программный режим. Метаданные аппаратной привязки не
# являются удалённой аттестацией и не должны усиливать гарантии MFA или авторизации.
hardware_gate = read("scripts/smoke/offline/hardware-bound-identity.py")
hardware_migration = read(
    "services/api/internal/dbmigrate/sql/0013_hardware_bound_identities.sql"
)
for required in [
    "hardware-enclave",
    "try_new_hardware_record",
    'key_binding: "hardware".into()',
    "P256Signature::from_der",
    '!p.contains("keyring")',
]:
    if required not in desktop_device_keys:
        fail(f"В проверке «аппаратно защищённый процесс Desktop 0.12.3» отсутствует обязательный компонент: {required}")
for required in [
    "ecdsa.Verify",
    "elliptic.Unmarshal(elliptic.P256()",
    "keyBinding",
    "hardwareProvider",
]:
    if required not in device_trust:
        fail(f"В проверке «обработка серверного подтверждения P-256 0.12.3» отсутствует обязательный компонент: {required}")
for required in [
    "key_algorithm IN ('ed25519','p256')",
    "key_binding IN ('software','hardware')",
    "key_binding='hardware' AND key_algorithm='p256'",
]:
    if required not in hardware_migration:
        fail(f"Неполная реализация «миграция аппаратной идентичности 0.12.3»: {required}")
if "TestDeviceTrustHardwareP256RegistrationAndBinding0123" not in read(
    "services/api/internal/httpapi/device_trust_test.go"
):
    fail("Отсутствует «сквозной HTTP-тест P-256 0.12.3»")
if (
    "hardware-bound-identity.py" not in preflight
    or "scripts/smoke/offline/hardware-bound-identity.py" not in ci
):
    fail("Проверка «аппаратная привязка идентичности 0.12.3» не подключена к предварительным проверкам и CI")
if "libtss2-dev" not in ci:
    fail("0.12.3: в CI отсутствует зависимость сборки Linux TPM libtss2-dev")
if "Hardware-bound identity gate OK" not in hardware_gate:
    fail("Не завершена реализация «проверка аппаратной идентичности 0.12.3»")
if (
    'Assurance:         "hardware"' in device_trust
    or 'Assurance:         "attested"' in device_trust
):
    fail(
        "0.12.3 Заявленная самим клиентом привязка оборудования не должна повышать уровень доверия сервера до аттестации"
    )

# В 0.12.4 аттестация вызов–ответ — отдельная одноразовая процедура сервера,
# привязанная к уже проверенному сеансу и зарегистрированному аппаратному
# ключу. Пока она актуальна, повышается только доверие к устройству; нельзя
# заявлять происхождение из TPM или Secure Enclave либо усиливать RBAC/MFA.
attestation_gate = read("scripts/smoke/offline/challenge-response-attestation.py")
attestation_handler = read("services/api/internal/httpapi/device_attestation.go")
attestation_test = read("services/api/internal/httpapi/device_attestation_test.go")
for required in [
    'Purpose:       "attest"',
    "ConsumeDeviceChallenge",
    "sessionBoundToDevice0124",
    "verifyDeviceSignature0123",
    "AttestTrustedDevice",
    "not-remotely-verified",
]:
    if required not in attestation_handler:
        fail(f"В проверке «обработка аттестации с запросом и ответом 0.12.4» отсутствует обязательный компонент: {required}")
for required in [
    "TestDeviceChallengeResponseAttestation0124",
    "TestDeviceChallengeResponseAttestationRejectsSoftwareKey0124",
    "Принято повторное использование аттестации",
    "Принята неверная подпись аттестации",
]:
    if required not in attestation_test:
        fail(f"В проверке «сквозной тест аттестации 0.12.4» отсутствует обязательный компонент: {required}")
if (
    "challenge-response-attestation.py" not in preflight
    or "scripts/smoke/offline/challenge-response-attestation.py" not in ci
):
    fail("Проверка «0.12.4: аттестация по схеме запрос–ответ» не подключена к предварительным проверкам и CI")
if "Challenge-response attestation gate OK" not in attestation_gate:
    fail("Не завершена реализация «0.12.4: аттестация по схеме запрос–ответ»")
for forbidden in [
    'authorizationElevation": true',
    'phishingResistantElevation": true',
    'hardwareProvenance": "verified"',
]:
    if forbidden in attestation_handler:
        fail(
            f"0.12.4 Аттестация завышает уровень подтверждения авторизации или поставщика: {forbidden}"
        )
# В 0.12.5 управление и отзыв устройств: отзыв — необратимый переход
# безопасности, а не удаление записи интерфейса. PostgreSQL должен
# транзакционно распространять отзыв; клиент и администратор должны
# иметь доступ к управлению без повторной регистрации старого отпечатка.
device_management_gate = read("scripts/smoke/offline/device-management-revocation.py")
device_management = read("services/api/internal/httpapi/device_management.go")
device_management_test = read(
    "services/api/internal/httpapi/device_management_test.go"
)
device_repository = read("services/api/internal/repository/devices.go")
for required in [
    "RevokeOtherTrustedDevices",
    "invalidatedChallenges",
    "revokedMinecraftSessions",
    "invalidatedBridgeJoins",
    "reEnrollmentRequiresNewKey",
    "currentTrustedDeviceID0125",
]:
    if required not in device_management:
        fail(f"В проверке «обработка управления устройствами 0.12.5» отсутствует обязательный компонент: {required}")
for required in [
    "UPDATE device_challenges SET consumed_at",
    "UPDATE auth_sessions SET status='revoked'",
    "UPDATE refresh_token_families SET status='revoked'",
    "UPDATE refresh_tokens SET status='revoked'",
    "UPDATE minecraft_sessions SET status='revoked'",
    "FOR UPDATE",
    "assurance='proof-of-possession'",
]:
    if required not in device_repository:
        fail(f"В проверке «транзакционный отзыв устройств 0.12.5» отсутствует обязательный компонент: {required}")
for required in [
    "TestDeviceManagementRevokeOthersAndChallengeInvalidation0125",
    "TestDeviceManagementSelfRevokeIsPermanentAndIdempotent0125",
    "Запрос подтверждения, созданный до отзыва, успешно завершился после отзыва",
    "Отозванный ключ устройства зарегистрирован повторно",
    "Повторный отзыв не является идемпотентным",
    "Сессия осталась активной после самостоятельного отзыва",
]:
    if required not in device_management_test:
        fail(f"Недостаточное регрессионное покрытие «управление устройствами 0.12.5»: {required}")
if (
    "device-management-revocation.py" not in preflight
    or "scripts/smoke/offline/device-management-revocation.py" not in ci
):
    fail("Проверка «0.12.5: управление устройствами» не подключена к предварительным проверкам и CI")
if "Device Management + Revocation gate OK" not in device_management_gate:
    fail("Не завершена реализация «0.12.5: управление устройствами»")

# В 0.12.6 привязка Session <-> Device и интеграция рисков. Привязку определяет
# сервер, старые токены не проходят при несовпадении binding_epoch, обновление
# привязанного сеанса требует подтверждения текущим ключом, а риски применяют
# усиленную проверку, повторную аттестацию или отзыв при чувствительных операциях.
session_device_gate = read("scripts/smoke/offline/session-device-risk.py")
session_risk = read("services/api/internal/httpapi/session_device_risk.go")
session_risk_test = read(
    "services/api/internal/httpapi/session_device_risk_test.go"
)
auth_go = read("services/api/internal/httpapi/auth.go")
auth_accounts = read("services/api/internal/httpapi/auth_accounts.go")
for required in [
    "binding_epoch",
    "sessionBindingClaimsMatch0126",
    "reconcileSessionDeviceRisk0126",
]:
    if required not in auth_go:
        fail(f"В проверке «авторитетная привязка сеанса и устройства 0.12.6» отсутствует обязательный компонент: {required}")
for required in [
    "Launcher Session Device Binding v1",
    "refresh-token-sha256=",
    "verifyRefreshDeviceProof0126",
    "device-attestation-stale",
    '"step-up"',
    '"reattest"',
    '"revoke"',
]:
    if required not in session_risk:
        fail(f"В проверке «обработка оценки риска и подтверждения устройства 0.12.6» отсутствует обязательный компонент: {required}")
for required in [
    "previewRefresh0126(req.RefreshToken)",
    "verifyRefreshDeviceProof0126",
    "deviceSignature",
    "device-bound-refresh",
]:
    if required not in auth_accounts:
        fail(f"В проверке «интеграция обновления токенов с привязкой 0.12.6» отсутствует обязательный компонент: {required}")
for required in [
    "TestSessionDeviceBindingInvalidatesPreBindTokenAndRequiresRefreshProof0126",
    "TestSessionRiskUserAgentDriftIsPersistedAndRequiresStepUp0126",
    "Семейство токенов обновления пережило компрометацию повторным использованием",
]:
    if required not in session_risk_test:
        fail(f"Недостаточное регрессионное покрытие «оценка риска сеанса и устройства 0.12.6»: {required}")
if (
    "session-device-risk.py" not in preflight
    or "scripts/smoke/offline/session-device-risk.py" not in ci
):
    fail("Проверка «0.12.6: риски сеанса и устройства» не подключена к предварительным проверкам и CI")
if "Session <-> Device binding + risk integration gate OK" not in session_device_gate:
    fail("Не завершена реализация «0.12.6: риски сеанса и устройства»")

# В 0.12.7 контроль доверия Minecraft/ServerBridge. Игровые данные несут
# снимок доверенного устройства и привязки, а каждое серверное подтверждение
# входа повторно оценивает родительский сеанс, устройство и риск без
# изменения сетевых наблюдений игрока из запроса игрового сервера.
gameplay_trust_gate = read("scripts/smoke/offline/minecraft-serverbridge-trust.py")
gameplay_trust = read(
    "services/api/internal/httpapi/minecraft_serverbridge_trust.go"
)
minecraft_auth = read("services/api/internal/httpapi/minecraft_auth_119.go")
server_bridge = read("services/api/internal/httpapi/server_bridge.go")
bridge_plugins = read("services/api/internal/httpapi/bridge_plugins.go")
gameplay_trust_test = read(
    "services/api/internal/httpapi/minecraft_serverbridge_trust_test.go"
)
for required in [
    "evaluateGameplayTrust0127",
    "session-device-risk-v1",
    "credential_trust_snapshot_missing",
    "session_binding_changed",
    "device_reattest_required",
    "session_step_up_required",
]:
    if required not in gameplay_trust:
        fail(f"В проверке «оценка доверия к игровому процессу 0.12.7» отсутствует обязательный компонент: {required}")
for required in [
    "issueMinecraftSessionWithTrust119",
    "TrustedDeviceID: trustedDeviceID",
    "BindingEpoch: bindingEpoch",
    "parentSession.BindingEpoch != bindingEpoch",
    "trust-policy:",
    "evaluateGameplayTrust0127",
]:
    if required not in minecraft_auth:
        fail(f"В проверке «привязка доверия к учётным данным Minecraft 0.12.7» отсутствует обязательный компонент: {required}")
for required in [
    "TrustedDeviceID",
    "BindingEpoch",
    "invalidateJoin",
    "evaluateGameplayTrust0127",
]:
    if required not in server_bridge:
        fail(f"В проверке «привязка доверия к ServerBridge 0.12.7» отсутствует обязательный компонент: {required}")
for required in ["channel_mismatch", "trustEnforcement", "evaluateGameplayTrust0127"]:
    if required not in bridge_plugins:
        fail(f"В проверке «принудительная проверка доверия к плагинам 0.12.7» отсутствует обязательный компонент: {required}")
for required in [
    "TestMinecraftTrust0127RequiresBoundDeviceAndInvalidatesTokenAfterRebind",
    "TestServerBridgeTrust0127LiveBindingAndRiskEnforcement",
    "мост принял несовпадающий канал",
]:
    if required not in gameplay_trust_test:
        fail(f"Недостаточное регрессионное покрытие «доверие к игровому процессу 0.12.7»: {required}")
if (
    "minecraft-serverbridge-trust.py" not in preflight
    or "scripts/smoke/offline/minecraft-serverbridge-trust.py" not in ci
):
    fail("Проверка «доверие Minecraft/ServerBridge 0.12.7» не подключена к предварительным проверкам и CI")
if "Minecraft/ServerBridge trust enforcement gate OK" not in gameplay_trust_gate:
    fail("Не завершена реализация «проверка доверия Minecraft/ServerBridge 0.12.7»")

for required in ["LAUNCHER_PREFLIGHT_STRICT", "LAUNCHER_PREFLIGHT_PGX"]:
    if required not in preflight:
        fail(f"Предварительная проверка не содержит обязательной строгой проверки {required}")
if "release doctor" not in ci.lower():
    fail("CI не запускает диагностику выпуска")
if "LAUNCHER_CORS_ALLOWED_ORIGINS" not in ci:
    fail("проверка Compose в CI не задаёт обязательный источник CORS")

e2e_compose = read("e2e/docker-compose.minecraft-e2e.yml")
for required in [
    "LAUNCHER_ENV: e2e-production",
    "LAUNCHER_BACKUP_ROOT",
    "LAUNCHER_CORS_ALLOWED_ORIGINS",
    "e2e-backups:/var/lib/launcher/backups",
]:
    if required not in e2e_compose:
        fail(f"Сквозная проверка промышленной среды не содержит обязательной проверки усиления защиты: {required}")
federation_e2e_compose = read("e2e/docker-compose.federation-e2e.yml")
for required in [
    "api-a:",
    "api-b:",
    "api-c:",
    "LAUNCHER_PERSISTENT_SESSIONS",
    'LAUNCHER_DATABASE_AUTO_MIGRATE: "false"',
]:
    if required not in federation_e2e_compose:
        fail(f"Неполная реализация «сквозная проверка федерации PostgreSQL»: {required}")
federation_e2e = read("e2e/scripts/run-federation-postgres-e2e.sh")
for required in [
    "db migrate verify",
    "0011_auth_federation_release_0120",
    "localIdentityInvariant",
    "passwordPromotionIdentityInvariant",
    "user-federation-external-e2e",
    "compose restart api-a",
    "api/v1/auth/refresh",
    "повторное использование старого токена обновления",
]:
    if required not in federation_e2e:
        fail(f"В E2E-сценарии федерации PostgreSQL отсутствует проверка стабилизации: {required}")
if 'case "production", "prod", "e2e-production"' not in config_go:
    fail("config: e2e-production должен проходить проверку промышленной конфигурации")

# 7. Завершение производственного этапа P3.2v3: настоящая подпись выпусков, строгие артефакты, реальные
# проверки конвейера, хранилища, миграций, установки и детерминированных разрешений развёртывания.
dockerfile = read("services/api/Dockerfile")
release_signing = read("cli/cmd/launcher/release_signing.go")
release_commands = read("cli/cmd/launcher/release_commands.go")
package_commands = read("cli/cmd/launcher/package_commands.go")
security_commands = read("cli/cmd/launcher/auth_security_commands.go")
install_commands = read("cli/cmd/launcher/operations_commands.go")
operations_integrity = read("services/api/internal/httpapi/operations_integrity.go")
maintenance_go = read("services/api/internal/httpapi/maintenance.go")
install_handlers = read("services/api/internal/httpapi/install_handlers.go")
build_release = read("scripts/release/build-release.sh")
release_bundle_gate = read("scripts/smoke/release-required/release-bundle.sh")

for required in [
    "mkdir -p /var/lib/launcher/storage/current /var/lib/launcher/backups",
    "chown -R 10001:10001 /var/lib/launcher",
    "USER launcher",
]:
    if required not in dockerfile:
        fail(
            f"services/api/Dockerfile: отсутствует защита прав владельца тома: {required}"
        )
for required in [
    "api-volume-init:",
    "chown -R 10001:10001 /storage /backups",
    "condition: service_completed_successfully",
    "LAUNCHER_STORAGE_LOCAL_PATH: /var/lib/launcher/storage/current",
]:
    if required not in compose:
        fail(
            f"промышленная конфигурация Compose: отсутствует проверка предсказуемого назначения владельца томов: {required}"
        )

for required in [
    "ed25519.Sign",
    "ed25519.Verify",
    "loadEd25519PrivateKey",
    "loadEd25519PublicKey",
    "KeyFingerprint",
]:
    if required not in release_signing:
        fail(f"подписание выпуска не реализует настоящий криптографический примитив Ed25519: {required}")
if "ключ из комплекта поставки не считается корневым ключом доверия" not in release_signing:
    fail("проверка выпуска должна требовать внешний доверенный открытый ключ")
for forbidden in [
    '[]byte(hex.EncodeToString(sum[:])+"  SHA256SUMS\\n")',
    'SHA256SUMS.sig"), []byte(hex.EncodeToString',
]:
    if forbidden in release_commands or forbidden in release_signing:
        fail("подпись выпуска снова сведена к контрольной сумме вместо Ed25519")
for required in [
    "Не совпадает SHA-256 обязательного артефакта",
    'artifact.Status != "present"',
    "verifyReleaseSignature",
    "releaseArtifacts(ver)",
]:
    if required not in release_commands:
        fail(f"В проверке выпуска отсутствует строгая проверка обязательных артефактов: {required}")

for rel in [
    "scripts/release/source-package.py",
    "scripts/release/secret-scan.py",
    "scripts/release/zip-dir.py",
]:
    if not (ROOT / rel).is_file():
        fail(f"отсутствует утилита промышленного выпуска: {rel}")
for required in [
    "source-package.py",
    "secret-scan.py",
    "runtime-linux-amd64",
    "launcher-desktop-linux-amd64",
    "bridge-plugins.sh",
    "artifacts/plugins/launcher-${bridge}-bridge-${VERSION}.jar",
]:
    if required not in build_release:
        fail(f"build-release не собирает/проверяет обязательный artifact: {required}")
if (
    "LAUNCHER_RELEASE_SIGNING_PRIVATE_KEY_FILE" not in build_release
    or "LAUNCHER_RELEASE_SIGNING_PUBLIC_KEY_FILE" not in build_release
):
    fail("build-release должен требовать внешнюю пару закрытого и открытого ключей Ed25519")
if (
    "release-bundle:" not in production_release_workflow
    or "Собрать полный пакет релиза и криптографически его проверить"
    not in production_release_workflow
):
    fail("отдельный процесс промышленного выпуска не собирает полный комплект выпуска")
if (
    "release-bundle:" in ci
    or "windows-production-signed:" in ci
    or "macos-production-notarized:" in ci
):
    fail("Обычный CI основной ветки не должен зависеть от учётных данных подписи, предназначенных только для публикации")
if (
    "production-e2e:" not in ci
    or "release-bundle"
    in ci.split("production-e2e:", 1)[1].split("needs:", 1)[1].split("\n", 1)[0]
):
    fail("основной функциональный сквозной тест должен выполняться независимо от подписания промышленного выпуска")
if "LAUNCHER_RELEASE_SIGNING_PUBLIC_KEY_FILE" not in release_bundle_gate:
    fail("экспресс-проверка пакета выпуска не требует доверенного открытого ключа Ed25519")

for legacy_helper in [
    "packagePipelinePayload",
    "packagePipelineStagePayload",
    "packagePipelinePublishPayload",
]:
    if legacy_helper in package_commands:
        fail(f"конвейер CLI содержит статическую устаревшую вспомогательную функцию: {legacy_helper}")
for required in [
    "/validate",
    "/sign",
    "/stage",
    "/smoke-test",
    "/publish",
    "httpJSONWithAuth",
]:
    if required not in package_commands:
        fail(f"CLI pipeline не вызывает реальный Backend API: {required}")
for required in [
    "/api/v1/operations/storage/audit",
    "/api/v1/operations/storage/consistency",
    "/api/v1/operations/migrations/apply",
    "/restore",
]:
    if required not in security_commands:
        fail(
            f"операция CLI для хранилища или миграции не связана с рабочим механизмом серверной части: {required}"
        )
for required in ["verifyReleaseBundle", "verifyDetachedEd25519"]:
    if required not in security_commands:
        fail(
            f"security verify-signature не выполняет криптографическую проверку: {required}"
        )
for required in [
    "/health",
    "/ready",
    "/api/v1/admin/storage/health",
    "/api/v1/operations/storage/consistency",
]:
    if required not in install_commands:
        fail(f"install verify/storage-check не содержит реальную проверку: {required}")
for required in [
    "readCanonicalProductionTemplate",
    "standaloneProductionCompose",
    "--api-image",
    "--admin-image",
    "@sha256:",
]:
    if required not in install_commands:
        fail(
            f"install first-run не обеспечивает автономное промышленное развёртывание с закреплёнными версиями: {required}"
        )
for name in ["docker-compose.yml", "nginx.conf", "env.production.example"]:
    canonical = ROOT / "deploy/production" / name
    with zipfile.ZipFile(ROOT / "cli/cmd/launcher/templates/production.zip") as bundle:
        try:
            embedded_bytes = bundle.read("production/" + name)
        except KeyError:
            fail(f"встроенный шаблон первого запуска отсутствует: {name}")
            continue
    if canonical.read_bytes() != embedded_bytes:
        fail(f"встроенный шаблон первого запуска рассинхронизирован с каноническим deploy/production: {name}")
if '"beta-smoke"' in install_handlers:
    fail("проверка готовности установки содержит удалённый заглушку предварительной проверки beta")

for required in [
    "storageIntegrityReport",
    "sha256.New",
    "orphan",
    "beginMaintenanceExclusive",
]:
    if required not in operations_integrity:
        fail(
            f"проверка согласованности хранилища не выполняет полную проверку целостности: {required}"
        )
for required in ["operations/migrations/apply", "isMaintenanceOperation"]:
    if required not in maintenance_go:
        fail(f"проверка режима обслуживания не защищает жизненный цикл миграции и резервного копирования: {required}")
for required in [
    "страховочную резервную копию",
    "restoreLocalStorageAtomic880",
    "os.Rename",
    "--single-transaction",
]:
    if required not in backup_go:
        fail(
            f"резервное копирование и восстановление не содержат атомарной операции, безопасной в режиме обслуживания: {required}"
        )


# 8. Завершение P3.2v4: неизменяемые опубликованные выпуски, реальный жизненный цикл клиента и
# Desktop, самостоятельный первый запуск и постоянный жизненный цикл ключей цепочки поставки.
memory_repo = read("services/api/internal/repository/memory.go")
postgres_repo = read("services/api/internal/repository/postgres.go")
package_product = read("services/api/internal/httpapi/package_product.go")
package_mutation_lock = read("services/api/internal/httpapi/package_mutation_lock.go")
client_lifecycle = read("cli/cmd/launcher/client_lifecycle.go")
desktop_package = read("cli/cmd/launcher/desktop_package.go")
security_keyring = read("cli/cmd/launcher/security_keyring.go")
supply_chain = read("cli/cmd/launcher/supply_chain.go")
release_signing_v4 = read("cli/cmd/launcher/release_signing.go")
product_tests = read("cli/cmd/launcher/p32v4_product_test.go")
immutable_tests = read("services/api/internal/repository/immutable_test.go")
package_product_tests = read("services/api/internal/httpapi/package_product_test.go")

for required in ["ErrImmutable", 'Status == "published"']:
    if required not in memory_repo or required not in postgres_repo:
        fail(
            f"защита неизменности репозитория отсутствует на уровне памяти/PostgreSQL: {required}"
        )
# Конвейер выпуска разделён между package_product, блокировкой изменений,
# обработчиками Admin и устойчивым обработчиком отката. Проверяйте настоящие
# места выполнения, а не наличие всех слов в одном устаревшем монолите.
for required in ["Опубликованный релиз неизменяем; создайте новую версию", "http.StatusConflict"]:
    if required not in package_product:
        fail(f"В проверке «защита неизменности жизненного цикла HTTP-пакета» отсутствует обязательный компонент: {required}")
if "lockPackageMutation" not in read("services/api/internal/httpapi/admin_handlers.go"):
    fail("Обработчики файлов и пакетов Admin обязаны блокировать конкурентное изменение пакетов")
rollback_worker = read("services/api/internal/httpapi/rollback_durable.go")
for required in [
    "lockPackageMutation",
    "rolled-back-as-new-validated-immutable-release",
    "workerAuthorized0217",
    "verifyManifestSignature",
]:
    if required not in rollback_worker:
        fail(f"В проверке «инвариант устойчивого жизненного цикла отката» отсутствует обязательный компонент: {required}")
if "FOR UPDATE" not in postgres_repo or "status <> 'published'" not in postgres_repo:
    fail(
        "Защита неизменяемости в PostgreSQL должна использовать блокировку строк и условное изменение данных"
    )
for required in [
    "UpdateVersionStatus",
    "UpdateVersionManifest",
    "AddFile",
    "PublishVersionWithManifest",
]:
    if required not in immutable_tests:
        fail(f"регрессионный тест неизменности репозитория не покрывает {required}")
if "TestPublishedPackageIsImmutable" not in package_product_tests:
    fail("Отсутствует регрессионный HTTP-тест неизменяемости опубликованного выпуска")
if "lockPackageMutation" not in package_mutation_lock:
    fail("сериализация изменений хранилища пакетов и метаданных отсутствует")

for required in [
    "clientInstallOrUpdate",
    "verifyClientInstallation",
    "repairClientInstallation",
    "cleanupClientInstallation",
    "rollbackClientInstallation",
    "createClientSnapshot",
    "verifiedCopyClientFile",
]:
    if required not in client_lifecycle:
        fail(f"жизненный цикл клиента не реализован рабочим кодом: {required}")
for legacy in [
    "clientDeliveryPlan",
    "clientVerifyReport",
    "clientRepairPlan",
    "clientCleanupPlan",
    "clientRollbackPlan",
]:
    if legacy in package_commands:
        fail(f"жизненный цикл клиента содержит удалённую заглушку, возвращающую только статус: {legacy}")
if "TestClientLifecycleInstallRepairCleanupRollback" not in product_tests:
    fail("Отсутствует сквозной регрессионный тест жизненного цикла клиента")

for required in [
    "buildDesktopPackage",
    "verifyDesktopPackage",
    "SHA256SUMS.desktop",
    "hashFile",
]:
    if required not in desktop_package:
        fail(f"проверка пакета Desktop не проверяет фактический артефакт: {required}")
if "checksums are populated by the native release build" in read(
    "cli/cmd/launcher/admin_desktop_commands.go"
):
    fail("пакет Desktop вернулся к заглушке контрольной суммы")
if "TestDesktopPackageRequiresRealArtifactAndDetectsTampering" not in product_tests:
    fail("Отсутствует регрессионный тест целостности пакета Desktop")

for required in [
    "ed25519.GenerateKey",
    "trusted-keys.json",
    "saveKeyRegistry",
    "Revoke",
    "securityAttest",
    "ensurePublicKeyNotRevoked",
]:
    if required not in security_keyring:
        fail(f"Неполная реализация «постоянная ротация, отзыв и аттестация ключей»: {required}")
for forbidden in ["rotation-policy", "attestation-plan"]:
    if forbidden in security_commands or forbidden in security_keyring:
        fail(f"жизненный цикл ключей безопасности содержит статус, существующий только в декларации: {forbidden}")
if "TestKeyRotationAttestationAndRevocation" not in product_tests:
    fail("Отсутствует регрессионный тест ротации, отзыва и аттестации ключей")

for required in [
    "SPDX-2.3",
    "parseGoMod",
    "parseNPMLock",
    "parseCargoLock",
    "https://in-toto.io/Statement/v1",
    "https://slsa.dev/provenance/v1",
    "resolvedDependencies",
]:
    if required not in supply_chain:
        fail(f"Неполная реализация «ведомость компонентов SBOM и происхождение зависимостей»: {required}")
for required in [
    "PROVENANCE.json.sig",
    "signDetachedFileWithKey",
    "verifyDetachedFileWithKey",
]:
    if required not in release_signing_v4:
        fail(f"аттестация происхождения не подписывается/проверяется: {required}")
for required in [
    "launcher-desktop-package-${VERSION}.zip",
    "desktop package",
    "desktop verify",
]:
    if required not in build_release:
        fail(f"комплект выпуска не включает реальный пакет Desktop: {required}")
if "launcher-desktop-package-" not in release_commands:
    fail("Манифест выпуска не требует артефакт пакета Desktop")
if "PROVENANCE.json.sig" not in release_commands:
    fail("Проверка выпуска не требует подписанного подтверждения происхождения")
if "TestDependencySBOMAndProvenanceUseRealInputs" not in product_tests:
    fail("Отсутствует регрессионный тест перечня зависимостей SBOM и подтверждения происхождения")
if "TestStandaloneFirstRunUsesPinnedImagesWithoutBuildContext" not in product_tests:
    fail("Отсутствует регрессионный тест первого автономного запуска")

# 9. E2E настоящего клиента Minecraft: проверка выпуска обязана подготовить и
# запустить реальный клиент Mojang, а не ограничиваться искусственной Java-фикстурой.
e2e_script = read("e2e/scripts/run-minecraft-e2e.sh")
e2e_publish = read("e2e/scripts/publish-client-package.py")
for required in [
    "runtime vanilla-package",
    "materialized-client-verify.json",
    "publish-client-package.py",
    "xvfb-run",
    "--quick-play",
    "runtime-launch-minecraft.json",
    "joined the game",
    "--max-runtime-seconds",
]:
    if required not in e2e_script:
        fail(f"В реальной сквозной проверке Minecraft отсутствует обязательная операция: {required}")
for forbidden in ["LaunchFixture", "LAUNCHER_E2E_FIXTURE_OK", "launch-fixture"]:
    if forbidden in e2e_script:
        fail(
            f"промышленная сквозная проверка Minecraft снова использует искусственные тестовые данные: {forbidden}"
        )
if 'expect="$4" out="$RUNTIME_DIR/validate-$id-$expect.json"' in e2e_script:
    fail(
        "реальная сквозная проверка Minecraft validate_join снова разыменовывает local id/expect до их присваивания при set -u"
    )
for required in [
    'local id="$1" key="$2" plugin_sha="$3" expect="$4"',
    'local out="$RUNTIME_DIR/validate-${id}-${expect}.json" code body',
]:
    if required not in e2e_script:
        fail(
            f"Отсутствует защита от регрессии nounset при проверке соединения Minecraft E2E: {required}"
        )
for forbidden in [
    '$fingerprint_match" == "t"',
    '$redeemed_ip_present" == "t"',
    "consumed\\|t\\|t\\|64\\|t",
]:
    if forbidden in e2e_script:
        fail(
            f"реальная сквозная проверка Minecraft сравнивает логическое значение PostgreSQL ::text с устаревшим обозначением t в psql: {forbidden}"
        )
for required in [
    '$fingerprint_match" == "true"',
    '$redeemed_ip_present" == "true"',
    "consumed\\|true\\|true\\|64\\|true",
]:
    if required not in e2e_script:
        fail(
            f"Отсутствует проверка логического значения использования/передачи через PostgreSQL в Minecraft E2E: {required}"
        )
for required in [
    "onboardAccessibility:false",
    "skipMultiplayerWarning:true",
    "joinedFirstServer:true",
]:
    if required not in e2e_script:
        fail(
            f"Чистый клиент Minecraft E2E может блокировать быстрый запуск в интерфейсе первого запуска: {required}"
        )
for required in [
    "paper_bootstrap_hash_failure",
    "wait_paper_healthy_with_bootstrap_recovery",
    "Hash check failed for downloaded file mojang_",
    "for attempt in 1 2 3",
    "rm -f /data/mojang_*.jar /data/paper-*.jar",
    "compose up -d --force-recreate paper",
]:
    if required not in e2e_script:
        fail(
            f"Отсутствует усиленная защита восстановления начальной загрузки Paper/Mojang в Minecraft E2E: {required}"
        )
if (
    "compose down -v"
    in e2e_script[
        e2e_script.find("paper_bootstrap_hash_failure") : e2e_script.find(
            "wait_bridge_heartbeat"
        )
    ]
):
    fail("Восстановление начальной конфигурации Paper не должно сбрасывать состояние PostgreSQL, Redis и безопасности")
for required in [
    "hashlib.sha256",
    "Контрольная сумма Backend после загрузки не совпадает",
    "Локальный файл пакета изменился перед загрузкой",
    "manifestSettings",
    "response.status == 429",
    "Retry-After",
    "X-RateLimit-Reset",
    "time.sleep(delay)",
    "passkey_step_up",
    "/api/v1/auth/passkeys/step-up/begin",
    "--webauthn-state",
    'f"--challenge={challenge}"',
]:
    if required not in e2e_publish:
        fail(
            f"издатель пакетов в сквозном тесте не проверяет реальный контракт жизненного цикла артефакта и ограничения частоты запросов: {required}"
        )
runtime_lib = read("runtime/runtime/src/lib.rs")
if "#[serde(default)]\n    pub executable: bool," not in runtime_lib:
    fail(
        "Данные подписи манифеста Runtime должны сохранять executable=false точно так же, как Go ManifestFile"
    )
# Настоящий путь загрузки подписанных файлов: lib.rs → durable_downloads →
# download_scheduler → http_resume → network_resilience. Проверка старых встроенных
# констант повторов в lib.rs давала ложную ошибку и упускала исполняемый путь.
# Привязывайте защиту к каждому действующему звену.
resilience = read("runtime/runtime/src/network_resilience.rs")
resume = read("runtime/runtime/src/http_resume.rs")
scheduler = read("runtime/runtime/src/download_scheduler.rs")
durable = read("runtime/runtime/src/durable_downloads.rs")
for required in [
    "StatusCode::TOO_MANY_REQUESTS",
    '"X-RateLimit-Reset"',
    "RETRY_AFTER",
    "MAX_ATTEMPTS",
    "rate_limit_reset_value",
    "retry_after_value",
    "MAX_SERVER_WAIT_MS",
    "pub async fn wait",
]:
    if required not in resilience:
        fail(f"В чистой синхронизации Runtime отсутствует обработка ограничений частоты с заданными пределами: {required}")
for required in [
    "retryable_status(response.status())",
    "retry_after(&response)",
    "network_resilience::transient",
]:
    if required not in resume:
        fail(
            f"Проверенный загрузчик HTTP среды выполнения игнорирует ответ об ограничении частоты запросов: {required}"
        )
for required in ["network_resilience::retry_delay", "network_resilience::wait"]:
    if required not in scheduler:
        fail(f"Планировщик Runtime не умеет повторять операции с отменяемой задержкой: {required}")
transactional = read("runtime/runtime/src/transactional_release.rs")
if (
    "transactional_release::install" not in durable
    or "download_scheduler::run_selected" not in transactional
    or "durable_downloads::start_with_preset" not in runtime_lib
):
    fail("Чистая синхронизация Runtime должна использовать проверенный планировщик загрузок с возобновлением")

for required in [
    'JAVA_BIN="${LAUNCHER_E2E_JAVA:-}"',
    "${JAVA_HOME}/bin/java",
    '--java "$JAVA_BIN"',
]:
    if required not in e2e_script:
        fail(f"реальная сквозная проверка Minecraft не закрепляет версию среды Java в setup-java: {required}")
for required in [
    "webauthn-test-authenticator.py",
    "/api/v1/auth/passkeys/register/begin",
    '--webauthn-helper "$WEBAUTHN"',
    '--webauthn-state "$PASSKEY_STATE"',
]:
    if required not in e2e_script:
        fail(
            f"Реальная сквозная проверка Minecraft не выполняет повторное усиленное подтверждение WebAuthn перед публикацией: {required}"
        )
for required in [
    '"--transaction-token=$(jq -er',
    '"--challenge=$(jq -er',
    '"--user-handle=$(jq -er',
]:
    if required not in e2e_script:
        fail(
            f"реальная сквозная проверка Minecraft передаёт непрозрачные аргументы WebAuthn небезопасно: {required}"
        )
for required in [
    "device-trust-crypto.py",
    "guard-attestation-e2e.py",
    'keyAlgorithm:"p256"',
    'keyBinding:"hardware"',
    "/attest/begin",
    "/guard-attest/begin",
    "guardAttestationTicket",
    "/api/v1/minecraft/session",
    "minecraftAccessToken:$token",
    'GUARD_E2E_VERSION="$VERSION"',
    "guard-policy.override.yml",
]:
    if required not in e2e_script:
        fail(
            f"реальная сквозная проверка Minecraft не проходит сценарий проверки целостности Minecraft с аппаратной аттестацией и привязкой к Guard: {required}"
        )
if (
    "actual-mojang-client" not in ci
    or "xvfb" not in ci
    or "реальная сквозная проверка клиента Minecraft" not in ci
):
    fail("В CI отсутствует обязательная сквозная проверка настоящего клиента Minecraft")


# 10. Публичная матрица совместимости CI 0.10.6 и усиление защиты: цели не
# содержат вручную заданного PASS; свидетельства настоящего клиента создаёт CI,
# агрегируя их по точному коммиту и запуску с обязательным отказом при ошибках.
compat_targets = read("compatibility/targets.json")
compat_tool = read("scripts/compatibility/matrix.py")
compat_workflow = read(".github/workflows/compatibility.yml")
compat_case = read("e2e/scripts/run-compatibility-case.sh")
for required in ["vanilla", "fabric", "quilt", "forge", "neoforge", '"required": true']:
    if required not in compat_targets:
        fail(f"Неполная реализация «целевые платформы совместимости»: {required}")
for forbidden in [
    '"status": "passed"',
    '"status":"passed"',
    '"pass": true',
    '"passed": true',
]:
    if forbidden in compat_targets.lower():
        fail(
            "compatibility/targets.json не должен содержать вручную редактируемый статус PASS"
        )
for required in [
    "verify_result",
    "Отсутствует обязательный результат",
    "Не удалось определить конкретную неизменяемую версию загрузчика",
    "actualClient",
    "signedManifest",
    "cleanSync",
    "paperJoin",
    "sessionRevokeDeny",
    "paperHealthy",
    "evidenceSha256",
]:
    if required not in compat_tool:
        fail(f"В проверке «сборщик матрицы совместимости» отсутствует механизм защиты: {required}")
if not (ROOT / "scripts/compatibility/test_matrix.py").is_file():
    fail("Отсутствуют регрессионные тесты «матрица совместимости»")
if not (ROOT / "e2e/scripts/test_publish_client_package.py").is_file():
    fail("Отсутствуют регрессионные тесты «сквозная проверка защиты путей издателя»")
for required in [
    "run-compatibility-case.sh",
    "strategy:",
    "matrix:",
    "actions/upload-artifact@v4",
    "actions/download-artifact@v4",
    "GITHUB_STEP_SUMMARY",
    "matrix.py aggregate",
]:
    if required not in compat_workflow:
        fail(f"Неполная реализация «публичный процесс проверки совместимости»: {required}")
for required in [
    "LAUNCHER_E2E_MODE=compatibility",
    "GITHUB_SHA",
    "GITHUB_RUN_ID",
    "actualClient",
    "paperJoin",
    "signedManifest",
    "cleanSync",
    "sessionRevokeDeny",
    "paperHealthy",
]:
    if required not in compat_case:
        fail(f"Результат сценария совместимости не связан с реальными свидетельствами CI: {required}")
for required in [
    'LOADER="$(printf',
    'runtime "${LOADER}-package"',
    "RESOLVED_LOADER_VERSION",
    "изменяемый селектор загрузчика попал в выпуск",
    ".signature.valid == true",
    "joined the game",
]:
    if required not in e2e_script:
        fail(f"В проверке «усиление сквозных проверок настоящего клиента» отсутствует обязательный компонент: {required}")
if "LAUNCHER_PROFILE_ID: ${LAUNCHER_E2E_PROFILE_ID:-vanilla}" not in e2e_compose:
    fail(
        "Профиль сервера E2E должен соответствовать целевой платформе совместимости, а не быть жёстко привязан к Vanilla"
    )
if (
    "Путь пакета не может быть символической ссылкой" not in e2e_publish
    or "resolve(strict=True)" not in e2e_publish
):
    fail("Публикатор E2E должен отклонять неоднозначные символические ссылки и пути до загрузки")


# 11. Стабилизация совместимости 0.10.7: параллельные материализаторы
# блокируются, временные внешние сбои повторяются, выход через символические
# ссылки дерева запрещён, используется переносимая атомарная замена, а
# исходный бинарный файл Runtime обязателен при объявлении Cargo.
stability_go = read("cli/cmd/launcher/compatibility_stability.go")
stability_tests = read("cli/cmd/launcher/compatibility_stability_test.go")
vanilla_runtime = read("cli/cmd/launcher/vanilla_runtime.go")
managed_java = read("runtime/runtime/src/managed_java.rs")
runtime_compat = read("runtime/runtime/src/compatibility.rs")
forge_runtime = read("cli/cmd/launcher/forge_runtime.go")
forge_runtime_tests = read("cli/cmd/launcher/forge_runtime_test.go")
if not (ROOT / "runtime/runtime/src/bin/runtime.rs").is_file():
    fail("Отсутствует «в Cargo объявлен исполняемый файл Runtime, но отсутствует src/bin/runtime.rs»")
for required in [
    "acquireCompatibilityMaterializationLock",
    "compatibilityGET",
    "secureClientDestination",
    "validateAssetLogicalPath",
    "replaceFileAtomicPortable",
    "retryableCompatibilityStatus",
]:
    if required not in stability_go:
        fail(f"В проверке «стабилизация совместимости 0.10.7» отсутствует необходимый механизм: {required}")
for required in [
    "TestCompatibilityGETRetriesTransientStatus",
    "TestMaterializationLockIsExclusive",
    "TestSecureClientDestinationRejectsSymlinkComponent",
    "TestValidateAssetLogicalPath",
    "TestReplaceFileAtomicPortableReplacesExisting",
]:
    if required not in stability_tests:
        fail(f"0.10.7: отсутствует регрессионный тест стабилизации совместимости: {required}")
for required in [
    "maxCompatibilityArtifact",
    "secureClientDestination",
    "validateAssetLogicalPath",
]:
    if required not in vanilla_runtime:
        fail(f"В проверке «стабилизация Vanilla» отсутствует обязательный компонент: {required}")
for required in [
    "fetchForgeLikeMetadata",
    "compatibilityHTTPAttempts",
    'strings.Contains(err.Error(), "HTTP 404")',
    "compatibilityRetryDelay",
    "forgeLikeMetadataRefreshURL",
    "_launcher_refresh",
    "обновлений снимков метаданных",
]:
    if required not in forge_runtime:
        fail(
            f"Отсутствует защита повторных запросов изменяемых метаданных Maven для Forge/NeoForge: {required}"
        )
for required in [
    "TestNeoForgeMavenMetadataRetriesTransientNotFound",
    "TestNeoForgeMavenMetadataPersistentNotFoundFailsClosed",
    "TestNeoForgeMavenMetadataRetriesSemanticallyIncompleteSnapshot",
    "TestNeoForgeMavenMetadataPersistentSemanticMismatchFailsClosed",
]:
    if required not in forge_runtime_tests:
        fail(f"Отсутствуют регрессионные тесты «повторное получение метаданных Maven для NeoForge»: {required}")
# Запись Java 1.3 проверяет всю файловую инвентаризацию и затем один настоящий
# самотест JVM -version с проверкой ОС/архитектуры, а не только кэшированные
# метаданные.
if (
    managed_java.count(
        "if self_test_java(&java, major, &record.os, &record.arch).await.is_err()"
    )
    != 1
    or 'command.args(["-XshowSettings:properties", "-version"])' not in managed_java
):
    fail("Кешированная управляемая Java должна выполнять полную самопроверку JVM для ОС и архитектуры")
if "Путь совместимости содержит символическую ссылку" not in runtime_compat:
    fail("Движок совместимости Runtime должен отклонять символические ссылки в компонентах пути")
for required in [
    "ensure_neoforge_bootstrap_ignores_base_client",
    'value == "--fml.neoForgeVersion"',
    "neoforge_bootstrap_ignores_base_client_jar_module",
    "file_name.starts_with(prefix)",
]:
    if required not in runtime_compat:
        fail(
            f"Отсутствует регрессионная защита изоляции модулей NeoForge BootstrapLauncher в Runtime: {required}"
        )
if (
    "Путь к Java в записи среды выполнения выходит за пределы управляемой Java через символическую ссылку"
    not in managed_java
):
    fail("Проверка кеша управляемой Java должна предотвращать выход через символическую ссылку")
for required in [
    "paperHealthy",
    "exitCode",
    "Неполный набор файлов доказательств",
    "Несовпадение manifestLoader в подтверждении",
]:
    if required not in compat_tool:
        fail(f"В проверке «стабилизация доказательств совместимости» отсутствует обязательный компонент: {required}")

# 11b. Усиление совместимости 0.16.11: прерванные загрузки восстанавливаются,
# повреждённые записи кеша изолируются, метаданные Mojang точной версии
# при недоступности сети могут восстанавливаться из проверенного снимка,
# границы архивов и безопасности всегда соблюдаются строго.
compat_hardening = read("cli/cmd/launcher/compatibility_hardening.go")
for required in [
    "resolveVanillaMetadataWithRecovery",
    "восстановление из метаданных latest/snapshot запрещено",
    "quarantineCompatibilityArtifact",
    "fetchVerifiedBytesWithLocalCache",
]:
    if required not in compat_hardening:
        fail(f"0.16.11: отсутствует механизм восстановления при усилении защиты совместимости: {required}")
for required in [
    "inspectVanillaPartial",
    "validateContentRange",
    "Range",
    "Resumed",
    "maxCompatibilityNativeExtract",
    "replaceDirectoryAtomicPortable",
    "Подготовка виртуальных ресурсов",
    "Подготовка ресурсов",
]:
    if required not in vanilla_runtime and required not in stability_go:
        fail(
            f"0.16.11 В усилении совместимости отсутствует механизм кеширования или безопасности: {required}"
        )
for required in [
    "TestDownloadVanillaArtifactResumesVerifiedPartial",
    "TestVanillaMetadataRecoveryExactVersionOnly",
    "TestDownloadVanillaArtifactQuarantinesCorruptCache",
    "TestDownloadVanillaArtifactRepairsCorruptCompletedPartialInSameRun",
    "TestVanillaMetadataRecoveryDoesNotResurrectMissingAuthoritativeVersion",
]:
    if required not in read("cli/cmd/launcher/compatibility_hardening_test.go"):
        fail(f"Отсутствуют регрессионные тесты «усиление совместимости 0.16.11»: {required}")
for required in [
    "java_sha256",
    'schema_version: "1.3"',
    "file_hashes",
    "managed_java_send_with_retry",
    "quarantine_broken_archive",
    "fs::symlink_metadata(path).await",
    "metadata.file_type().is_symlink()",
]:
    if required not in managed_java:
        fail(f"В проверке «усиление управляемой Java 0.16.11» отсутствует обязательный компонент: {required}")


# 12. Выпуск совместимости Minecraft: публикация в производстве требует
# машинно проверяемых свидетельств совместимости той же версии и
# коммита; свидетельства должны входить в подписанный SHA256SUMS.
compat_release = read("cli/cmd/launcher/compatibility_release.go")
release_commands = read("cli/cmd/launcher/release_commands.go")
build_release = read("scripts/release/build-release.sh")
for required in [
    "COMPATIBILITY_TARGETS.json",
    "COMPATIBILITY_MATRIX.json",
    "COMPATIBILITY_CERTIFICATION.json",
    "validateCompatibilityEvidence",
    "verifyCompatibilityCertificationInBundle",
    "all-required-targets-must-pass-actual-client-e2e",
    "evidenceSha256",
]:
    if required not in compat_release:
        fail(f"В проверке «сертификация выпуска на совместимость» отсутствует обязательный компонент: {required}")
for required in [
    'ProductVersion string                       `json:"productVersion,omitempty"`',
    "targetsProductVersion := strings.TrimSpace(targets.ProductVersion)",
    'targetsProductVersion != "" && targetsProductVersion != ver',
    "matrix.ProductVersion != ver",
]:
    if required not in compat_release:
        fail(
            f"Отсутствует требование единого источника VERSION для выпуска совместимости: {required}"
        )
for required in [
    "--compatibility-matrix",
    "--compatibility-targets",
    "--source-commit",
    "Ошибка сертификации совместимости Minecraft",
    "compatibilityCertificationRequired",
]:
    if required not in release_commands:
        fail(f"CLI выпуска не прошёл сертификацию совместимости: {required}")
for required in [
    "LAUNCHER_COMPATIBILITY_MATRIX_FILE",
    "LAUNCHER_SOURCE_COMMIT",
    "release publish-check",
    "Свидетельства сертификации не предоставлены",
]:
    if required not in build_release:
        fail(f"Неполная реализация «сертификация совместимости собранного выпуска»: {required}")
compat_release_tests_path = ROOT / "cli/cmd/launcher/compatibility_release_test.go"
if not compat_release_tests_path.is_file():
    fail("Отсутствуют регрессионные тесты «сертификация выпуска на совместимость»")
compat_release_tests = compat_release_tests_path.read_text(encoding="utf-8")
for required in [
    "TestCompatibilityCertificationAcceptsVersionlessTargetsFromRepositoryContract",
    "TestCompatibilityCertificationRejectsExplicitTargetsVersionMismatch",
    "TestCompatibilityCertificationRejectsMatrixVersionMismatch",
]:
    if required not in compat_release_tests:
        fail(f"Отсутствуют регрессионные тесты «VERSION выпуска совместимости»: {required}")
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    16,
    11,
):
    if (
        "compatibility-hardening-cache-recovery-upstream-failure-security"
        not in compat_release
    ):
        fail(
            "0.16.11 Сертификация выпуска не привязана к политике усиления совместимости"
        )
    if "TestCompatibilityCertificationHardening01611Policy" not in compat_release_tests:
        fail("Отсутствует регрессионный тест «выпуск 0.16.11 с усилением совместимости»")

release_cert_fetch = read("scripts/release/fetch-exact-certifications.py")
for required in [
    "head_sha",
    "резервная публикация запрещена",
    'status": "passed"',
    "archive_download_url",
    "launcher-compatibility-matrix-",
    "launcher-device-trust-matrix-",
    "для точного коммита",
    "ArtifactRedirectHandler",
    "ARTIFACT_REDIRECT_SUFFIXES",
    "Хост перенаправления артефакта не является доверенным",
    "Никогда не пересылайте токен GitHub Bearer",
]:
    if required not in release_cert_fetch:
        fail(f"Неполная реализация «загрузка результатов сертификации точного коммита выпуска»: {required}")
for required in [
    "actions: read",
    "fetch-exact-certifications.py",
    '--commit "$GITHUB_SHA"',
    "LAUNCHER_COMPATIBILITY_MATRIX_FILE",
    "LAUNCHER_DEVICE_TRUST_MATRIX_FILE",
    "external-certifications/compatibility/matrix.json",
    "external-certifications/device-trust/matrix.json",
]:
    if required not in production_release_workflow:
        fail(
            f"промышленный выпуск не ожидает сертификации совместимости и доверия к устройствам для точного коммита: {required}"
        )


# В 0.12.8: кроссплатформенная защита, восстановление и ротация ключей устройств.
key_recovery_gate = read("scripts/smoke/offline/cross-platform-key-recovery.py")
key_recovery_handler = read("services/api/internal/httpapi/device_key_recovery.go")
key_recovery_native = read("apps/desktop/src-tauri/src/device_keys.rs")
key_recovery_desktop = read("apps/desktop/src/main.tsx")
key_recovery_migration_api = read(
    "services/api/internal/dbmigrate/sql/0017_device_key_recovery_rotation.sql"
)
key_recovery_migration_cli = read(
    "cli/internal/dbmigrate/sql/0017_device_key_recovery_rotation.sql"
)
for required in [
    "Launcher Device Key Replacement v1",
    "oldSignature",
    "newSignature",
    "phishing-resistant",
    "ReplaceTrustedDeviceKey",
    "oldFingerprintPermanentTombstone",
]:
    if required not in key_recovery_handler:
        fail(f"В проверке «процедура замены ключа 0.12.8» отсутствует обязательный компонент: {required}")
for required in [
    "hardware_key_label_generation",
    "stage_device_key_replacement",
    "sign_staged_device_replacement",
    "commit_staged_device_key",
    "abort_staged_device_key",
]:
    if required not in key_recovery_native:
        fail(f"В проверке «жизненный цикл подготовленного ключа в нативном модуле 0.12.8» отсутствует обязательный компонент: {required}")
for required in [
    "replaceDesktopDeviceKey",
    "passkeyStepUp",
    "reconcileStagedReplacement",
    "serverCommitted",
]:
    if required not in key_recovery_desktop:
        fail(f"В проверке «процесс замены ключа Desktop 0.12.8» отсутствует обязательный компонент: {required}")
if key_recovery_migration_api != key_recovery_migration_cli:
    fail("Обнаружено несовпадение «0.12.8 миграция API/CLI 0017»")
if (
    "cross-platform-key-recovery.py" not in preflight
    or "scripts/smoke/offline/cross-platform-key-recovery.py" not in ci
):
    fail("Проверка «0.12.8: восстановление ключа» не подключена к предварительным проверкам и CI")


# В 0.12.9: E2E доверенных устройств и публичная матрица доверия. PASS допустим только по
# данным CI того же коммита и запуска; опубликованные цели — правила, а не результаты.
device_trust_targets = read("device-trust/targets.json")
device_trust_matrix = read("scripts/device_trust/matrix.py")
device_trust_workflow = read(".github/workflows/device-trust.yml")
device_trust_e2e = read("e2e/scripts/run-device-trust-e2e.sh")
device_trust_webauthn = read("e2e/scripts/webauthn-test-authenticator.py")
device_trust_native_result = read("e2e/scripts/write-device-trust-native-result.py")
device_trust_gate = read("scripts/smoke/offline/device-trust-e2e-matrix.py")
for required in [
    "postgres-protocol-linux-x64",
    "native-linux",
    "native-windows",
    "native-macos",
    '"required": true',
]:
    if required not in device_trust_targets:
        fail(f"Неполная реализация «0.12.9: публичные целевые платформы доверия к устройству»: {required}")
for forbidden in [
    '"status": "passed"',
    '"status":"passed"',
    '"passed": true',
    '"pass": true',
]:
    if forbidden in device_trust_targets.lower():
        fail("device-trust/targets.json не должен содержать состояние PASS, которое можно изменить вручную")
for required in [
    "verify_result",
    "Отсутствует обязательный результат проверки доверия к устройствам",
    "evidenceSha256",
    "контрольная сумма SHA-256 свидетельства {name} не совпадает",
    "vendorHardwareProvenance",
    "headless-ci-does-not-prove-os-secure-storage-runtime",
    "безопасными именами файлов",
    "точного идентификатора коммита и запуска",
]:
    if required not in device_trust_matrix:
        fail(f"В проверке «сборщик матрицы доверия 0.12.9» отсутствует механизм защиты: {required}")
for required in [
    "db migrate apply",
    "/api/v1/auth/devices/register/begin",
    "/api/v1/auth/refresh",
    "/api/v1/auth/devices/key-rotation/begin",
    "/api/v1/server-bridge/validate-join",
    "/api/v1/server-bridge/servers/dt-e2e-paper/heartbeat",
    "BRIDGE_RELEASE_ALLOWLIST_JSON",
    "bungeeCordSha256",
    "waterfallSha256",
    "bukkitSha256",
    "spigotSha256",
    "foliaSha256",
    "fabricSha256",
    "forgeSha256",
    "neoforgeSha256",
    "bridge_integrity_verified",
    "pluginVersion:$version",
    "pluginSha256:$sha",
    "/api/v1/auth/sessions",
    "/attest/begin",
    "/api/v1/auth/devices/key-recovery/begin",
    "/api/v1/auth/passkeys/register/begin",
    "/api/v1/auth/passkeys/step-up/begin",
    "recoveryPhishingResistantEndToEnd:true",
    "replacement_reason='recover'",
    "launcher_session_or_handoff_missing_or_expired",
    "recovery-replay.json",
    "Повторное использование запроса восстановления после блокировки исходного устройства",
    "purpose='key-recover' AND consumed_at IS NOT NULL",
    "активное исходное устройство не найдено",
    "требуются свидетельства обновления с миграции 0.12.9 до текущей поставляемой",
    '--arg migration "$EXPECTED_CURRENT_MIGRATION"',
    ".upgrade.toMigration==$migration",
    ".upgrade.guardPurposeMigrationSealed==true",
    "секретные данные попали в общедоступные свидетельства",
    'repository:"postgresql"',
]:
    if required not in device_trust_e2e:
        fail(
            f"0.12.9 В PostgreSQL E2E для доверия к устройствам отсутствует механизм Runtime: {required}"
        )
for required in [
    '"--transaction-token=$(jq -er',
    '"--challenge=$(jq -er',
    '"--user-handle=$(jq -er',
]:
    if required not in device_trust_e2e:
        fail(f"Сквозная проверка доверия к устройству передаёт непрозрачные аргументы WebAuthn небезопасно: {required}")
for required in [
    "webauthn.create",
    "webauthn.get",
    "registration_auth_data",
    "assertion_auth_data",
    '"openssl", "dgst", "-sha256", "-sign"',
]:
    if required not in device_trust_webauthn:
        fail(f"Неполная реализация «вспомогательная сквозная проверка WebAuthn для доверия к устройству 0.12.9»: {required}")
for required in [
    "matrix.py plan",
    "runs-on: ${{ matrix.runner }}",
    "run-device-trust-e2e.sh",
    "device_keys::tests",
    "write-device-trust-native-result.py",
    "matrix.py aggregate",
    "GITHUB_SHA",
    "GITHUB_RUN_ID",
    "GITHUB_STEP_SUMMARY",
]:
    if required not in device_trust_workflow:
        fail(f"Неполная реализация «0.12.9: публичный процесс проверки доверия к устройству»: {required}")
for required in [
    "hardware_generation_labels_are_scoped_and_rotate",
    "replacement_payload_is_canonical_and_user_scoped",
    "refresh_payload_binds_session_device_epoch_and_token_hash_without_token_disclosure",
    "attestation_payload_is_hardware_only_and_identity_bound",
]:
    if required not in device_trust_native_result:
        fail(f"Неполная реализация «доказательства доверия к устройству из нативного модуля 0.12.9»: {required}")
if (
    "device-trust-e2e-matrix.py" not in preflight
    or "scripts/smoke/offline/device-trust-e2e-matrix.py" not in ci
):
    fail("Проверка «матрица доверия к устройствам 0.12.9» не подключена к предварительным проверкам и CI")
if "run-device-trust-e2e.sh" not in ci or "RUN_DEVICE_TRUST_E2E" not in preflight:
    fail("0.12.9 Связка строгих производственных E2E-проверок настроена не полностью")
if "Device Trust E2E + public trust matrix 0.12.9+ gate OK" not in device_trust_gate:
    fail("Не завершена реализация «обязательная проверка доверия к устройствам для выпусков 0.12.9+»")


# В 0.12.10: миграция и стабилизация. Обновление строго со схемы 0.12.9 —
# полноценное требование к выпуску, а не просто проверка чистой установки.
stabilization_migration_api = read(
    "services/api/internal/dbmigrate/sql/0018_device_trust_stabilization.sql"
)
stabilization_migration_cli = read(
    "cli/internal/dbmigrate/sql/0018_device_trust_stabilization.sql"
)
stabilization_upgrade_e2e = read("e2e/scripts/run-device-trust-migration-e2e.sh")
stabilization_gate = read(
    "scripts/smoke/offline/device-trust-migration-stabilization.py"
)
if stabilization_migration_api != stabilization_migration_cli:
    fail("Миграция 0018 API/CLI 0.12.10 отличается")
for required in [
    "key-rotate",
    "key-recover",
    "device_challenges_purpose_check",
    "trusted_devices_lifecycle_check",
    "trusted_devices_replacement_shape_check",
    "auth_sessions_device_binding_shape_check",
    "auth_sessions_trusted_device_owner_fk",
    "trusted_devices_replacement_owner_fk",
    "minecraft_sessions_session_owner_fk",
    "minecraft_sessions_device_owner_fk",
    "minecraft_sessions_profile_owner_fk",
    "UPDATE minecraft_sessions SET trusted_device_id=NULL",
    "legacy-device-revoked",
]:
    if required not in stabilization_migration_api:
        fail(f"В проверке «миграция стабилизации 0.12.10» отсутствует обязательный инвариант: {required}")
for required in [
    "схемы 0.12.9 (0001..0017)",
    "0017_device_key_recovery_rotation_0128",
    "0018_device_trust_stabilization_01210",
    "key-rotate",
    "key-recover",
    "неожиданно разрешена привязка сеанса и устройства разных пользователей",
    "неожиданно разрешена ссылка замены для разных пользователей",
    "неожиданно получен снимок устройства Minecraft другого пользователя",
    "migration-stabilization.json",
]:
    if required not in stabilization_upgrade_e2e:
        fail(f"0.12.10 Отсутствует E2E-проверка точного обновления: {required}")
for required in [
    "migrationStabilization01210",
    "migration-upgrade-e2e.json",
    "0018_device_trust_stabilization_01210",
]:
    if required not in device_trust_e2e:
        fail(f"В проверке «0.12.10: публичные свидетельства доверия к устройству» отсутствует обязательный компонент: {required}")
if (
    '"productVersion": "' + VERSION + '"' not in device_trust_targets
    or "migrationStabilization01210" not in device_trust_targets
):
    fail(
        "0.12.10 Публичная политика доверия к устройствам не согласована с VERSION и стабилизацией миграции"
    )
if (
    "migrationStabilization01210" not in device_trust_matrix
    or "стабилизации миграций 0.12.10" not in device_trust_matrix
):
    fail("0.12.10: публичная матрица доверия не содержит свидетельств стабилизации миграции")
if (
    "device-trust-migration-stabilization.py" not in preflight
    or "scripts/smoke/offline/device-trust-migration-stabilization.py" not in ci
):
    fail("Проверка «стабилизация 0.12.10» не подключена к предварительным проверкам и CI")
if (
    "run-device-trust-migration-e2e.sh" not in preflight
    or "run-device-trust-migration-e2e.sh" not in ci
    or "run-device-trust-migration-e2e.sh" not in device_trust_workflow
):
    fail(
        "0.12.10 E2E-проверка точного обновления не подключена к процессам выпуска, CI и публичной политики доверия к устройствам"
    )
if (
    "e2e/device-trust-migration-result/" not in ci
    or "e2e/device-trust-migration-result/" not in device_trust_workflow
):
    fail(
        "0.12.10 Свидетельства миграции не сохраняются процессами CI и публичной политики доверия к устройствам"
    )
if "Device Trust migration + stabilization 0.12.10 gate OK" not in stabilization_gate:
    fail("Не завершена реализация «обязательная проверка стабилизации миграции перед выпуском 0.12.10»")


# В 0.16.1: исправление назначений запросов Guard Attestation в PostgreSQL. Без
# поддержки одноразовых назначений фиксированной SQL-схемой механизм защиты бесполезен.
guard_purpose_migration_api = read(
    "services/api/internal/dbmigrate/sql/0031_guard_attestation_challenge_purposes.sql"
)
guard_purpose_migration_cli = read(
    "cli/internal/dbmigrate/sql/0031_guard_attestation_challenge_purposes.sql"
)
if guard_purpose_migration_api != guard_purpose_migration_cli:
    fail("Обнаружено несовпадение «0.16.1 API/CLI Guard миграция назначения проверочного запроса 0031»")
for required in [
    "device_challenges_purpose_check",
    "guard-attest-v1",
    "guard-launch-v1",
    "key-rotate",
    "key-recover",
]:
    if required not in guard_purpose_migration_api:
        fail(f"В проверке «0.16.1 Guard миграция назначения проверочного запроса» отсутствует обязательный инвариант: {required}")

guard_migration_e2e = read("e2e/scripts/run-device-trust-migration-e2e.sh")
for required in [
    "0031_guard_attestation_challenge_purposes_0161",
    "dtmig-guard-attest",
    "guard-attest-v1",
    "dtmig-guard-launch",
    "guard-launch-v1",
    "guardPurposeMigrationSealed:true",
]:
    if required not in guard_migration_e2e:
        fail(f"В проверке «0.16.1 сквозная проверка PostgreSQL назначения запроса Guard» отсутствует обязательный компонент: {required}")

guard_attestation_backend_0161 = read(
    "services/api/internal/httpapi/guard_attestation.go"
)
for required in [
    "canonicalGuardAttestationTime0134",
    "Truncate(time.Microsecond)",
    "expires := canonicalGuardAttestationTime0134",
    "ticketExpires := canonicalGuardAttestationTime0134",
]:
    if required not in guard_attestation_backend_0161:
        fail(f"В проверке «0.16.1 канонизация отметки времени аттестации Guard» отсутствует обязательный компонент: {required}")


# В 0.18.10: Guard Attestation v2 требует фиксированных назначений запросов и билетов для
# непрерывных свидетельств Windows после запуска и обязательной проверки до входа ServerBridge.
guard_v2_migration_api = read(
    "services/api/internal/dbmigrate/sql/0032_guard_attestation_v2_.sql"
)
guard_v2_migration_cli = read(
    "cli/internal/dbmigrate/sql/0032_guard_attestation_v2_.sql"
)
if guard_v2_migration_api != guard_v2_migration_cli:
    fail("Обнаружено несовпадение «0.18.10 API/CLI миграция аттестации Guard v2 0032»")
for required in [
    "guard-attest-v2",
    "guard-continuous-join-v2",
    "guard-attest-v1",
    "guard-launch-v1",
]:
    if required not in guard_v2_migration_api:
        fail(f"В проверке «0.18.10 миграция аттестации Guard v2» отсутствует обязательный инвариант: {required}")
for required in [
    "0032_guard_attestation_v2_01810",
    "dtmig-guard-attest-v2",
    "guard-attest-v2",
    "dtmig-guard-continuous-v2",
    "guard-continuous-join-v2",
    "guardAttestationV2MigrationSealed:true",
]:
    if required not in guard_migration_e2e:
        fail(f"В проверке «0.18.10 сквозная проверка PostgreSQL аттестации Guard v2» отсутствует обязательный компонент: {required}")
attestation_v2_backend = read(
    "services/api/internal/httpapi/guard_attestation_v2_.go"
)
for required in [
    "validateGuardContinuousEvidence01810",
    "consumeGuardContinuousJoinTicket01810",
    "validateContinuousGuardTicketForMinecraftSession01810",
    "SensorHeartbeatCount != e.GuardHeartbeatCount",
    "guardContinuousMaxStaleness01810",
    '"guardSha256"',
    '"launcherSha256"',
]:
    if required not in attestation_v2_backend:
        fail(f"В проверке «0.18.10 серверный инвариант аттестации Guard v2» отсутствует обязательный компонент: {required}")
attestation_v2_bridge = read("services/api/internal/httpapi/server_bridge.go")
for required in [
    "continuousGuardRequiredForJoin01810",
    "validateContinuousGuardTicketForMinecraftSession01810",
    "Политика непрерывной аттестации Guard v2 недоступна",
]:
    if required not in attestation_v2_bridge:
        fail(f"В проверке «0.18.10 ServerBridge непрерывная привязка подтверждений» отсутствует обязательный компонент: {required}")
attestation_v2_runtime = read("runtime/runtime/src/windows_attestation_v2.rs")
for required in [
    "collect_windows_continuous_evidence_v2",
    "guard/windows-continuous-evidence/v2",
    "build_windows_attestation_v2",
]:
    if required not in attestation_v2_runtime:
        fail(f"В проверке «0.18.10 инвариант среды исполнения аттестации Guard v2» отсутствует обязательный компонент: {required}")
if (
    "guard-attestation-v2-.py" not in preflight
    or "guard-attestation-v2-.py" not in ci
):
    fail("Проверка «0.18.10 Guard Attestation v2 обязательная проверка: gate» не подключена к предварительным проверкам и CI")

# В 0.13.2: свидетельства целостности Guard Windows v1 собирает отдельный
# Guard-процесс и аутентифицирует через существующий локальный IPC-сеанс.
integrity_0132 = read("runtime/runtime/src/integrity.rs")
guard_0132 = read("runtime/runtime/src/guard_ipc.rs")
desktop_0132 = read("apps/desktop/src-tauri/src/main.rs")
integrity_gate_0132 = read("scripts/smoke/offline/guard-integrity-evidence.py")
for required in [
    "WinVerifyTrust",
    "GetProcessMitigationPolicy",
    "QueryFullProcessImageNameW",
    "CreateToolhelp32Snapshot",
    "module_set_sha256",
    "recompute_evidence_sha256",
    "observed_parent_pid",
    "guard/windows-integrity-evidence/v1",
]:
    if required not in integrity_0132:
        fail(f"В проверке «0.13.2 подтверждения целостности Windows» отсутствует необходимый механизм: {required}")
for required in [
    "integrity-evidence",
    "integrity_session_proof",
    "collect_windows_integrity_evidence",
]:
    if required not in guard_0132:
        fail(f"В проверке «0.13.2 аутентифицированный IPC целостности» отсутствует обязательный компонент: {required}")
if (
    "Запуск заблокирован: подтверждение целостности Guard v1 для Windows недоступно"
    not in desktop_0132
):
    fail("0.13.2: запуск Desktop не блокируется при отказе сбора свидетельств целостности")
if (
    "guard-integrity-evidence.py" not in preflight
    or "guard-integrity-evidence.py" not in ci
):
    fail("Проверка «0.13.2 обязательная проверка подтверждений целостности» не подключена к предварительным проверкам и CI")
if "Integrity Evidence v1 gate OK" not in integrity_gate_0132:
    fail("Не завершена реализация «0.13.2 обязательная проверка подтверждений целостности»")

# В 0.13.3: контроль политик процесса и выполнения Guard Windows. Защитные
# меры Guard применяются до Tokio; Java запускается приостановленной внутри
# Job Object с запретом выхода и принудительным завершением при закрытии.
policy_0133 = read("runtime/runtime/src/windows_policy.rs")
guard_0133 = read("runtime/runtime/src/guard_ipc.rs")
supervisor_0133 = read("runtime/runtime/src/supervisor.rs")
desktop_0133 = read("apps/desktop/src-tauri/src/main.rs")
policy_gate_0133 = read("scripts/smoke/offline/guard-process-policy.py")
for required in [
    "SetProcessMitigationPolicy",
    "GetProcessMitigationPolicy",
    "CreateJobObjectW",
    "SetInformationJobObject",
    "AssignProcessToJobObject",
    "IsProcessInJob",
    "QueryInformationJobObject",
    "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION",
    "CREATE_SUSPENDED",
    "ResumeThread",
]:
    if required not in policy_0133:
        fail(f"В проверке «0.13.3 политика среды выполнения и процессов Windows» отсутствует необходимый механизм: {required}")
for required in [
    "process-policy",
    "process_policy_enforced",
    "validate_guard_process_policy",
]:
    if required not in guard_0133:
        fail(f"В проверке «0.13.3 аутентифицированный IPC политики процессов» отсутствует обязательный компонент: {required}")
for required in [
    "prepare_runtime_command",
    "enforce_runtime_process",
    "runtime_policy: Some(runtime_policy)",
]:
    if required not in supervisor_0133:
        fail(f"В проверке «0.13.3 применение политики наблюдателя среды исполнения» отсутствует обязательный компонент: {required}")
if (
    "Запуск заблокирован: не удалось проверить политику процессов Guard для Windows"
    not in desktop_0133
):
    fail("0.13.3: запуск Desktop не блокируется при отказе проверки политики процессов")
if (
    "guard-process-policy.py" not in preflight
    or "guard-process-policy.py" not in ci
):
    fail("Проверка «0.13.3 обязательная проверка политики процессов» не подключена к предварительным проверкам и CI")
if "runtime/process policy 0.13.3 gate OK" not in policy_gate_0133:
    fail("Не завершена реализация «0.13.3 обязательная проверка политики процессов перед выпуском»")


# В 0.13.9: кроссплатформенная CI-матрица Guard и сертификация выпуска.
# Данные берутся из CI-артефактов точного коммита Linux/Windows/macOS;
# publish-check повторно хеширует те же артефакты пакета.
guard_targets_0139 = read("guard-ci/targets.json")
guard_matrix_0139 = read("scripts/guard_ci/matrix.py")
guard_stage_0139 = read("scripts/guard_ci/stage_release.py")
guard_release_0139 = read("cli/cmd/launcher/guard_ci_release.go")
guard_gate_0139 = read("scripts/smoke/offline/guard-ci-release-certification.py")
build_release_0139 = read("scripts/release/build-release.sh")
for required in [
    '"productVersion": "' + VERSION + '"',
    '"id": "guard-linux-amd64"',
    '"id": "guard-windows-amd64"',
    '"id": "guard-macos-universal"',
    '"required": true',
    '"guardRelease0139"',
    '"artifactHashesVerified"',
]:
    if required not in guard_targets_0139:
        fail(f"Неполная реализация «0.13.9 целевые платформы CI Guard»: {required}")
for required in [
    '"commit"',
    '"runId"',
    "evidenceSha256",
    "artifactHashesVerified",
    "vendorSigningProvenance",
    "not-certified-by-ci",
    "command_aggregate",
]:
    if required not in guard_matrix_0139:
        fail(f"Неполная реализация «0.13.9 Guard CI проверка матрицы»: {required}")
for required in [
    "copy_verified",
    "os.replace",
    "sha256_file",
    "точно соответствующих артефактов Guard, сертифицированных CI",
    "Отсутствуют сертифицированные артефакты платформ",
]:
    if required not in guard_stage_0139:
        fail(f"Неполная реализация «0.13.9 подготовка точных артефактов»: {required}")
for required in [
    "GUARD_CI_TARGETS.json",
    "GUARD_CI_MATRIX.json",
    "GUARD_CI_CERTIFICATION.json",
    "verifyGuardCICertificationInBundle",
    "verifyGuardCIArtifactsInDir",
    "all-required-cross-platform-guard-targets-pass-exact-commit-and-release-artifact-hashes",
]:
    if required not in guard_release_0139:
        fail(f"Неполная реализация «0.13.9 обязательная сертификация выпуска»: {required}")
for required in [
    "LAUNCHER_GUARD_CI_MATRIX_FILE",
    "LAUNCHER_GUARD_CI_TARGETS_FILE",
    "LAUNCHER_GUARD_PLATFORM_ARTIFACTS_DIR",
    "scripts/guard_ci/stage_release.py",
]:
    if required not in build_release_0139:
        fail(f"Неполная реализация «0.13.9 сертификация Guard при сборке выпуска»: {required}")
for required in [
    "guard-ci-release-certification.py",
    "Guard CI matrix",
    "guard-ci-linux-amd64",
    "guard-ci-windows-amd64",
    "guard-ci-macos-universal",
]:
    if required not in ci and required != "Guard CI matrix":
        fail(f"В проверке «0.13.9 подключение матрицы CI» отсутствует обязательный компонент: {required}")
if "guard-certification:" not in ci:
    fail("Отсутствует «0.13.9 aggregate Guard certification CI job»")
if (
    "guard-ci-release-certification.py" not in preflight
    or "guard-ci-release-certification.py" not in ci
):
    fail("Проверка «0.13.9 Guard сертификация выпуска gate» не подключена к предварительным проверкам и CI")
if "cross-platform Guard CI matrix + release certification gate" not in guard_gate_0139:
    fail("Не завершена реализация «0.13.9 обязательная проверка Guard перед выпуском»")
if not (ROOT / "cli/cmd/launcher/guard_ci_release_test.go").is_file():
    fail("Отсутствуют регрессионные тесты «0.13.9 Guard сертификация выпуска»")


# В 0.14.2: криптографические идентичности узлов. Привилегированный трафик
# ServerBridge подписывается локальным Ed25519-ключом узла; бэкенд хранит
# только публичные данные и одноразовые nonce, контролируемые PostgreSQL.
if tuple(int(p) for p in VERSION.split(".")[:3]) >= (0, 14, 2):
    crypto_migration_0142 = read(
        "services/api/internal/dbmigrate/sql/0022_serverbridge_crypto_node_identities.sql"
    )
    crypto_identity_0142 = read(
        "services/api/internal/httpapi/server_bridge_identity.go"
    )
    crypto_repo_0142 = read("services/api/internal/repository/server_bridge_v2.go")
    crypto_java_identity_0142 = read(
        "plugins/bridge-common/src/main/java/ru/launcher/bridge/common/NodeIdentity.java"
    )
    crypto_java_client_0142 = read(
        "plugins/bridge-common/src/main/java/ru/launcher/bridge/common/LauncherApiClient.java"
    )
    crypto_gate_0142 = read(
        "scripts/smoke/offline/serverbridge-crypto-node-identities.py"
    )
    for required in [
        "server_bridge_node_nonces_v2",
        "identity-enrollment-required",
        "key_fingerprint",
        "identity_epoch",
    ]:
        if required not in crypto_migration_0142:
            fail(f"Неполная реализация «0.14.2 криптографическая идентификация узла migration»: {required}")
    for required in [
        "ed25519.Verify",
        "serverbridge_node_nonce_replayed",
        "ConsumeServerBridgeNodeNonce",
        "subtle.ConstantTimeCompare",
    ]:
        if required not in crypto_identity_0142:
            fail(f"Неполная реализация «0.14.2 аутентификация узла с подписью»: {required}")
    for required in [
        "RotateServerBridgeNodeIdentity",
        "server_bridge_node_nonces_v2",
        '"replayProtection": "postgresql-single-use-nonce"',
    ]:
        if required not in crypto_repo_0142:
            fail(f"Неполная реализация «0.14.2 репозиторий идентификаторов узлов PostgreSQL»: {required}")
    for required in [
        'KeyPairGenerator.getInstance("Ed25519")',
        "privateKeyPkcs8",
        "rw-------",
    ]:
        if required not in crypto_java_identity_0142:
            fail(f"Неполная реализация «0.14.2 жизненный цикл закрытого ключа узла плагина»: {required}")
    for required in [
        "Launcher-ServerBridge-Node-v1",
        "X-Launcher-Node-Signature",
        "identity.sign(canonical)",
    ]:
        if required not in crypto_java_client_0142:
            fail(f"Неполная реализация «0.14.2 подпись запросов плагина»: {required}")
    if "X-Launcher-Server-Token" in crypto_java_client_0142:
        fail("0.14.2: плагин по-прежнему использует общую bearer-аутентификацию ServerBridge")
    if (
        "serverbridge-crypto-node-identities.py" not in preflight
        or "serverbridge-crypto-node-identities.py" not in ci
    ):
        fail("Проверка «0.14.2: криптографическая идентичность узла» не подключена к предварительным проверкам и CI")
    if (
        "run-serverbridge-crypto-identity-migration-e2e.sh" not in preflight
        or "run-serverbridge-crypto-identity-migration-e2e.sh" not in ci
    ):
        fail(
            "0.14.2 Проверка E2E точной миграции 0.14.1 → 0.14.2 не подключена к предварительным проверкам и CI"
        )
    crypto_migration_e2e_0142 = read(
        "e2e/scripts/run-serverbridge-crypto-identity-migration-e2e.sh"
    )
    for forbidden in ["identity-enrollment-required||||||0||||t|t", 'invalidated|t"']:
        if forbidden in crypto_migration_e2e_0142:
            fail(
                f"0.14.2 E2E миграции сравнивает логическое значение PostgreSQL ::text с устаревшим значением: {forbidden}"
            )
    for required in [
        "identity-enrollment-required||||||0||||true|true",
        "invalidated|true",
    ]:
        if required not in crypto_migration_e2e_0142:
            fail(
                f"0.14.2 В E2E миграции отсутствует проверка логического значения PostgreSQL: {required}"
            )
    if "Cryptographic Node Identities gate" not in crypto_gate_0142:
        fail("Не завершена реализация «0.14.2 обязательная проверка криптографической идентификации перед выпуском»")

# В 0.14.3: одноразовые билеты входа. Разрешение привязано к идентичности,
# атомарно используется единожды и содержит сохраняемое доказательство погашения.
if tuple(int(p) for p in VERSION.split(".")[:3]) >= (0, 14, 3):
    ticket_migration_0143 = read(
        "services/api/internal/dbmigrate/sql/0023_one_time_join_tickets.sql"
    )
    ticket_helper_0143 = read(
        "services/api/internal/httpapi/server_bridge_join_tickets.go"
    )
    ticket_repo_0143 = read("services/api/internal/repository/server_bridge_v2.go")
    minecraft_repo_0143 = read("services/api/internal/repository/postgres.go")
    ticket_gate_0143 = read(
        "scripts/smoke/offline/serverbridge-one-time-join-tickets.py"
    )
    for required in [
        "issued_identity_epoch",
        "issued_key_fingerprint",
        "redeemed_nonce_hash",
        "DELETE FROM minecraft_joins",
        "minecraft_joins_0143_terminal_check",
    ]:
        if required not in ticket_migration_0143:
            fail(f"Неполная реализация «0.14.3 миграция одноразового подключения»: {required}")
    for required in [
        "make([]byte, 24)",
        "rand.Read(buf)",
        '"jt_" + base64.RawURLEncoding.EncodeToString(buf)',
    ]:
        if required not in ticket_helper_0143:
            fail(f"Неполная реализация «0.14.3 генерация билетов криптографически стойким генератором»: {required}")
    for required in [
        "ConsumeServerBridgeJoinTicket",
        "j.ticket_version=2",
        "j.issued_identity_epoch=$3",
        "redeemed_nonce_hash",
    ]:
        if required not in ticket_repo_0143:
            fail(f"Неполная реализация «0.14.3 atomic ServerBridge redemption»: {required}")
    for required in ["ConsumeMinecraftJoin", "status='consumed'", "status='active'"]:
        if required not in minecraft_repo_0143:
            fail(f"Неполная реализация «0.14.3 репозиторий одноразового использования Yggdrasil»: {required}")
    if (
        "serverbridge-one-time-join-tickets.py" not in preflight
        or "serverbridge-one-time-join-tickets.py" not in ci
    ):
        fail("Проверка «0.14.3: одноразовый билет подключения» не подключена к предварительным проверкам и CI")
    if (
        "run-one-time-join-ticket-migration-e2e.sh" not in preflight
        or "run-one-time-join-ticket-migration-e2e.sh" not in ci
    ):
        fail(
            "0.14.3 Проверка E2E точной миграции 0.14.2 → 0.14.3 не подключена к предварительным проверкам и CI"
        )
    ticket_migration_e2e_0143 = read(
        "e2e/scripts/run-one-time-join-ticket-migration-e2e.sh"
    )
    for forbidden in ["invalidated|t|", "|t|64"]:
        if forbidden in ticket_migration_e2e_0143:
            fail(
                f"0.14.3 E2E миграции сравнивает логическое значение PostgreSQL ::text с устаревшим значением: {forbidden}"
            )
    for required in ["invalidated|true|", "|true|64"]:
        if required not in ticket_migration_e2e_0143:
            fail(
                f"0.14.3 В E2E миграции отсутствует проверка логического значения PostgreSQL: {required}"
            )
    if "One-Time Join Tickets gate" not in ticket_gate_0143:
        fail("Не завершена реализация «0.14.3 обязательная проверка одноразовых билетов подключения перед выпуском»")


# В 0.15.1: производственная поставка начинается с инвентаря, сформированного по
# настоящим байтам пакета. Псевдонимы платформ и архитектур нормализованы в коде;
# проверка выпуска заново хеширует каждый артефакт с отказом при ошибке.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    15,
    1,
):
    delivery_0151 = read("cli/cmd/launcher/delivery_manifest.go")
    release_0151 = read("cli/cmd/launcher/release_commands.go")
    delivery_gate_0151 = read(
        "scripts/smoke/offline/delivery-manifest-platform-architecture.py"
    )
    for required in [
        "DELIVERY_MANIFEST.json",
        "normalizeDeliveryPlatform",
        "normalizeDeliveryArchitecture",
        "verifyDeliveryManifest0151",
        "resolveDeliveryArtifacts0151",
        "Контрольная сумма или размер артефакта поставки",
    ]:
        if required not in delivery_0151:
            fail(f"Неполная реализация «0.15.1 реализация доставки»: {required}")
    for required in [
        "writeDeliveryManifest0151(out, ver)",
        "verifyDeliveryManifest0151(out, ver)",
        "delivery-manifest-platform-architecture",
    ]:
        if required not in release_0151:
            fail(f"Неполная реализация «0.15.1 интеграция выпуска»: {required}")
    if "DELIVERY_MANIFEST.json" not in read(
        "scripts/smoke/release-required/release-bundle.sh"
    ):
        fail("0.15.1: проверка публикации не требует DELIVERY_MANIFEST.json")
    if (
        "delivery-manifest-platform-architecture.py" not in preflight
        or "delivery-manifest-platform-architecture.py" not in ci
    ):
        fail("Проверка «0.15.1 обязательная проверка доставки» не подключена к предварительным проверкам и CI")
    if "Delivery Manifest + platform/architecture gate: OK" not in delivery_gate_0151:
        fail("Не завершена реализация «0.15.1 обязательная поставка gate»")
    if not (ROOT / "cli/cmd/launcher/delivery_manifest_test.go").is_file():
        fail("Отсутствуют регрессионные тесты «0.15.1 delivery»")


# В 0.15.3: производственная поставка Linux определяется нативными пакетами двух архитектур.
# x64 и ARM64 собираются на соответствующих агентах Linux, проверяются как ELF64,
# упаковываются детерминированно и связываются с DELIVERY_MANIFEST.json до публикации.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    15,
    3,
):
    linux_delivery_0153 = read("cli/cmd/launcher/linux_delivery.go")
    linux_builder_0153 = read("scripts/release/build-linux-production.sh")
    linux_packager_0153 = read("scripts/release/linux-package.py")
    linux_release_0153 = read("scripts/release/build-release.sh")
    linux_gate_0153 = read(
        "scripts/smoke/offline/linux-x64-arm64-production-packages.py"
    )
    release_bundle_0153 = read("scripts/smoke/release-required/release-bundle.sh")
    for required in [
        "LINUX_PRODUCTION_EVIDENCE.json",
        "GUARD_RELEASE_ALLOWLIST_LINUX_DELIVERY.json",
        "inspectLinuxELFBytes0153",
        "EM_X86_64",
        "EM_AARCH64",
        "verifyLinuxPackageArchive0153",
        "verifyLinuxProductionEvidence0153",
    ]:
        if required not in linux_delivery_0153:
            fail(f"Неполная реализация «0.15.3 Linux проверка поставки»: {required}")
    for required in [
        'ARCH="x64"',
        'ARCH="arm64"',
        "launcher-cli-linux-${ARCH}",
        "launcher-api-linux-${ARCH}",
        "launcher-desktop-linux-${ARCH}",
        "guard-linux-${ARCH}",
        "runtime-linux-${ARCH}",
        "linux-package.py",
    ]:
        if required not in linux_builder_0153:
            fail(f"Неполная реализация «0.15.3 native Linux builder»: {required}")
    for required in [
        "gzip.GzipFile",
        "mtime=0",
        "LINUX_PACKAGE_MANIFEST_",
        "для рабочего пакета требуется ELF64 с порядком байтов от младшего к старшему",
    ]:
        if required not in linux_packager_0153:
            fail(f"Неполная реализация «0.15.3 deterministic Linux packager»: {required}")
    for required in [
        "LAUNCHER_LINUX_PRODUCTION_ARTIFACTS_DIR",
        "LINUX_DUAL_ARCH_REQUIRED",
        "launcher-linux-${arch}-${VERSION}.tar.gz",
    ]:
        if required not in linux_release_0153:
            fail(f"Неполная реализация «0.15.3 подготовка выпуска»: {required}")
    for required in [
        "linux-production:",
        "ubuntu-24.04-arm",
        "build-linux-production.sh",
    ]:
        if required not in ci:
            fail(f"Неполная реализация «0.15.3 Linux native CI matrix»: {required}")
    if "LAUNCHER_LINUX_PRODUCTION_ARTIFACTS_DIR" not in production_release_workflow:
        fail("Отсутствует подключение «0.15.3 подготовка промышленного выпуска Linux»")
    for required in [
        "LINUX_PRODUCTION_EVIDENCE.json",
        "LINUX_PACKAGE_MANIFEST_X64.json",
        "LINUX_PACKAGE_MANIFEST_ARM64.json",
    ]:
        if required not in release_bundle_0153:
            fail(f"Неполная реализация «0.15.3 комплект выпуска gate»: {required}")
    if (
        "linux-x64-arm64-production-packages.py" not in preflight
        or "linux-x64-arm64-production-packages.py" not in ci
    ):
        fail("Проверка «0.15.3 пакет Linux для двух архитектур gate» не подключена к предварительным проверкам и CI")
    if "Linux x64 + ARM64 production packages gate: OK" not in linux_gate_0153:
        fail("Не завершена реализация «0.15.3 обязательная проверка: промышленный пакет Linux gate»")
    if not (ROOT / "cli/cmd/launcher/linux_delivery_test.go").is_file():
        fail("Отсутствуют регрессионные тесты «0.15.3 поставка Linux»")


# В 0.15.4: производственная поставка macOS требует тонких пакетов двух архитектур, Developer ID
# и нотариального заверения Apple. Ad-hoc подпись допустима только для CI; публикация требует
# подтверждённой нотариализации, прикреплённого билета и проверки Gatekeeper для x64 и ARM64.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    15,
    4,
):
    macos_delivery_0154 = read("cli/cmd/launcher/macos_delivery.go")
    macos_builder_0154 = read("scripts/release/build-macos-production.sh")
    macos_packager_0154 = read("scripts/release/macos-package.py")
    macos_release_0154 = read("scripts/release/build-release.sh")
    macos_gate_0154 = read("scripts/smoke/offline/notarized-macos-x64-arm64-.py")
    macos_workflow_0154 = read(".github/workflows/macos-production-delivery.yml")
    release_bundle_0154 = read("scripts/smoke/release-required/release-bundle.sh")
    for required in [
        "MACOS_NOTARIZATION_EVIDENCE.json",
        "GUARD_RELEASE_ALLOWLIST_MACOS_DELIVERY.json",
        "CPU_TYPE_X86_64",
        "CPU_TYPE_ARM64",
        "LC_CODE_SIGNATURE",
        "verifyMacOSPackageArchive0154",
        "verifyMacOSNotarizationEvidence0154",
        "подпись Developer ID и нотариальное заверение Apple",
        "stapler",
        "Gatekeeper",
    ]:
        if required not in macos_delivery_0154:
            fail(f"Неполная реализация «0.15.4 macOS проверка поставки»: {required}")
    for required in [
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
        "Developer ID Application",
        "--options runtime",
        "notarytool submit",
        "stapler staple",
        "stapler validate",
        "spctl --assess",
    ]:
        if required not in macos_builder_0154:
            fail(f"Неполная реализация «0.15.4 сборщик промышленного выпуска macOS»: {required}")
    for required in [
        "MACOS_PACKAGE_MANIFEST_",
        "MACOS_NOTARIZATION_EVIDENCE.json",
        "GUARD_RELEASE_ALLOWLIST_MACOS_DELIVERY.json",
        "Accepted",
    ]:
        if required not in macos_packager_0154:
            fail(f"Неполная реализация «0.15.4 упаковщик и генератор подтверждений macOS»: {required}")
    for required in [
        "LAUNCHER_MACOS_PRODUCTION_ARTIFACTS_DIR",
        "MACOS_DUAL_ARCH_REQUIRED",
        "MACOS_NOTARIZATION_EVIDENCE.json",
    ]:
        if required not in macos_release_0154:
            fail(f"Неполная реализация «0.15.4 подготовка выпуска»: {required}")
    for required in [
        "MACOS_DEVELOPER_ID_P12_BASE64",
        "APPLE_NOTARY_PRIVATE_KEY_BASE64",
        "notarytool store-credentials",
        "verify-macos --bundle",
        "--production",
    ]:
        if required not in macos_workflow_0154:
            fail(f"Неполная реализация «0.15.4 процесс нотариального заверения промышленного выпуска»: {required}")
    for required in [
        "MACOS_NOTARIZATION_EVIDENCE.json",
        "MACOS_PACKAGE_MANIFEST_X64.json",
        "MACOS_PACKAGE_MANIFEST_ARM64.json",
        "macos-x64.zip",
        "macos-arm64.zip",
    ]:
        if required not in release_bundle_0154:
            fail(f"Неполная реализация «0.15.4 комплект выпуска gate»: {required}")
    if (
        "notarized-macos-x64-arm64-.py" not in preflight
        or "notarized-macos-x64-arm64-.py" not in ci
    ):
        fail("Проверка «0.15.4 нотаризация macOS gate» не подключена к предварительным проверкам и CI")
    if "notarized macOS x64 + ARM64 gate: OK" not in macos_gate_0154:
        fail("Не завершена реализация «0.15.4 обязательная проверка: нотаризация macOS gate»")
    if not (ROOT / "cli/cmd/launcher/macos_delivery_test.go").is_file():
        fail("Отсутствуют регрессионные тесты «0.15.4 поставка macOS»")


# В 0.15.5: распространение управляемых JRE — собственная поставка для шести
# целей. Байты выпуска точно соответствуют архивам Temurin; Runtime до
# использования проверяет закреплённый манифест, хеш, размер и среду Java.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    15,
    5,
):
    jre_delivery_0155 = read("cli/cmd/launcher/managed_jre_delivery.go")
    jre_builder_0155 = read("scripts/release/managed-jre-distribution.py")
    jre_runtime_0155 = read("runtime/runtime/src/managed_java.rs")
    jre_release_0155 = read("scripts/release/build-release.sh")
    jre_gate_0155 = read("scripts/smoke/offline/managed-jre-distribution.py")
    jre_workflow_0155 = read(".github/workflows/managed-jre-production-delivery.yml")
    release_bundle_0155 = read("scripts/smoke/release-required/release-bundle.sh")
    for required in [
        "MANAGED_JRE_MANIFEST.json",
        "MANAGED_JRE_EVIDENCE.json",
        "exact-vendor-archive-sha256",
        "inspectWindowsPEBytes0152",
        "inspectLinuxELFBytes0153",
        "inspectMacOSMachOBytes0154",
        "verifyManagedJREDistribution0155",
        "managed-jre",
    ]:
        if required not in jre_delivery_0155:
            fail(f"Неполная реализация «0.15.5 Managed JRE verifier»: {required}")
    for required in [
        "https://api.adoptium.net/v3",
        '"image_type": "jre"',
        '"jvm_impl": "hotspot"',
        '"vendor": "eclipse"',
        "download_exact",
        "sourceSha256",
        "MANAGED_JRE_EVIDENCE.json",
    ]:
        if required not in jre_builder_0155:
            fail(f"Неполная реализация «0.15.5 Managed JRE builder»: {required}")
    for required in [
        "ensure_managed_java_from_distribution",
        "LAUNCHER_MANAGED_JRE_MANIFEST",
        "LAUNCHER_MANAGED_JRE_MANIFEST_SHA256",
        "точный SHA-256 архива поставщика",
        "ensure_managed_archive",
        "javaEntry управляемой JRE не указывает на bin/java",
    ]:
        if required not in jre_runtime_0155:
            fail(f"Неполная реализация «0.15.5 Runtime Managed JRE consumer»: {required}")
    for required in [
        "LAUNCHER_MANAGED_JRE_ARTIFACTS_DIR",
        "MANAGED_JRE_REQUIRED",
        "MANAGED_JRE_MANIFEST.json",
        "launcher-jre-temurin21-",
    ]:
        if required not in jre_release_0155:
            fail(f"Неполная реализация «0.15.5 release JRE staging»: {required}")
    for required in [
        "Промышленная поставка управляемой JRE",
        "managed-jre-distribution.py",
        "delivery verify-jre",
    ]:
        if required not in jre_workflow_0155:
            fail(f"Неполная реализация «0.15.5 процесс промышленного выпуска управляемой JRE»: {required}")
    for required in [
        "managed-jre-production:",
        "Управляемая Java II — сквозные проверки Java 8/16/17/21/25 и поставка Temurin 21",
        "Загрузить промышленные артефакты управляемой JRE для точного коммита",
        "name: launcher-managed-jre-${{ github.sha }}",
    ]:
        if required not in ci:
            fail(f"Неполная реализация «0.15.5 основная сертификация управляемой JRE»: {required}")
    for required in [
        "Скачать производственные артефакты управляемой JRE для шести платформ",
        "path: managed-jre-artifacts",
        "LAUNCHER_MANAGED_JRE_ARTIFACTS_DIR: ${{ github.workspace }}/managed-jre-artifacts",
    ]:
        if required not in production_release_workflow:
            fail(
                f"0.15.5 Подготовка управляемой JRE для промышленного выпуска не завершена: {required}"
            )
    for required in [
        "MANAGED_JRE_MANIFEST.json",
        "MANAGED_JRE_EVIDENCE.json",
        "launcher-jre-temurin21-windows-x64",
        "launcher-jre-temurin21-windows-arm64",
        "launcher-jre-temurin21-linux-x64",
        "launcher-jre-temurin21-linux-arm64",
        "launcher-jre-temurin21-macos-x64",
        "launcher-jre-temurin21-macos-arm64",
    ]:
        if required not in release_bundle_0155:
            fail(f"Неполная реализация «0.15.5 комплект выпуска JRE gate»: {required}")
    if (
        "managed-jre-distribution.py" not in preflight
        or "managed-jre-distribution.py" not in ci
    ):
        fail("Проверка «0.15.5 Managed JRE gate» не подключена к предварительным проверкам и CI")
    if "Managed JRE Distribution gate: OK" not in jre_gate_0155:
        fail("Не завершена реализация «0.15.5 обязательная проверка: Managed JRE Distribution gate»")
    if not (ROOT / "cli/cmd/launcher/managed_jre_delivery_test.go").is_file():
        fail("Отсутствуют регрессионные тесты «0.15.5 Managed JRE»")


# В 0.16.5: Managed Java II должен реально разрешать, устанавливать и
# кешировать Java 8/16/17/21/25. Для Java 16 требуется исторический GA, а
# не объявление текущего выпуска; путь фактической среды проверяется в CI.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    16,
    5,
):
    managed_java_0165 = read("runtime/runtime/src/managed_java.rs")
    managed_java_cli_0165 = read("runtime/runtime/src/bin/runtime.rs")
    managed_java_e2e_0165 = read("e2e/scripts/run-managed-java-II-e2e.sh")
    managed_java_gate_0165 = read("scripts/smoke/offline/managed-java-II.py")
    release_commands_0165 = read("cli/cmd/launcher/release_commands.go")
    release_builder_0165 = read("scripts/release/build-release.sh")
    release_bundle_0165 = read("scripts/smoke/release-required/release-bundle.sh")
    for required in [
        "MANAGED_JAVA_MAJORS: [u32; 5] = [8, 16, 17, 21, 25]",
        "assets/latest/{major}/hotspot",
        "assets/feature_releases/{major}/ga",
        'for image_type in ["jre", "jdk"]',
        "validate_managed_java_major",
        "ensure_managed_archive",
        "validate_installed_runtime",
    ]:
        if required not in managed_java_0165:
            fail(f"Неполная реализация «0.16.5 Managed Java II runtime»: {required}")
    if "--major <8|16|17|21|25>" not in managed_java_cli_0165:
        fail("0.16.5: CLI Managed Java II не предоставляет все сертифицированные основные версии Java")
    for required in [
        "for major in 8 16 17 21 25",
        "java ensure",
        "MANAGED_JAVA_II_EVIDENCE.json",
    ]:
        if required not in managed_java_e2e_0165:
            fail(f"Неполная реализация «0.16.5 Managed Java II E2E»: {required}")
    for required in [
        "Провести промышленные сквозные тесты управляемой Java II на Java 8, 16, 17, 21 и 25",
        "run-managed-java-II-e2e.sh",
        "MANAGED_JAVA_II_EVIDENCE.json",
    ]:
        if required not in ci:
            fail(f"Неполная реализация «0.16.5 Managed Java II CI wiring»: {required}")
    if (
        "managed-java-II.py" not in preflight
        or "managed-java-II.py" not in ci
    ):
        fail("Проверка «0.16.5 Managed Java II gate» не подключена к предварительным проверкам и CI")
    if "managed-java-II-8-16-17-21-25" not in release_commands_0165:
        fail("0.16.5: сертификация выпуска не требует Managed Java II")
    if "MANAGED_JAVA_II_EVIDENCE.json" not in release_builder_0165:
        fail("0.16.5: пакет выпуска не включает подготовленные свидетельства Managed Java II")
    if "MANAGED_JAVA_II_EVIDENCE.json" not in release_bundle_0165:
        fail(
            "0.16.5 Проверка обязательных артефактов выпуска не требует свидетельство Managed Java II"
        )
    if "Managed Java II gate: OK" not in managed_java_gate_0165:
        fail("Не завершена реализация «0.16.5 обязательная проверка: Managed Java II gate»")


# В 0.16.6: Vanilla с Java 16/17 проверяется настоящими материализатором и средой
# исполнения, а также сертификацией реального клиента, не только метками совместимости.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    16,
    6,
):
    vanilla_0166 = read("cli/cmd/launcher/vanilla_runtime.go")
    vanilla_tests_0166 = read("cli/cmd/launcher/vanilla_runtime_test.go")
    runtime_0166 = read("runtime/runtime/src/compatibility.rs")
    matrix_0166 = read("scripts/compatibility/matrix.py")
    matrix_tests_0166 = read("scripts/compatibility/test_matrix.py")
    targets_0166 = read("compatibility/targets.json")
    release_0166 = read("cli/cmd/launcher/compatibility_release.go")
    release_tests_0166 = read("cli/cmd/launcher/compatibility_release_test.go")
    for required in [
        "expectedJavaMajorForVanilla0166",
        "метаданные Mojang не содержат javaVersion.majorVersion",
        "Java не соответствует метаданным Mojang",
        "javaMajorFromVersion(selectedID",
    ]:
        if required not in vanilla_0166:
            fail(f"Неполная реализация «0.16.6 точный путь Java в механизме подготовки Vanilla»: {required}")
    for required in [
        "expected_java_major_for_vanilla_0166",
        "resolved_java_major_version(&merged)?",
        "версия Java не соответствует метаданным Mojang",
        "0.16.6 требуется точная версия Java",
    ]:
        if required not in runtime_0166:
            fail(f"Неполная реализация «0.16.6 Runtime exact-Java path»: {required}")
    for target in [
        "vanilla-1.17.1-linux-x64",
        "vanilla-1.18.2-linux-x64",
        "vanilla-1.19.4-linux-x64",
        "vanilla-1.20.1-linux-x64",
        "vanilla-1.20.2-linux-x64",
        "vanilla-1.20.4-linux-x64",
    ]:
        if target not in targets_0166:
            fail(f"В проверке «0.16.6 Java 16/17 цель реального клиента» отсутствует обязательный компонент: {target}")
    for required in [
        "JAVA16_17_VANILLA_0166",
        "Java 16/17 Vanilla 0.16.6",
        "java16_17_vanilla_required",
    ]:
        if required not in matrix_0166:
            fail(f"Неполная реализация «0.16.6 матрица совместимости Java 16/17 gate»: {required}")
    if "vanilla-1.17.1-1.20.4-java16-17-exact" not in release_0166:
        fail(
            "0.16.6 Сертификация выпуска не привязана к точной политике Java 16/17 для Vanilla"
        )
    for required in [
        "TestJavaMajorFromVersionEnforcesJava16And17VanillaRange",
        "TestCompatibilityCertificationJava16_17Vanilla0166",
        "test_validate_rejects_missing_java16_17_release_line_0166",
    ]:
        corpus = vanilla_tests_0166 + release_tests_0166 + matrix_tests_0166
        if required not in corpus:
            fail(f"Недостаточное регрессионное покрытие «0.16.6 Java 16/17 Vanilla»: {required}")


# В 0.16.7: Vanilla с Java 21 проверяется материализатором, средой исполнения
# и сертификацией настоящего клиента всей линии 1.20.5/1.20.6 -> 1.21.10.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    16,
    7,
):
    vanilla_0167 = read("cli/cmd/launcher/vanilla_runtime.go")
    vanilla_tests_0167 = read("cli/cmd/launcher/vanilla_runtime_test.go")
    runtime_0167 = read("runtime/runtime/src/compatibility.rs")
    matrix_0167 = read("scripts/compatibility/matrix.py")
    matrix_tests_0167 = read("scripts/compatibility/test_matrix.py")
    targets_0167 = read("compatibility/targets.json")
    release_0167 = read("cli/cmd/launcher/compatibility_release.go")
    release_tests_0167 = read("cli/cmd/launcher/compatibility_release_test.go")
    for required in [
        "expectedJavaMajorForVanilla0167",
        "0.16.7 требует точной версии Java",
        "Java не соответствует метаданным Mojang",
    ]:
        if required not in vanilla_0167:
            fail(
                f"0.16.7 Не завершена реализация точного пути Java 21 в сборщике Vanilla: {required}"
            )
    for required in [
        "expected_java_major_for_vanilla_0167",
        "0.16.7 требуется точная версия Java",
        "resolved_java_major_version(&merged)?",
    ]:
        if required not in runtime_0167:
            fail(f"Неполная реализация «0.16.7 Runtime exact-Java 21 path»: {required}")
    for version in [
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
    ]:
        target = f"vanilla-{version}-linux-x64"
        if target not in targets_0167:
            fail(f"В проверке «0.16.7 Java 21 цель реального клиента» отсутствует обязательный компонент: {target}")
    for required in [
        "JAVA21_VANILLA_0167",
        "Java 21 Vanilla 0.16.7",
        "java21_vanilla_required",
    ]:
        if required not in matrix_0167:
            fail(f"Неполная реализация «0.16.7 матрица совместимости Java 21 gate»: {required}")
    if "vanilla-1.20.5-1.21.10-java21-exact" not in release_0167:
        fail("0.16.7: сертификация выпуска не закрепляет точную политику Vanilla для Java 21")
    for required in [
        "TestJavaMajorFromVersionEnforcesJava21VanillaRange",
        "TestInstallVanilla0167RejectsWrongJavaBeforeArtifactDownload",
        "TestCompatibilityCertificationJava21Vanilla0167",
        "test_validate_rejects_missing_java21_release_line_0167",
    ]:
        corpus = vanilla_tests_0167 + release_tests_0167 + matrix_tests_0167
        if required not in corpus:
            fail(f"Недостаточное регрессионное покрытие «0.16.7 Java 21 Vanilla»: {required}")


# В 0.16.8: Vanilla с Java 25 должен иметь исполняемый путь точной версии Java
# для ветки исправлений 26.1 и релиза 26.3, подтверждённый настоящим клиентом.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    16,
    8,
):
    vanilla_0168 = read("cli/cmd/launcher/vanilla_runtime.go")
    vanilla_tests_0168 = read("cli/cmd/launcher/vanilla_runtime_test.go")
    runtime_0168 = read("runtime/runtime/src/compatibility.rs")
    matrix_0168 = read("scripts/compatibility/matrix.py")
    matrix_tests_0168 = read("scripts/compatibility/test_matrix.py")
    targets_0168 = read("compatibility/targets.json")
    release_0168 = read("cli/cmd/launcher/compatibility_release.go")
    release_tests_0168 = read("cli/cmd/launcher/compatibility_release_test.go")
    for required in [
        "expectedJavaMajorForVanilla0168",
        "0.16.8 требует точной версии Java",
        "Java не соответствует метаданным Mojang",
    ]:
        if required not in vanilla_0168:
            fail(
                f"0.16.8 Не завершена реализация точного пути Java 25 в сборщике Vanilla: {required}"
            )
    for required in [
        "expected_java_major_for_vanilla_0168",
        "0.16.8 требуется точная версия Java",
        "resolved_java_major_version(&merged)?",
    ]:
        if required not in runtime_0168:
            fail(f"Неполная реализация «0.16.8 выбор Java 25 в среде выполнения»: {required}")
    for version in ["26.1", "26.1.1", "26.1.2", "26.3"]:
        target = f"vanilla-{version}-linux-x64"
        if target not in targets_0168:
            fail(f"В проверке «0.16.8 цель реального клиента Java 25» отсутствует обязательный компонент: {target}")
    for required in [
        "JAVA25_VANILLA_0168",
        "Java 25 Vanilla 0.16.8",
        "java25_vanilla_required",
    ]:
        if required not in matrix_0168:
            fail(f"Неполная реализация «0.16.8 матрица совместимости Java 25 gate»: {required}")
    if "vanilla-26.1.x-26.3-java25-exact" not in release_0168:
        fail("0.16.8: сертификация выпуска не закрепляет точную политику Vanilla для Java 25")
    for required in [
        "TestJavaMajorFromVersionEnforcesJava25VanillaRange",
        "TestInstallVanilla0168RejectsWrongJavaBeforeArtifactDownload",
        "TestCompatibilityCertificationJava25Vanilla0168",
        "test_validate_rejects_missing_java25_release_line_0168",
    ]:
        corpus = vanilla_tests_0168 + release_tests_0168 + matrix_tests_0168
        if required not in corpus:
            fail(f"Недостаточное регрессионное покрытие «0.16.8 Java 25 Vanilla»: {required}")


# В 0.16.9: кроссплатформенная Vanilla должна запускаться на соответствующих нативных
# хостах и разделять библиотеки разных ОС и архитектур, а не просто расширять метки.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    16,
    9,
):
    vanilla_0169 = read("cli/cmd/launcher/vanilla_runtime.go")
    vanilla_tests_0169 = read("cli/cmd/launcher/vanilla_runtime_test.go")
    runtime_compat_0169 = read("runtime/runtime/src/compatibility.rs")
    runtime_core_0169 = read("runtime/runtime/src/lib.rs")
    matrix_0169 = read("scripts/compatibility/matrix.py")
    matrix_tests_0169 = read("scripts/compatibility/test_matrix.py")
    targets_0169 = read("compatibility/targets.json")
    workflow_0169 = read(".github/workflows/compatibility.yml")
    compat_case_0169 = read("e2e/scripts/run-compatibility-case.sh")
    vanilla_case_0169 = read("e2e/scripts/run-vanilla-certification-case.sh")
    release_0169 = read("cli/cmd/launcher/compatibility_release.go")
    release_tests_0169 = read("cli/cmd/launcher/compatibility_release_test.go")
    for target in [
        "vanilla-26.3-linux-x64",
        "vanilla-26.3-linux-arm64",
        "vanilla-26.3-windows-x64",
        "vanilla-26.3-windows-arm64",
        "vanilla-26.3-macos-x64",
        "vanilla-26.3-macos-arm64",
    ]:
        if target not in targets_0169:
            fail(f"В проверке «0.16.9 cross-platform Vanilla target» отсутствует обязательный компонент: {target}")
    for required in [
        "CROSS_PLATFORM_VANILLA_0169",
        "ubuntu-24.04-arm",
        "windows-11-arm",
        "macos-15-intel",
        '"macos-15"',
        "javaDistribution",
    ]:
        if required not in matrix_0169:
            fail(f"Неполная реализация «0.16.9 план совместимости хоста»: {required}")
    for required in [
        "runs-on: ${{ matrix.runner }}",
        "matrix.javaDistribution",
        "platform-runtime.json",
    ]:
        if required not in workflow_0169:
            fail(f"0.16.9: процесс проверки совместимости не привязан к узлу: {required}")
    for required in ["platform-runtime.json", "platformMatched", "Несовпадение среды запуска"]:
        if required not in compat_case_0169:
            fail(f"Неполная реализация «0.16.9 подтверждения платформы»: {required}")
    for required in [
        '--target "$TARGET_OS/$TARGET_ARCH"',
        "xvfb-run",
        '[[ "$TARGET_OS" == "linux" ]]',
    ]:
        if required not in vanilla_case_0169:
            fail(f"Неполная реализация «0.16.9 сертификация нативного хоста Vanilla»: {required}")
    for required in [
        "target.OS, target.Arch",
        "libraryArtifactAppliesToTarget",
        "vanillaOSRuleMatches",
    ]:
        if required not in vanilla_0169:
            fail(
                f"0.16.9 Изоляция архитектур в сборщике Vanilla реализована не полностью: {required}"
            )
    for required in [
        "library_artifact_matches_environment",
        "os_name_matches_environment",
    ]:
        if required not in runtime_compat_0169:
            fail(f"Неполная реализация «0.16.9 фильтрация нативных библиотек среды выполнения»: {required}")
    if "base.join(platform).join(arch)" not in runtime_core_0169:
        fail("0.16.9: Runtime не изолирует нативные библиотеки по ОС и архитектуре")
    if "cross-platform-vanilla-windows-linux-macos-x64-arm64" not in release_0169:
        fail("0.16.9: сертификация выпуска не закрепляет кроссплатформенную политику Vanilla")
    for required in [
        "TestVanillaRuleAndNativeClassifierMatchTargetArchitecture",
        "cross_platform_native_classifier_is_architecture_bound",
        "test_validate_rejects_missing_cross_platform_0169",
        "TestCompatibilityCertificationCrossPlatformVanilla0169",
    ]:
        corpus = (
            vanilla_tests_0169
            + runtime_compat_0169
            + matrix_tests_0169
            + release_tests_0169
        )
        if required not in corpus:
            fail(f"Недостаточное регрессионное покрытие «0.16.9 cross-platform»: {required}")


# В 0.16.10: E2E настоящих клиентов II доказывает вход образцовых реальных
# клиентов Mojang на проверенные серверы Mojang точно той же версии Minecraft.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    16,
    10,
):
    vanilla_01610 = read("cli/cmd/launcher/vanilla_runtime.go")
    vanilla_tests_01610 = read("cli/cmd/launcher/vanilla_runtime_test.go")
    runtime_01610 = read("runtime/runtime/src/lib.rs") + read(
        "runtime/runtime/src/bin/runtime.rs"
    )
    matching_case_01610 = "\n".join(read(path) for path in (
        "e2e/scripts/run-vanilla-matching-e2e.sh", "e2e/scripts/run-vanilla-certification-case.sh",
        "e2e/scripts/lib/live-join.sh", "e2e/scripts/live_join.py",
        "e2e/scripts/staged_matching.py", "e2e/scripts/matching_live_report.py",
    ))
    compat_case_01610 = read("e2e/scripts/run-compatibility-case.sh")
    matrix_01610 = read("scripts/compatibility/matrix.py")
    matrix_tests_01610 = read("scripts/compatibility/test_matrix.py")
    targets_01610 = read("compatibility/targets.json")
    workflow_01610 = read(".github/workflows/compatibility.yml")
    release_01610 = read("cli/cmd/launcher/compatibility_release.go")
    release_tests_01610 = read("cli/cmd/launcher/compatibility_release_test.go")
    for required in [
        "handleRuntimeVanillaServer",
        "installVanillaServer",
        'metadata.Downloads["server"]',
        "installed-and-verified",
    ]:
        if required not in vanilla_01610:
            fail(f"Неполная реализация «0.16.10 проверенный механизм подготовки сервера Mojang»: {required}")
    for target in [
        "vanilla-1.7.10-linux-x64",
        "vanilla-1.17.1-linux-x64",
        "vanilla-1.20.4-linux-x64",
        "vanilla-1.21.10-linux-x64",
        "vanilla-26.3-linux-x64",
    ]:
        if target not in targets_01610:
            fail(f"В проверке «0.16.10 цель соответствующего сервера» отсутствует обязательный компонент: {target}")
    if targets_01610.count('"matchingServer": true') < 5:
        fail("0.16.10: цели не содержат пять репрезентативных пар соответствующих серверов")
    for required in [
        "--server",
        "--server-port",
        "matching_server",
        "matching_server_port",
    ]:
        if required not in runtime_01610:
            fail(
                f"0.16.10 Прямой запуск Runtime с подключением к соответствующему серверу реализован не полностью: {required}"
            )
    for required in [
        '"vanilla-server"',
        "server.jar",
        '"online-mode": "true" if self.online_mode else "false"',
        "clientJoinedServer",
        "serverVersionMatched",
        "joined the game|logged in with entity id",
        "vanilla-server-install.json",
        "matching-server.json",
    ]:
        if required not in matching_case_01610:
            fail(f"Неполная реализация «0.16.10 сквозная проверка реального клиента и соответствующего сервера»: {required}")
    for required in [
        "LAUNCHER_COMPAT_MATCHING_SERVER",
        "run-vanilla-matching-e2e.sh",
        "matchingServer",
    ]:
        if required not in compat_case_01610:
            fail(f"Неполная реализация «0.16.10 диспетчер совместимости»: {required}")
    for required in [
        "ACTUAL_CLIENT_E2E_II_01610",
        "Для реальных E2E-проверок клиента II 0.16.10",
        "clientJoinedServer",
        "serverVersionMatched",
    ]:
        if required not in matrix_01610:
            fail(f"Неполная реализация «0.16.10 матрица соответствующих серверов gate»: {required}")
    for required in [
        "matrix.matchingServer",
        "vanilla-server-install.json",
        "matching-server.json",
        "matching-server.log",
    ]:
        if required not in workflow_01610:
            fail(f"Неполная реализация «0.16.10 подтверждения соответствующего сервера в процессе CI»: {required}")
    if "actual-client-e2e-II-real-clients-matching-mojang-servers" not in release_01610:
        fail("0.16.10: сертификация выпуска не закрепляет политику соответствия серверов")
    for required in [
        "TestInstallVanillaServerMaterializesVerifiedMatchingServer",
        "test_validate_rejects_missing_matching_server_target_01610",
        "test_aggregate_rejects_matching_server_without_real_join_01610",
        "TestCompatibilityCertificationActualClientE2EII01610",
    ]:
        corpus = vanilla_tests_01610 + matrix_tests_01610 + release_tests_01610
        if required not in corpus:
            fail(f"Недостаточное регрессионное покрытие «0.16.10 matching-server»: {required}")


# В 0.15.6: единое транзакционное ядро обновления должно реально обновлять файлы, не
# просто объявлять манифест. Оно используется установкой, обновлением и применением
# клиентских пакетов и самостоятельно тестируется нативным CI Linux/Windows/macOS.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    15,
    6,
):
    updater_core_0156 = read("cli/cmd/launcher/transactional_updater.go")
    updater_cmd_0156 = read("cli/cmd/launcher/transactional_updater_command.go")
    updater_client_0156 = read("cli/cmd/launcher/client_lifecycle.go") + read(
        "cli/cmd/launcher/package_commands.go"
    )
    updater_gate_0156 = read(
        "scripts/smoke/offline/unified-transactional-updater-core.py"
    )
    updater_tests_0156 = read("cli/cmd/launcher/transactional_updater_test.go")
    for required in [
        "prepareLocked",
        "commitLocked",
        "rollbackLocked",
        "recoverIncompleteLocked",
        "Подготовьте проверенные байты до изменения рабочего дерева",
        "replaceFileAtomicPortable",
        "updaterProcessAlive0156",
        "Обновление запрещено: родительский каталог является символической ссылкой",
        'Phase = "committing"',
        'Phase = "verifying"',
    ]:
        if required not in updater_core_0156:
            fail(f"Неполная реализация «0.15.6 ядро транзакционного обновления»: {required}")
    for required in [
        "applyManifestUpdate0156",
        "runUpdaterSelfTest0156",
        "automatic-rollback",
        "durable-journal",
    ]:
        if required not in updater_cmd_0156:
            fail(f"Неполная реализация «0.15.6 путь выполнения команды обновления»: {required}")
    for required in [
        "clientPackageConsumeTransactional0156",
        "client-repair",
        "client-rollback",
        "unified-transactional-updater/0.15.6",
        ".launcher/client-state.json",
    ]:
        if required not in updater_client_0156:
            fail(f"Неполная реализация «0.15.6 client интеграция обновления»: {required}")
    for required in [
        "TestTransactionalUpdaterCommitAndDelete0156",
        "TestTransactionalUpdaterPostVerifyFailureRollsBack0156",
        "TestTransactionalUpdaterCrashRecovery0156",
    ]:
        if required not in updater_tests_0156:
            fail(f"Отсутствуют регрессионные тесты «0.15.6 updater»: {required}")
    if "Unified Transactional Updater Core gate: OK" not in updater_gate_0156:
        fail("Не завершена реализация «0.15.6 обновление gate»")
    if (
        "unified-transactional-updater-core.py" not in preflight
        or "unified-transactional-updater-core.py" not in ci
    ):
        fail("Проверка «0.15.6 проверка обновления» не подключена к предварительным проверкам и CI")
    if ci.count("update self-test") < 4:
        fail("0.15.6: в CI отсутствуют нативные самопроверки Runtime обновляющего компонента")

# В 0.15.7: транзакционное обновление Desktop/Guard/Runtime подключает ядро 0.15.6
# к настоящему самообновлению, сохраняя подписи платформ и границы пакетов.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    15,
    7,
):
    component_core_0157 = read("cli/cmd/launcher/component_update.go")
    component_main_0157 = read("cli/cmd/launcher/main.go")
    component_tests_0157 = read("cli/cmd/launcher/component_update_test.go")
    desktop_0157 = read("apps/desktop/src-tauri/src/main.rs")
    windows_0157 = read("scripts/release/build-windows-desktop.ps1")
    linux_0157 = read("scripts/release/linux-package.py")
    macos_0157 = read("scripts/release/macos-package.py") + read(
        "scripts/release/build-macos-production.sh"
    )
    component_gate_0157 = read(
        "scripts/smoke/offline/desktop-guard-runtime-transactional-update.py"
    )
    rust_guard_0157 = (
        read("runtime/runtime/src/guard_ipc.rs")
        + read("runtime/runtime/src/linux_guard.rs")
        + read("runtime/runtime/src/macos_guard.rs")
    )
    for required in [
        "applyComponentPackage0157",
        "applyAdjacentComponentUpdate0157",
        "applyComponentTree0157",
        "recoverComponentTreesLocked0157",
        "rollbackComponentTreeLocked0157",
        "hashPackagePin0157",
        "authenticode-rfc3161",
        "sha256-delivery",
        "developer-id-notarized",
        "macosTreeRollback",
    ]:
        if required not in component_core_0157:
            fail(f"Неполная реализация «0.15.7 транзакционное обновление компонентов»: {required}")
    for required in [
        'case "components":',
        'case "component-self-test":',
        '"--wait-pid"',
        '"--restart"',
    ]:
        if required not in component_main_0157:
            fail(f"Неполная реализация «0.15.7 update CLI integration»: {required}")
    for required in [
        "install_launcher_update",
        "guard.shutdown().await",
        "--current-desktop",
        "--expected-sha256",
        "exit_handle.exit(0)",
    ]:
        if required not in desktop_0157:
            fail(f"Неполная реализация «0.15.7 передача управления самообновлению Desktop»: {required}")
    for required in [
        "runtime.exe",
        "launcher-cli.exe",
        "COMPONENT_UPDATE_MANIFEST.json",
        "authenticode-rfc3161",
    ]:
        if required not in windows_0157:
            fail(f"Неполная реализация «0.15.7 пакет компонентов Windows»: {required}")
    for required in [
        "COMPONENT_UPDATE_MANIFEST.json",
        "sha256-delivery",
        "runtime",
    ]:
        if required not in linux_0157:
            fail(f"Неполная реализация «0.15.7 пакет компонентов Linux»: {required}")
    for required in [
        "COMPONENT_UPDATE_MANIFEST.json",
        "macos-app-bundle",
        "developer-id-notarized",
        "adhoc-development",
    ]:
        if required not in macos_0157:
            fail(f"Неполная реализация «0.15.7 пакет компонентов macOS»: {required}")
    for required in [
        "canonical_arch",
        "canonical_identity",
        "package_path",
        "MacOSPackageArtifact",
    ]:
        if required not in rust_guard_0157:
            fail(f"Неполная реализация «0.15.7 проверка канонического пакета Guard»: {required}")
    for required in [
        "TestComponentUpdateAdjacentCommit0157",
        "TestComponentTreePostVerifyFailureRollsBack0157",
        "TestComponentUpdateRequiresPinnedProductionArchive0157",
    ]:
        if required not in component_tests_0157:
            fail(f"Отсутствуют регрессионные тесты «0.15.7 обновление компонентов»: {required}")
    if "Desktop/Guard/Runtime transactional update gate: OK" not in component_gate_0157:
        fail("Не завершена реализация «0.15.7 component обновление gate»")
    if (
        "desktop-guard-runtime-transactional-update.py" not in preflight
        or "desktop-guard-runtime-transactional-update.py" not in ci
    ):
        fail("Проверка «0.15.7 обновление компонентов gate» не подключена к предварительным проверкам и CI")
    if ci.count("update component-self-test") < 4:
        fail("0.15.7: в CI отсутствуют самопроверки нативного обновления компонентов")


# В 0.15.8: Release Verification v2 связывает подписи выпусков с политикой доверия,
# подписанной корневым ключом, обеспечивает состояния ключей и сохраняет защиту от отката.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    15,
    8,
):
    rv2_0158 = read("cli/cmd/launcher/release_verification_v2.go")
    keyring_0158 = read("cli/cmd/launcher/security_keyring.go")
    release_0158 = read("cli/cmd/launcher/release_commands.go")
    build_release_0158 = read("scripts/release/build-release.sh")
    gate_0158 = read(
        "scripts/smoke/offline/release-verification-v2-trust-lifecycle.py"
    )
    tests_0158 = read("cli/cmd/launcher/release_verification_v2_test.go")
    for required in [
        "RELEASE_TRUST_POLICY.json",
        "launcher.release.v2",
        "verifyReleaseTrustPolicy0158",
        "signReleaseBundleV20158",
        "verifyReleaseSignatureV20158",
        "verify-only",
        "revoked",
        "Откат эпохи доверия",
        "Откат релиза заблокирован",
        "LAUNCHER_RELEASE_TRUST_STATE_FILE",
    ]:
        if required not in rv2_0158:
            fail(f"Неполная реализация «0.15.8 Release Verification v2»: {required}")
    for required in ["TrustEpoch", "reg.TrustEpoch++", 'Status: "active"']:
        if required not in keyring_0158:
            fail(f"Неполная реализация «0.15.8 реестр доверия и жизненного цикла ключей»: {required}")
    for required in [
        "verifyReleaseBundleWithTrustState",
        "release-verification-v2-trust-lifecycle-anti-rollback",
    ]:
        if required not in release_0158:
            fail(f"Неполная реализация «0.15.8 интеграция выпуска»: {required}")
    for required in [
        "LAUNCHER_RELEASE_ROOT_PUBLIC_KEY_FILE",
        "LAUNCHER_RELEASE_TRUST_POLICY_FILE",
        "LAUNCHER_RELEASE_TRUST_STATE_FILE",
    ]:
        if required not in build_release_0158:
            fail(f"В проверке «0.15.8 исходные данные доверия промышленного выпуска» отсутствует обязательный компонент: {required}")
    for required in [
        "TestReleaseVerificationV2TrustLifecycleAndAntiRollback",
        "TestReleaseTrustPolicyRejectsTampering",
    ]:
        if required not in tests_0158:
            fail(f"Отсутствуют регрессионные тесты «0.15.8 verification»: {required}")
    if "Release Verification v2 + trust/key lifecycle gate: OK" not in gate_0158:
        fail("Не завершена реализация «0.15.8 обязательная проверка допуска»")
    if (
        "release-verification-v2-trust-lifecycle.py" not in preflight
        or "release-verification-v2-trust-lifecycle.py" not in ci
    ):
        fail("Проверка «0.15.8 проверка допуска» не подключена к предварительным проверкам и CI")


# В 0.15.9: публичная матрица производственной поставки показывает полный перечень
# шести целей; после публикации E2E загружает настоящие публичные байты перед
# повторной проверкой Release Verification v2 по внешним данным доверия.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    15,
    9,
):
    public_delivery_0159 = read("cli/cmd/launcher/public_delivery_matrix.go")
    delivery_cmd_0159 = read("cli/cmd/launcher/delivery_manifest.go")
    release_0159 = read("cli/cmd/launcher/release_commands.go")
    build_release_0159 = read("scripts/release/build-release.sh")
    workflow_0159 = read(".github/workflows/public-production-delivery.yml")
    gate_0159 = read(
        "scripts/smoke/offline/public-production-delivery-matrix-e2e.py"
    )
    tests_0159 = read("cli/cmd/launcher/public_delivery_matrix_test.go")
    for required in [
        "PUBLIC_PRODUCTION_DELIVERY_MATRIX.json",
        "buildPublicProductionDeliveryMatrix0159",
        "validatePublicProductionDeliveryMatrix0159",
        "runPublicProductionDeliveryE2E0159",
        "downloadPublicAsset0159",
        "verifyReleaseBundleWithTrust",
        "github.com",
        "release-assets.githubusercontent.com",
        "Базовый URL публичной поставки должен использовать HTTPS",
    ]:
        if required not in public_delivery_0159:
            fail(f"Неполная реализация «0.15.9 публичная поставка implementation»: {required}")
    for required in [
        'case "public-matrix":',
        'case "verify-public-matrix":',
        'case "public-e2e":',
    ]:
        if required not in delivery_cmd_0159:
            fail(f"Неполная реализация «0.15.9 публичная поставка CLI»: {required}")
    for required in [
        "publicProductionDeliveryRequired0159",
        "public-production-delivery-matrix-six-target-e2e",
    ]:
        if required not in release_0159:
            fail(f"Неполная реализация «0.15.9 интеграция выпуска»: {required}")
    for required in [
        "LAUNCHER_PUBLIC_RELEASE_BASE_URL",
        "runtime-windows-x64.exe",
        "runtime-windows-arm64.exe",
    ]:
        if required not in build_release_0159:
            fail(f"Неполная реализация «0.15.9 aggregate подготовка выпуска»: {required}")
    for required in [
        "types: [published]",
        "delivery public-e2e",
        "PUBLIC_DELIVERY_E2E_REPORT.json",
        "LAUNCHER_RELEASE_ROOT_PUBLIC_KEY_FILE",
        "LAUNCHER_RELEASE_TRUST_POLICY_FILE",
    ]:
        if required not in workflow_0159:
            fail(f"Неполная реализация «0.15.9 процесс после публикации»: {required}")
    for required in [
        "TestPublicProductionDeliveryMatrix0159CoversSixTargets",
        "TestPublicProductionDeliveryMatrix0159RejectsMissingRuntime",
        "TestFetchPublicMatrix0159LoopbackHTTP",
    ]:
        if required not in tests_0159:
            fail(f"Отсутствуют регрессионные тесты «0.15.9 публичная поставка»: {required}")
    if "Public Production Delivery Matrix + E2E gate: OK" not in gate_0159:
        fail("Не завершена реализация «0.15.9 обязательная проверка: публичная поставка gate»")
    if (
        "public-production-delivery-matrix-e2e.py" not in preflight
        or "public-production-delivery-matrix-e2e.py" not in ci
    ):
        fail("Проверка «0.15.9 публичная поставка gate» не подключена к предварительным проверкам и CI")


# В 0.13.0: сертификация выпуска Device Trust и контракт выполнения.
if (ROOT / "VERSION").read_text(encoding="utf-8").strip() >= "0.13.0":
    dt_release = read("cli/cmd/launcher/device_trust_release.go")
    dt_runtime = read("services/api/internal/httpapi/device_trust_release.go")
    dt_targets_0130 = read("device-trust/targets.json")
    build_release_0130 = read("scripts/release/build-release.sh")
    if (
        "DEVICE_TRUST_CERTIFICATION.json" not in dt_release
        or "deviceTrustCertificationRequired" not in dt_release
    ):
        fail("0.13.0: пакет выпуска не обеспечивает обязательную сертификацию Device Trust")
    if (
        "exact-commit-public-device-trust-matrix" not in dt_runtime
        or "0018_device_trust_stabilization_01210" not in dt_runtime
    ):
        fail("Не завершена реализация «0.13.0 контракт выпуска доверия к устройствам для Runtime»")
    if "deviceTrustRelease0130" not in dt_targets_0130:
        fail("0.13.0: публичные цели Device Trust не требуют приёмки выпуска")
    if "LAUNCHER_DEVICE_TRUST_MATRIX_FILE" not in build_release_0130:
        fail("0.13.0: build-release не умеет включать матрицу Device Trust")
    if (
        "device-trust-release.py" not in preflight
        or "device-trust-release.py" not in ci
    ):
        fail("Проверка «0.13.0 проверка доверия к устройствам перед выпуском» не подключена к предварительным проверкам и CI")

# Миграция и стабилизация 0.15.10: проверьте перенос состояния, блокировки и
# восстановление.
# В 0.15.10: миграция и стабилизация фиксируют локальное состояние и восстановление:
# сериализованную проверку доверия, переход 2.0 -> 2.1, привязку манифеста к версии,
# каноническое состояние компонентов и очистку завершённых данных обновления.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    15,
    10,
):
    stabilization_01510 = read("cli/cmd/launcher/migration_stabilization.go")
    stabilization_tests_01510 = read(
        "cli/cmd/launcher/migration_stabilization_test.go"
    )
    rv2_01510 = read("cli/cmd/launcher/release_verification_v2.go")
    update_01510 = read("cli/cmd/launcher/transactional_updater.go") + read(
        "cli/cmd/launcher/component_update.go"
    )
    release_01510 = read("cli/cmd/launcher/release_commands.go")
    gate_01510 = read("scripts/smoke/offline/migration-stabilization.py")
    for required in [
        "withReleaseTrustStateLock01510",
        "releaseTrustStateSchema01510",
        "migrateComponentUpdateState01510",
        "stabilizeTerminalPayloads01510",
        "Несовпадение манифеста релиза той же версии",
        "migration-stabilization-0.15.10",
    ]:
        if required not in stabilization_01510 and required not in rv2_01510:
            fail(
                f"0.15.10 Реализация стабилизации миграции не завершена: {required}"
            )
    for required in [
        "HighestReleaseManifestSHA256",
        "StateRevision",
        "releaseTrustStateSchema01510",
        "precheckTrustState0158",
    ]:
        if required not in rv2_01510:
            fail(f"Неполная реализация «0.15.10 миграция состояния доверия»: {required}")
    for required in [
        "removeUpdaterTerminalPayload01510",
        "removeSafeComponentTreePayload01510",
        "migrateComponentUpdateState01510",
    ]:
        if required not in update_01510:
            fail(f"Неполная реализация «0.15.10 интеграция стабилизации обновления»: {required}")
    for required in [
        "migrationStabilizationRequired01510",
        "runMigrationStabilizationSelfTest01510",
    ]:
        if required not in release_01510:
            fail(f"Неполная реализация «0.15.10 интеграция выпуска»: {required}")
    for required in [
        "TestMigrationStabilization01510MigratesLegacyComponentState",
        "TestReleaseTrustState01510MigratesAndBindsSameVersionManifest",
        "TestReleaseTrustStateLock01510RejectsConcurrentVerifier",
        "TestTransactionalUpdater01510CleansRollbackPayload",
    ]:
        if required not in stabilization_tests_01510:
            fail(f"Отсутствуют регрессионные тесты «0.15.10 stabilization»: {required}")
    if "Migration + stabilization 0.15.10 gate: OK" not in gate_01510:
        fail("Не завершена реализация «0.15.10 обязательная проверка: стабилизация миграции gate»")
    if (
        "migration-stabilization.py" not in preflight
        or "migration-stabilization.py" not in ci
    ):
        fail("Проверка «0.15.10 проверка стабилизации» не подключена к предварительным проверкам и CI")


# В 0.15.11: кандидат производственного выпуска фиксирует весь набор до подписи
# Ed25519. Сборка должна происходить из одного точного Git-коммита со всеми
# публичными сертификациями и производственными свидетельствами Windows/macOS.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    15,
    11,
):
    rc_01511 = read("cli/cmd/launcher/production_release_candidate.go")
    rc_tests_01511 = read("cli/cmd/launcher/production_release_candidate_test.go")
    release_01511 = read("cli/cmd/launcher/release_commands.go")
    build_01511 = read("scripts/release/build-release.sh")
    artifact_layout_01511 = read("scripts/release/resolve-artifact-payload.sh")
    bundle_gate_01511 = read("scripts/smoke/release-required/release-bundle.sh")
    gate_01511 = read("scripts/smoke/offline/production-release-candidate.py")
    for required in [
        "PRODUCTION_RELEASE_CANDIDATE.json",
        "production-release-candidate",
        "exact-source-commit-cohort",
        "productionReleaseCandidateCohortDigest01511",
        "verifyProductionReleaseCandidatePrerequisites01511",
        "Несовпадение sourceCommit в PROVENANCE.json",
        "verifyWindowsSigningEvidence0152",
        "verifyMacOSNotarizationEvidence0154",
        "verifyManagedJREDistribution0155",
        "verifyPublicProductionDeliveryMatrix0159",
    ]:
        if required not in rc_01511:
            fail(
                f"0.15.11 Реализация кандидата промышленного выпуска не завершена: {required}"
            )
    for required in [
        'case "candidate-verify":',
        "writeProductionReleaseCandidate01511",
        "production-release-candidate-exact-source-cohort",
        "productionReleaseCandidateRequired01511",
    ]:
        if required not in release_01511:
            fail(f"Неполная реализация «0.15.11 интеграция выпуска»: {required}")
    for required in [
        "PRODUCTION_RC_REQUIRED",
        "кандидат на промышленный выпуск требует полного комплекта подтверждений совместимости, доверия устройств и сертификации Guard в CI",
        'git -C "${ROOT_DIR}" diff --quiet HEAD --',
        "release candidate-verify",
        "PRODUCTION_RELEASE_CANDIDATE.json",
        "resolve-artifact-payload.sh",
        "windows_delivery_source",
        "linux_delivery_source",
        "macos_delivery_source",
    ]:
        if required not in build_01511:
            fail(
                f"0.15.11 Интеграция безопасного отказа при промышленной сборке не завершена: {required}"
            )
    for required in [
        "release-${VERSION}",
        "неоднозначная структура артефакта: одновременно присутствуют маркер плоского размещения и каталог release-*",
        "ожидался ровно один каталог данных release-${VERSION}",
        "содержимое артефакта относится не к ${VERSION}",
        "вложенная структура артефакта содержит неожиданные файлы или символические ссылки на верхнем уровне",
        "данные выпуска release-${VERSION} содержат символическую ссылку",
        "плоский пакет артефакта содержит символическую ссылку",
    ]:
        if required not in artifact_layout_01511:
            fail(f"Неполная реализация «0.15.11 механизм определения точной структуры артефакта»: {required}")
    if "PRODUCTION_RELEASE_CANDIDATE.json" not in bundle_gate_01511:
        fail("0.15.11: проверка пакета выпуска не требует сертификации кандидата")
    for required in [
        "TestProductionReleaseCandidate01511BindsExactCohort",
        "TestProductionReleaseCandidate01511RejectsInjectedFile",
        "TestSLSAProvenance01511CarriesExactSourceCommit",
        "TestNormalizeSourceCommit01511RejectsPlaceholders",
    ]:
        if required not in rc_tests_01511:
            fail(f"Отсутствуют регрессионные тесты «0.15.11 кандидат промышленного выпуска»: {required}")
    if "Production release candidate 0.15.11 gate: OK" not in gate_01511:
        fail("Не завершена реализация «0.15.11 обязательная проверка: Production Release Candidate gate»")
    if (
        "production-release-candidate.py" not in preflight
        or "production-release-candidate.py" not in ci
    ):
        fail("Проверка «0.15.11 Production Release Candidate gate» не подключена к предварительным проверкам и CI")


# В 0.16.0: выпуск производственной поставки переводит кандидата точного коммита в стабильную
# GA-поставку для шести целей с неизменяемым версионированным публичным источником.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    16,
    0,
):
    pdr_0160 = read("cli/cmd/launcher/production_delivery_release.go")
    pdr_tests_0160 = read("cli/cmd/launcher/production_delivery_release_test.go")
    release_0160 = read("cli/cmd/launcher/release_commands.go")
    build_0160 = read("scripts/release/build-release.sh")
    bundle_0160 = read("scripts/smoke/release-required/release-bundle.sh")
    public_0160 = read("cli/cmd/launcher/public_delivery_matrix.go")
    public_workflow_0160 = read(".github/workflows/public-production-delivery.yml")
    gate_0160 = read("scripts/smoke/offline/production-delivery-release.py")
    for required in [
        "PRODUCTION_DELIVERY_RELEASE.json",
        "production-delivery-release",
        "stable-versioned-public-origin",
        "productionDeliveryReleaseBoundaryDigest0160",
        "versionedPublicBaseURL0160",
        "verifyProductionDeliveryRelease0160",
        "productionReleaseCandidateFile01511",
        "publicProductionDeliveryMatrixFile0159",
        "PostPublishE2E",
    ]:
        if required not in pdr_0160:
            fail(
                f"0.16.0 Реализация промышленной поставки не завершена: {required}"
            )
    for required in [
        'case "production-verify":',
        "writeProductionDeliveryRelease0160",
        "production-delivery-release-stable-six-target-ga",
        "productionDeliveryReleaseSha256",
        'manifest["channel"] = productionDeliveryReleaseChannel0160',
    ]:
        if required not in release_0160:
            fail(f"Неполная реализация «0.16.0 интеграция выпуска»: {required}")
    for required in [
        "PRODUCTION_DELIVERY_RELEASE_REQUIRED",
        "PRODUCTION_DELIVERY_RELEASE.json",
        "release production-verify",
        "неизменяемым сегментом версии",
    ]:
        if required not in build_0160:
            fail(f"Неполная реализация «0.16.0 интеграция промышленной сборки»: {required}")
    if "PRODUCTION_DELIVERY_RELEASE.json" not in bundle_0160:
        fail(
            "0.16.0 Проверка комплекта выпуска не требует сертификацию промышленной поставки"
        )
    for required in [
        "production-delivery-release",
        "ProductionDeliveryReleaseVerified",
        "verifyProductionDeliveryRelease0160",
    ]:
        if required not in public_0160:
            fail(f"Неполная реализация «0.16.0 public E2E integration»: {required}")
    for required in [
        "PRODUCTION_DELIVERY_RELEASE.json",
        "release production-verify",
        "productionDeliveryReleaseVerified",
    ]:
        if required not in public_workflow_0160:
            fail(f"Неполная реализация «0.16.0 post-publish GA verification»: {required}")
    for required in [
        "TestProductionDeliveryRelease0160BindsCandidateAndAnchors",
        "TestProductionDeliveryRelease0160RejectsUnversionedPublicOrigin",
        "TestProductionDeliveryRelease0160RejectsPrereleaseSemver",
    ]:
        if required not in pdr_tests_0160:
            fail(
                f"0.16.0 Отсутствуют регрессионные тесты промышленной поставки: {required}"
            )
    if "Production Delivery Release 0.16.0 gate: OK" not in gate_0160:
        fail("Не завершена реализация «0.16.0 обязательная проверка промышленной доставки перед выпуском»")
    if (
        "production-delivery-release.py" not in preflight
        or "production-delivery-release.py" not in ci
    ):
        fail("Проверка «0.16.0 проверка промышленной доставки перед выпуском» не подключена к предварительным проверкам и CI")

# В 0.17.0: Minecraft Compatibility II GA связывает каждый PASS с
# конкретным бинарником JRE. Исправления сохраняют всю старую матрицу
# v1, Java 16/17 матрицу v2, а v3 закрывает пробелы 1.21.11/26.2 по
# Java 21/25 с независимым контролем материализатора и запуска.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    0,
):
    ga_matrix_0170 = read("scripts/compatibility/matrix.py")
    ga_jre_0170 = read("scripts/compatibility/certify-jre.py")
    ga_case_0170 = read("e2e/scripts/run-compatibility-case.sh")
    ga_release_0170 = read("cli/cmd/launcher/compatibility_release.go")
    ga_vanilla_runtime_0170 = read("cli/cmd/launcher/vanilla_runtime.go")
    ga_runtime_0170 = read("runtime/runtime/src/compatibility.rs")
    ga_targets_0170 = json.loads(read("compatibility/targets.json"))["targets"]
    ga_tests_0170 = (
        read("scripts/compatibility/test_matrix.py")
        + read("scripts/compatibility/test_certify_jre.py")
        + read("cli/cmd/launcher/compatibility_release_test.go")
    )
    ga_gate_0170 = read("scripts/smoke/offline/minecraft-compatibility-II-ga.py")
    for required in [
        "LEGACY_VANILLA_0170V1",
        "JAVA16_17_VANILLA_0170V2",
        "JAVA21_25_VANILLA_0170V3",
        "COMPATIBILITY_II_GA_MIN_UNIQUE_VANILLA",
        "COMPATIBILITY_II_GA_MIN_REQUIRED_VANILLA_TARGETS",
        "build_ga_jre_base",
        "jreCertified",
        '"jreBase"',
    ]:
        if required not in ga_matrix_0170:
            fail(f"Неполная реализация «0.17.0 GA матрица совместимости»: {required}")
    for required in [
        "executableSha256",
        "java.runtime.version",
        "java.vendor",
        "java.home",
        "detectedOS",
        "detectedArch",
        "certified",
    ]:
        if required not in ga_jre_0170:
            fail(f"Неполная реализация «0.17.0 JRE attestation»: {required}")
    for required in ["certify-jre.py", '"jreCertified"', '"jreExecutableSha256"']:
        if required not in ga_case_0170:
            fail(f"Неполная реализация «0.17.0 привязка JRE к цели совместимости»: {required}")
    for required in [
        "compatibilityIIGa0170Required",
        "compatibilityLegacyVanilla0170v1Required",
        "compatibilityJava16_17Vanilla0170v2Required",
        "compatibilityJava21_25Vanilla0170v3Required",
        "JREBuilds",
        "JREExecutableSHA256",
        "legacy-vanilla-0.17.0v1-complete-53-release-grid-java8",
        "java16-17-vanilla-0.17.0v2-complete-9-release-grid-exact",
        "java21-25-vanilla-0.17.0v3-complete-2-release-grid-exact",
        "minecraft-compatibility-II-GA-wide-certified-vanilla-jre-base",
    ]:
        if required not in ga_release_0170:
            fail(f"Неполная реализация «0.17.0 GA сертификация выпуска»: {required}")
    for required in [
        "test_ga_matrix_contains_certified_jre_base",
        "test_certify_binds_binary_hash_and_runtime_identity",
        "test_validate_rejects_missing_complete_legacy_grid_0170v1",
        "test_validate_rejects_missing_java16_17_grid_0170v2",
        "test_validate_rejects_missing_java21_25_grid_0170v3",
        "test_validate_rejects_wrong_java21_25_grid_0170v3",
        "TestCompatibilityCertificationGA0170BindsJREBase",
        "TestCompatibilityCertificationGA0170v1RejectsMissingLegacyRelease",
        "TestCompatibilityCertificationGA0170v2RequiresCompleteJava16_17Grid",
        "TestCompatibilityCertificationGA0170v2RejectsMissingJavaTransitionRelease",
        "TestCompatibilityCertificationGA0170v3RequiresJava21And25Grid",
        "TestCompatibilityCertificationGA0170v3RejectsMissingRelease",
        "TestCompatibilityCertificationGA0170v3RejectsWrongJavaMajor",
    ]:
        if required not in ga_tests_0170:
            fail(f"Отсутствуют регрессионные тесты «0.17.0 GA»: {required}")
    if "Minecraft Compatibility II GA 0.17.0 gate: OK" not in ga_gate_0170:
        fail("Не завершена реализация «0.17.0 обязательная проверка: Minecraft Compatibility II GA gate»")
    if "java16_17_0170v2" not in ga_gate_0170:
        fail("Отсутствует «0.17.0v2 complete Java 16/17 Vanilla gate»")
    if "0.17.0v3 Java 21/25 grid" not in ga_gate_0170:
        fail("Отсутствует «0.17.0v3 complete Java 21/25 Vanilla gate»")
    for required in [
        "java21_25Vanilla0170v3Releases",
        "expectedJavaMajorForVanilla0170v3",
        "0.17.0v3 требует точной версии Java",
    ]:
        if required not in ga_vanilla_runtime_0170:
            fail(
                f"0.17.0v3 Сборщик Vanilla: реализация точного пути Java не завершена: {required}"
            )
    for required in [
        "expected_java_major_for_vanilla_0170v3",
        "0.17.0v3 требуется точная версия Java",
    ]:
        if required not in ga_runtime_0170:
            fail(f"Неполная реализация «0.17.0v3 выбор точной версии Java в среде выполнения»: {required}")
    v3_targets = {
        row["minecraft"]: row
        for row in ga_targets_0170
        if row.get("required")
        and row.get("loader") == "vanilla"
        and row.get("minecraft") in {"1.21.11", "26.2"}
        and row.get("os") == "linux"
        and row.get("arch") == "x86_64"
    }
    for minecraft, java_major in {"1.21.11": 21, "26.2": 25}.items():
        row = v3_targets.get(minecraft)
        if (
            row is None
            or row.get("javaMajor") != java_major
            or row.get("scope") != "client"
        ):
            fail(
                f"0.17.0v3 Обязательная целевая платформа недопустима или отсутствует: {minecraft} / Java {java_major}"
            )
    if (
        "minecraft-compatibility-II-ga.py" not in preflight
        or "minecraft-compatibility-II-ga.py" not in ci
    ):
        fail("Проверка «0.17.0 Minecraft Compatibility II GA gate» не подключена к предварительным проверкам и CI")

# В 0.17.1: Fabric Compatibility II требует для всей стабильной линии 1.14+
# настоящую материализацию и свидетельства запуска, а не только объявления целей.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    1,
):
    fabric_matrix_0171 = read("scripts/compatibility/matrix.py")
    fabric_case_0171 = read("e2e/scripts/run-fabric-certification-case.sh")
    compat_case_0171 = read("e2e/scripts/run-compatibility-case.sh")
    fabric_release_0171 = read("cli/cmd/launcher/compatibility_release.go")
    fabric_targets_0171 = json.loads(read("compatibility/targets.json"))["targets"]
    fabric_tests_0171 = read("scripts/compatibility/test_matrix.py") + read(
        "cli/cmd/launcher/compatibility_release_test.go"
    )
    fabric_gate_0171 = read("scripts/smoke/offline/fabric-compatibility-II.py")
    compat_workflow_0171 = read(".github/workflows/compatibility.yml")
    for required in [
        "FABRIC_COMPATIBILITY_II_0171",
        "fabric_compatibility_ii_0171_required",
        "Fabric Compatibility II 0.17.1",
        'target["loader"] in {"fabric", "quilt", "forge", "neoforge"}',
        "install_file = f\"{target['loader']}-install.json\"",
        "certification_file = f\"{target['loader']}-certification.json\"",
    ]:
        if required not in fabric_matrix_0171:
            fail(f"Неполная реализация «0.17.1 Fabric матрица совместимости»: {required}")
    for required in [
        "runtime fabric-package",
        "client verify",
        "fabric-install.json",
        "fabric-certification.json",
        "certify-vanilla",
        "изменяемое значение выбора загрузчика попало в определённую версию",
        "actual-mojang-client",
    ]:
        if required not in fabric_case_0171:
            fail(f"Неполная реализация «0.17.1 Fabric запуск реального клиента»: {required}")
    for required in [
        "run-fabric-certification-case.sh",
        'loader in ("fabric", "quilt", "forge", "neoforge")',
        'install_name = f"{loader}-install.json"',
        'probe_name = f"{loader}-certification.json"',
        "resolvedLoaderVersion",
    ]:
        if required not in compat_case_0171:
            fail(f"Неполная реализация «0.17.1 Fabric маршрутизация совместимости»: {required}")
    for required in [
        "fabricCompatibilityII0171",
        "compatibilityFabricII0171Required",
        "FabricVersions",
        "fabric-compatibility-II-0.17.1-stable-1.14-through-current-actual-client",
    ]:
        if required not in fabric_release_0171:
            fail(f"Неполная реализация «0.17.1 Fabric сертификация выпуска»: {required}")
    fabric_rows = [
        row
        for row in fabric_targets_0171
        if row.get("required")
        and row.get("loader") == "fabric"
        and row.get("os") == "linux"
        and row.get("arch") == "x86_64"
    ]
    if (
        len(fabric_rows) != 48
        or len({row.get("minecraft") for row in fabric_rows}) != 48
    ):
        fail("0.17.1: матрица целевых версий Fabric должна содержать ровно 48 уникальных стабильных выпусков")
    if {8, 16, 17, 21, 25} - {row.get("javaMajor") for row in fabric_rows}:
        fail("0.17.1: матрица целей Fabric не покрывает Java 8/16/17/21/25")
    for required in [
        "test_validate_accepts_fabric_compatibility_ii_0171_grid",
        "test_validate_rejects_missing_fabric_release_0171",
        "test_validate_rejects_wrong_fabric_java_0171",
        "TestCompatibilityCertificationFabricII0171",
        "TestCompatibilityCertificationFabricII0171RejectsMutableResolvedLoader",
    ]:
        if required not in fabric_tests_0171:
            fail(f"Отсутствуют регрессионные тесты «0.17.1 Fabric»: {required}")
    for required in ["fabric-install.json", "fabric-certification.json"]:
        if required not in compat_workflow_0171:
            fail(f"В проверке «0.17.1 Fabric загрузка исходных подтверждений CI» отсутствует обязательный компонент: {required}")
    if "Fabric Compatibility II 0.17.1 gate: OK" not in fabric_gate_0171:
        fail("Не завершена реализация «0.17.1 обязательная проверка: Fabric Compatibility II gate»")
    if (
        "fabric-compatibility-II.py" not in preflight
        or "fabric-compatibility-II.py" not in ci
    ):
        fail("Проверка «0.17.1 Fabric Compatibility II gate» не подключена к предварительным проверкам и CI")

# В 0.17.2: Quilt Compatibility II расширяет настоящую сертификацию клиентов на
# стабильную линейку Quilt и требует выбора конкретного стабильного Quilt Loader.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    2,
):
    quilt_matrix_0172 = read("scripts/compatibility/matrix.py")
    quilt_runtime_0172 = read("cli/cmd/launcher/loader_runtime.go")
    quilt_case_0172 = read("e2e/scripts/run-quilt-certification-case.sh")
    compat_case_0172 = read("e2e/scripts/run-compatibility-case.sh")
    quilt_release_0172 = read("cli/cmd/launcher/compatibility_release.go")
    quilt_targets_0172 = json.loads(read("compatibility/targets.json"))["targets"]
    quilt_tests_0172 = (
        read("scripts/compatibility/test_matrix.py")
        + read("cli/cmd/launcher/compatibility_release_test.go")
        + read("cli/cmd/launcher/loader_runtime_test.go")
    )
    quilt_gate_0172 = read("scripts/smoke/offline/quilt-compatibility-II.py")
    compat_workflow_0172 = read(".github/workflows/compatibility.yml")
    for required in [
        "QUILT_COMPATIBILITY_II_0172",
        "quilt_compatibility_ii_0172_required",
        "Совместимость Quilt II 0.17.2",
    ]:
        if required not in quilt_matrix_0172:
            fail(f"Неполная реализация «0.17.2 Quilt матрица совместимости»: {required}")
    for required in [
        "isStableQuiltLoaderVersion",
        "selectModernMetaEntry0272",
        "materializeLoaderLibraries",
        "installed-and-verified",
    ]:
        if required not in quilt_runtime_0172:
            fail(f"Неполная реализация «0.17.2 Quilt среда исполнения и материализация»: {required}")
    for required in [
        "runtime quilt-package",
        "client verify",
        "quilt-install.json",
        "quilt-certification.json",
        "certify-vanilla",
        "изменяемое значение выбора загрузчика попало в определённую версию",
        "actual-mojang-client",
    ]:
        if required not in quilt_case_0172:
            fail(f"Неполная реализация «0.17.2 Quilt запуск реального клиента»: {required}")
    for required in [
        "run-quilt-certification-case.sh",
        'loader in ("fabric", "quilt", "forge", "neoforge")',
        'install_name = f"{loader}-install.json"',
        'probe_name = f"{loader}-certification.json"',
        "resolvedLoaderVersion",
    ]:
        if required not in compat_case_0172:
            fail(f"Неполная реализация «0.17.2 Quilt маршрутизация совместимости»: {required}")
    for required in [
        "quiltCompatibilityII0172",
        "compatibilityQuiltII0172Required",
        "QuiltVersions",
        "quilt-compatibility-II-0.17.2-stable-1.14-through-current-actual-client",
    ]:
        if required not in quilt_release_0172:
            fail(f"Неполная реализация «0.17.2 Quilt сертификация выпуска»: {required}")
    quilt_rows = [
        row
        for row in quilt_targets_0172
        if row.get("loader") == "quilt"
        and row.get("os") == "linux"
        and row.get("arch") == "x86_64"
    ]
    if len(quilt_rows) != 48 or len({row.get("minecraft") for row in quilt_rows}) != 48:
        fail("0.17.2: матрица целевых версий Quilt должна содержать ровно 48 уникальных стабильных выпусков")
    if {8, 16, 17, 21, 25} - {row.get("javaMajor") for row in quilt_rows}:
        fail("0.17.2: матрица целей Quilt не покрывает Java 8/16/17/21/25")
    for required in [
        "test_validate_accepts_quilt_compatibility_ii_0172_grid",
        "test_validate_rejects_missing_quilt_release_0172",
        "test_validate_rejects_wrong_quilt_java_0172",
        "TestCompatibilityCertificationQuiltII0172",
        "TestCompatibilityCertificationQuiltII0172RejectsMutableResolvedLoader",
        "TestQuiltLatestStableSelectionUsesStableSemVerWhenMetaOmitsStableFlag",
        "TestQuiltLatestStableFailsClosedWhenMetaContainsOnlyPrereleases",
    ]:
        if required not in quilt_tests_0172:
            fail(f"Отсутствуют регрессионные тесты «0.17.2 Quilt»: {required}")
    for required in ["quilt-install.json", "quilt-certification.json"]:
        if required not in compat_workflow_0172:
            fail(f"В проверке «0.17.2 Quilt загрузка исходных подтверждений CI» отсутствует обязательный компонент: {required}")
    if "Quilt Compatibility II 0.17.2 gate: OK" not in quilt_gate_0172:
        fail("Не завершена реализация «0.17.2 обязательная проверка: Quilt Compatibility II gate»")
    if (
        "quilt-compatibility-II.py" not in preflight
        or "quilt-compatibility-II.py" not in ci
    ):
        fail("Проверка «0.17.2 Quilt Compatibility II gate» не подключена к предварительным проверкам и CI")

# В 0.17.3: Forge Modern делает линейку 1.13.2+ с процессорными установщиками
# реально запускаемой: процессоры должны выполниться, создать проверенный профиль,
# разрешить точную версию Forge и запустить профиль через Runtime.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    3,
):
    forge_matrix_0173 = read("scripts/compatibility/matrix.py")
    forge_runtime_0173 = read("cli/cmd/launcher/forge_runtime.go")
    forge_case_0173 = read("e2e/scripts/run-forge-certification-case.sh")
    forge_api_0173 = read("services/api/internal/httpapi/server.go")
    compat_case_0173 = read("e2e/scripts/run-compatibility-case.sh")
    forge_release_0173 = read("cli/cmd/launcher/compatibility_release.go")
    forge_targets_0173 = json.loads(read("compatibility/targets.json"))["targets"]
    forge_tests_0173 = (
        read("scripts/compatibility/test_matrix.py")
        + read("cli/cmd/launcher/compatibility_release_test.go")
        + read("cli/cmd/launcher/forge_runtime_test.go")
    )
    forge_gate_0173 = read("scripts/smoke/offline/forge-modern.py")
    compat_workflow_0173 = read(".github/workflows/compatibility.yml")
    for required in [
        "FORGE_MODERN_0173",
        "forge_modern_0173_required",
        "Forge Modern 0.17.3",
    ]:
        if required not in forge_matrix_0173:
            fail(f"Неполная реализация «0.17.3 Forge матрица совместимости»: {required}")
    if (
        '"id": "forge"' not in forge_api_0173
        or '"installer": "launcher-forge-materializer"' not in forge_api_0173
        or '"adapter": "compatibility-engine"' not in forge_api_0173
    ):
        fail("0.17.3: каталог загрузчиков Forge по-прежнему объявляет только запланированный адаптер")
    for required in [
        "runForgeProcessors",
        "clientProcessorCount",
        "современный формат установщика с обработчиками",
        "MINECRAFT_VERSION",
        "resolveProcessorNamedToken",
        "extractInstallerData",
        "installed-and-verified",
    ]:
        if required not in forge_runtime_0173:
            fail(f"Неполная реализация «0.17.3 Forge материализация с помощью процессоров»: {required}")
    for required in [
        "runtime forge-package",
        "--java",
        "client verify",
        "forge-install.json",
        "forge-certification.json",
        "clientProcessorCount",
        "processorRan",
        "processorSkipped",
        "certify-vanilla",
        "изменяемое значение выбора загрузчика попало в определённую версию",
        "actual-mojang-client",
    ]:
        if required not in forge_case_0173:
            fail(f"Неполная реализация «0.17.3 Forge запуск реального клиента»: {required}")
    for required in [
        "run-forge-certification-case.sh",
        'loader in ("fabric", "quilt", "forge", "neoforge")',
        'install_name = f"{loader}-install.json"',
        'probe_name = f"{loader}-certification.json"',
        "resolvedLoaderVersion",
    ]:
        if required not in compat_case_0173:
            fail(f"Неполная реализация «0.17.3 Forge маршрутизация совместимости»: {required}")
    for required in [
        "forgeModern0173",
        "compatibilityForgeModern0173Required",
        "ForgeVersions",
        "forge-modern-0.17.3-processor-based-1.13.2-through-current-actual-client",
    ]:
        if required not in forge_release_0173:
            fail(f"Неполная реализация «0.17.3 Forge сертификация выпуска»: {required}")
    forge_rows = [
        row
        for row in forge_targets_0173
        if row.get("required")
        and row.get("loader") == "forge"
        and row.get("minecraft") not in {"1.7.10", "1.12.2"}
        and row.get("os") == "linux"
        and row.get("arch") == "x86_64"
    ]
    if len(forge_rows) != 43 or len({row.get("minecraft") for row in forge_rows}) != 43:
        fail(
            "0.17.3 Матрица платформ Forge должна содержать ровно 43 уникальных выпуска с соответствующими процессорами"
        )
    if {8, 16, 17, 21, 25} - {row.get("javaMajor") for row in forge_rows}:
        fail("0.17.3: матрица целей Forge не покрывает Java 8/16/17/21/25")
    if {row.get("minecraft") for row in forge_rows}.intersection({"1.13", "1.13.1"}):
        fail("0.17.3: Forge Modern не должен сертифицировать Forge 1.13/1.13.1 до обработки препроцессором")
    for required in [
        "test_validate_accepts_forge_modern_0173_grid",
        "test_validate_rejects_missing_forge_release_0173",
        "test_validate_rejects_wrong_forge_java_0173",
        "test_validate_rejects_duplicate_forge_release_0173",
        "TestCompatibilityCertificationForgeModern0173",
        "TestCompatibilityCertificationForgeModern0173RejectsMutableResolvedLoader",
        "TestForgeInstallV1ProcessorTokens",
    ]:
        if required not in forge_tests_0173:
            fail(f"Отсутствуют регрессионные тесты «0.17.3 Forge»: {required}")
    for required in ["forge-install.json", "forge-certification.json"]:
        if required not in compat_workflow_0173:
            fail(f"В проверке «0.17.3 Forge загрузка исходных подтверждений CI» отсутствует обязательный компонент: {required}")
    if "Forge Modern 0.17.3 gate: OK" not in forge_gate_0173:
        fail("Не завершена реализация «0.17.3 обязательная проверка: Forge Modern gate»")
    if "forge-modern.py" not in preflight or "forge-modern.py" not in ci:
        fail("Проверка «0.17.3 Forge Modern gate» не подключена к предварительным проверкам и CI")


# В 0.17.4: Forge Legacy привязывает настоящий универсальный V1-установщик
# 1.12.2 к выпуску. Путь отдельный от процессорных установщиков 1.13.2+.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    4,
):
    legacy_runtime_0174 = read("cli/cmd/launcher/forge_runtime.go")
    legacy_commands_0174 = read("cli/cmd/launcher/runtime_commands.go")
    legacy_runtime_0174 += "\n" + read("runtime/runtime/src/compatibility.rs")
    legacy_case_0174 = read("e2e/scripts/run-forge-certification-case.sh")
    legacy_matrix_0174 = read("scripts/compatibility/matrix.py")
    legacy_release_0174 = read("cli/cmd/launcher/compatibility_release.go")
    legacy_targets_0174 = json.loads(read("compatibility/targets.json"))["targets"]
    legacy_tests_0174 = (
        read("scripts/compatibility/test_matrix.py")
        + read("cli/cmd/launcher/compatibility_release_test.go")
        + read("cli/cmd/launcher/forge_runtime_test.go")
    )
    legacy_gate_0174 = read("scripts/smoke/offline/forge-legacy-1122-.py")
    for required in [
        "forgeLegacyInstallerProfile",
        "legacy-v1-universal",
        "legacy-v2-empty-processors",
        "installForgeLegacy",
        "extractInstallerEntry",
        "verifyForgeLegacyUniversal",
        "net.minecraft.launchwrapper.Launch",
        "net.minecraftforge.fml.common.launcher.FMLTweaker",
    ]:
        if required not in legacy_runtime_0174:
            fail(f"Неполная реализация «0.17.4 Forge материализация устаревших версий»: {required}")
    for required in ['"forge-legacy-1.12.2"', "универсальный установщик V1"]:
        if required not in legacy_commands_0174:
            fail(f"Неполная реализация «0.17.4 статус возможностей среды исполнения»: {required}")
    for required in ['alias = "clientreq"', "library.client_req == Some(false)"]:
        if required not in legacy_runtime_0174:
            fail(
                f"0.17.4 Runtime: поддержка поведения библиотек старого клиента не завершена: {required}"
            )
    for required in [
        "mc in ('1.7.10', '1.12.2')",
        "legacy-v1-universal",
        "legacy-v2-empty-processors",
        "legacyUniversalSha1",
        "legacyUniversalSha256",
        "certify-vanilla",
    ]:
        if required not in legacy_case_0174:
            fail(
                f"0.17.4 Сертификация реального клиента старого Forge не завершена: {required}"
            )
    for required in [
        "FORGE_LEGACY_1122_0174",
        "forge_legacy_1122_0174_required",
        "Forge Legacy 1.12.2 0.17.4",
    ]:
        if required not in legacy_matrix_0174:
            fail(f"Неполная реализация «0.17.4 матрица устаревших версий Forge»: {required}")
    for required in [
        "forgeLegacy1122_0174",
        "compatibilityForgeLegacy1122_0174Required",
        "forge-legacy-0.17.4-real-1.12.2-universal-fmltweaker-actual-client",
    ]:
        if required not in legacy_release_0174:
            fail(f"Неполная реализация «0.17.4 Forge legacy сертификация выпуска»: {required}")
    legacy_rows = [
        row
        for row in legacy_targets_0174
        if row.get("required")
        and row.get("loader") == "forge"
        and row.get("minecraft") == "1.12.2"
    ]
    if len(legacy_rows) != 1:
        fail("0.17.4: матрица целей устаревшего Forge должна содержать ровно одну строку для 1.12.2")
    elif (
        legacy_rows[0].get("javaMajor") != 8
        or legacy_rows[0].get("scope") != "client"
        or legacy_rows[0].get("os") != "linux"
        or legacy_rows[0].get("arch") != "x86_64"
        or legacy_rows[0].get("loaderVersion") != "latest-stable"
    ):
        fail(
            "0.17.4 Для Forge 1.12.2 требуется клиент Linux x86_64 с последней стабильной Java 8"
        )
    for required in [
        "TestForgeLegacy1122V1UniversalInstaller",
        "TestForgeLegacy1122RepackedEmptyProcessorInstaller",
        "TestCompatibilityCertificationForgeLegacy1122_0174",
        "test_validate_accepts_forge_legacy_1122_0174",
    ]:
        if required not in legacy_tests_0174:
            fail(f"Отсутствуют регрессионные тесты «0.17.4 Forge legacy»: {required}")
    if "Forge Legacy 1.12.2 0.17.4 gate: OK" not in legacy_gate_0174:
        fail("Не завершена реализация «0.17.4 обязательная проверка: Forge Legacy gate»")
    if (
        "forge-legacy-1122-.py" not in preflight
        or "forge-legacy-1122-.py" not in ci
    ):
        fail("Проверка «0.17.4 Forge Legacy gate» не подключена к предварительным проверкам и CI")

# В 0.17.5: Forge Legacy 1.7.10 включает настоящий путь V1 universal и
# LaunchWrapper/cpw FML, отдельно от 1.12.2 и современных процессоров.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    5,
):
    legacy_runtime_0175 = read("cli/cmd/launcher/forge_runtime.go")
    legacy_commands_0175 = read("cli/cmd/launcher/runtime_commands.go")
    legacy_runtime_0175 += "\n" + read("runtime/runtime/src/compatibility.rs")
    legacy_case_0175 = read("e2e/scripts/run-forge-certification-case.sh")
    legacy_matrix_0175 = read("scripts/compatibility/matrix.py")
    legacy_release_0175 = read("cli/cmd/launcher/compatibility_release.go")
    legacy_targets_0175 = json.loads(read("compatibility/targets.json"))["targets"]
    legacy_tests_0175 = (
        read("scripts/compatibility/test_matrix.py")
        + read("cli/cmd/launcher/compatibility_release_test.go")
        + read("cli/cmd/launcher/forge_runtime_test.go")
    )
    legacy_gate_0175 = read("scripts/smoke/offline/forge-legacy-1710-.py")
    for required in [
        "cpw.mods.fml.common.launcher.FMLTweaker",
        "legacy-v1-universal",
        "normalizeForgeLegacyRuntimeProfile",
        "canonicalLegacyForgeURL",
        "legacyProfileNormalized",
        "net.minecraft.launchwrapper.Launch",
    ]:
        if required not in legacy_runtime_0175:
            fail(f"Неполная реализация «0.17.5 Forge 1.7.10 materializer»: {required}")
    for required in [
        '"forge-legacy-1.7.10"',
        '"forge-legacy-pre-1.7.10"',
        "универсальный установщик V1",
    ]:
        if required not in legacy_commands_0175:
            fail(f"Неполная реализация «0.17.5 статус возможностей среды исполнения»: {required}")
    for required in [
        "downloads.artifact вместо downloads.classifiers + natives",
        "library.downloads.classifiers.is_empty()",
        "legacy_forge_native_classifier_without_downloads_is_resolved_from_maven_coordinate",
    ]:
        if required not in legacy_runtime_0175:
            fail(f"Неполная реализация «0.17.5 разрешение устаревших нативных библиотек среды выполнения»: {required}")
    for required in [
        "mc in ('1.7.10', '1.12.2')",
        "cpw.mods.fml.common.launcher.FMLTweaker",
        "legacyProfileNormalized",
        "certify-vanilla",
    ]:
        if required not in legacy_case_0175:
            fail(
                f"0.17.5 Сертификация реального клиента Forge 1.7.10 не завершена: {required}"
            )
    for required in [
        "FORGE_LEGACY_1710_0175",
        "forge_legacy_1710_0175_required",
        "Forge Legacy 1.7.10 0.17.5",
    ]:
        if required not in legacy_matrix_0175:
            fail(f"Неполная реализация «0.17.5 Forge 1.7.10 matrix»: {required}")
    for required in [
        "forgeLegacy1710_0175",
        "compatibilityForgeLegacy1710_0175Required",
        "forge-legacy-0.17.5-real-1.7.10-launchwrapper-cpw-fml-actual-client",
    ]:
        if required not in legacy_release_0175:
            fail(f"Неполная реализация «0.17.5 Forge 1.7.10 сертификация выпуска»: {required}")
    legacy_rows = [
        row
        for row in legacy_targets_0175
        if row.get("required")
        and row.get("loader") == "forge"
        and row.get("minecraft") == "1.7.10"
    ]
    if len(legacy_rows) != 1:
        fail("0.17.5: матрица целей устаревшего Forge должна содержать ровно одну строку для 1.7.10")
    elif (
        legacy_rows[0].get("javaMajor") != 8
        or legacy_rows[0].get("scope") != "client"
        or legacy_rows[0].get("os") != "linux"
        or legacy_rows[0].get("arch") != "x86_64"
        or legacy_rows[0].get("loaderVersion") != "latest-stable"
    ):
        fail(
            "0.17.5 Для Forge 1.7.10 требуется клиент Linux x86_64 с последней стабильной Java 8"
        )
    for required in [
        "TestForgeLegacy1710V1LaunchWrapperInstaller",
        "TestCanonicalLegacyForgeRepositoryURL",
        "TestCompatibilityCertificationForgeLegacy1710_0175",
        "test_validate_accepts_forge_legacy_1710_0175",
    ]:
        if required not in legacy_tests_0175:
            fail(f"Отсутствуют регрессионные тесты «0.17.5 Forge 1.7.10»: {required}")
    if "Forge Legacy 1.7.10 0.17.5 gate: OK" not in legacy_gate_0175:
        fail("Не завершена реализация «0.17.5 обязательная проверка: Forge Legacy gate»")
    if (
        "forge-legacy-1710-.py" not in preflight
        or "forge-legacy-1710-.py" not in ci
    ):
        fail("Проверка «0.17.5 Forge Legacy gate» не подключена к предварительным проверкам и CI")


# В 0.17.6: NeoForge Compatibility II связывает реальные процессорные установщики,
# включая отдельную публикацию 1.20.1 net.neoforged:forge и полное отображение
# версий Minecraft после 26.1, со свидетельствами настоящих клиентов.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    6,
):
    neo_runtime_0176 = read("cli/cmd/launcher/forge_runtime.go")
    neo_case_0176 = read("e2e/scripts/run-neoforge-certification-case.sh")
    neo_compat_0176 = read("e2e/scripts/run-compatibility-case.sh")
    neo_matrix_0176 = read("scripts/compatibility/matrix.py")
    neo_release_0176 = read("cli/cmd/launcher/compatibility_release.go")
    neo_api_0176 = read("services/api/internal/httpapi/server.go")
    neo_workflow_0176 = read(".github/workflows/compatibility.yml")
    neo_targets_0176 = json.loads(read("compatibility/targets.json"))["targets"]
    neo_tests_0176 = (
        read("scripts/compatibility/test_matrix.py")
        + read("cli/cmd/launcher/compatibility_release_test.go")
        + read("cli/cmd/launcher/forge_runtime_test.go")
    )
    neo_gate_0176 = read("scripts/smoke/offline/neoforge-compatibility-II.py")
    for required in [
        "legacyNeoForge1201",
        "/net/neoforged/forge/maven-metadata.xml",
        "/net/neoforged/neoforge/maven-metadata.xml",
        "neoForgeVersionMatchesMinecraft",
        "26.1 -> 26.1.0.x",
        "runForgeProcessors",
    ]:
        if required not in neo_runtime_0176:
            fail(f"Неполная реализация «0.17.6 NeoForge промышленная материализация»: {required}")
    for required in [
        "runtime neoforge-package",
        "neoforge-install.json",
        "neoforge-certification.json",
        "mode != 'processors'",
        "certify-vanilla",
        "изменяемое значение выбора загрузчика попало в определённую версию",
    ]:
        if required not in neo_case_0176:
            fail(f"Неполная реализация «0.17.6 NeoForge сертификация реального клиента»: {required}")
    for required in [
        '"$LOADER" == "neoforge"',
        "run-neoforge-certification-case.sh",
        'loader in ("fabric", "quilt", "forge", "neoforge")',
    ]:
        if required not in neo_compat_0176:
            fail(f"Неполная реализация «0.17.6 NeoForge маршрутизация совместимости»: {required}")
    for required in [
        "NEOFORGE_COMPATIBILITY_II_0176",
        "neoforge_compatibility_ii_0176_required",
        "Совместимость NeoForge II 0.17.6",
    ]:
        if required not in neo_matrix_0176:
            fail(f"Неполная реализация «0.17.6 NeoForge matrix»: {required}")
    for required in [
        "neoForgeCompatibilityII0176",
        "compatibilityNeoForgeII0176Required",
        "NeoForgeVersions",
        "neoforge-compatibility-II-0.17.6-stable-1.20.1-through-26.2-processor-actual-client",
    ]:
        if required not in neo_release_0176:
            fail(f"Неполная реализация «0.17.6 NeoForge сертификация выпуска»: {required}")
    expected_neo = {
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
    }
    rows = [
        row
        for row in neo_targets_0176
        if row.get("loader") == "neoforge"
        and row.get("os") == "linux"
        and row.get("arch") == "x86_64"
    ]
    if len(rows) != len(expected_neo):
        fail(
            f"0.17.6 Матрица NeoForge должна содержать ровно {len(expected_neo)} целевых платформ; получено {len(rows)}"
        )
    else:
        by_mc = {row.get("minecraft"): row for row in rows}
        if set(by_mc) != set(expected_neo):
            fail("0.17.6: обязательный набор выпусков NeoForge не совпадает")
        else:
            for mc, java in expected_neo.items():
                row = by_mc[mc]
                scope = "integration" if mc == "1.21.1" else "client"
                if (
                    row.get("javaMajor") != java
                    or row.get("scope") != scope
                    or row.get("os") != "linux"
                    or row.get("arch") != "x86_64"
                    or row.get("loaderVersion") != "latest-stable"
                ):
                    fail(f"0.17.6: неверная привязка цели NeoForge {mc}")
    if (
        '"adapter": "compatibility-engine", "installer": "launcher-neoforge-materializer", "managedJava": true'
        not in neo_api_0176
    ):
        fail("0.17.6: публичный каталог загрузчиков NeoForge по-прежнему содержит заглушку")
    for required in ["neoforge-install.json", "neoforge-certification.json"]:
        if required not in neo_workflow_0176:
            fail(f"В проверке «0.17.6 исходные подтверждения CI NeoForge» отсутствует обязательный компонент: {required}")
    for required in [
        "TestCompatibilityCertificationNeoForgeII0176",
        "TestCompatibilityCertificationNeoForgeII0176BundleRejectsTamperedCoverage",
        "test_validate_accepts_neoforge_compatibility_ii_0176",
        "1.20.1-47.1.79",
        "26.2.0.75",
    ]:
        if required not in neo_tests_0176:
            fail(f"Недостаточное регрессионное покрытие «0.17.6 NeoForge»: {required}")
    if "NeoForge Compatibility II 0.17.6 gate: OK" not in neo_gate_0176:
        fail("Не завершена реализация «0.17.6 обязательная проверка: NeoForge gate»")
    if (
        "neoforge-compatibility-II.py" not in preflight
        or "neoforge-compatibility-II.py" not in ci
    ):
        fail("Проверка «0.17.6 NeoForge gate» не подключена к предварительным проверкам и CI")


# В 0.17.7: разрешение и закрепление загрузчиков обеспечивает воспроизводимость каждого
# не-Vanilla загрузчика по неизменяемому криптографическому lock-файлу, связанному с выпуском.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    7,
):
    pin_lock_0177 = read("cli/cmd/launcher/loader_resolution.go")
    pin_meta_0177 = read("cli/cmd/launcher/loader_runtime.go")
    pin_forge_0177 = read("cli/cmd/launcher/forge_runtime.go")
    pin_compat_0177 = read("e2e/scripts/run-compatibility-case.sh")
    pin_integration_0177 = read("e2e/scripts/run-minecraft-e2e.sh")
    pin_matrix_0177 = read("scripts/compatibility/matrix.py")
    pin_release_0177 = read("cli/cmd/launcher/compatibility_release.go")
    pin_workflow_0177 = read(".github/workflows/compatibility.yml")
    pin_tests_0177 = (
        read("cli/cmd/launcher/loader_resolution_test.go")
        + read("cli/cmd/launcher/loader_runtime_test.go")
        + read("cli/cmd/launcher/compatibility_release_test.go")
        + read("scripts/compatibility/test_matrix.py")
    )
    pin_gate_0177 = read("scripts/smoke/offline/loader-resolution-pinning.py")
    for required in [
        "ReproducibilitySHA256",
        "ResolutionSourceSHA256",
        "PayloadSHA256",
        "RuntimeProfileSHA256",
        "persistLoaderResolutionLock",
        "readLoaderResolutionLock",
    ]:
        if required not in pin_lock_0177:
            fail(f"Неполная реализация «0.17.7 loader закреплённые версии зависимостей»: {required}")
    for required in [
        "resolveMetaLoaderVersionWithEvidence",
        "ResolutionPinned",
        "assertPinnedPayload",
        "assertPinnedRuntimeProfile",
    ]:
        if required not in pin_meta_0177:
            fail(f"Неполная реализация «0.17.7 Fabric/Quilt pinning»: {required}")
    for required in [
        "resolveForgeLikeVersionWithEvidence",
        "sha256HexBytes(data)",
        "ResolutionPinned",
        "assertPinnedPayloadSHA256",
        "assertPinnedRuntimeProfile",
    ]:
        if required not in pin_forge_0177:
            fail(f"Неполная реализация «0.17.7 Forge/NeoForge pinning»: {required}")
    for required in [
        "resolutionLockSha256",
        "resolutionSourceSha256",
        "reproducibilitySha256",
        "loaderPinned",
        "reproducibleResolution",
    ]:
        if required not in pin_compat_0177:
            fail(f"Неполная реализация «0.17.7 подтверждение закрепления совместимости»: {required}")
    for required in ["FIRST_LOCK_SHA256", "resolutionPinned", "loaderResolution"]:
        if required not in pin_integration_0177:
            fail(f"Неполная реализация «0.17.7 повтор интеграционной проверки»: {required}")
    for required in [
        "loader_resolution_pinning_0177_required",
        "resolutionLockSha256",
        "reproducibleResolution",
    ]:
        if required not in pin_matrix_0177:
            fail(f"Неполная реализация «0.17.7 применение закрепления матрицы»: {required}")
    for required in [
        "releaseCompatibilityLoaderPin",
        "LoaderPins",
        "compatibilityLoaderResolution0177Required",
        "loader-resolution-pinning-0.17.7-immutable-lock-upstream-sha256-profile-sha256-replay",
    ]:
        if required not in pin_release_0177:
            fail(f"Неполная реализация «0.17.7 сертификация выпуска pinning»: {required}")
    for loader in ["fabric", "quilt", "forge", "neoforge"]:
        if f"e2e/runtime/{loader}-resolution-lock.json" not in pin_workflow_0177:
            fail(
                f"0.17.7 Процесс проверки совместимости не сохраняет {loader} закреплённые версии зависимостей"
            )
    for required in [
        "TestLoaderResolutionLockRoundTripAndTamperDetection",
        "TestCompatibilityCertificationLoaderResolutionPinning0177",
        "test_0177_aggregate_rejects_missing_loader_resolution_pin",
    ]:
        if required not in pin_tests_0177:
            fail(f"Отсутствуют регрессионные тесты «0.17.7 pinning»: {required}")
    if "Loader Resolution & Pinning 0.17.7 gate: OK" not in pin_gate_0177:
        fail("Не завершена реализация «0.17.7 обязательная проверка: закрепление разрешённой версии загрузчика gate»")
    if (
        "loader-resolution-pinning.py" not in preflight
        or "loader-resolution-pinning.py" not in ci
    ):
        fail("Проверка «0.17.7 закрепление разрешённой версии загрузчика gate» не подключена к предварительным проверкам и CI")


# В 0.17.8: E2E загрузчиков доказывает, что настоящий подготовленный клиент
# входит на выделенный сервер того же семейства и точно закреплённой версии.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    8,
):
    native_compose_0178 = read("e2e/docker-compose.minecraft-e2e.yml")
    native_runner_0178 = read("e2e/scripts/run-loader-native-e2e.sh")
    native_integration_0178 = read("e2e/scripts/run-minecraft-e2e.sh")
    native_compat_0178 = read("e2e/scripts/run-compatibility-case.sh")
    native_matrix_0178 = read("scripts/compatibility/matrix.py")
    native_release_0178 = read("cli/cmd/launcher/compatibility_release.go")
    native_workflow_0178 = read(".github/workflows/compatibility.yml")
    native_tests_0178 = read("cli/cmd/launcher/compatibility_release_test.go") + read(
        "scripts/compatibility/test_matrix.py"
    )
    native_gate_0178 = read("scripts/smoke/offline/loader-native-e2e.py")
    for required in [
        "loader-native:",
        "FABRIC_LOADER_VERSION",
        "QUILT_LOADER_VERSION",
        "FORGE_VERSION",
        "NEOFORGE_VERSION",
        '"127.0.0.1:25580:25565"',
    ]:
        if required not in native_compose_0178:
            fail(f"Неполная реализация «0.17.8 нативный выделенный сервер загрузчика»: {required}")
    for required in [
        "RESOLVED_LOADER_VERSION",
        "certify-vanilla",
        "NL_Cert_Client joined the game",
        "loader-native-server-artifacts.txt",
        "actual-client-joined-dedicated-loader-server",
    ]:
        if required not in native_runner_0178:
            fail(f"Неполная реализация «0.17.8 нативная среда исполнения загрузчика»: {required}")
    for required in [
        "run-loader-native-e2e.sh",
        "LAUNCHER_E2E_RESOLVED_LOADER_VERSION",
        "loaderNativeClientJoin",
    ]:
        if required not in native_integration_0178:
            fail(f"Неполная реализация «0.17.8 интеграционная маршрутизация нативного загрузчика»: {required}")
    for required in [
        "loaderNativeServer",
        "loaderVersionMatched",
        "loaderServerHealthy",
        "loaderNativeClientJoin",
        "loader-native-server.json",
    ]:
        if required not in native_compat_0178:
            fail(f"Неполная реализация «0.17.8 нативное подтверждение совместимости»: {required}")
    for required in [
        "loader_native_e2e_0178_required",
        "Для Loader-native E2E 0.17.8 требуется ровно одна",
        "loaderNativeClientJoin",
    ]:
        if required not in native_matrix_0178:
            fail(f"Неполная реализация «0.17.8 принудительное соблюдение матрицы нативных компонентов»: {required}")
    for required in [
        "LoaderNativeTargets",
        "compatibilityLoaderNativeE2E0178Required",
        "loader-native-e2e-0.17.8-fabric-quilt-forge-neoforge-client-server-exact-loader-join",
    ]:
        if required not in native_release_0178:
            fail(
                f"0.17.8 Нативные требования сертификации выпуска реализованы не полностью: {required}"
            )
    for required in [
        "TestCompatibilityCertificationLoaderNativeE2E0178",
        "test_0178_aggregate_rejects_missing_loader_native_join",
    ]:
        if required not in native_tests_0178:
            fail(f"Отсутствуют регрессионные тесты «0.17.8 loader-native»: {required}")
    for evidence in [
        "loader-native-server.json",
        "loader-native-client.json",
        "loader-native-server.log",
        "loader-native-server-artifacts.txt",
        "loader-native-server-process.txt",
        "health-loader-native.json",
    ]:
        if f"e2e/runtime/{evidence}" not in native_workflow_0178:
            fail(f"0.17.8: процесс проверки совместимости не сохраняет {evidence}")
    if "Loader-native E2E 0.17.8 gate: OK" not in native_gate_0178:
        fail("Не завершена реализация «0.17.8 обязательная проверка: нативный сквозной тест загрузчика gate»")
    if (
        "loader-native-e2e.py" not in preflight
        or "loader-native-e2e.py" not in ci
    ):
        fail("Проверка «0.17.8 нативный сквозной тест загрузчика gate» не подключена к предварительным проверкам и CI")


# В 0.17.9: кроссплатформенные загрузчики сертифицируют настоящих клиентов и нативные
# деревья на каждой поддерживаемой паре ОС и архитектуры, а не только метаданные CI.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    9,
):
    platform_helper_0179 = read("e2e/scripts/lib/certification-platform.sh")
    platform_verifier_0179 = read("scripts/compatibility/verify-loader-platform.py")
    platform_compat_0179 = read("e2e/scripts/run-compatibility-case.sh")
    platform_matrix_0179 = read("scripts/compatibility/matrix.py")
    platform_release_0179 = read("cli/cmd/launcher/compatibility_release.go")
    platform_workflow_0179 = read(".github/workflows/compatibility.yml")
    platform_runtime_0179 = read("runtime/runtime/src/lib.rs")
    platform_tests_0179 = (
        read("scripts/compatibility/test_matrix.py")
        + read("scripts/compatibility/test_verify_loader_platform.py")
        + read("cli/cmd/launcher/compatibility_release_test.go")
    )
    platform_gate_0179 = read("scripts/smoke/offline/cross-platform-loaders.py")
    for required in [
        "linux|windows|macos",
        "x86_64|aarch64",
        "certification_exe_suffix",
        "certification_run_client",
    ]:
        if required not in platform_helper_0179:
            fail(f"Неполная реализация «0.17.9 утилита нативной сертификации платформы»: {required}")
    for required in [
        "materializerTargets",
        "nativeDirectory",
        "nativeTreeSha256",
        "natives/{internal_os}/{arch}",
    ]:
        if required not in platform_verifier_0179:
            fail(f"Неполная реализация «0.17.9 нативная проверка загрузчика»: {required}")
    for required in [
        "cross_platform_loader_anchors",
        "loaderPlatformMaterialized",
        "loaderNativesResolved",
        "loaderPlatformLaunch",
        "loader-platform.json",
    ]:
        if required not in platform_compat_0179:
            fail(f"Неполная реализация «0.17.9 подтверждение совместимости платформы»: {required}")
    for required in [
        "CROSS_PLATFORM_LOADERS_0179",
        "Кроссплатформенные загрузчики 0.17.9",
        "loaderPlatformMaterialized",
        "loader-platform.json",
    ]:
        if required not in platform_matrix_0179:
            fail(f"Неполная реализация «0.17.9 применение платформенной матрицы»: {required}")
    for required in [
        "CrossPlatformLoaderTargets",
        "compatibilityCrossPlatformLoaders0179Required",
        "loaderNativesResolved",
        "cross-platform-loaders-0.17.9-windows-linux-macos-x64-arm64-native-client",
    ]:
        if required not in platform_release_0179:
            fail(
                f"0.17.9 Платформенные требования сертификации выпуска реализованы не полностью: {required}"
            )
    for required in [
        "natives_directory: String",
        "natives_dir.to_string_lossy().to_string()",
    ]:
        if required not in platform_runtime_0179:
            fail(f"Неполная реализация «0.17.9 Runtime подтверждение каталога нативных библиотек»: {required}")
    for required in [
        "architecture: ${{ matrix.arch == 'x86_64' && 'x64' || 'aarch64' }}",
        "e2e/runtime/loader-platform.json",
    ]:
        if required not in platform_workflow_0179:
            fail(
                f"0.17.9 Подключение платформ в процессе проверки совместимости не завершено: {required}"
            )
    for required in [
        "test_validate_0179_requires_all_loader_platforms",
        "test_rejects_foreign_arch_native",
        "TestCompatibilityCertificationCrossPlatformLoaders0179RejectsTamperedCoverage",
    ]:
        if required not in platform_tests_0179:
            fail(f"Отсутствуют регрессионные тесты «0.17.9 кроссплатформенный загрузчик»: {required}")
    if "Cross-platform Loaders 0.17.9 gate: OK" not in platform_gate_0179:
        fail("Не завершена реализация «0.17.9 обязательная проверка: кроссплатформенный загрузчик gate»")
    if (
        "cross-platform-loaders.py" not in preflight
        or "cross-platform-loaders.py" not in ci
    ):
        fail("Проверка «0.17.9 кроссплатформенный загрузчик gate» не подключена к предварительным проверкам и CI")


# В 0.17.10: усиление загрузчиков доказывает восстановление по неизменяемому lock-файлу
# после внешних изменений или ошибок и прерывания установки процессора Forge/NeoForge.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    10,
):
    hardening_cache_01710 = read("cli/cmd/launcher/loader_hardening.go")
    hardening_processors_01710 = read("cli/cmd/launcher/forge_processor_recovery.go")
    hardening_compat_01710 = read("e2e/scripts/run-compatibility-case.sh")
    hardening_matrix_01710 = read("scripts/compatibility/matrix.py")
    hardening_release_01710 = read("cli/cmd/launcher/compatibility_release.go")
    hardening_workflow_01710 = read(".github/workflows/compatibility.yml")
    hardening_tests_01710 = (
        read("cli/cmd/launcher/loader_runtime_test.go")
        + read("cli/cmd/launcher/forge_runtime_test.go")
        + read("cli/cmd/launcher/compatibility_release_test.go")
        + read("scripts/compatibility/test_matrix.py")
    )
    hardening_gate_01710 = read("scripts/smoke/offline/loader-hardening.py")
    for required in [
        "loaderPayloadCacheRecord",
        "loader-cache",
        "fetchLoaderProfileWithCache",
        "restorePinnedInstallerFromCache",
        "downloadPinnedSHA256Artifact",
    ]:
        if required not in hardening_cache_01710:
            fail(f"Неполная реализация «0.17.10 кэш загрузчика с адресацией по содержимому»: {required}")
    for required in [
        "processor-journal.json",
        'state == "running"',
        "markProcessorJournal",
        "InstallerSHA256",
        "quarantineProcessorOutputs",
    ]:
        if required not in hardening_processors_01710:
            fail(f"Неполная реализация «0.17.10 восстановление после сбоя процессора»: {required}")
    for required in [
        "loaderCacheVerified",
        "loaderUpstreamRecovery",
        "loaderInstallerRecovery",
        "loaderProcessorRecovery",
        "loader-hardening.json",
    ]:
        if required not in hardening_compat_01710:
            fail(f"Неполная реализация «0.17.10 подтверждение восстановления совместимости»: {required}")
    for required in [
        "LOADER_HARDENING_01710",
        "loader_hardening_01710_required",
        "loaderCacheVerified",
        "loader-hardening.json",
    ]:
        if required not in hardening_matrix_01710:
            fail(f"Неполная реализация «0.17.10 применение усиленной защиты матрицы»: {required}")
    for required in [
        "LoaderHardeningTargets",
        "compatibilityLoaderHardening01710Required",
        "loaderProcessorRecovery",
        "loader-hardening-0.17.10-content-addressed-cache-pinned-upstream-installer-processor-crash-recovery",
    ]:
        if required not in hardening_release_01710:
            fail(f"Неполная реализация «0.17.10 сертификация усиленной защиты выпуска»: {required}")
    for required in [
        "e2e/runtime/loader-hardening.json",
        "e2e/runtime/loader-hardening-package.json",
        "processor-journal.json",
    ]:
        if required not in hardening_workflow_01710:
            fail(f"Неполная реализация «0.17.10 подтверждение процесса усиления защиты»: {required}")
    for required in [
        "LoaderCacheOnly",
        "ProcessorRecovered",
        "TestCompatibilityCertificationLoaderHardening01710RejectsTamperedCoverage",
        "test_01710_aggregate_rejects_missing_processor_recovery",
    ]:
        if required not in hardening_tests_01710:
            fail(f"Отсутствуют регрессионные тесты «0.17.10 усиленная защита загрузчика»: {required}")
    if "Loader Hardening 0.17.10 gate: OK" not in hardening_gate_01710:
        fail("Не завершена реализация «0.17.10 обязательная проверка: усиление защиты загрузчика gate»")
    if (
        "loader-hardening.py" not in preflight
        or "loader-hardening.py" not in ci
    ):
        fail("Проверка «0.17.10 усиление защиты загрузчика gate» не подключена к предварительным проверкам и CI")


# В 0.17.11: кандидат Loader Compatibility RC создаёт один полный
# сертификат точной матрицы и подписывает его внутри пакета выпуска.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    17,
    11,
):
    rc_cert_01711 = read("cli/cmd/launcher/compatibility_release_certificate.go")
    rc_compat_01711 = read("cli/cmd/launcher/compatibility_release.go")
    rc_release_01711 = read("cli/cmd/launcher/release_commands.go")
    rc_production_workflow_01711 = read(
        ".github/workflows/production-release-candidate.yml"
    )
    rc_tests_01711 = read("cli/cmd/launcher/compatibility_release_certificate_test.go")
    rc_gate_01711 = read("scripts/smoke/offline/loader-compatibility-rc.py")
    rc_targets_01711 = json.loads(read("compatibility/targets.json"))["targets"]
    for required in [
        "LOADER_COMPATIBILITY_RELEASE_CERTIFICATE.json",
        "CompatibilityCertificationSHA256",
        "EvidenceRootSHA256",
        "CertificateID",
        "RequiredTargetCount",
        "PassedTargetCount",
        "LoaderFamilies",
        "Platforms",
        "immutableLoaderPins",
        "loaderNativeE2E",
        "crossPlatformLoaders",
        "loaderHardeningRecovery",
        "verifyLoaderCompatibilityReleaseCertificate01711",
    ]:
        if required not in rc_cert_01711:
            fail(f"Неполная реализация «0.17.11 полный сертификат выпуска загрузчика»: {required}")
    for required in [
        "compatibilityReleaseCertificate01711Required",
        "writeLoaderCompatibilityReleaseCertificate01711",
        "verifyLoaderCompatibilityReleaseCertificate01711",
    ]:
        if required not in rc_compat_01711:
            fail(f"Неполная реализация «0.17.11 compatibility RC integration»: {required}")
    for required in [
        "loaderCompatibilityReleaseCertificateFile01711",
        "loader-compatibility-rc-full-release-certificate",
        "loaderCompatibilityReleaseCertified",
        "loaderCompatibilityReleaseCertificateSha256",
    ]:
        if required not in rc_release_01711:
            fail(f"Неполная реализация «0.17.11 интеграция подписанного комплекта кандидата выпуска»: {required}")
    for required in [
        "LOADER_COMPATIBILITY_RELEASE_CERTIFICATE.json",
        "requiredTargetCount == 292",
        "loaderCompatibilityReleaseCertified == true",
        "loaderCompatibilityReleaseCertificateSha256",
    ]:
        if required not in rc_production_workflow_01711:
            fail(f"Неполная реализация «0.17.11 проверка кандидата промышленного выпуска»: {required}")
    required_rows = [row for row in rc_targets_01711 if row.get("required")]
    unavailable_rows = [row for row in rc_targets_01711 if not row.get("required")]
    # Исторический каталог из 292 целей сохраняется; у 12 нет стабильного загрузчика
    # у издателя, их категорически нельзя сертифицировать или помечать успешными.
    blocked = {
        ("quilt", mc): "upstream-missing"
        for mc in ("1.14", "1.14.1", "1.14.2", "1.14.3")
    } | {
        ("neoforge", mc): "upstream-prerelease-only"
        for mc in (
            "1.20.3",
            "1.20.5",
            "1.21.2",
            "1.21.6",
            "1.21.7",
            "1.21.9",
            "26.1",
            "26.1.1",
        )
    }
    observed_blocked = {
        (row.get("loader"), row.get("minecraft")): row.get("unavailableReason")
        for row in unavailable_rows
    }
    if (
        len(rc_targets_01711) != 292
        or len(required_rows) != 280
        or len(unavailable_rows) != 12
        or observed_blocked != blocked
    ):
        fail(
            "0.17.11 Требуются 292 записи каталога, 280 обязательных сертификаций и 12 исключений точных исходных артефактов"
        )
    if any(
        (row.get("os"), row.get("arch")) != ("linux", "x86_64")
        for row in unavailable_rows
    ):
        fail("0.17.11: заблокированная целевая платформа отличается от linux/x86_64")
    expected_family_counts = {
        "vanilla": 109,
        "fabric": 53,
        "quilt": 53,
        "forge": 50,
        "neoforge": 27,
    }
    actual_family_counts = {
        loader: sum(1 for row in rc_targets_01711 if row.get("loader") == loader)
        for loader in expected_family_counts
    }
    if actual_family_counts != expected_family_counts:
        fail(f"0.17.11: несовпадение покрытия семейств загрузчиков: {actual_family_counts}")
    for required in [
        "TestLoaderCompatibilityReleaseCertificate01711Complete",
        "TestLoaderCompatibilityReleaseCertificate01711RejectsTamperedRoot",
        "TestLoaderCompatibilityReleaseCertificate01711RejectsMissingCertificate",
        "TestLoaderCompatibilityReleaseCertificate01711EvidenceRootChanges",
    ]:
        if required not in rc_tests_01711:
            fail(f"Отсутствуют регрессионные тесты «0.17.11 RC»: {required}")
    if "Loader Compatibility RC 0.17.11 gate: OK" not in rc_gate_01711:
        fail("Не завершена реализация «0.17.11 обязательная проверка: кандидат выпуска совместимости загрузчиков gate»")
    if (
        "loader-compatibility-rc.py" not in preflight
        or "loader-compatibility-rc.py" not in ci
    ):
        fail("Проверка «0.17.11 кандидат выпуска совместимости загрузчиков gate» не подключена к предварительным проверкам и CI")


# В 0.18.0: Loader Compatibility GA превращает данные RC в реальную среду поддержки
# с обязательным отказом при ошибках и закрепляет политику в publish-check.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    18,
    0,
):
    ga_runtime_0180 = read("cli/cmd/launcher/loader_ga.go")
    ga_meta_0180 = read("cli/cmd/launcher/loader_runtime.go")
    ga_forge_0180 = read("cli/cmd/launcher/forge_runtime.go")
    ga_cert_0180 = read("cli/cmd/launcher/compatibility_release_certificate.go")
    ga_release_0180 = read("cli/cmd/launcher/release_commands.go")
    ga_ops_0180 = read("cli/cmd/launcher/operations_commands.go")
    ga_workflow_0180 = read(".github/workflows/production-release-candidate.yml")
    ga_tests_0180 = read("cli/cmd/launcher/loader_ga_test.go") + read(
        "cli/cmd/launcher/compatibility_release_certificate_test.go"
    )
    ga_gate_0180 = read("scripts/smoke/offline/loader-compatibility-ga.py")
    for required in [
        "loaderGASupport0180",
        "enforceLoaderGASupport0180",
        "validateLoaderGASupportPolicy0180",
        "loaderGASupportSHA2560180",
        "forgeLegacy1710_0175",
        "forgeLegacy1122_0174",
    ]:
        if required not in ga_runtime_0180:
            fail(f"Неполная реализация «0.18.0 рабочая поддержка стабильных загрузчиков»: {required}")
    for name, body in [
        ("Fabric/Quilt", ga_meta_0180),
        ("Forge/NeoForge", ga_forge_0180),
    ]:
        for required in [
            "EnforceGASupport",
            "enforceLoaderGASupport0180",
            "compatibilityLoaderGA0180Required(version)",
        ]:
            if required not in body:
                fail(f"Неполная реализация «0.18.0 {name} runtime GA enforcement»: {required}")
    for required in [
        "ga-certified",
        "RuntimeSupportSHA256",
        "RuntimeSupportEntries",
        "LegacyForgeVersions",
        "gaRuntimeSupportEnforced",
        "legacyForgeGA",
        "loader-compatibility-ga-0.18.0-runtime-enforced-fabric-quilt-forge-neoforge-legacy-all-292-targets-signed-bundle",
    ]:
        if required not in ga_cert_0180:
            fail(f"Неполная реализация «0.18.0 сертификат стабильного выпуска»: {required}")
    for required in [
        "loaderCompatibilityGA",
        "loaderCompatibilityGASupportSha256",
        "Ошибка совместимости загрузчиков GA 0.18.0",
        "loaderGASupportSHA2560180",
    ]:
        if required not in ga_release_0180:
            fail(f"Неполная реализация «0.18.0 обязательная проверка стабильной публикации»: {required}")
    for required in [
        "ga-certified",
        "runtimeEnforced",
        "supportSha256",
        "legacyMinecraftVersions",
    ]:
        if required not in ga_ops_0180:
            fail(f"Неполная реализация «0.18.0 публичная поддержка стабильных загрузчиков»: {required}")
    for required in [
        'status == "ga-certified"',
        "loaderCompatibilityGA == true",
        "loaderCompatibilityGASupportSha256",
    ]:
        if required not in ga_workflow_0180:
            fail(f"Неполная реализация «0.18.0 production GA assertion»: {required}")
    for required in [
        "TestLoaderGASupport0180ExactCertifiedSurface",
        "TestLoaderGASupport0180RejectsJavaDrift",
        "TestLoaderGA0180ProductionParsersEnableRuntimeGuard",
        "TestLoaderCompatibilityGA0180CertificateBindsRuntimeSupport",
        "TestLoaderCompatibilityGA0180RejectsCertifiedRuntimeSurfaceDrift",
    ]:
        if required not in ga_tests_0180:
            fail(f"Отсутствуют регрессионные тесты «0.18.0 GA»: {required}")
    if "Loader Compatibility GA 0.18.0 gate: OK" not in ga_gate_0180:
        fail("Не завершена реализация обязательной проверки совместимости загрузчиков 0.18.0")
    if (
        "loader-compatibility-ga.py" not in preflight
        or "loader-compatibility-ga.py" not in ci
    ):
        fail("Проверка совместимости загрузчиков 0.18.0 не подключена к предварительным проверкам релиза и CI")


# В 0.18.1: Windows Protection Core II делает профиль Guard и модель
# возможностей хоста выполняемыми и аутентифицированными, а не декларативными.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    18,
    1,
):
    windows_core_0181 = read("runtime/runtime/src/windows_protection.rs")
    windows_policy_0181 = read("runtime/runtime/src/windows_policy.rs")
    windows_ipc_0181 = read("runtime/runtime/src/guard_ipc.rs")
    windows_test_0181 = read("runtime/runtime/tests/guard_windows.rs")
    windows_gate_0181 = read("scripts/smoke/offline/windows-protection-core-II.py")
    for required in [
        "WindowsProtectionProfile",
        "WindowsProtectionCapabilities",
        "GUARD_WINDOWS_PROTECTION_CORE_VERSION: u32 = 2",
        "GUARD_WINDOWS_CAPABILITY_MODEL_VERSION: u32 = 1",
    ]:
        if required not in windows_core_0181:
            fail(f"Неполная реализация «0.18.1 Windows Protection Core II model»: {required}")
    for required in [
        "SetProcessMitigationPolicy",
        "GetProcessMitigationPolicy",
        "IsProcessInJob",
        "ensure_windows_protection_core_with_profile",
        "validate_windows_guard_policy_report",
    ]:
        if required not in windows_policy_0181:
            fail(
                f"0.18.1 Применение политики Windows Protection Core II реализовано не полностью: {required}"
            )
    for required in [
        '.arg("--protection-profile")',
        'send_command(&mut handle, "process-policy")',
        "для удалённой аттестации требуется усиленный профиль защиты Windows",
        "validate_status_profile",
    ]:
        if required not in windows_ipc_0181:
            fail(
                f"0.18.1 Интеграция аутентифицированного IPC Windows Protection Core II не завершена: {required}"
            )
    for required in [
        "guard_compat_profile_enforces_its_runtime_capabilities",
        "guard_audit_profile_measures_without_claiming_remote_trust",
        "guard_lifetime_job_bound",
    ]:
        if required not in windows_test_0181:
            fail(
                f"0.18.1 Отсутствует интеграционная регрессионная проверка Windows Protection Core II: {required}"
            )
    if "Windows Protection Core II 0.18.1 gate: OK" not in windows_gate_0181:
        fail("Не завершена реализация «0.18.1 обязательная проверка: Windows Protection Core II gate»")
    if (
        "windows-protection-core-II.py" not in preflight
        or "windows-protection-core-II.py" not in ci
    ):
        fail("Проверка «0.18.1 Windows Protection Core II gate» не подключена к предварительным проверкам и CI")
    if "--test guard_windows" not in ci or "-D warnings" not in ci:
        fail(
            "0.18.1 Для Windows Protection Core II отсутствуют компиляция, интеграционные проверки или clippy в CI Windows"
        )


# В 0.18.2: Guard Sensor должен быть настоящим подписанным нативным агентом JVM, загружаемым через
# -agentpath до главного класса Minecraft с аутентифицированным доказательством запуска и строгим отказом.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    18,
    2,
):
    sensor_native_0182 = read("runtime/guard-sensor/src/lib.rs")
    sensor_bootstrap_0182 = read("runtime/runtime/src/windows_sensor.rs")
    sensor_runtime_0182 = read("runtime/runtime/src/lib.rs")
    sensor_supervisor_0182 = read("runtime/runtime/src/supervisor.rs")
    sensor_ipc_0182 = read("runtime/runtime/src/guard_ipc.rs")
    sensor_build_0182 = read("scripts/release/build-windows-desktop.ps1")
    sensor_test_0182 = read("runtime/runtime/tests/guard_sensor_windows.rs")
    sensor_gate_0182 = read("scripts/smoke/offline/guard-sensor.py")
    sensor_updater_0182 = read("cli/cmd/launcher/component_update.go")
    sensor_signing_0182 = read("cli/cmd/launcher/windows_signing.go")
    for required in [
        "Agent_OnLoad",
        "JNI_ERR",
        "SENSOR_MAGIC",
        "SENSOR_DOMAIN",
        "HmacSha256::new_from_slice",
        ".write_all(&packet)",
    ]:
        if required not in sensor_native_0182:
            fail(f"Неполная реализация «0.18.2 Guard Sensor нативный агент JVM»: {required}")
    for required in [
        "-agentpath:",
        "create_secure_pipe_server",
        "verify_windows_authenticode_trust",
        "authenticate_sensor_or_kill",
        "child.start_kill()",
        "loaded_before_main: true",
        "arm_module_guard",
    ]:
        if required not in sensor_bootstrap_0182:
            fail(f"Неполная реализация «0.18.2 безопасная первичная настройка датчика Guard»: {required}")
    # Сертификация Vanilla использует общий bootstrap; запуск игры использует более
    # строгий prepare_sensor_command_for_game с привязкой к манифесту, добавленный
    # позже. Оба пути должны аутентифицировать Sensor до продолжения.
    if (
        sensor_runtime_0182.count("prepare_sensor_command(&mut command)") < 1
        or sensor_runtime_0182.count(
            "prepare_sensor_command_for_game(&mut command, root, manifest)"
        ) < 1
        or sensor_runtime_0182.count(
            "authenticate_sensor_or_kill(sensor_bootstrap, &mut child)"
        ) < 2
    ):
        fail("Guard Sensor не применяется принудительно в обоих сценариях прямого запуска JVM")
    for required in [
        "prepare_sensor_command_for_game(&mut command, root, manifest)",
        "authenticate_sensor_or_kill(sensor_bootstrap, &mut child)",
        "windows_sensor: Option<crate::WindowsSensorReport>",
    ]:
        if required not in sensor_supervisor_0182:
            fail(
                f"0.18.2 Интеграция запуска под контролем Guard Sensor не завершена: {required}"
            )
    for required in [
        "GUARD_SENSOR_FILE_NAME",
        "verify_package_artifact(&manifest, &sensor_path)",
        "verify_windows_authenticode_trust(&sensor_path)",
    ]:
        if required not in sensor_ipc_0182:
            fail(f"Неполная реализация «0.18.2 Guard Sensor граница доверия пакета»: {required}")
    for required in [
        "guard_sensor.dll",
        "Sign-And-VerifyAuthenticode $SensorPackagePath",
        'sensorVerification = "sha256+pe-machine+authenticode-before-agentpath"',
        "guard-sensor-windows-$Arch.dll",
    ]:
        if required not in sensor_build_0182:
            fail(f"Неполная реализация «0.18.2 Guard Sensor подписанная поставка»: {required}")
    for required in ['expected["sensor"] = false']:
        if required not in sensor_updater_0182:
            fail(f"Неполная реализация «0.18.2 Guard Sensor интеграция обновления»: {required}")
    for required in [
        "guardSensorRequired0182",
        'packageEntries["sensor"] = "guard-sensor.dll"',
        "expectedComponentCount = 4",
    ]:
        if required not in sensor_signing_0182:
            fail(f"Неполная реализация «0.18.2 Guard Sensor проверка поставки»: {required}")
    for required in [
        "guard_sensor_agentpath_loads_before_jvm_startup",
        "authenticate_sensor_or_kill(bootstrap, &mut child)",
        "let report = session.report()",
        "assert!(report.loaded_before_main)",
    ]:
        if required not in sensor_test_0182:
            fail(f"В проверке «0.18.2 Guard Sensor регрессионная интеграционная проверка Java» отсутствует обязательный компонент: {required}")
    if "Guard Sensor 0.18.2 gate: OK" not in sensor_gate_0182:
        fail("Не завершена реализация «0.18.2 обязательная проверка: Guard Sensor gate»")
    if "guard-sensor.py" not in preflight or "guard-sensor.py" not in ci:
        fail("Проверка «0.18.2 Guard Sensor gate» не подключена к предварительным проверкам и CI")
    for required in [
        "cargo build --manifest-path runtime/guard-sensor/Cargo.toml",
        "--test guard_sensor_windows",
        "cargo clippy --manifest-path runtime/guard-sensor/Cargo.toml --all-targets -- -D warnings",
    ]:
        if required not in ci:
            fail(
                f"0.18.2 Для Guard Sensor отсутствуют сборка, интеграционные проверки или clippy в CI Windows: {required}"
            )


# В 0.18.3: Module Guard постоянно наблюдает за нативными модулями
# JVM, аутентифицирует упорядоченный поток событий и блокирует отклонения
# политик или снимков, не полагаясь только на разовый снимок.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    18,
    3,
):
    module_sensor_0183 = read("runtime/guard-sensor/src/lib.rs")
    module_parent_0183 = read("runtime/runtime/src/windows_module_guard.rs")
    module_bootstrap_0183 = read("runtime/runtime/src/windows_sensor.rs")
    module_supervisor_0183 = read("runtime/runtime/src/supervisor.rs")
    module_test_0183 = read("runtime/runtime/tests/guard_sensor_windows.rs")
    module_gate_0183 = read("scripts/smoke/offline/guard-module-guard.py")
    for required in [
        "LdrRegisterDllNotification",
        "LdrUnregisterDllNotification",
        "MODULE_RING_CAPACITY",
        "MODULE_DROPPED_EVENTS",
        "MODULE_EVENT_MAGIC",
        "MODULE_EVENT_DOMAIN",
        "wait_for_module_guard_arm",
        "MODULE_WORKER_HANDLE",
        "handle.join()",
    ]:
        if required not in module_sensor_0183:
            fail(f"Неполная реализация «0.18.3 Module Guard поток событий датчика»: {required}")
    for required in [
        "WindowsModuleGuardReport",
        "arm_module_guard",
        "expected_sequence",
        "ct_eq",
        "MODULE_STREAM_TIMEOUT",
        "reconcile_snapshot",
        "изменение внешнего снимка",
        "verify_windows_authenticode_trust",
        "advance_event_chain",
        "TerminateProcess",
        "fail_closed",
    ]:
        if required not in module_parent_0183:
            fail(f"Неполная реализация «0.18.3 Module Guard контроль родительского процесса»: {required}")
    for required in [
        "GUARD_SENSOR_PROTOCOL_VERSION",
        "SENSOR_MAGIC",
        "policy_for_command",
        "arm_module_guard",
        "WindowsSensorSession",
    ]:
        if required not in module_bootstrap_0183:
            fail(f"Неполная реализация «0.18.3 Module Guard привязка при запуске»: {required}")
    for required in [
        "sensor_session: Option<crate::WindowsSensorSession>",
        "process_status_snapshot",
        "session.report()",
    ]:
        if required not in module_supervisor_0183:
            fail(f"Неполная реализация «0.18.3 Module Guard подтверждение текущего состояния»: {required}")
    for required in [
        "guard_module_guard_tracks_real_jvm_dll_load_and_heartbeat",
        "report.load_events >= 1",
        "report.heartbeat_count >= 1",
        "guard_module_guard_fail_closed_on_unsigned_dll_outside_trusted_roots",
        "неподписанный модуль вне доверенных каталогов должен блокироваться",
        "report.violation_count >= 1",
    ]:
        if required not in module_test_0183:
            fail(
                f"0.18.3 Отсутствует регрессионная интеграционная проверка Module Guard в Windows: {required}"
            )
    if "Module Guard 0.18.3 gate: OK" not in module_gate_0183:
        fail("Не завершена реализация «0.18.3 обязательная проверка: Module Guard gate»")
    if (
        "guard-module-guard.py" not in preflight
        or "guard-module-guard.py" not in ci
    ):
        fail("Проверка «0.18.3 Module Guard gate» не подключена к предварительным проверкам и CI")
    if "--test guard_sensor_windows" not in ci or "-D warnings" not in ci:
        fail("0.18.3: для Module Guard отсутствуют реальные интеграционные проверки Windows и clippy в CI")


# В 0.18.4: Aggressive Hook Engine I — настоящий внутрипроцессный перехват IAT с
# ограниченными ресурсами, доказательством готовности, периодической самопроверкой и
# строгими свидетельствами родителя. Глобальные и межпроцессные перехваты запрещены.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    18,
    4,
):
    hook_engine_0184 = read("runtime/guard-sensor/src/hook_engine.rs")
    hook_sensor_0184 = read("runtime/guard-sensor/src/lib.rs")
    hook_parent_0184 = read("runtime/runtime/src/windows_module_guard.rs")
    hook_report_0184 = read("runtime/runtime/src/windows_hook_engine.rs")
    hook_bootstrap_0184 = read("runtime/runtime/src/windows_sensor.rs")
    hook_test_0184 = read("runtime/runtime/tests/guard_sensor_windows.rs")
    hook_gate_0184 = read("scripts/smoke/offline/guard-aggressive-hook-engine.py")
    for required in [
        "collect_hook_candidates",
        "IMAGE_DIRECTORY_ENTRY_IMPORT",
        "VirtualProtect",
        "FlushInstructionCache",
        "hook_load_library_w",
        "hook_virtual_alloc",
        "hook_virtual_protect",
        "обнаружено ранее возникшее изменение цели IAT",
        "verify_locked",
        "shutdown_restore",
        "hook_set_digest",
    ]:
        if required not in hook_engine_0184:
            fail(f"Неполная реализация «0.18.4 Hook Engine серверная часть»: {required}")
    for forbidden in [
        "SetWindowsHookEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtWriteVirtualMemory",
    ]:
        if forbidden in hook_engine_0184:
            fail(
                f"0.18.4 Hook Engine использует запрещённый механизм межпроцессного или глобального доступа: {forbidden}"
            )
    for required in [
        "SENSOR_PROTOCOL_VERSION: u32 = 3",
        "NGSENS04",
        "NGARM004",
        "NGMOD004",
        "MODULE_EVENT_REASON_HOOK_READY",
        "MODULE_EVENT_REASON_HOOK_HEARTBEAT",
        "MODULE_EVENT_REASON_HOOK_TAMPER",
        "hook_engine::initialize()",
        "hook_engine::reconcile_and_verify()",
    ]:
        if required not in hook_sensor_0184:
            fail(f"Неполная реализация «0.18.4 Hook Engine жизненный цикл датчика»: {required}")
    for required in [
        "первым событием ожидалось HOOK_READY",
        "hook_engine: crate::WindowsHookEngineReport",
        "hooked_slot_count",
        "intercepted_call_count",
        "integrity_check_count",
        "Нарушение целостности подсистемы перехвата Guard",
        "fail_closed",
    ]:
        if required not in hook_parent_0184:
            fail(f"Неполная реализация «0.18.4 Hook Engine контроль родительского процесса»: {required}")
    for required in ["WindowsHookEngineReport", "GUARD_HOOK_ENGINE_VERSION"]:
        if required not in hook_report_0184:
            fail(f"В проверке «0.18.4 Hook Engine отчёт» отсутствует обязательный компонент: {required}")
    for required in ["GUARD_SENSOR_PROTOCOL_VERSION: u32 = 3", "NGSENS04"]:
        if required not in hook_bootstrap_0184:
            fail(f"Неполная реализация «0.18.4 protocol-v3 bootstrap»: {required}")
    for required in [
        "report.module_guard.hook_engine.active",
        "report.module_guard.hook_engine.hooked_slot_count > 0",
        "report.hook_engine.integrity_check_count >= 2",
        "report.hook_engine.intercepted_call_count >= 1",
    ]:
        if required not in hook_test_0184:
            fail(f"В проверке «0.18.4 регрессионная проверка интеграции реального перехвата JVM» отсутствует обязательный компонент: {required}")
    if "Aggressive Hook Engine I 0.18.4 gate: OK" not in hook_gate_0184:
        fail("Не завершена реализация «0.18.4 обязательная проверка: Hook Engine gate»")
    if (
        "guard-aggressive-hook-engine.py" not in preflight
        or "guard-aggressive-hook-engine.py" not in ci
    ):
        fail("Проверка «0.18.4 Hook Engine gate» не подключена к предварительным проверкам и CI")
    if "--test guard_sensor_windows" not in ci or "-D warnings" not in ci:
        fail("0.18.4: для механизма перехвата отсутствуют интеграционные проверки Windows и clippy в CI")


# В 0.18.5: Memory Integrity постоянно исследует исполняемую память
# JVM, хеширует страницы образов, отличает JIT/приватный код по
# наблюдаемому выделению и защите памяти и запрещает изменения кода.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    18,
    5,
):
    memory_0185 = read("runtime/guard-sensor/src/memory_integrity.rs")
    memory_hooks_0185 = read("runtime/guard-sensor/src/hook_engine.rs")
    memory_sensor_0185 = read("runtime/guard-sensor/src/lib.rs")
    memory_parent_0185 = read("runtime/runtime/src/windows_module_guard.rs")
    memory_report_0185 = read("runtime/runtime/src/windows_memory_integrity.rs")
    memory_test_0185 = read("runtime/runtime/tests/guard_sensor_windows.rs")
    memory_probe_0185 = read("runtime/guard-memory-probe/src/lib.rs")
    memory_gate_0185 = read("scripts/smoke/offline/guard-memory-integrity.py")
    for required in [
        "VirtualQuery",
        "MEM_IMAGE",
        "MEM_PRIVATE",
        "hash_image_region",
        "изменение кодовой страницы",
        "record_virtual_alloc",
        "record_virtual_protect",
        "переполнение кольцевого буфера переходов",
        "executable-map v1",
        "code-set v1",
    ]:
        if required not in memory_0185:
            fail(f"Неполная реализация «0.18.5 Memory Integrity серверная часть»: {required}")
    for forbidden in [
        "WriteProcessMemory",
        "VirtualAllocEx",
        "CreateRemoteThread",
        "NtWriteVirtualMemory",
    ]:
        if forbidden in memory_0185:
            fail(
                f"0.18.5 Memory Integrity использует запрещённый механизм межпроцессного доступа: {forbidden}"
            )
    for required in [
        "crate::memory_integrity::record_virtual_alloc",
        "crate::memory_integrity::record_virtual_protect",
    ]:
        if required not in memory_hooks_0185:
            fail(f"Неполная реализация «0.18.5 Memory Integrity поток переходов»: {required}")
    for required in [
        "MODULE_EVENT_REASON_MEMORY_READY",
        "MODULE_EVENT_REASON_MEMORY_HEARTBEAT",
        "MODULE_EVENT_REASON_MEMORY_TAMPER",
        "memory_integrity::initialize()",
        "memory_integrity::reconcile_and_verify()",
    ]:
        if required not in memory_sensor_0185:
            fail(f"Неполная реализация «0.18.5 Memory Integrity жизненный цикл датчика»: {required}")
    for required in [
        "memory_integrity: crate::WindowsMemoryIntegrityReport",
        "вторым событием ожидалось MEMORY_READY",
        "memory_report_from_event",
        "Проверка целостности памяти Guard обнаружила изменение Runtime",
        "fail_closed",
    ]:
        if required not in memory_parent_0185:
            fail(f"Неполная реализация «0.18.5 Memory Integrity контроль родительского процесса»: {required}")
    for required in [
        "WindowsMemoryIntegrityReport",
        "GUARD_MEMORY_INTEGRITY_VERSION",
    ]:
        if required not in memory_report_0185:
            fail(f"В проверке «0.18.5 Memory Integrity отчёт» отсутствует обязательный компонент: {required}")
    for required in [
        "guard_memory_integrity_fail_closed_on_executable_image_code_page_drift",
        "изменение страниц кода исполняемого образа должно блокироваться",
        "report.memory_integrity.integrity_check_count >= 2",
    ]:
        if required not in memory_test_0185:
            fail(
                f"0.18.5 Отсутствует регрессионная интеграционная проверка Memory Integrity в Windows: {required}"
            )
    for required in [
        "JNI_OnLoad",
        "VirtualProtect",
        "write_volatile",
        "guard_memory_probe_target",
    ]:
        if required not in memory_probe_0185:
            fail(f"Неполная реализация «0.18.5 Memory Integrity тестовые данные имитации вмешательства»: {required}")
    if "Memory Integrity 0.18.5 gate: OK" not in memory_gate_0185:
        fail("Не завершена реализация «0.18.5 обязательная проверка: Memory Integrity gate»")
    if (
        "guard-memory-integrity.py" not in preflight
        or "guard-memory-integrity.py" not in ci
    ):
        fail("Проверка «0.18.5 Memory Integrity gate» не подключена к предварительным проверкам и CI")
    if (
        "runtime/guard-memory-probe/Cargo.toml" not in ci
        or "GUARD_MEMORY_PROBE_DLL" not in ci
    ):
        fail("0.18.5: для Memory Integrity в CI отсутствует проверка противодействия атакам на Windows")
    if "--test guard_sensor_windows" not in ci or "-D warnings" not in ci:
        fail("0.18.5: для Memory Integrity отсутствуют реальные интеграционные проверки Windows и clippy в CI")


# В 0.18.6: Thread & Process Integrity постоянно проверяет источники Win32-потоков
# и полное дерево процессов относительно Job Object с запретом выхода.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    18,
    6,
):
    thread_sensor_0186 = read("runtime/guard-sensor/src/thread_integrity.rs")
    thread_stream_0186 = read("runtime/guard-sensor/src/lib.rs")
    thread_policy_0186 = read("runtime/runtime/src/windows_policy.rs")
    thread_parent_0186 = read("runtime/runtime/src/windows_module_guard.rs")
    thread_report_0186 = read("runtime/runtime/src/windows_thread_process_integrity.rs")
    thread_test_0186 = read("runtime/runtime/tests/guard_sensor_windows.rs")
    thread_probe_0186 = read("runtime/guard-thread-probe/src/lib.rs")
    thread_gate_0186 = read(
        "scripts/smoke/offline/guard-thread-process-integrity.py"
    )
    for required in [
        "NtQueryInformationThread",
        "THREAD_QUERY_SET_WIN32_START_ADDRESS",
        "VirtualQuery",
        "MEM_IMAGE",
        "исполняемой памяти, не принадлежащей образу",
        "thread-set v1",
        "origin-set v1",
        "reconcile_and_verify",
    ]:
        if required not in thread_sensor_0186:
            fail(f"Неполная реализация «0.18.6 Thread Integrity серверная часть»: {required}")
    for forbidden in [
        "CreateRemoteThread",
        "WriteProcessMemory",
        "VirtualAllocEx",
        "NtWriteVirtualMemory",
    ]:
        if forbidden in thread_sensor_0186:
            fail(
                f"0.18.6 Thread Integrity использует запрещённый механизм межпроцессного доступа: {forbidden}"
            )
    for required in [
        "MODULE_EVENT_REASON_THREAD_PROCESS_READY",
        "MODULE_EVENT_REASON_THREAD_PROCESS_HEARTBEAT",
        "MODULE_EVENT_REASON_THREAD_PROCESS_TAMPER",
        "THREAD_INTEGRITY_CHECK_INTERVAL",
        "thread_integrity::initialize()",
        "thread_integrity::reconcile_and_verify()",
    ]:
        if required not in thread_stream_0186:
            fail(f"Неполная реализация «0.18.6 Thread Integrity жизненный цикл датчика»: {required}")
    for required in [
        "pub struct RuntimeProcessTreeSnapshot",
        "verify_process_tree",
        "TH32CS_SNAPPROCESS",
        "Process32FirstW",
        "Process32NextW",
        "IsProcessInJob",
        "вышел из объекта задания Runtime",
        "process-tree v1",
    ]:
        if required not in thread_policy_0186:
            fail(f"Неполная реализация «0.18.6 Process Integrity серверная часть»: {required}")
    for required in [
        "thread_process_integrity: crate::WindowsThreadProcessIntegrityReport",
        "третьим событием ожидалось THREAD_PROCESS_READY",
        "thread_process_report_from_event",
        "runtime_policy.verify_process_tree(pid)",
        "при проверке целостности потоков и процессов обнаружен подозрительный переход состояния Runtime",
        "fail_closed",
    ]:
        if required not in thread_parent_0186:
            fail(
                f"0.18.6 Контроль родительского процесса Thread & Process Integrity реализован не полностью: {required}"
            )
    for required in [
        "WindowsThreadProcessIntegrityReport",
        "GUARD_THREAD_PROCESS_INTEGRITY_VERSION",
        "descendant_process_peak",
        "process_transition_count",
        "thread_set_sha256",
        "process_tree_sha256",
    ]:
        if required not in thread_report_0186:
            fail(f"В проверке «0.18.6 Thread & Process Integrity отчёт» отсутствует обязательный компонент: {required}")
    for required in [
        "guard_thread_process_integrity_tracks_job_bound_descendant_processes",
        "descendant_process_peak >= 1",
        "guard_thread_integrity_fail_closed_on_private_executable_thread_start",
        "запуск потока из приватной исполняемой памяти должен блокироваться",
    ]:
        if required not in thread_test_0186:
            fail(
                f"0.18.6 Отсутствует регрессионная интеграционная проверка Thread & Process Integrity в Windows: {required}"
            )
    for required in [
        "JNI_OnLoad",
        "VirtualAlloc",
        "CreateThread",
        "PAGE_EXECUTE_READWRITE",
    ]:
        if required not in thread_probe_0186:
            fail(f"Неполная реализация «0.18.6 Thread Integrity тестовый сценарий противодействия»: {required}")
    if "Thread & Process Integrity 0.18.6 gate: OK" not in thread_gate_0186:
        fail("Не завершена реализация «0.18.6 обязательная проверка: Thread & Process Integrity gate»")
    if (
        "guard-thread-process-integrity.py" not in preflight
        or "guard-thread-process-integrity.py" not in ci
    ):
        fail("Проверка «0.18.6 Thread & Process Integrity gate» не подключена к предварительным проверкам и CI")
    if (
        "runtime/guard-thread-probe/Cargo.toml" not in ci
        or "GUARD_THREAD_PROBE_DLL" not in ci
    ):
        fail("0.18.6: для контроля целостности потоков в CI отсутствует проверка противодействия атакам на Windows")
    if "--test guard_sensor_windows" not in ci or "-D warnings" not in ci:
        fail(
            "0.18.6 Для Thread & Process Integrity отсутствуют реальные интеграционные проверки или clippy в CI Windows"
        )


# В 0.18.7: Debug & Instrumentation Guard блокирует нежелательные инструменты
# запуска JVM и строго запрещает подключение пользовательского отладчика.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    18,
    7,
):
    debug_sensor_0187 = read("runtime/guard-sensor/src/debug_instrumentation.rs")
    debug_stream_0187 = read("runtime/guard-sensor/src/lib.rs")
    debug_launcher_0187 = read("runtime/runtime/src/windows_sensor.rs")
    debug_parent_0187 = read("runtime/runtime/src/windows_module_guard.rs")
    debug_report_0187 = read("runtime/runtime/src/windows_debug_instrumentation.rs")
    debug_test_0187 = read("runtime/runtime/tests/guard_sensor_windows.rs")
    debug_probe_0187 = read("runtime/guard-debug-probe/src/main.rs")
    debug_gate_0187 = read("scripts/smoke/offline/guard-debug-instrumentation.py")
    for required in [
        "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess",
        "PROCESS_DEBUG_PORT",
        "PROCESS_DEBUG_OBJECT_HANDLE",
        "PROCESS_DEBUG_FLAGS",
        "STATUS_PORT_NOT_SET",
        "reconcile_and_verify",
    ]:
        if required not in debug_sensor_0187:
            fail(f"Неполная реализация «0.18.7 Debug Guard серверная часть»: {required}")
    for forbidden in [
        "DebugActiveProcess(",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtSetInformationThread",
    ]:
        if forbidden in debug_sensor_0187:
            fail(f"0.18.7: датчик использует запрещённый механизм противодействия анализу: {forbidden}")
    for required in [
        "MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_READY",
        "MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_HEARTBEAT",
        "MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_TAMPER",
        "DEBUG_INSTRUMENTATION_CHECK_INTERVAL",
        "debug_instrumentation::initialize()",
        "debug_instrumentation::reconcile_and_verify()",
    ]:
        if required not in debug_stream_0187:
            fail(f"Неполная реализация «0.18.7 Debug Guard жизненный цикл датчика»: {required}")
    for required in [
        "-XX:+DisableAttachMechanism",
        "-javaagent:",
        "-agentlib:",
        "-agentpath:",
        "-Xrunjdwp:",
        "-Xdebug",
        "-XX:+StartAttachListener",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "validate_startup_instrumentation_boundary",
    ]:
        if required not in debug_launcher_0187:
            fail(f"Неполная реализация «0.18.7 JVM граница инструментирования»: {required}")
    for required in [
        "debug_instrumentation: crate::WindowsDebugInstrumentationReport",
        "четвёртым событием ожидалось DEBUG_INSTRUMENTATION_READY",
        "debug_instrumentation_report_from_event",
        "обнаружено нежелательное вмешательство отладки или инструментирования",
        "fail_closed",
    ]:
        if required not in debug_parent_0187:
            fail(f"Неполная реализация «0.18.7 Debug Guard контроль родительского процесса»: {required}")
    for required in [
        "WindowsDebugInstrumentationReport",
        "GUARD_DEBUG_INSTRUMENTATION_VERSION",
        "attach_mechanism_disabled",
        "state_sha256",
    ]:
        if required not in debug_report_0187:
            fail(f"В проверке «0.18.7 Debug Guard отчёт» отсутствует обязательный компонент: {required}")
    for required in [
        "guard_debug_instrumentation_guard_rejects_startup_agents_and_enforces_attach_disable",
        "guard_debug_instrumentation_guard_fail_closed_on_live_debugger_attach",
        "подключение отладчика к работающему процессу должно блокироваться",
        "GUARD_DEBUG_PROBE_EXE",
    ]:
        if required not in debug_test_0187:
            fail(
                f"0.18.7 Отсутствует регрессионная интеграционная проверка Debug Guard в Windows: {required}"
            )
    for required in [
        "DebugActiveProcess",
        "WaitForDebugEvent",
        "ContinueDebugEvent",
        "DebugSetProcessKillOnExit",
    ]:
        if required not in debug_probe_0187:
            fail(f"Неполная реализация «0.18.7 debugger тестовый сценарий противодействия»: {required}")
    if "Debug & Instrumentation Guard 0.18.7 gate: OK" not in debug_gate_0187:
        fail("Не завершена реализация «0.18.7 обязательная проверка: Debug & Instrumentation Guard gate»")
    if (
        "guard-debug-instrumentation.py" not in preflight
        or "guard-debug-instrumentation.py" not in ci
    ):
        fail("Проверка «0.18.7 Debug Guard gate» не подключена к предварительным проверкам и CI")
    if (
        "runtime/guard-debug-probe/Cargo.toml" not in ci
        or "GUARD_DEBUG_PROBE_EXE" not in ci
    ):
        fail("0.18.7: для Debug Guard в CI отсутствует проверка атак с использованием отладчика")
    if "--test guard_sensor_windows" not in ci or "-D warnings" not in ci:
        fail("0.18.7: для защиты от отладки отсутствуют реальные интеграционные проверки Windows и clippy в CI")


# В 0.18.8: JVM-Aware Protection связывает переходы исполняемой памяти MEM_PRIVATE
# с сертифицированным происхождением HotSpot jvm.dll для Java 8/16/17/21/25.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    18,
    8,
):
    jvm_sensor_0188 = read("runtime/guard-sensor/src/jvm_awareness.rs")
    jvm_stream_0188 = read("runtime/guard-sensor/src/lib.rs")
    jvm_hooks_0188 = read("runtime/guard-sensor/src/hook_engine.rs")
    jvm_parent_0188 = read("runtime/runtime/src/windows_module_guard.rs")
    jvm_report_0188 = read("runtime/runtime/src/windows_jvm_aware.rs")
    jvm_test_0188 = read("runtime/runtime/tests/guard_sensor_windows.rs")
    jvm_probe_0188 = read("runtime/guard-jvm-probe/src/lib.rs")
    jvm_gate_0188 = read("scripts/smoke/offline/guard-jvm-aware-protection.py")
    jvm_adversarial_ci_0188 = read("scripts/guard_ci/windows_adversarial.py")
    for required in [
        "CERTIFIED_JAVA_MAJORS: [u32; 5] = [8, 16, 17, 21, 25]",
        "GetFileVersionInfoW",
        "VerQueryValueW",
        "RtlCaptureStackBackTrace",
        "capture_transition_provenance",
        "observe_memory_transition",
        "MEM_PRIVATE",
        "вне проверенного происхождения jvm.dll",
    ]:
        if required not in jvm_sensor_0188:
            fail(f"Неполная реализация «0.18.8 JVM-Aware Sensor серверная часть»: {required}")
    for required in [
        "jvm_awareness::capture_transition_provenance",
        "jvm_awareness::observe_memory_transition",
        "hook_virtual_alloc",
        "hook_virtual_protect",
    ]:
        if required not in jvm_hooks_0188:
            fail(f"Неполная реализация «0.18.8 JVM-Aware происхождение перехватов»: {required}")
    for required in [
        "MODULE_EVENT_REASON_JVM_AWARE_READY",
        "MODULE_EVENT_REASON_JVM_AWARE_HEARTBEAT",
        "MODULE_EVENT_REASON_JVM_AWARE_TAMPER",
        "jvm_awareness::initialize(vm)",
        "jvm_awareness::reconcile_and_verify()",
    ]:
        if required not in jvm_stream_0188:
            fail(f"Неполная реализация «0.18.8 JVM-Aware жизненный цикл датчика»: {required}")
    for required in [
        "jvm_aware: crate::WindowsJvmAwareProtectionReport",
        "пятым событием ожидалось JVM_AWARE_READY",
        "jvm_aware_report_from_event",
        "GUARD_CERTIFIED_JAVA_MAJORS",
        "отклонён переход памяти в исполняемое состояние вне JVM",
    ]:
        if required not in jvm_parent_0188:
            fail(f"Неполная реализация «0.18.8 JVM-Aware контроль родительского процесса»: {required}")
    for required in [
        "WindowsJvmAwareProtectionReport",
        "GUARD_JVM_AWARE_PROTECTION_VERSION",
        "baseline_private_executable_region_count",
        "jit_transition_count",
        "foreign_executable_transition_count",
        "state_sha256",
    ]:
        if required not in jvm_report_0188:
            fail(f"Неполная реализация «0.18.8 JVM-Aware отчёт»: {required}")
    for required in [
        "guard_jvm_aware_protection_accepts_certified_hotspot_jit",
        "guard_jvm_aware_protection_fail_closed_on_foreign_executable_private_allocation",
        "-Xbatch",
        "-XX:CompileThreshold=100",
        "GUARD_EXPECTED_JAVA_MAJOR",
        "GUARD_JVM_PROBE_DLL",
    ]:
        if required not in jvm_test_0188:
            fail(f"В проверке «0.18.8 JVM-Aware регрессионная интеграционная проверка Windows» отсутствует обязательный компонент: {required}")
    for required in ["VirtualAlloc", "PAGE_EXECUTE_READWRITE", "guard-jvm-aware-probe"]:
        if required not in jvm_probe_0188:
            fail(f"Неполная реализация «0.18.8 JVM-Aware тестовый сценарий противодействия»: {required}")
    if "JVM-Aware Protection 0.18.8 gate: OK" not in jvm_gate_0188:
        fail("Не завершена реализация «0.18.8 обязательная проверка: JVM-Aware Protection gate»")
    if (
        "guard-jvm-aware-protection.py" not in preflight
        or "guard-jvm-aware-protection.py" not in ci
    ):
        fail("Проверка «0.18.8 JVM-Aware Protection gate» не подключена к предварительным проверкам и CI")
    for required in [
        "java: [8, 16, 17, 21, 25]",
        "runtime/guard-jvm-probe/Cargo.toml",
        "scripts/guard_ci/windows_adversarial.py run",
    ]:
        if required not in ci:
            fail(f"Неполная реализация «0.18.8 JVM-Aware Java matrix CI»: {required}")
    for required in [
        "GUARD_JVM_PROBE_DLL",
        "GUARD_EXPECTED_JAVA_MAJOR",
        "guard_jvm_aware_protection_accepts_certified_hotspot_jit",
        "guard_jvm_aware_protection_fail_closed_on_foreign_executable_private_allocation",
    ]:
        if required not in jvm_adversarial_ci_0188:
            fail(f"Неполная реализация «0.18.8 JVM-Aware сценарий имитации атак»: {required}")


# В 0.18.9: Continuous Guard требует независимого двустороннего heartbeat Sensor/Guard
# и скользящей цепочки событий транспорта, проверяемой обеими сторонами.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    18,
    9,
):
    continuous_sensor_0189 = read("runtime/guard-sensor/src/continuous_guard.rs")
    continuous_stream_0189 = read("runtime/guard-sensor/src/lib.rs")
    continuous_parent_0189 = read("runtime/runtime/src/windows_module_guard.rs")
    continuous_report_0189 = read("runtime/runtime/src/windows_continuous_guard.rs")
    continuous_test_0189 = read("runtime/runtime/tests/guard_sensor_windows.rs")
    continuous_gate_0189 = read("scripts/smoke/offline/guard-continuous-guard.py")
    for required in [
        "Launcher Continuous Guard sensor-event-chain v1",
        "NGCGAK01",
        "PeekNamedPipe",
        "advance_event_chain",
        "wait_for_guard_ack",
        "Несовпадение: HMAC подтверждения непрерывного контроля Guard",
    ]:
        if required not in continuous_sensor_0189:
            fail(f"Неполная реализация «0.18.9 Continuous Guard Sensor серверная часть»: {required}")
    for required in [
        "MODULE_EVENT_REASON_CONTINUOUS_READY",
        "MODULE_EVENT_REASON_CONTINUOUS_HEARTBEAT",
        "MODULE_EVENT_REASON_CONTINUOUS_TAMPER",
        "CONTINUOUS_GUARD_HEARTBEAT_INTERVAL",
        "continuous_guard::wait_for_guard_ack",
    ]:
        if required not in continuous_stream_0189:
            fail(f"Неполная реализация «0.18.9 Continuous Guard жизненный цикл датчика»: {required}")
    for required in [
        "шестым событием ожидалось CONTINUOUS_READY",
        "advance_continuous_event_chain",
        "write_continuous_guard_ack",
        "Не совпадают результаты перекрёстной проверки цепочки событий",
        "нарушение последовательности Guard",
        "last_cross_check_sha256",
    ]:
        if required not in continuous_parent_0189:
            fail(f"Неполная реализация «0.18.9 Continuous Guard перекрёстная проверка родительского процесса»: {required}")
    for required in [
        "WindowsContinuousGuardReport",
        "sensor_heartbeat_count",
        "guard_heartbeat_count",
        "cross_check_count",
        "sensor_event_chain_sha256",
        "last_cross_check_sha256",
    ]:
        if required not in continuous_report_0189:
            fail(f"Неполная реализация «0.18.9 Continuous Guard отчёт»: {required}")
    for required in [
        "guard_continuous_guard_cross_checks_sensor_and_guard_heartbeat",
        "На каждый сигнал работоспособности датчика должно приходиться ровно одно подтверждение Guard",
        "GUARD_CONTINUOUS_GUARD_VERSION",
    ]:
        if required not in continuous_test_0189:
            fail(
                f"0.18.9 Отсутствует регрессионная интеграционная проверка Continuous Guard в Windows: {required}"
            )
    if "Continuous Guard 0.18.9 gate: OK" not in continuous_gate_0189:
        fail("Не завершена реализация «0.18.9 обязательная проверка: Continuous Guard gate»")
    if (
        "guard-continuous-guard.py" not in preflight
        or "guard-continuous-guard.py" not in ci
    ):
        fail("Проверка «0.18.9 Continuous Guard gate» не подключена к предварительным проверкам и CI")
    if "guard_continuous_guard_cross_checks_sensor_and_guard_heartbeat" not in ci:
        fail("0.18.9: для Continuous Guard в CI отсутствует реальная проверка heartbeat-интеграции на Windows")
    if "--test guard_sensor_windows" not in ci or "-D warnings" not in ci:
        fail("0.18.9: для Continuous Guard отсутствуют реальные интеграционные проверки Windows и clippy в CI")


# В 0.18.11: Windows Adversarial CI выполняет настоящие атакующие тесты Windows/JVM для каждой
# сертифицированной основной версии Java и выдаёт общий машинный сертификат точного набора.
adversarial_runner_01811 = read("scripts/guard_ci/windows_adversarial.py")
adversarial_tests_01811 = read("scripts/guard_ci/test_windows_adversarial.py")
adversarial_gate_01811 = read(
    "scripts/smoke/offline/guard-windows-adversarial-ci.py"
)
for scenario_id, scenario_type in (
    ("sensor-early-load", "compatibility"),
    ("hotspot-jit", "compatibility"),
    ("unsigned-module", "adversarial"),
    ("code-page-drift", "adversarial"),
    ("private-exec-thread", "adversarial"),
    ("startup-instrumentation", "adversarial"),
    ("live-debugger", "adversarial"),
    ("foreign-executable-allocation", "adversarial"),
):
    # Проверяйте исполняемые объявления сценариев независимо от форматирования.
    pattern = r'Scenario\(\s*"' + re.escape(scenario_id) + r'"\s*,\s*"' + scenario_type + r'"'
    if not re.search(pattern, adversarial_runner_01811):
        fail(f"0.18.11: в Windows Adversarial CI отсутствует сценарий типа {scenario_type}: {scenario_id}")
for required in (
    "CERTIFIED_JAVA_MAJORS = (8, 16, 17, 21, 25)",
    '"WINDOWS_ADVERSARIAL_CERTIFICATE.json"',
    '"allAdversarialScenariosDetected": True',
    '"allCompatibilityScenariosPassed": True',
    '"sensorAndFixtureHashesBound": True',
):
    if required not in adversarial_runner_01811:
        fail(f"В проверке «0.18.11 Windows Adversarial CI runner» отсутствует обязательный инвариант: {required}")
if not re.search(r'"cargo"\s*,\s*"test"\s*,\s*"--manifest-path"\s*,\s*"runtime/runtime/Cargo.toml"', adversarial_runner_01811):
    fail("0.18.11: Windows Adversarial CI не запускает реальные тесты Cargo")
for required in [
    "test_valid_result_is_accepted",
    "test_tampered_scenario_is_rejected",
    "test_aggregate_requires_every_certified_java_major",
]:
    if required not in adversarial_tests_01811:
        fail(f"В проверке «0.18.11 Windows Adversarial CI self-test» отсутствует обязательный компонент: {required}")
for required in [
    "guard-windows-adversarial:",
    "java: [8, 16, 17, 21, 25]",
    "scripts/guard_ci/windows_adversarial.py run",
    "guard-windows-adversarial-certificate:",
    "scripts/guard_ci/windows_adversarial.py aggregate",
    "WINDOWS_ADVERSARIAL_CERTIFICATE.json",
]:
    if required not in ci:
        fail(f"В проверке «0.18.11 Windows Adversarial CI workflow» отсутствует обязательный компонент: {required}")
if (
    "guard-windows-adversarial-ci.py" not in preflight
    or "test_windows_adversarial.py" not in preflight
    or "guard-windows-adversarial-ci.py" not in ci
):
    fail(
        "0.18.11 Обязательные проверки и самотестирование негативных испытаний Windows не подключены к предварительным проверкам или CI"
    )
if (
    "Windows Adversarial CI attack-simulation + compatibility certification 0.18.11 gate: OK"
    not in adversarial_gate_01811
):
    fail("Не завершена реализация «0.18.11 обязательная проверка: Windows Adversarial CI gate»")


# В 0.18.12: Windows Protection RC должен связывать точную атакующую
# сертификацию с опубликованными байтами x64/ARM64, подписанными Authenticode.
windows_protection_rc_01812 = read(
    "cli/cmd/launcher/windows_protection_release.go"
)
windows_protection_rc_tests_01812 = read(
    "cli/cmd/launcher/windows_protection_release_test.go"
)
windows_protection_gate_01812 = read(
    "scripts/smoke/offline/guard-windows-protection-rc.py"
)
release_commands_01812 = read("cli/cmd/launcher/release_commands.go")
build_release_01812 = read("scripts/release/build-release.sh")
production_candidate_01812 = read(
    "cli/cmd/launcher/production_release_candidate.go"
)
production_delivery_01812 = read("cli/cmd/launcher/production_delivery_release.go")
for required in [
    "WINDOWS_ADVERSARIAL_CERTIFICATE.json",
    "WINDOWS_PROTECTION_RELEASE_CERTIFICATE.json",
    'windowsProtectionRepository01812       = "DeepLayerTeam/Launcher"',
    "cert.ScenarioExecutions != 55",
    "expectedJava := []int{8, 16, 17, 21, 25}",
    "verifyWindowsSigningEvidence0152(dir, ver, true)",
    "expectedWindowsSignedArtifactsForVersion0157",
    "func windowsProtectionBoundaryDigest01812",
    'ProtectionProfile: "aggressive"',
    '"continuous-attestation-v2"',
    '"publishedWindowsBytesBound"',
    "func verifyWindowsProtectionRelease01812",
]:
    if required not in windows_protection_rc_01812:
        fail(
            f"0.18.12 В реализации Windows Protection RC отсутствует обязательный инвариант: {required}"
        )
for required in [
    "TestWindowsProtectionReleaseRequired01812",
    "TestValidateWindowsAdversarialCertificate01812",
    "TestWindowsProtectionBoundaryDigest01812BindsArtifactsAndCapabilities",
]:
    if required not in windows_protection_rc_tests_01812:
        fail(f"В проверке «0.18.12 Windows Protection RC tests» отсутствует обязательный компонент: {required}")
for required in [
    'case "windows-protection-verify":',
    "writeWindowsProtectionRelease01812(out, ver, expectedCommit)",
    "verifyWindowsProtectionRelease01812(args[1], manifestVersion)",
    '"windowsProtectionReleaseCertified"',
    '"windowsProtectionReleaseCertificateSha256"',
    '"windowsAdversarialCertificateSha256"',
]:
    if required not in release_commands_01812:
        fail(f"В проверке «0.18.12 release CLI Windows Protection RC wiring» отсутствует обязательный компонент: {required}")
for required in [
    "LAUNCHER_WINDOWS_ADVERSARIAL_CERTIFICATE_FILE",
    "WINDOWS_PROTECTION_RC_REQUIRED",
    "WINDOWS_ADVERSARIAL_CERTIFICATE.json",
    'release windows-protection-verify "${OUT_DIR}"',
]:
    if required not in build_release_01812:
        fail(f"В проверке «0.18.12 build-release Windows Protection RC wiring» отсутствует обязательный компонент: {required}")
if (
    "windows-protection-rc-adversarial-signed-production-boundary"
    not in production_candidate_01812
    or "verifyWindowsProtectionRelease01812(dir, ver)" not in production_candidate_01812
):
    fail(
        "0.18.12 Кандидат промышленного выпуска не требует и не проверяет кандидат защиты Windows"
    )
if (
    "windows-protection-rc-adversarial-signed-production-boundary"
    not in production_delivery_01812
    or "windowsAdversarialCertificateFile01811, windowsProtectionReleaseFile01812"
    not in production_delivery_01812
):
    fail("0.18.12: промышленный выпуск не фиксирует обязательность Windows Protection RC")
for required in [
    "guard-windows-adversarial-certificate-${{ github.sha }}",
    "LAUNCHER_WINDOWS_ADVERSARIAL_CERTIFICATE_FILE",
    "WINDOWS_PROTECTION_RELEASE_CERTIFICATE.json",
    ".windowsProtectionReleaseCertified == true",
]:
    if required not in production_release_workflow:
        fail(
            f"0.18.12 Подключение Windows Protection RC к процессу промышленного выпуска отсутствует: {required}"
        )
if (
    "guard-windows-protection-rc.py" not in preflight
    or "guard-windows-protection-rc.py" not in ci
    or "TestWindowsProtection" not in ci
):
    fail(
        "0.18.12 Обязательные Go-тесты защиты Windows RC не подключены к предварительным проверкам или CI"
    )
if (
    "Windows Protection RC release certificate + production gates 0.18.12 gate: OK"
    not in windows_protection_gate_01812
):
    fail("Не завершена реализация «0.18.12 обязательная проверка: Windows Protection RC gate»")


# В 0.19.0: Guard Windows Protection GA переводит проверенный набор RC в производственную
# защиту пользовательского режима со строгим отказом без добавления драйвера ядра.
windows_protection_ga_0190 = read("cli/cmd/launcher/windows_protection_ga.go")
windows_protection_ga_tests_0190 = read(
    "cli/cmd/launcher/windows_protection_ga_test.go"
)
windows_protection_ga_gate_0190 = read(
    "scripts/smoke/offline/guard-windows-protection-ga.py"
)
attestation_v2_0190 = read(
    "services/api/internal/httpapi/guard_attestation_v2_.go"
)
server_bridge_0190 = read("services/api/internal/httpapi/server_bridge.go")
for required in [
    "WINDOWS_PROTECTION_GA_CERTIFICATE.json",
    "windowsProtectionGAStatus0190",
    '"windows-protection-ga"',
    "windowsProtectionGAModel0190",
    '"user-mode"',
    "windowsProtectionGAEnforcement0190",
    '"fail-closed"',
    "func verifyWindowsUserModeOnlyPackages0190",
    'strings.HasSuffix(clean, ".sys")',
    "verifyWindowsProtectionRelease01812(dir, ver)",
    '"server-enforced-continuous-attestation-v2-join-ticket"',
    '"kernel-driver-free-production-package"',
    '"kernelDriverAbsent"',
    "func verifyWindowsProtectionGA0190",
]:
    if required not in windows_protection_ga_0190:
        fail(
            f"0.19.0 В реализации финальной защиты Windows отсутствует обязательный инвариант: {required}"
        )
for required in [
    "TestWindowsProtectionGARequired0190",
    "TestWindowsProtectionGABoundaryBindsRCAndArtifacts0190",
    "TestWindowsProtectionGACapabilities0190",
]:
    if required not in windows_protection_ga_tests_0190:
        fail(f"В проверке «0.19.0 Windows Protection GA tests» отсутствует обязательный компонент: {required}")
for required in [
    'case "windows-protection-ga-verify":',
    "writeWindowsProtectionGA0190(out, ver)",
    "verifyWindowsProtectionGA0190(out, ver)",
    '"windowsProtectionGACertified"',
    '"windowsProtectionGACertificateSha256"',
    '"windows-protection-ga-fail-closed-user-mode-boundary"',
]:
    if required not in release_commands_01812:
        fail(f"В проверке «0.19.0 интеграция стабильной защиты Windows в CLI выпуска» отсутствует обязательный компонент: {required}")
for required in [
    "WINDOWS_PROTECTION_GA_REQUIRED",
    "WINDOWS_PROTECTION_GA_CERTIFICATE.json",
    'release windows-protection-ga-verify "${OUT_DIR}"',
]:
    if required not in build_release_01812:
        fail(f"В проверке «0.19.0 интеграция стабильной защиты Windows в сборку выпуска» отсутствует обязательный компонент: {required}")
if (
    "windows-protection-ga-fail-closed-user-mode-boundary"
    not in production_candidate_01812
    or "verifyWindowsProtectionGA0190(dir, ver)" not in production_candidate_01812
):
    fail(
        "0.19.0 Кандидат промышленного выпуска не требует и не проверяет финальную версию защиты Windows"
    )
if (
    "windows-protection-ga-fail-closed-user-mode-boundary"
    not in production_delivery_01812
    or "windowsProtectionGAFile0190" not in production_delivery_01812
):
    fail("0.19.0: промышленный выпуск не фиксирует обязательность Windows Protection GA")
for required in [
    "WINDOWS_PROTECTION_GA_CERTIFICATE.json",
    "windowsProtectionGACertified",
    "windows-protection-ga",
]:
    if required not in production_release_workflow:
        fail(
            f"0.19.0 Подключение финальной защиты Windows к процессу промышленного выпуска отсутствует: {required}"
        )
for required in [
    "guardContinuousJoinPurpose01810",
    "ContinuousGuardHealthy",
    "consumeGuardContinuousJoinTicket01810",
]:
    if required not in attestation_v2_0190:
        fail(f"В проверке «0.19.0 server Attestation v2 enforcement» отсутствует обязательный компонент: {required}")
for required in [
    "ContinuousGuardTicket",
    "consumeGuardContinuousJoinTicket01810",
    "validateContinuousGuardTicketForMinecraftSession01810",
]:
    if required not in server_bridge_0190:
        fail(f"В проверке «0.19.0 непрерывная проверка билетов ServerBridge» отсутствует обязательный компонент: {required}")
if (
    "guard-windows-protection-ga.py" not in preflight
    or "guard-windows-protection-ga.py" not in ci
    or "TestWindowsProtectionGA" not in ci
):
    fail(
        "0.19.0 Обязательные Go-тесты финальной защиты Windows не подключены к предварительным проверкам или CI"
    )
if (
    "Guard Windows Protection GA 0.19.0 production gate: OK"
    not in windows_protection_ga_gate_0190
):
    fail("Не завершена реализация «0.19.0 обязательная проверка: Windows Protection GA gate»")

# 0.29.0: промышленный кандидат должен содержать доказательства от настоящей
# JVM Minecraft и независимо проверенного восстановления ЕЁ сохранённого мира.
# Синтетический тест Host никогда не заменяет этот путь.
if tuple(int(p) for p in VERSION.split("-")[0].split("+")[0].split(".")[:3]) >= (
    0,
    29,
    0,
):
    game_e2e = read("e2e/scripts/run-minecraft-e2e.sh")
    real_backup = read("e2e/scripts/verify-real-world-backup.py")
    certification = read("scripts/ga/verify_server_control.py")
    pipeline = read(".github/workflows/ci.yml")
    release_pipeline = read(".github/workflows/production-release-candidate.yml")
    for required in [
        "verify-real-world-backup.py",
        "world-backup-0290.json",
        "realWorldBackupRestore",
        "verify_server_control.py",
    ]:
        if required not in game_e2e:
            fail(f"0.29.0: реальный E2E-сценарий Minecraft не включает проверку восстановления мира: {required}")
    for required in [
        "docker",
        "paper:/data/.",
        "world-backup",
        "--consistency",
        "verify",
        "restore",
        "playerdata",
        "plugins",
        "returnedToHealthyService",
        "overwriteRejected",
        "rcon-cli",
        "save-all",
        "flush",
    ]:
        if required not in real_backup:
            fail(
                f"0.29.0 Реальное восстановление мира Paper реализовано не полностью: {required}"
            )
    for required in [
        "actual-mojang-client",
        "oneTime",
        "validate-paper-e2e-p3-deny.json",
        "handoff-velocity-paper.json",
        "worldFileSha256",
        "minecraftSaveFlushAcknowledged",
        "returnedToHealthyService",
    ]:
        if required not in certification:
            fail(f"В проверке «0.29.0 обязательная сквозная проверка аттестации» отсутствует обязательный компонент: {required}")
    if (
        "verify_server_control.py" not in pipeline
        or "world-backup-0290.json" not in pipeline
    ):
        fail("0.29.0: CI должен запускать реальную проверку восстановления мира Paper и сохранять её результаты")
    if (
        "server-control-ga:" not in release_pipeline
        or "server-control-ga, admin-ga-certification" not in release_pipeline
    ):
        fail(
            "0.29.0 Промышленный выпуск должен зависеть от отдельно проверенных свидетельств реального запуска Minecraft"
        )

if errors:
    print("[Launcher] Проверка политики репозитория: ОШИБКА", file=sys.stderr)
    for item in errors:
        print(f" - {item}", file=sys.stderr)
    sys.exit(1)

print(
    f"[Launcher] Политика репозитория соблюдена: {VERSION}; действуют промышленные проверки неизменности выпусков, клиента, Desktop, жизненного цикла ключей, перечня компонентов ПО (SBOM) и происхождения артефактов"
)
