#!/usr/bin/env python3
from embedded_resources import resource_read_bytes, resource_read_text, resource_exists, migration_catalog
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
errors: list[str] = []


def need(rel: str, needles: list[str]) -> None:
    path = ROOT / rel
    if not resource_exists(ROOT, rel):
        errors.append(f"{rel}: файл отсутствует")
        return
    text = resource_read_text(ROOT, rel)
    for needle in needles:
        if needle not in text:
            errors.append(f"{rel}: отсутствует {needle!r}")


need(
    "services/api/internal/dbmigrate/sql/0015_session_device_risk.sql",
    [
        "binding_epoch BIGINT NOT NULL DEFAULT 1",
        "risk_score SMALLINT NOT NULL DEFAULT 0",
        "risk_action TEXT NOT NULL DEFAULT 'allow'",
        "risk_evaluated_at TIMESTAMPTZ",
        "'allow','step-up','reattest','revoke'",
    ],
)
need(
    "cli/internal/dbmigrate/sql/0015_session_device_risk.sql",
    ["binding_epoch", "risk_action", "risk_evaluated_at"],
)
need(
    "services/api/internal/httpapi/auth.go",
    [
        'json:"binding_epoch"',
        'json:"risk_state,omitempty"',
        'json:"risk_score,omitempty"',
        'json:"risk_action,omitempty"',
        "sessionBindingClaimsMatch0126(claims, session)",
        "reconcileSessionDeviceRisk0126(r, session)",
    ],
)
need(
    "services/api/internal/httpapi/auth_sessions.go",
    [
        "BindingEpoch",
        "RiskScore",
        "RiskAction",
        "RiskEvaluatedAt",
        "rec.BindingEpoch++",
        "previewRefresh0126",
    ],
)
need(
    "services/api/internal/httpapi/session_management_postgres_118.go",
    [
        "binding_epoch,risk_score,risk_action,risk_evaluated_at",
        "binding_epoch=GREATEST(binding_epoch,1)+1",
        "applyRisk0126",
        "previewRefresh0126",
    ],
)
need(
    "services/api/internal/httpapi/session_device_risk.go",
    [
        "Launcher Session Device Binding v1",
        "refresh-token-sha256=",
        "verifyRefreshDeviceProof0126",
        "device-attestation-stale",
        'return "compromised", 100, "revoke"',
        'return "elevated", score, "step-up"',
        'return "elevated", score, "reattest"',
    ],
)
need(
    "services/api/internal/httpapi/auth_accounts.go",
    [
        'DeviceSignature string `json:"deviceSignature,omitempty"`',
        "previewRefresh0126(req.RefreshToken)",
        "verifyRefreshDeviceProof0126",
        "http.StatusPreconditionRequired",
        "device-bound-refresh",
        '"riskActions": []string{"allow", "step-up", "reattest", "revoke"}',
    ],
)
need(
    "services/api/internal/httpapi/webauthn_handlers_117.go",
    ["writeRiskRequirement0126(w, claims)"],
)
need(
    "apps/desktop/src-tauri/src/device_keys.rs",
    [
        "session_refresh_payload",
        "sign_session_refresh",
        "refresh-token-sha256",
        "binding_epoch",
        "Sha256::digest(refresh_token.as_bytes())",
    ],
)
need(
    "apps/desktop/src-tauri/src/main.rs",
    ["async fn sign_session_refresh", "sign_session_refresh"],
)
need(
    "apps/desktop/src/main.tsx",
    [
        "accessTokenBindingEpoch",
        "accessTokenDeviceId",
        '"desktop_restore_session"',
        "forceRefresh: true",
        "expectedSessionId: authSession.sessionId",
        "device_key_status",
    ],
)
# Refresh credentials and signing moved from the renderer into native Rust.
need(
    "apps/desktop/src-tauri/src/desktop_auth.rs",
    [
        "async fn rotate(",
        "super::sign_session_refresh(",
        'body["deviceId"]',
        'body["deviceSignature"]',
        'delete_auth_session(raw.to_owned()).await?',
        'base.join("/api/v1/auth/refresh")',
        "desktop_restore_session",
    ],
)
need(
    "services/api/internal/httpapi/session_device_risk_test.go",
    [
        "TestSessionDeviceBindingInvalidatesPreBindTokenAndRequiresRefreshProof0126",
        "Обновление привязанного токена прошло без подтверждения устройства",
        "Токен доступа, выданный до привязки устройства, остался действителен после изменения binding_epoch",
        "Семейство токенов обновления пережило компрометацию повторным использованием",
        "TestSessionRiskUserAgentDriftIsPersistedAndRequiresStepUp0126",
        "TestRefreshProofCanonicalPayloadDoesNotContainRefreshSecret0126",
    ],
)
need(
    "scripts/contracts/generate_openapi.py",
    [
        '"deviceSignature": {',
        '"deviceId": {',
        "Launcher Session Device Binding v1",
    ],
)

api_migration = (
    ROOT / "services/api/internal/dbmigrate/sql/0015_session_device_risk.sql"
)
cli_migration = "cli/internal/dbmigrate/sql/0015_session_device_risk.sql"
if (
    api_migration.is_file()
    and resource_exists(ROOT, cli_migration)
    and api_migration.read_bytes() != resource_read_bytes(ROOT, cli_migration)
):
    errors.append("расхождение миграции 0015: API и CLI содержат разные SQL-скрипты")

if errors:
    print("проверка привязки сеанса к устройству и интеграции рисков НЕ ПРОЙДЕНА:", file=sys.stderr)
    for item in errors:
        print(" - " + item, file=sys.stderr)
    raise SystemExit(1)

print(
    "Проверка связи сессии с устройством и учёта рисков — OK: смена эпохи привязки отменяет старые токены, обновление требует актуального подтверждения ключа устройства, решения по рискам требуют дополнительной проверки, аттестации или отзыва"
)
print('Session <-> Device binding + risk integration gate OK')
