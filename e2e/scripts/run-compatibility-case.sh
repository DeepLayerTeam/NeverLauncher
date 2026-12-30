#!/usr/bin/env bash
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${LAUNCHER_COMPAT_RESULT_DIR:-$ROOT/e2e/compatibility-result}"
TARGET_ID="${LAUNCHER_COMPAT_TARGET_ID:-}"
MINECRAFT="${LAUNCHER_E2E_MINECRAFT_VERSION:-}"
LOADER="${LAUNCHER_E2E_LOADER:-}"
LOADER_SELECTOR="${LAUNCHER_E2E_LOADER_VERSION:-}"
TARGET_OS="${LAUNCHER_COMPAT_OS:-linux}"
TARGET_ARCH="${LAUNCHER_COMPAT_ARCH:-x86_64}"
JAVA_MAJOR="${LAUNCHER_E2E_JAVA_MAJOR:-}"
SCOPE="${LAUNCHER_COMPAT_SCOPE:-integration}"
MATCHING_SERVER="${LAUNCHER_COMPAT_MATCHING_SERVER:-false}"
JAVA_BIN="${LAUNCHER_E2E_JAVA:-}"
PRODUCT_VERSION="$(tr -d '[:space:]' < "$ROOT/VERSION")"
COMMIT="${GITHUB_SHA:-local}"
RUN_ID="${GITHUB_RUN_ID:-local}"
RUN_ATTEMPT="${GITHUB_RUN_ATTEMPT:-local}"
EXECUTION_LOG="$OUT_DIR/compatibility-execution.log"

mkdir -p "$OUT_DIR"
RESULT="$OUT_DIR/compatibility-result.json"
JAVA_EVIDENCE="$OUT_DIR/java-runtime.json"
PLATFORM_EVIDENCE="$OUT_DIR/platform-runtime.json"

valid_id() { [[ "$1" =~ ^[a-z0-9][a-z0-9._-]{2,95}$ ]]; }
valid_version() { [[ "$1" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$ ]]; }

if ! valid_id "$TARGET_ID" || ! valid_version "$MINECRAFT"; then
  echo "[compat] Некорректные метаданные целевой конфигурации" >&2
  exit 2
fi
case "$LOADER" in vanilla|fabric|quilt|forge|neoforge) ;; *) echo "[compat] недопустимый загрузчик" >&2; exit 2 ;; esac
case "$SCOPE" in client|integration) ;; *) echo "[compat] Недопустимая область сертификации" >&2; exit 2 ;; esac
case "$MATCHING_SERVER" in true|false) ;; *) echo "[compat] matchingServer должен иметь значение true или false" >&2; exit 2 ;; esac
if [[ "$MATCHING_SERVER" == "true" && ! ( "$SCOPE" == "client" && "$LOADER" == "vanilla" && "$TARGET_OS" == "linux" && "$TARGET_ARCH" == "x86_64" ) ]]; then
  echo "[compat] Для matchingServer требуется область клиента Vanilla в linux/x86_64" >&2
  exit 2
fi
case "$TARGET_OS" in linux|windows|macos) ;; *) echo "[compat] неподдерживаемая целевая ОС" >&2; exit 2 ;; esac
case "$TARGET_ARCH" in x86_64|aarch64) ;; *) echo "[compat] неподдерживаемая целевая архитектура" >&2; exit 2 ;; esac
[[ "$JAVA_MAJOR" =~ ^[0-9]+$ ]] || { echo "[compat] Необходимо указать основную версию Java" >&2; exit 2; }
[[ -n "$JAVA_BIN" ]] || { echo "[compat] Целевой исполняемый файл Java недоступен" >&2; exit 2; }
if [[ "$SCOPE" == "integration" && ! ( "$TARGET_OS" == "linux" && "$TARGET_ARCH" == "x86_64" ) ]]; then
  echo "[compat] для интеграционных проверок сейчас требуется linux/x86_64; другие платформы проверяются на стороне клиента" >&2
  exit 2
fi
if [[ "$SCOPE" == "client" && "$LOADER" != "vanilla" && "$LOADER" != "fabric" && "$LOADER" != "quilt" && "$LOADER" != "forge" && "$LOADER" != "neoforge" ]]; then
  echo "[compat] клиентская область поддерживает целевые версии Vanilla, Fabric, Quilt и Forge" >&2
  exit 2
fi

python3 - "$TARGET_OS" "$TARGET_ARCH" > "$PLATFORM_EVIDENCE" <<'PY'
import json, platform, sys
expected_os, expected_arch = sys.argv[1:3]
system = platform.system().lower()
actual_os = {"linux":"linux", "windows":"windows", "darwin":"macos"}.get(system, system)
machine = platform.machine().lower()
actual_arch = {"x86_64":"x86_64", "amd64":"x86_64", "aarch64":"aarch64", "arm64":"aarch64"}.get(machine, machine)
matched = actual_os == expected_os and actual_arch == expected_arch
payload = {"expectedOS":expected_os,"expectedArch":expected_arch,"detectedOS":actual_os,"detectedArch":actual_arch,"matched":matched}
print(json.dumps(payload, indent=2))
if not matched:
    raise SystemExit(f"Несовпадение среды запуска: ожидалось {expected_os}/{expected_arch}, обнаружено {actual_os}/{actual_arch}")
PY
if [[ $? -ne 0 ]]; then
  exit 2
fi

python3 "$ROOT/scripts/compatibility/certify-jre.py" \
  --java "$JAVA_BIN" \
  --major "$JAVA_MAJOR" \
  --os "$TARGET_OS" \
  --arch "$TARGET_ARCH" \
  --output "$JAVA_EVIDENCE"
if [[ $? -ne 0 ]]; then
  exit 2
fi

# The catalog selector is retained in the result for matrix identity. For an
# approved modded server source, independently verify its manifest again and
# pass its exact version to every loader installer before touching upstream.
EFFECTIVE_LOADER_SELECTOR="$LOADER_SELECTOR"
APPROVED_SERVER_SHA="${LAUNCHER_E2E_APPROVED_SERVER_PINS_SHA256:-}"
if [[ "$SCOPE" == client && "$LOADER" != vanilla && -n "${LAUNCHER_E2E_SERVER_PINS:-}$APPROVED_SERVER_SHA" ]]; then
  EFFECTIVE_LOADER_SELECTOR="$(python3 - "$ROOT/e2e/scripts" "${LAUNCHER_E2E_SERVER_PINS:-}" "$APPROVED_SERVER_SHA" "$TARGET_ID" "$LOADER" "$MINECRAFT" "$LOADER_SELECTOR" <<'PYTHON'
import sys
sys.path.insert(0, sys.argv[1])
from fetch_server_bundle import resolve_client_selector
try:
    print(resolve_client_selector(*sys.argv[2:]))
except (RuntimeError, ValueError, OSError) as exc:
    raise SystemExit(f"[compat] approved loader selection blocked: {exc}")
PYTHON
)" || exit 3
  export LAUNCHER_E2E_LOADER_VERSION="$EFFECTIVE_LOADER_SELECTOR"
else
  APPROVED_SERVER_SHA=""
fi

export LAUNCHER_E2E_MODE=compatibility
export LAUNCHER_E2E_PROFILE_ID="$LOADER"

set +e
# Сохраняйте реальный вывод дочернего процесса вне e2e/runtime, который
# очищает каждый сценарий сертификации. Сырой журнал хешируется в результате
# и независимо воспроизводится до подписи проверенной приёмки.
printf "[compat] реальный запуск клиента: платформа=%s версия=%s\n" "$TARGET_ID" "$PRODUCT_VERSION" > "$EXECUTION_LOG"
if [[ "$SCOPE" == "client" && "$MATCHING_SERVER" == "true" ]]; then
  bash "$ROOT/e2e/scripts/run-vanilla-matching-e2e.sh" 2>&1 | tee -a "$EXECUTION_LOG"
elif [[ "$SCOPE" == "client" && "$LOADER" == "vanilla" ]]; then
  bash "$ROOT/e2e/scripts/run-vanilla-certification-case.sh" 2>&1 | tee -a "$EXECUTION_LOG"
elif [[ "$SCOPE" == "client" && "$LOADER" == "fabric" ]]; then
  bash "$ROOT/e2e/scripts/run-fabric-certification-case.sh" 2>&1 | tee -a "$EXECUTION_LOG"
elif [[ "$SCOPE" == "client" && "$LOADER" == "quilt" ]]; then
  bash "$ROOT/e2e/scripts/run-quilt-certification-case.sh" 2>&1 | tee -a "$EXECUTION_LOG"
elif [[ "$SCOPE" == "client" && "$LOADER" == "forge" ]]; then
  bash "$ROOT/e2e/scripts/run-forge-certification-case.sh" 2>&1 | tee -a "$EXECUTION_LOG"
elif [[ "$SCOPE" == "client" && "$LOADER" == "neoforge" ]]; then
  bash "$ROOT/e2e/scripts/run-neoforge-certification-case.sh" 2>&1 | tee -a "$EXECUTION_LOG"
else
  bash "$ROOT/e2e/scripts/run-minecraft-e2e.sh" 2>&1 | tee -a "$EXECUTION_LOG"
fi
rc=${PIPESTATUS[0]}
set -e
[[ -f "$EXECUTION_LOG" && $(wc -c < "$EXECUTION_LOG") -le 33554432 ]] || { echo "[compat] журнал выполнения превысил допустимый размер" >&2; exit 2; }

python3 - "$ROOT" "$RESULT" "$JAVA_EVIDENCE" "$PLATFORM_EVIDENCE" "$TARGET_ID" "$PRODUCT_VERSION" "$MINECRAFT" "$LOADER" "$LOADER_SELECTOR" "$TARGET_OS" "$TARGET_ARCH" "$JAVA_MAJOR" "$SCOPE" "$MATCHING_SERVER" "$COMMIT" "$RUN_ID" "$RUN_ATTEMPT" "$rc" "$EFFECTIVE_LOADER_SELECTOR" "$APPROVED_SERVER_SHA" <<'PY'
from __future__ import annotations
import hashlib
import json
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
out = Path(sys.argv[2])
java_evidence_path = Path(sys.argv[3])
platform_evidence_path = Path(sys.argv[4])
target_id, product_version, minecraft, loader, selector, os_name, arch = sys.argv[5:12]
java_major = int(sys.argv[12])
scope, matching_server_raw, commit, run_id, run_attempt = sys.argv[13:18]
matching_server = matching_server_raw == "true"
rc = int(sys.argv[18])
effective_selector, approved_server_sha = sys.argv[19:21]
runtime = root / "e2e" / "runtime"

def version_at_least(value: str, want: tuple[int, int, int]) -> bool:
    try:
        core = value.split("-", 1)[0].split("+", 1)[0]
        parts = tuple(int(x) for x in core.split(".")[:3])
        return len(parts) == 3 and parts >= want
    except (ValueError, TypeError):
        return False

cross_platform_loader_anchors = {"fabric": "26.3", "quilt": "26.3", "forge": "26.3", "neoforge": "26.2"}
cross_platform_loader_target = (
    version_at_least(product_version, (0, 17, 9))
    and loader in cross_platform_loader_anchors
    and minecraft == cross_platform_loader_anchors[loader]
    and scope == "client"
)
loader_hardening_target = (
    version_at_least(product_version, (0, 17, 10))
    and loader in cross_platform_loader_anchors
    and minecraft == cross_platform_loader_anchors[loader]
    and scope == "client"
    and os_name == "linux"
    and arch == "x86_64"
)

def read(name: str):
    p = runtime / name
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None

def read_path(path: Path):
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

def valid_sha256(value) -> bool:
    return bool(SHA256_RE.fullmatch(str(value or "").lower()))

def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

java_evidence = read_path(java_evidence_path) or {}
platform_evidence = read_path(platform_evidence_path) or {}
detected_java = java_evidence.get("detectedMajor")
java_matched = java_evidence.get("matched") is True and detected_java == java_major
platform_matched = platform_evidence.get("matched") is True and platform_evidence.get("detectedOS") == os_name and platform_evidence.get("detectedArch") == arch

if scope == "client":
    base = read("result.json") or {}
    package = read("client-package.json") or {}
    verify = read("materialized-client-verify.json") or {}
    if loader in ("fabric", "quilt", "forge", "neoforge"):
        install_name = f"{loader}-install.json"
        probe_name = f"{loader}-certification.json"
    else:
        install_name = "vanilla-install.json"
        probe_name = "vanilla-certification.json"
    install = read(install_name) or {}
    probe = read(probe_name) or {}
    loader_platform = read("loader-platform.json") or {}
    loader_hardening = read("loader-hardening.json") or {}
    resolution_lock_sha = str(install.get("resolutionLockSha256") or "")
    resolution_source_sha = str(install.get("resolutionSourceSha256") or "")
    reproducibility_sha = str(install.get("reproducibilitySha256") or "")
    resolution_pinned = install.get("resolutionPinned") is True
    resolution_lock_path = runtime / f"{loader}-resolution-lock.json"
    resolution_lock_matches = loader == "vanilla" or (
        resolution_lock_path.is_file()
        and valid_sha256(resolution_lock_sha)
        and file_sha256(resolution_lock_path) == resolution_lock_sha.lower()
        and (read_path(resolution_lock_path) or {}).get("selector") == effective_selector
    )
    manifest_settings = package.get("manifestSettings") if isinstance(package.get("manifestSettings"), dict) else {}
    minecraft_settings = manifest_settings.get("minecraft") if isinstance(manifest_settings.get("minecraft"), dict) else {}
    materialized = install.get("status") == "installed-and-verified" and install.get("minecraftVersion") == minecraft
    if loader in ("fabric", "quilt", "forge", "neoforge"):
        profile_id = str(install.get("profileId") or "")
        runtime_resolved = profile_id != "" and probe.get("minecraftVersion") == profile_id and probe.get("mainClass") == install.get("mainClass") and int(probe.get("classpathEntries") or 0) > 0
        resolved = str(install.get("loaderVersion") or ((base.get("minecraft") or {}).get("resolvedLoaderVersion")) or "")
        materialized = materialized and install.get("loader") == loader and resolved not in ("", "latest", "latest-stable", "stable", "recommended")
        if approved_server_sha:
            materialized = materialized and resolved == effective_selector
    else:
        runtime_resolved = probe.get("minecraftVersion") == minecraft and probe.get("mainClass") not in (None, "") and int(probe.get("classpathEntries") or 0) > 0
        resolved = ""
    checks = {
        "materialized": materialized,
        "packageVerified": verify.get("status") == "valid" and (verify.get("verify") or {}).get("valid") is True,
        "runtimeResolved": runtime_resolved,
        "javaMatched": java_matched and probe.get("requiredJavaMajor") == java_major and probe.get("detectedJavaMajor") == java_major,
        "jreCertified": java_evidence.get("certified") is True,
        "actualClient": probe.get("status") == "passed" and (probe.get("timedOut") is True or probe.get("success") is True),
        "platformMatched": platform_matched,
    }
    if loader != "vanilla":
        checks.update({
            "loaderPinned": resolution_pinned and valid_sha256(resolution_lock_sha),
            "reproducibleResolution": resolution_lock_matches and valid_sha256(resolution_source_sha) and valid_sha256(reproducibility_sha),
        })
        if loader_hardening_target:
            hardening_cache_sha = str(loader_hardening.get("cachePayloadSha256") or "").lower()
            checks.update({
                "loaderCacheVerified": (
                    loader_hardening.get("status") == "passed"
                    and loader_hardening.get("loader") == loader
                    and loader_hardening.get("minecraftVersion") == minecraft
                    and loader_hardening.get("cacheOnly") is True
                    and loader_hardening.get("contentAddressedCache") is True
                    and loader_hardening.get("cacheHit") is True
                    and valid_sha256(hardening_cache_sha)
                ),
                "loaderUpstreamRecovery": loader_hardening.get("upstreamIndependentRecovery") is True,
            })
            if loader in ("forge", "neoforge"):
                checks.update({
                    "loaderInstallerRecovery": loader_hardening.get("installerRecovered") is True,
                    "loaderProcessorRecovery": (
                        loader_hardening.get("processorRecoveryVerified") is True
                        and (
                            (
                                loader_hardening.get("processorRecoveryApplicable") is True
                                and int(loader_hardening.get("processorRecovered") or 0) > 0
                                and valid_sha256(str(loader_hardening.get("processorJournalSha256") or ""))
                            )
                            or (
                                loader == "forge"
                                and minecraft in ("1.7.10", "1.12.2")
                                and loader_hardening.get("processorRecoveryApplicable") is False
                                and int(loader_hardening.get("clientProcessorCount", -1)) == 0
                                and int(loader_hardening.get("processorRecovered", -1)) == 0
                            )
                        )
                    ),
                })
        if cross_platform_loader_target:
            internal_os = "osx" if os_name == "macos" else os_name
            expected_native_suffix = f"/natives/{internal_os}/{arch}"
            actual_native_dir = str(loader_platform.get("nativeDirectory") or "").replace("\\", "/").rstrip("/").lower()
            probe_native_dir = str(probe.get("nativesDirectory") or "").replace("\\", "/").rstrip("/").lower()
            checks.update({
                "loaderPlatformMaterialized": (
                    loader_platform.get("status") == "passed"
                    and loader_platform.get("loader") == loader
                    and loader_platform.get("minecraftVersion") == minecraft
                    and loader_platform.get("targetOS") == os_name
                    and loader_platform.get("targetArch") == arch
                    and loader_platform.get("resolvedLoaderVersion") == resolved
                ),
                "loaderNativesResolved": (
                    int(loader_platform.get("nativeFileCount") or 0) > 0
                    and valid_sha256(str(loader_platform.get("nativeTreeSha256") or ""))
                    and actual_native_dir.endswith(expected_native_suffix.lower())
                    and probe_native_dir == actual_native_dir
                ),
                "loaderPlatformLaunch": (
                    probe.get("status") == "passed"
                    and (probe.get("timedOut") is True or probe.get("success") is True)
                    and int(probe.get("classpathEntries") or 0) > 0
                    and probe.get("mainClass") == install.get("mainClass")
                ),
            })
    # Каждая обычная цель клиента версии 0.52.4 требует одновременного серверного
    # подтверждения мультиплеера, а не просто бездействующей JVM, прожившей N секунд.
    if scope == "client":
        live = read("live-join.json") or {}
        server_log_path = runtime / "matching-server.log"
        cert_path = runtime / probe_name
        witness_path = runtime / "live-server-witness.json"
        stopped_path = runtime / "live-server-stopped.json"
        stopped = read("live-server-stopped.json") or {}
        witness = read("live-server-witness.json") or {}
        live_ok = (
            live.get("schema") == "launcher.compatibility-live-join/0.52.4"
            and live.get("status") == "passed"
            and live.get("targetId") == target_id
            and live.get("sourceCommit") == commit
            and live.get("ciRunId") == run_id
            and live.get("ciRunAttempt") == (int(run_attempt) if run_attempt.isdecimal() else 0)
            and live.get("minecraftVersion") == minecraft
            and live.get("loader") == loader
            and live.get("loaderVersion") == resolved
            and (not approved_server_sha or (read("live-server-ready.json") or {}).get("pinManifestSha256") == approved_server_sha)
            and live.get("profileId") == probe.get("minecraftVersion")
            and live.get("javaMajor") == java_major
            and live.get("playerJoined") is True
            and live.get("playerOnlineViaRcon") is True
            and live.get("worldTicksAdvanced") is True
            and probe.get("matchingServer") == "127.0.0.1"
            and probe.get("matchingServerPort") == live.get("clientConnectPort", live.get("serverPort"))
            and (not live.get("resourceGateSha256") or ((runtime / "resource-ready-proxy.json").is_file() and live.get("resourceGateSha256") == file_sha256(runtime / "resource-ready-proxy.json")))
            and (not (os_name == "linux" and ((loader == "vanilla" and re.fullmatch(r"1\.(14|15|16|17|18|19)(\.\d+)?", minecraft)) or (loader in ("fabric", "quilt") and re.fullmatch(r"1\.(14|15|16|17|18)(\.\d+)?", minecraft)) or (loader in ("fabric", "quilt") and minecraft == "1.19"))) or bool(live.get("resourceGateSha256")))
            and server_log_path.is_file()
            and cert_path.is_file()
            and witness_path.is_file()
            and stopped_path.is_file()
            and stopped.get("schema") == "launcher.compatibility-server-stopped/0.52.4"
            and stopped.get("stoppedAfterLiveWitness") is True
            and stopped.get("serverLogSha256") == file_sha256(server_log_path)
            and stopped.get("serverPid") == live.get("serverProcessId")
            and live.get("serverStoppedSha256") == file_sha256(stopped_path)
            and live.get("serverLogSha256") == file_sha256(server_log_path)
            and live.get("clientCertificationSha256") == file_sha256(cert_path)
            and live.get("witnessSha256") == file_sha256(witness_path)
            and witness.get("targetId") == target_id
            and witness.get("serverArtifactSha256") == live.get("serverArtifactSha256")
            and witness.get("username") == "NL_Cert_Client"
            and witness.get("joinedFromServerLog") is True
            and witness.get("playerOnlineViaRcon") is True
            and type(witness.get("tickBefore")) is int
            and type(witness.get("tickAfter")) is int
            and witness["tickAfter"] > witness["tickBefore"]
        )
        checks["liveMultiplayerJoin"] = live_ok
        # An inconclusive standalone probe is acceptable only with independent,
        # hash-bound proof of actual multiplayer participation.
        if live_ok and probe.get("status") == "inconclusive" and (probe.get("timedOut") is True or probe.get("success") is True):
            checks["actualClient"] = True
            if "loaderPlatformLaunch" in checks:
                checks["loaderPlatformLaunch"] = (
                    int(probe.get("classpathEntries") or 0) > 0
                    and probe.get("mainClass") == install.get("mainClass")
                )
    matching = read("matching-server.json") or {}
    server_install = read("vanilla-server-install.json") or {}
    if matching_server:
        checks.update({
            "matchingServer": matching.get("status") == "passed" and matching.get("minecraftVersion") == minecraft,
            "serverVersionMatched": matching.get("serverVersionMatched") is True and matching.get("serverVersion") == minecraft and server_install.get("minecraftVersion") == minecraft,
            "serverHealthy": matching.get("serverProcessAlive") is True,
            "clientJoinedServer": matching.get("clientJoinedServer") is True,
        })
    manifest_loader = str(minecraft_settings.get("loader", ""))
    evidence_files = [name for name in [
        "client-package.json", "materialized-client-verify.json", install_name, "vanilla-server-install.json",
        probe_name, f"{loader}-resolution-lock.json", "loader-platform.json", "loader-hardening.json", "loader-hardening-package.json", "matching-server.json", "matching-server.log", "result.json"
    ] if (runtime / name).is_file()]
    if scope == "client":
        evidence_files += [name for name in (
            "live-join.json", "live-server-ready.json", "live-server-witness.json", "live-server-stopped.json",
            "live-server-execution.log", "matching-server.log", "matching-server-install.json", "resource-ready-proxy.json",
            "certification-retry.json", f"{loader}-certification.first-attempt.json"
        ) if (runtime / name).is_file() and name not in evidence_files]
else:
    base = read("result.json") or {}
    manifest = read("manifest.json") or {}
    verify = read("materialized-client-verify.json") or {}
    runtime_verify = read("runtime-verify.json") or {}
    sync = read("runtime-sync.json") or {}
    launch = read("runtime-launch-minecraft.json") or {}
    health = read("health-paper.json") or {}
    resolved = str(((base.get("minecraft") or {}).get("resolvedLoaderVersion")) or ((manifest.get("minecraft") or {}).get("loaderVersion")) or "")
    loader_resolution = ((base.get("minecraft") or {}).get("loaderResolution") or {})
    resolution_lock_sha = str(loader_resolution.get("lockSha256") or "")
    resolution_source_sha = str(loader_resolution.get("sourceSha256") or "")
    reproducibility_sha = str(loader_resolution.get("reproducibilitySha256") or "")
    resolution_pinned = loader_resolution.get("pinned") is True
    resolution_lock_path = runtime / f"{loader}-resolution-lock.json"
    resolution_lock_matches = loader == "vanilla" or (
        resolution_lock_path.is_file()
        and valid_sha256(resolution_lock_sha)
        and file_sha256(resolution_lock_path) == resolution_lock_sha.lower()
        and (read_path(resolution_lock_path) or {}).get("selector") == effective_selector
    )
    checks = {
        "packageVerified": verify.get("status") == "valid" and (verify.get("verify") or {}).get("valid") is True,
        "signedManifest": (runtime_verify.get("signature") or {}).get("valid") is True,
        "cleanSync": sync.get("status") == "ready" and (sync.get("download") or {}).get("failed") == 0,
        "actualClient": (base.get("minecraft") or {}).get("client") == "actual-mojang-client" and (launch.get("timedOut") is True or launch.get("success") is True),
        "paperJoin": (base.get("minecraft") or {}).get("paperJoin") == "passed",
        "integrationChannelVerified": (base.get("releaseChannel") == "dev"
            and base.get("stablePublicationVerified") is False and manifest.get("channel") == "dev"),
        "sessionRevokeDeny": (base.get("checks") or {}).get("sessionRevokeDeny") is True,
        "paperHealthy": health.get("Status") == "healthy" and health.get("FailingStreak") == 0,
        "javaMatched": java_matched,
        "jreCertified": java_evidence.get("certified") is True,
        "platformMatched": platform_matched,
    }
    if loader != "vanilla":
        checks.update({
            "loaderPinned": resolution_pinned and valid_sha256(resolution_lock_sha),
            "reproducibleResolution": resolution_lock_matches and valid_sha256(resolution_source_sha) and valid_sha256(reproducibility_sha),
        })
        native_server = read("loader-native-server.json") or {}
        native_client = read("loader-native-client.json") or {}
        native_health = read("health-loader-native.json") or {}
        witness_path = runtime / "loader-native-witness.json"
        native_client_path = runtime / "loader-native-client.json"
        # Revalidate the original evidence rather than converting Runtime's
        # inconclusive GUI result into a synthetic pass.
        sys.path.insert(0, str(root / "e2e/scripts"))
        from observe_loader_native import verify as verify_native_witness
        try:
            native_witness = verify_native_witness(
                native_client_path, witness_path, native_server.get("clientProfileId"),
                java_major, native_server.get("serverPort"))
            native_witness_valid = (
                native_witness.get("containerId") == native_server.get("containerId")
                and native_server.get("witnessSha256") == file_sha256(witness_path)
                and native_server.get("clientEvidenceSha256") == file_sha256(native_client_path)
            )
        except (OSError, ValueError, RuntimeError, TypeError, KeyError):
            native_witness_valid = False
        checks.update({
            "loaderNativeServer": native_server.get("status") == "passed" and native_server.get("loader") == loader and native_server.get("minecraftVersion") == minecraft,
            "loaderVersionMatched": native_server.get("resolvedLoaderVersion") == resolved and native_server.get("resolvedLoaderVersion") not in ("", "latest", "latest-stable", "stable", "recommended"),
            "loaderServerHealthy": native_server.get("serverHealthy") is True and native_health.get("Status") == "healthy" and native_health.get("FailingStreak") == 0,
            "loaderNativeClientJoin": (
                native_witness_valid and native_server.get("clientJoined") is True
                and native_server.get("playerOnlineViaRcon") is True
                and native_server.get("worldTicksAdvanced") is True
                and native_client.get("matchingServer") == "127.0.0.1"
                and native_client.get("matchingServerPort") == native_server.get("serverPort")
                and native_client.get("mainClass") == native_server.get("clientMainClass")
            ),
        })
    manifest_loader = str((manifest.get("minecraft") or {}).get("loader", ""))
    evidence_files = [name for name in [
        "result.json", "materialized-client-verify.json", "manifest.json", "runtime-verify.json",
        "runtime-sync.json", "runtime-launch-minecraft.json", "health-paper.json", "bridge-diagnostics.json",
        f"{loader}-resolution-lock.json", "loader-native-server.json", "loader-native-client.json", "loader-native-witness.json",
        "loader-native-server.log", "loader-native-server-artifacts.txt", "loader-native-server-process.txt", "health-loader-native.json"
    ] if (runtime / name).is_file()]

status = "passed" if rc == 0 and all(checks.values()) else "failed"
payload = {
    "schemaVersion": "1.0",
    "productVersion": product_version,
    "targetId": target_id,
    "status": status,
    "minecraftVersion": minecraft,
    "loader": loader,
    "loaderSelector": selector,
    "effectiveLoaderSelector": effective_selector,
    "approvedServerManifestSha256": approved_server_sha,
    "resolvedLoaderVersion": resolved,
    "resolutionLockSha256": resolution_lock_sha if loader != "vanilla" else "",
    "resolutionSourceSha256": resolution_source_sha if loader != "vanilla" else "",
    "reproducibilitySha256": reproducibility_sha if loader != "vanilla" else "",
    "os": os_name,
    "arch": arch,
    "javaMajor": java_major,
    "detectedJavaMajor": detected_java,
    "jreVendor": str(java_evidence.get("vendor") or ""),
    "jreRuntimeVersion": str(java_evidence.get("runtimeVersion") or ""),
    "jreExecutableSha256": str(java_evidence.get("executableSha256") or ""),
    "scope": scope,
    "matchingServer": matching_server,
    "commit": commit,
    "runId": run_id,
    "runAttempt": int(run_attempt) if run_attempt.isdecimal() else 0,
    "exitCode": rc,
    "checks": checks,
    "evidence": {
        # Привязывайте результат CI к точным байтам, загруженным вместе с заданием. Имя файла или
        # булево значение не доказывают, что установщик или запуск действительно выполнялись.
        "sha256": {
            name: file_sha256(
                (out.parent / name) if name in ("platform-runtime.json", "java-runtime.json", "compatibility-execution.log")
                else (runtime / name)
            )
            for name in evidence_files + ["platform-runtime.json", "java-runtime.json", "compatibility-execution.log"]
        },
        "manifestLoader": manifest_loader,
        "javaRuntime": java_evidence,
        "platformRuntime": platform_evidence,
        "files": evidence_files + ["platform-runtime.json", "java-runtime.json", "compatibility-execution.log"],
        "matchingServer": matching_server,
        "loaderPlatform": loader_platform if scope == "client" and cross_platform_loader_target else None,
        "loaderHardening": loader_hardening if scope == "client" and loader_hardening_target else None,
    },
}
out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps(payload, ensure_ascii=False))
PY

if [[ $rc -ne 0 ]]; then
  exit "$rc"
fi
python3 - "$RESULT" <<'PY'
import json, sys
p=json.load(open(sys.argv[1], encoding='utf-8'))
if p.get('status') != 'passed':
    raise SystemExit('Результат совместимости не прошёл последующую проверку')
PY
