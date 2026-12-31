#!/usr/bin/env bash
set -euo pipefail

certification_platform_validate() {
  local label="$1" os_name="$2" arch="$3" java_bin="$4"
  case "$os_name" in linux|windows|macos) ;; *) echo "[$label] неподдерживаемая целевая ОС: $os_name" >&2; return 2 ;; esac
  case "$arch" in x86_64|aarch64) ;; *) echo "[$label] неподдерживаемая целевая архитектура: $arch" >&2; return 2 ;; esac
  [[ -n "$java_bin" && -f "$java_bin" ]] || { echo "[$label] исполняемый файл целевой Java недоступен: $java_bin" >&2; return 2; }
  for cmd in go cargo python3; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "[$label] отсутствует необходимая команда: $cmd" >&2; return 1; }
  done
  if [[ "$os_name" == "linux" ]]; then
    command -v xvfb-run >/dev/null 2>&1 || { echo "[$label] отсутствует необходимая команда: xvfb-run" >&2; return 1; }
  fi
}

certification_exe_suffix() {
  [[ "$1" == "windows" ]] && printf '.exe' || true
}

certification_prepare_windows_sensor() {
  local target_os="$1" root="$2" runtime_bin="$3"
  [[ "$target_os" == "windows" ]] || return 0
  local sensor_manifest="$root/runtime/guard-sensor/Cargo.toml"
  local sensor_dll="$root/runtime/guard-sensor/target/debug/guard_sensor.dll"
  local destination="$(dirname "$runtime_bin")/guard-sensor.dll"
  cargo build --quiet --manifest-path "$sensor_manifest" --lib
  [[ -s "$sensor_dll" ]] || { echo "[certification] отсутствует собранная библиотека Guard Sensor DLL: $sensor_dll" >&2; return 1; }
  cp "$sensor_dll" "$destination"
  [[ -s "$destination" ]] || { echo "[certification] не удалось скопировать DLL Guard Sensor" >&2; return 1; }
}

certification_run_client() {
  local os_name="$1" runtime_bin="$2" output="$3"
  shift 3
  if [[ "$os_name" == "linux" ]]; then
    export LIBGL_ALWAYS_SOFTWARE=1
    xvfb-run -a -s '-screen 0 1280x720x24 +extension GLX +render -noreset' "$runtime_bin" "$@" > "$output"
  elif [[ "$os_name" == "macos" && "${LAUNCHER_E2E_MINECRAFT_VERSION:-}" == "26.3" && ( "${LAUNCHER_E2E_LOADER:-}" == "fabric" || "${LAUNCHER_E2E_LOADER:-}" == "vanilla" || "${LAUNCHER_E2E_LOADER:-}" == "forge" || "${LAUNCHER_E2E_LOADER:-}" == "quilt" ) ]]; then
    # Некоторые клиенты macOS 26.3 завершаются в SDL 3 до создания окна, включая
    # ForgeBootstrap на macOS x64. Повторяйте только при зафиксированном нативном SDL
    # SIGABRT; успешность требует настоящих свидетельств E2E. Повторно запускайте
    # настоящий проверенный клиент лишь один раз и только если первая попытка доказала
    # именно этот нативный сбой. Не повторяйте при ошибках JVM, сбоях безопасности,
    # отсутствии зависимостей, обычном завершении и других версиях Minecraft или загрузчика.
    local first_rc=0
    "$runtime_bin" "$@" > "$output" || first_rc=$?
    local client_root="$(dirname "$output")/materialized-client"
    local eligibility="$(dirname "$output")/../../scripts/compatibility/retry-macos-sdl3.py"
    if python3 "$eligibility" --report "$output" --client-root "$client_root"; then
      cp "$output" "${output%.json}.first-attempt.json"
      printf '[certification] macOS SDL 3 SIGABRT: однократно повторите полную сертификацию клиента %s\n' "${LAUNCHER_E2E_LOADER:-}" >&2
      local second_rc=0
      "$runtime_bin" "$@" > "$output" || second_rc=$?
      # Сохраняйте второй отчёт, даже если нативный процесс снова завершился с ошибкой;
      # никогда не оставляйте старый успешный retry.json как свидетельство неудачного запуска.
      python3 - "$output" "${output%.json}.first-attempt.json" "$(dirname "$output")/certification-retry.json" "$second_rc" <<'PYRETRY' || return 1
import hashlib, json, sys
last, first, output, second_rc = sys.argv[1:]
with open(first, 'rb') as f:
    first_bytes = f.read()
with open(last, 'rb') as f:
    final_bytes = f.read()
final = json.loads(final_bytes)
payload = {
  'schemaVersion': '1.0',
  'reason': 'macos-26.3-sdl3-sigabrt',
  'attempts': 2,
  'firstEvidenceSha256': hashlib.sha256(first_bytes).hexdigest(),
  'lastEvidenceSha256': hashlib.sha256(final_bytes).hexdigest(),
  'lastStatus': final.get('status'),
  # This is only permission to proceed to the independent live-join verifier.
  'lastObservationAccepted': second_rc == '0' and final.get('status') in ('passed', 'inconclusive') and (
      (final.get('success') is True and final.get('exitCode') == 0) or
      (final.get('timedOut') is True and final.get('exitCode') is None and final.get('success') is False)),
}
with open(output, 'w', encoding='utf-8') as f:
    json.dump(payload, f, sort_keys=True, indent=2)
    f.write('\n')
if not payload['lastObservationAccepted']:
    raise SystemExit('Повторная сертификация macOS SDL 3 не пройдена')
PYRETRY
      return "$second_rc"
    else
      return "$first_rc"
    fi
  else
    "$runtime_bin" "$@" > "$output"
  fi
}
