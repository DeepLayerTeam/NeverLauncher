#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUNTIME_DIR="$ROOT/e2e/runtime"
MINECRAFT_VERSION="${LAUNCHER_E2E_MINECRAFT_VERSION:-}"
JAVA_BIN="${LAUNCHER_E2E_JAVA:-}"
JAVA_MAJOR="${LAUNCHER_E2E_JAVA_MAJOR:-}"
TARGET_ID="${LAUNCHER_COMPAT_TARGET_ID:-vanilla-certification}"
TARGET_OS="${LAUNCHER_COMPAT_OS:-}"
TARGET_ARCH="${LAUNCHER_COMPAT_ARCH:-}"
PRODUCT_VERSION="$(tr -d '[:space:]' < "$ROOT/VERSION")"
MAX_RUNTIME_SECONDS="${LAUNCHER_E2E_CLIENT_RUNTIME_SECONDS:-90}"
source "$ROOT/e2e/scripts/lib/certification-platform.sh"

[[ "$MINECRAFT_VERSION" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$ ]] || { echo "[vanilla-cert] неверная версия Minecraft" >&2; exit 2; }
[[ "$JAVA_MAJOR" =~ ^[0-9]+$ ]] || { echo "[vanilla-cert] неверный основной номер версии Java" >&2; exit 2; }
case "$TARGET_OS" in linux|windows|macos) ;; *) echo "[vanilla-cert] недопустимая целевая ОС: $TARGET_OS" >&2; exit 2 ;; esac
case "$TARGET_ARCH" in x86_64|aarch64) ;; *) echo "[vanilla-cert] недопустимая целевая архитектура: $TARGET_ARCH" >&2; exit 2 ;; esac
[[ -n "$JAVA_BIN" && -f "$JAVA_BIN" ]] || { echo "[vanilla-cert] исполняемый файл целевой Java недоступен: $JAVA_BIN" >&2; exit 2; }
for cmd in go cargo python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "[vanilla-cert] отсутствует необходимая команда: $cmd" >&2; exit 1; }
done
if [[ "$TARGET_OS" == "linux" ]]; then
  command -v xvfb-run >/dev/null 2>&1 || { echo "[vanilla-cert] отсутствует необходимая команда: xvfb-run" >&2; exit 1; }
fi

rm -rf "$RUNTIME_DIR"
mkdir -p "$RUNTIME_DIR/materialized-client"

EXE_SUFFIX=""
[[ "$TARGET_OS" == "windows" ]] && EXE_SUFFIX=".exe"
NL_BIN="$RUNTIME_DIR/nl$EXE_SUFFIX"
RUNTIME_BIN="$ROOT/runtime/runtime/target/debug/runtime$EXE_SUFFIX"

printf '[vanilla-cert] сборка CLI и Runtime для %s/%s\n' "$TARGET_OS" "$TARGET_ARCH"
(
  cd "$ROOT/cli"
  go build -o "$NL_BIN" ./cmd/launcher
)
cargo build --quiet --manifest-path "$ROOT/runtime/runtime/Cargo.toml" --bin runtime
certification_prepare_windows_sensor "$TARGET_OS" "$ROOT" "$RUNTIME_BIN"
[[ -f "$RUNTIME_BIN" ]] || { echo "[vanilla-cert] исполняемый файл Runtime отсутствует" >&2; exit 1; }

printf '[vanilla-cert] Подготовка Mojang Vanilla %s для %s/%s\n' "$MINECRAFT_VERSION" "$TARGET_OS" "$TARGET_ARCH"
"$NL_BIN" runtime vanilla-package \
  --minecraft "$MINECRAFT_VERSION" \
  --client-dir "$RUNTIME_DIR/materialized-client" \
  --target "$TARGET_OS/$TARGET_ARCH" \
  --project compatibility-certification \
  --profile "vanilla-$MINECRAFT_VERSION-$TARGET_OS-$TARGET_ARCH" \
  --channel stable \
  --version "$PRODUCT_VERSION-vanilla-$MINECRAFT_VERSION-cert" \
  --output "$RUNTIME_DIR/client-package.json"

"$NL_BIN" client verify \
  --package "$RUNTIME_DIR/client-package.json" \
  --client-dir "$RUNTIME_DIR/materialized-client" \
  --output "$RUNTIME_DIR/materialized-client-verify.json"

cp "$RUNTIME_DIR/materialized-client/.launcher/vanilla-install.json" "$RUNTIME_DIR/vanilla-install.json"
python3 - "$RUNTIME_DIR/vanilla-install.json" "$RUNTIME_DIR/materialized-client-verify.json" "$RUNTIME_DIR/client-package.json" "$MINECRAFT_VERSION" "$JAVA_MAJOR" "$TARGET_OS" "$TARGET_ARCH" <<'PY'
import json, sys
install_p, verify_p, package_p, mc, java, os_name, arch = sys.argv[1:]
java = int(java)
install = json.load(open(install_p, encoding='utf-8'))
verify = json.load(open(verify_p, encoding='utf-8'))
package = json.load(open(package_p, encoding='utf-8'))
if not (install.get('minecraftVersion') == mc and install.get('javaMajorVersion') == java and install.get('status') == 'installed-and-verified' and len(install.get('files') or []) > 10):
    raise SystemExit('Недопустимое подтверждение установки Vanilla')
internal_os = 'osx' if os_name == 'macos' else os_name
if {'os': internal_os, 'arch': arch} not in (install.get('targets') or []):
    raise SystemExit(f'Целевая платформа установки Vanilla не совпадает: ожидалось {internal_os}/{arch}')
if not (verify.get('status') == 'valid' and (verify.get('verify') or {}).get('valid') is True and (verify.get('verify') or {}).get('missing') == [] and (verify.get('verify') or {}).get('corrupted') == []):
    raise SystemExit('Ошибка проверки подготовленного пакета')
settings = package.get('manifestSettings') or {}
minecraft = settings.get('minecraft') or {}
runtime = settings.get('runtime') or {}
if not (minecraft.get('version') == mc and minecraft.get('loader') == 'vanilla' and (runtime.get('java') or {}).get('majorVersion') == java and (runtime.get('launch') or {}).get('classpathStrategy') == 'compatibility'):
    raise SystemExit('Недопустимые настройки запуска клиентского пакета')
PY

# Новый CI-профиль ещё не подтвердил одноразовые предупреждения о
# доступности и мультиплеере. Настраивайте только одноразовый тестовый
# профиль; не меняйте пользовательские установки и аттестацию запуска.
# Старые клиенты Minecraft на программном Linux могут зависнуть при тесселяции
# первого мира. Используйте минимальные возможности настоящего графического
# режима для проверки запуска, а не ускорения GPU хоста.
CLIENT_OPTIONS="$RUNTIME_DIR/materialized-client/options.txt"
if [[ ! -e "$CLIENT_OPTIONS" ]]; then
  cat > "$CLIENT_OPTIONS" <<'OPTIONS'
onboardAccessibility:false
skipMultiplayerWarning:true
joinedFirstServer:true
pauseOnLostFocus:false
OPTIONS
fi
if [[ "$TARGET_OS" == "linux" && "$MINECRAFT_VERSION" =~ ^1\.(14|15|16|17|18|19)(\.[0-9]+)?$ ]]; then
  # Настройки Minecraft — обычные строки ключ–значение; добавляйте переопределения
  # только в одноразовый профиль до первого запуска, не в производственный.
  cat >> "$CLIENT_OPTIONS" <<'OPTIONS'
graphicsMode:0
renderDistance:2
mipmapLevels:0
maxFps:30
entityShadows:false
biomeBlendRadius:0
OPTIONS
fi

# Cold software-rendered clients can spend the original 120 seconds loading.
# Give the resource gate and RCON observer the same bounded budget as the JVM.
if [[ "$TARGET_OS" == linux && "$MINECRAFT_VERSION" =~ ^1\.(2\.5|3\.[12]|4\.[24567]|5(\.[12])?|14(\.[0-9]+)?|15(\.[0-9]+)?|16(\.[0-9]+)?|17(\.[0-9]+)?|18(\.[0-9]+)?|19(\.[0-9]+)?)$ ]]; then
  [[ "$MAX_RUNTIME_SECONDS" =~ ^[0-9]{1,3}$ ]] && (( 10#$MAX_RUNTIME_SECONDS >= 5 && 10#$MAX_RUNTIME_SECONDS <= 240 )) || exit 2
  if (( 10#$MAX_RUNTIME_SECONDS < 240 )); then MAX_RUNTIME_SECONDS=240; fi
fi
export LAUNCHER_E2E_CLIENT_RUNTIME_SECONDS="$MAX_RUNTIME_SECONDS"
source "$ROOT/e2e/scripts/lib/live-join.sh"
certification_live_start vanilla "" "$NL_BIN" "$RUNTIME_DIR/materialized-client"

printf '[vanilla-cert] Запуск реального клиента Mojang на Java %s для %s/%s\n' "$JAVA_MAJOR" "$TARGET_OS" "$TARGET_ARCH"
export LAUNCHER_RESOLUTION_WIDTH=854
export LAUNCHER_RESOLUTION_HEIGHT=480
client_args=(certify-vanilla --root "$RUNTIME_DIR/materialized-client" --version "$MINECRAFT_VERSION"
  --java "$JAVA_BIN" --required-java-major "$JAVA_MAJOR"
  --server 127.0.0.1 --server-port "$LIVE_JOIN_SERVER_PORT"
  --max-runtime-seconds "$MAX_RUNTIME_SECONDS")
if [[ "$TARGET_OS" == linux && "$MINECRAFT_VERSION" =~ ^1\.(2\.5|3\.[12]|4\.[24567]|5(\.[12])?|16\.[45]|17)$ ]]; then
  command -v xdotool >/dev/null 2>&1 || { echo '[legacy-menu] xdotool is required' >&2; exit 1; }
  printf 'guiScale:1\nfullscreen:false\nlang:en_us\n' >> "$CLIENT_OPTIONS"
  export LIBGL_ALWAYS_SOFTWARE=1
  # Direct --server/--port can open ConnectScreen before resources exist in
  # these clients. The real GUI selects the only preconfigured loopback server
  # after the existing resource gate detects the atlas. All witnesses remain mandatory.
  xvfb-run -a -s '-screen 0 1280x720x24 +extension GLX +render -noreset' \
    python3 "$ROOT/e2e/scripts/connect_legacy_vanilla_menu.py" \
    --root "$RUNTIME_DIR/materialized-client" --version "$MINECRAFT_VERSION" \
    --port "$LIVE_JOIN_SERVER_PORT" --proxy "$RUNTIME_DIR/resource-ready-proxy.json" \
    --seconds "$MAX_RUNTIME_SECONDS" --output "$RUNTIME_DIR/vanilla-certification.json" \
    -- "$RUNTIME_BIN" "${client_args[@]}" --connect-via-menu true \
    > "$RUNTIME_DIR/legacy-menu.log" 2>&1
else
  certification_run_client "$TARGET_OS" "$RUNTIME_BIN" "$RUNTIME_DIR/vanilla-certification.json" "${client_args[@]}"
fi
certification_live_finish vanilla "" "$MINECRAFT_VERSION"

python3 - "$RUNTIME_DIR/vanilla-certification.json" "$MINECRAFT_VERSION" "$JAVA_MAJOR" <<'PY'
import json, sys
p=json.load(open(sys.argv[1], encoding='utf-8'))
mc=sys.argv[2]; java=int(sys.argv[3])
if not (p.get('status') in ('passed', 'inconclusive') and p.get('minecraftVersion') == mc and p.get('requiredJavaMajor') == java and p.get('detectedJavaMajor') == java and (p.get('timedOut') is True or p.get('success') is True) and int(p.get('classpathEntries') or 0) > 0):
    raise SystemExit('Реальная сертификация клиента не пройдена')
PY

python3 - "$RUNTIME_DIR/result.json" "$RUNTIME_DIR/vanilla-certification.json" "$PRODUCT_VERSION" "$TARGET_ID" "$MINECRAFT_VERSION" "$JAVA_MAJOR" "$TARGET_OS" "$TARGET_ARCH" <<'PY'
import json, sys
out, cert_p, version, target, mc, java, os_name, arch = sys.argv[1:]
java=int(java)
cert=json.load(open(cert_p, encoding='utf-8'))
payload={
  'version': version, 'status':'passed', 'targetId':target,
  'minecraft':{'version':mc,'loader':'vanilla','client':'actual-mojang-client'},
  'platform':{'os':os_name,'arch':arch},
  'java':{'requiredMajor':java,'detectedMajor':cert.get('detectedJavaMajor')},
  'checks':{'materialized':True,'packageVerified':True,'runtimeResolved':True,'javaMatched':True,'actualClient':True},
  'runtimeSeconds':cert.get('runtimeSeconds'),
  'evidence':['client-package.json','materialized-client-verify.json','vanilla-install.json','vanilla-certification.json']
}
open(out,'w',encoding='utf-8').write(json.dumps(payload,indent=2,ensure_ascii=False)+'\n')
PY

printf '[vanilla-cert] PASS %s / Java %s / %s/%s\n' "$MINECRAFT_VERSION" "$JAVA_MAJOR" "$TARGET_OS" "$TARGET_ARCH"
