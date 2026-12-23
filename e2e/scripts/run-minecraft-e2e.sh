#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_FILE="$ROOT/e2e/docker-compose.minecraft-e2e.yml"
RUNTIME_DIR="$ROOT/e2e/runtime"
ENV_FILE="$RUNTIME_DIR/e2e.env"
API="${LAUNCHER_E2E_API:-http://127.0.0.1:18080}"
DB_DSN="postgres://launcher:launcher@127.0.0.1:55432/launcher?sslmode=disable"
BOOTSTRAP_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
AUTH_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
REDIS_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
RCON_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(36))')"
SIGNING_SEED="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
# ServerBridge v3 не допускает первое доверие через обычный HTTP к имени Docker-сервиса.
# Явно закрепляйте Ed25519-ключ управляющих подписей API во всех мостах. По умолчанию
# API использует seed подписи манифеста, если не задан отдельный управляющий ключ.
CONTROL_PUBLIC_KEY="$(python3 - "$SIGNING_SEED" <<'PYKEY'
import base64
import subprocess
import sys
seed = bytes.fromhex(sys.argv[1])
if len(seed) != 32:
    raise SystemExit("Некорректный исходный ключ Ed25519 для подписи E2E")
private_der = bytes.fromhex("302e020100300506032b657004220420") + seed
public_der = subprocess.run(
    ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
    input=private_der, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
).stdout
if len(public_der) != 44 or not public_der.startswith(bytes.fromhex("302a300506032b6570032100")):
    raise SystemExit("Неожиданный формат открытого ключа Ed25519")
print(base64.urlsafe_b64encode(public_der[-32:]).decode("ascii").rstrip("="))
PYKEY
)"
PINNED_PUBLIC_KEY="03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
ADMIN_EMAIL="admin@launcher.local"
ADMIN_PASSWORD="$(python3 -c 'import secrets; print("E2E-" + secrets.token_urlsafe(24))')"
PLAYER_USERNAME="E2EPlayer"
VERSION="$(tr -d '[:space:]' < "$ROOT/VERSION")"
MODE="${LAUNCHER_E2E_MODE:-full}"
MINECRAFT_VERSION="${LAUNCHER_E2E_MINECRAFT_VERSION:-1.21.1}"
LOADER="$(printf '%s' "${LAUNCHER_E2E_LOADER:-vanilla}" | tr '[:upper:]' '[:lower:]')"
LOADER_VERSION_SELECTOR="${LAUNCHER_E2E_LOADER_VERSION:-}"
PROFILE_ID="${LAUNCHER_E2E_PROFILE_ID:-$LOADER}"
# Этот изолированный конвейер проверяет реальные подписанные пакеты, синхронизацию
# и игровые входы, а не присвоение stable до независимой аттестации v4.
# Не допускайте переопределение канала из окружения.
E2E_CHANNEL=dev
readonly E2E_CHANNEL
# Compose предпочитает экспортированные переменные файлу --env-file.
export LAUNCHER_E2E_CHANNEL="$E2E_CHANNEL"
readonly LAUNCHER_E2E_CHANNEL
FOLIA_MINECRAFT_VERSION="1.21.1"
FOLIA_SOURCE_REPOSITORY="https://github.com/PaperMC/Folia.git"
FOLIA_SOURCE_COMMIT="2e7bc0721af95196c85500c7bb136aeea0bc12ce"
FOLIA_RUNTIME_NAME="folia-${FOLIA_MINECRAFT_VERSION}-${FOLIA_SOURCE_COMMIT:0:12}-paperclip.jar"
SPARK_SOURCE_REPOSITORY="https://github.com/lucko/spark.git"
SPARK_SOURCE_COMMIT="f06de5761a5dee3c809ab9c6ebae6f052c55f7eb"
SPARK_SOURCE_TAG="v1.10"
SPARK_PATCH_VERSION="105"
SPARK_MAVEN_VERSION="1.10.105-SNAPSHOT"
BYTESOCKS_SOURCE_REPOSITORY="https://github.com/lucko/bytesocks-java-client.git"
BYTESOCKS_SOURCE_COMMIT="b6147dcc8a9f1265ccf1491147d427fcfa7d2e27"
BYTESOCKS_MAVEN_VERSION="1.0-20230828.145440-5"
BYTESOCKS_BASE_VERSION="1.0-SNAPSHOT"
BRIDGE_ALLOWLIST_JSON="{}"
SERVERBRIDGE_CRYPTO="$ROOT/e2e/scripts/serverbridge-node-crypto.sh"
WEBAUTHN="$ROOT/e2e/scripts/webauthn-test-authenticator.py"
DEVICE_CRYPTO="$ROOT/e2e/scripts/device-trust-crypto.py"
GUARD_EVIDENCE="$ROOT/e2e/scripts/guard-attestation-e2e.py"
GUARD_E2E_VERSION="$VERSION"
E2E_USER_AGENT="Launcher-E2E/${VERSION}"
# shellcheck source=serverbridge-node-crypto.sh
source "$SERVERBRIDGE_CRYPTO"

case "$MODE" in full|compatibility) ;; *) echo "[e2e] неподдерживаемый режим: $MODE" >&2; exit 2 ;; esac
case "$LOADER" in vanilla|fabric|quilt|forge|neoforge) ;; *) echo "[e2e] неподдерживаемый загрузчик: $LOADER" >&2; exit 2 ;; esac
if [[ "$LOADER" == "vanilla" ]]; then
  [[ -z "$LOADER_VERSION_SELECTOR" ]] || { echo "[e2e] для Vanilla нельзя указывать версию загрузчика" >&2; exit 2; }
else
  LOADER_VERSION_SELECTOR="${LOADER_VERSION_SELECTOR:-latest-stable}"
fi
[[ "$MINECRAFT_VERSION" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$ ]] || { echo "[e2e] неверная версия Minecraft" >&2; exit 2; }
[[ "$PROFILE_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || { echo "[e2e] неверный идентификатор профиля" >&2; exit 2; }
if [[ -n "$LOADER_VERSION_SELECTOR" ]]; then
  [[ "$LOADER_VERSION_SELECTOR" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$ ]] || { echo "[e2e] неверный параметр выбора версии загрузчика" >&2; exit 2; }
fi
RELEASE_VERSION="${VERSION}-${LOADER}-${MINECRAFT_VERSION}-e2e"

need() { command -v "$1" >/dev/null 2>&1 || { echo "[e2e] отсутствует необходимая команда: $1" >&2; exit 1; }; }
for cmd in docker curl jq go cargo python3 gradle git mvn jar xvfb-run openssl psql; do need "$cmd"; done
docker compose version >/dev/null

JAVA_BIN="${LAUNCHER_E2E_JAVA:-}"
if [[ -z "$JAVA_BIN" && -n "${JAVA_HOME:-}" && -x "${JAVA_HOME}/bin/java" ]]; then
  JAVA_BIN="${JAVA_HOME}/bin/java"
fi
if [[ -z "$JAVA_BIN" ]]; then
  JAVA_BIN="$(command -v java || true)"
fi
[[ -n "$JAVA_BIN" && -x "$JAVA_BIN" ]] || { echo "[e2e] исполняемый файл Java недоступен; задайте LAUNCHER_E2E_JAVA или JAVA_HOME" >&2; exit 1; }
"$JAVA_BIN" -version >/dev/null 2>&1 || { echo "[e2e] ошибка запуска исполняемого файла Java: $JAVA_BIN" >&2; exit 1; }

# Runtime launch requires a real sibling Guard even for a debug build.
# Build both binaries before provisioning the API or uploading client files.
# Use one explicit target directory and the same executable for every phase.
RUNTIME_TARGET_DIR="$ROOT/runtime/runtime/target"
RUNTIME_BIN="$RUNTIME_TARGET_DIR/debug/runtime"
GUARD_BIN="$RUNTIME_TARGET_DIR/debug/guard"
printf '[e2e] сборка Runtime и обязательного нативного Guard\n'
cargo build --quiet --manifest-path "$ROOT/runtime/runtime/Cargo.toml" \
  --target-dir "$RUNTIME_TARGET_DIR" --bin runtime --bin guard
for binary in "$RUNTIME_BIN" "$GUARD_BIN"; do
  [[ -f "$binary" && ! -L "$binary" && -x "$binary" ]] || {
    echo "[e2e] отсутствует обязательный исполняемый файл: $binary" >&2; exit 1;
  }
done
readonly RUNTIME_BIN GUARD_BIN

rm -rf "$RUNTIME_DIR"
GUARD_SHA="$(printf 'a%.0s' {1..64})"
LAUNCHER_SHA="$(printf 'b%.0s' {1..64})"
GUARD_RELEASE_ALLOWLIST_JSON="$(jq -cn --arg version "$VERSION" --arg guard "$GUARD_SHA" --arg launcher "$LAUNCHER_SHA" '{schemaVersion:"2.0",releases:{($version):{protocolVersion:4,platforms:{windows:{signingMode:"authenticode",artifacts:[{guardSha256:$guard,launcherSha256:$launcher,requireAuthenticode:true}],runtimeProfiles:[{javaMajor:21,moduleSetSha256:("d" * 64)}]},linux:{signingMode:"integrity-only",artifacts:[{guardSha256:$guard,launcherSha256:$launcher}]},macos:{signingMode:"developer-id-notarized",artifacts:[{guardSha256:$guard,launcherSha256:$launcher}]}}}}}')"
mkdir -p "$RUNTIME_DIR/plugins/velocity" "$RUNTIME_DIR/plugins/bungeecord" "$RUNTIME_DIR/plugins/waterfall" "$RUNTIME_DIR/plugins/spigot" "$RUNTIME_DIR/plugins/paper" "$RUNTIME_DIR/plugins/purpur" "$RUNTIME_DIR/plugins/folia" "$RUNTIME_DIR/plugins/fabric" "$RUNTIME_DIR/plugins/quilt" "$RUNTIME_DIR/plugins/forge" "$RUNTIME_DIR/plugins/neoforge" \
  "$RUNTIME_DIR/node-identities/velocity" "$RUNTIME_DIR/node-identities/bungeecord" "$RUNTIME_DIR/node-identities/waterfall" "$RUNTIME_DIR/node-identities/spigot" "$RUNTIME_DIR/node-identities/paper" "$RUNTIME_DIR/node-identities/purpur" "$RUNTIME_DIR/node-identities/folia" "$RUNTIME_DIR/node-identities/fabric" "$RUNTIME_DIR/node-identities/quilt" "$RUNTIME_DIR/node-identities/forge" "$RUNTIME_DIR/node-identities/neoforge" "$RUNTIME_DIR/node-keys" \
  "$RUNTIME_DIR/client" "$RUNTIME_DIR/materialized-client" "$RUNTIME_DIR/folia-runtime"
# Fixture only: the API runs with production rules, including a separate RSA
# signer for Yggdrasil. Keep its private key outside the Docker build context.
YGGDRASIL_KEY_DIR="$(mktemp -d /tmp/launcher-minecraft-e2e-rsa.XXXXXXXX)"
trap 'rm -rf -- "$YGGDRASIL_KEY_DIR"' EXIT
YGGDRASIL_RSA_KEY="$YGGDRASIL_KEY_DIR/signing.pem"
(umask 077; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$YGGDRASIL_RSA_KEY" >/dev/null 2>&1)
YGGDRASIL_PUBLIC_KEY="$(openssl pkey -in "$YGGDRASIL_RSA_KEY" -pubout)"
chmod 0400 "$YGGDRASIL_RSA_KEY"
if [[ "$(id -u)" -eq 0 ]]; then
  chown 10001:10001 "$YGGDRASIL_RSA_KEY"
else
  need sudo
  sudo chown 10001:10001 "$YGGDRASIL_RSA_KEY"
fi
GUARD_POLICY_OVERRIDE="$RUNTIME_DIR/guard-policy.override.yml"
cat > "$GUARD_POLICY_OVERRIDE" <<YAML
services:
  launcher-api:
    volumes:
      - '$YGGDRASIL_RSA_KEY:/run/launcher-e2e/yggdrasil-signing.pem:ro'
    environment:
      LAUNCHER_YGGDRASIL_RSA_KEY_FILE: '/run/launcher-e2e/yggdrasil-signing.pem'
      LAUNCHER_GUARD_RELEASE_ALLOWLIST_JSON: '$GUARD_RELEASE_ALLOWLIST_JSON'
YAML
write_env_file() {
  cat > "$ENV_FILE" <<ENV
LAUNCHER_E2E_AUTH_SECRET=$AUTH_SECRET
LAUNCHER_E2E_BOOTSTRAP_TOKEN=$BOOTSTRAP_TOKEN
LAUNCHER_E2E_SIGNING_SEED=$SIGNING_SEED
LAUNCHER_E2E_CONTROL_PUBLIC_KEY=$CONTROL_PUBLIC_KEY
LAUNCHER_E2E_REDIS_PASSWORD=$REDIS_PASSWORD
LAUNCHER_E2E_RCON_PASSWORD=$RCON_PASSWORD
LAUNCHER_E2E_PROFILE_ID=$PROFILE_ID
LAUNCHER_E2E_CHANNEL=$E2E_CHANNEL
LAUNCHER_E2E_BRIDGE_RELEASE_ALLOWLIST_JSON=$BRIDGE_ALLOWLIST_JSON
LAUNCHER_E2E_HOST_UID=$(id -u)
LAUNCHER_E2E_HOST_GID=$(id -g)
LAUNCHER_E2E_VERSION=$VERSION
ENV
}
write_env_file

compose() { docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" -f "$GUARD_POLICY_OVERRIDE" "$@"; }
cleanup() {
  if [[ "${LAUNCHER_E2E_KEEP:-0}" != "1" ]]; then
    if compose down -v --remove-orphans >/dev/null 2>&1; then
      rm -rf -- "$YGGDRASIL_KEY_DIR"
    else
      printf '[e2e] Не удалось остановить Compose; сохранён каталог ключа %s\n' "$YGGDRASIL_KEY_DIR" >&2
    fi
  else
    printf '[e2e] LAUNCHER_E2E_KEEP=1; сохранён каталог ключа %s\n' "$YGGDRASIL_KEY_DIR" >&2
  fi
}
trap cleanup EXIT

wait_http() {
  local url="$1"
  for _ in $(seq 1 90); do
    if curl -fsS "$url" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  echo "[e2e] превышено время ожидания $url" >&2
  compose logs launcher-api >&2 || true
  return 1
}
wait_healthy() {
  local service="$1" id status state
  id="$(compose ps -aq "$service")"
  [[ -n "$id" ]] || { echo "[e2e] $service контейнер не найден" >&2; return 1; }
  for _ in $(seq 1 120); do
    status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$id" 2>/dev/null || true)"
    [[ "$status" == "healthy" ]] && return 0
    state="$(docker inspect --format '{{.State.Status}}' "$id" 2>/dev/null || true)"
    [[ "$state" == "exited" || "$state" == "dead" ]] && break
    sleep 3
  done
  echo "[e2e] $service не перешёл в исправное состояние" >&2
  docker inspect --format '[e2e] state={{.State.Status}} exitCode={{.State.ExitCode}} oomKilled={{.State.OOMKilled}} error={{printf "%q" .State.Error}}' "$id" >&2 || true
  compose logs --no-color "$service" >&2 || true
  return 1
}
paper_bootstrap_hash_failure() {
  compose logs --no-color paper 2>&1 | grep -E 'Hash check failed for downloaded file mojang_[^[:space:]]*\.jar' >/dev/null
}
reset_paper_bootstrap_jars() {
  compose rm -sf paper >/dev/null
  compose run --rm --no-deps --entrypoint sh paper -c 'rm -f /data/mojang_*.jar /data/paper-*.jar' >/dev/null
  compose up -d --force-recreate paper >/dev/null
}
wait_paper_healthy_with_bootstrap_recovery() {
  local attempt
  for attempt in 1 2 3; do
    if wait_healthy paper; then
      return 0
    fi
    if ! paper_bootstrap_hash_failure || [[ "$attempt" == "3" ]]; then
      return 1
    fi
    compose logs --no-color paper > "$RUNTIME_DIR/paper-bootstrap-hash-failure-attempt-${attempt}.log" 2>&1 || true
    echo "[e2e] хеш загрузочных файлов Paper/Mojang не совпадает; удаляются только загрузочные JAR, выполняется повторная попытка (${attempt}/3)" >&2
    reset_paper_bootstrap_jars
  done
  return 1
}
wait_bridge_heartbeat() {
  local service="$1"
  for _ in $(seq 1 60); do
    if compose logs --no-color "$service" 2>&1 | python3 "$ROOT/e2e/scripts/bridge_heartbeat.py" --service "$service" --node "${service}-e2e-p3"; then
      return 0
    fi
    sleep 2
  done
  echo "[e2e] $service мост Launcher не сообщил об успешном сигнале активности" >&2
  compose logs "$service" >&2 || true
  return 1
}
# Heartbeat с HTTP 200 означает успешную аутентификацию узла, а не готовность
# и здоровье цели в подписанном снимке маршрутов. Настоящие плагины v3
# отказывают при отсутствующем или устаревшем снимке; проверки v2 — нет.
# Дожидайтесь условий готовности PostgreSQL, применяемых бэкендом.
wait_bridge_routable() {
  local service="$1" node_id="$2" elapsed state
  [[ "$node_id" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "Недопустимый идентификатор узла" >&2; return 1; }
  for elapsed in $(seq 1 90); do
    state="$(psql "$DB_DSN" -AtF '|' -c "
      SELECT n.status, n.routing_state, n.routing_health,
             n.routing_accepting, n.runtime_epoch,
             n.routing_observed_at > now() - interval '90 seconds',
             n.last_heartbeat_at > now() - interval '90 seconds',
             (n.routing_capacity_max=0 OR n.routing_players_online < n.routing_capacity_max)
      FROM server_bridge_nodes_v2 n
      WHERE n.id = '$node_id'" 2>/dev/null)" || true
    if [[ "$state" == active\|ready\|healthy\|t\|*\|t\|t\|t || "$state" == active\|ready\|degraded\|t\|*\|t\|t\|t ]]; then
      printf '[e2e] %s принимает аутентифицированные запросы маршрутизации v3: %s\n' "$service" "$state"
      return 0
    fi
    sleep 2
  done
  echo "[e2e] $service не стал доступен для маршрутизации после подписанных сигналов активности; последнее состояние: $state" >&2
  psql "$DB_DSN" -AtF '|' -c "SELECT id,status,runtime_epoch,runtime_id,routing_state,routing_health,routing_accepting,routing_observed_at,last_heartbeat_at FROM server_bridge_nodes_v2 WHERE id='$node_id'" >&2 || true
  compose logs --tail=80 "$service" >&2 || true
  return 1
}

capture_health_evidence() {
  local service="$1" id out
  id="$(compose ps -aq "$service")"
  [[ -n "$id" ]] || { echo "[e2e] $service контейнер для подтверждения работоспособности не найден" >&2; return 1; }
  out="$RUNTIME_DIR/health-$service.json"
  docker inspect --format '{{json .State.Health}}' "$id" > "$out"
  jq -e '.Status == "healthy" and .FailingStreak == 0 and (.Log | length) > 0 and .Log[-1].ExitCode == 0' "$out" >/dev/null || {
    echo "[e2e] $service свидетельство состояния показывает неисправность" >&2
    cat "$out" >&2
    return 1
  }
}
# 0.41.13: наблюдайте реальную JVM в Docker только после проверки разрешения и
# отзыва через настоящий игровой протокол. Никогда не подделывайте поля PASS.
record_live_serverbridge_04113() {
  local service="$1" node="$2" port="$3" cid
  cid="$(compose ps -q "$service")"
  [[ -n "$cid" ]] || { echo "[e2e] для службы нет работающего контейнера: $service" >&2; return 1; }
  local -a extra=()
  [[ "$service" == "paper" ]] && extra+=(--require-real-join)
  python3 "$ROOT/e2e/scripts/record-serverbridge-runtime.py" \
    --service "$service" --node "$node" --port "$port" --container "$cid" \
    --player "$PLAYER_USERNAME" --version "$VERSION" --runtime "$RUNTIME_DIR" \
    --artifact "$ROOT/artifacts/plugins/launcher-${service}-bridge-${VERSION}.jar" \
    --source-commit "${GITHUB_SHA:-}" "${extra[@]}"
}
wait_log() {
  local service="$1" pattern="$2"
  for _ in $(seq 1 45); do
    if compose logs --no-color "$service" 2>&1 | grep -F -- "$pattern" >/dev/null; then return 0; fi
    sleep 1
  done
  echo "[e2e] $service отсутствует маркер журнала: $pattern" >&2
  compose logs "$service" >&2 || true
  return 1
}
json_post() {
  local url="$1" token="$2" body="$3"
  local -a headers=(-H "User-Agent: $E2E_USER_AGENT" -H 'Content-Type: application/json')
  [[ -z "$token" ]] || headers+=(-H "Authorization: Bearer $token")
  # Do not retry one-time challenge completions and do not dump bodies/tokens.
  local rc
  if curl -fsS "${headers[@]}" -d "$body" "$url"; then
    return 0
  else
    rc=$?
    printf '[e2e] POST failed: %s (curl %s)\n' "${url%%\?*}" "$rc" >&2
    return "$rc"
  fi
}
# Only the Guard begin request may be retried after our rate limiter explicitly
# rejects it before routing. One-time completions and uncertain network failures
# must never be replayed. Keep the same production rate limit enabled.
json_guard_begin() {
  local url="$1" token="$2" body="$3" headers response code wait_seconds attempt
  for attempt in 1 2 3; do
    headers="$(mktemp "$RUNTIME_DIR/guard-rate-headers.XXXXXX")"
    response="$(mktemp "$RUNTIME_DIR/guard-rate-body.XXXXXX")"
    if ! code="$(curl -sS --max-time 30 -D "$headers" -o "$response" -w '%{http_code}' \
        -H "User-Agent: $E2E_USER_AGENT" -H 'Content-Type: application/json' \
        -H "Authorization: Bearer $token" -d "$body" "$url")"; then
      rm -f "$headers" "$response"
      return 1
    fi
    if [[ "$code" == 2[0-9][0-9] ]]; then
      cat "$response"
      rm -f "$headers" "$response"
      return 0
    fi
    wait_seconds="$(awk 'tolower($1)=="retry-after:" {gsub(/\r/, "", $2); print $2}' "$headers")"
    local scope remaining
    scope="$(awk 'tolower($1)=="x-ratelimit-scope:" {gsub(/\r/, "", $2); print $2}' "$headers")"
    remaining="$(awk 'tolower($1)=="x-ratelimit-remaining:" {gsub(/\r/, "", $2); print $2}' "$headers")"
    rm -f "$headers" "$response"
    if [[ "$code" != 429 || "$scope" != auth || "$remaining" != 0 || ! "$wait_seconds" =~ ^[1-9][0-9]?$ ]] || (( wait_seconds > 60 || attempt == 3 )); then
      printf '[e2e] Guard begin failed: HTTP %s\n' "$code" >&2
      return 1
    fi
    printf '[e2e] Auth rate limit reached; honoring Retry-After (%ss)\n' "$wait_seconds" >&2
    sleep "$((wait_seconds + 1))"
  done
  return 1
}
sign_payload() {
  local algorithm="$1" key="$2" payload="$3" file="$RUNTIME_DIR/device-proof-$RANDOM-$RANDOM.txt"
  # Контракты подтверждения Device/Guard завершаются переводом строки; подстановка Bash
  # удаляет завершающий LF, поэтому восстановите ровно один значимый для протокола перевод.
  printf '%s\n' "$payload" > "$file"
  local rc=0
  python3 "$DEVICE_CRYPTO" sign --algorithm "$algorithm" --key "$key" --payload "$file" || rc=$?
  rm -f "$file"
  return "$rc"
}

materialize_pinned_bytesocks_dependency() {
  local source_dir="$RUNTIME_DIR/bytesocks-source" maven_repo="$RUNTIME_DIR/spark-build-maven"
  local resolved_commit build_jar installed_jar artifact_sha maven_dir

  printf '[e2e] Подготовка закреплённой совместимой версии bytesocks %s из %s\n' "$BYTESOCKS_MAVEN_VERSION" "$BYTESOCKS_SOURCE_COMMIT"
  rm -rf "$source_dir" "$maven_repo"
  git init -q "$source_dir"
  git -C "$source_dir" remote add origin "$BYTESOCKS_SOURCE_REPOSITORY"
  git -C "$source_dir" fetch --quiet --depth=1 origin "$BYTESOCKS_SOURCE_COMMIT"
  git -C "$source_dir" checkout --quiet --detach FETCH_HEAD
  resolved_commit="$(git -C "$source_dir" rev-parse HEAD)"
  [[ "$resolved_commit" == "$BYTESOCKS_SOURCE_COMMIT" ]] || { echo "[e2e] bytesocks несовпадение коммита исходников: $resolved_commit" >&2; return 1; }

  grep -Fq 'static BytesocksClient create(' "$source_dir/src/main/java/me/lucko/bytesocks/client/BytesocksClient.java" || {
    echo "[e2e] в закреплённом источнике bytesocks отсутствует BytesocksClient.create API" >&2; return 1;
  }
  grep -Fq 'String channelId();' "$source_dir/src/main/java/me/lucko/bytesocks/client/BytesocksClient.java" || {
    echo "[e2e] в закреплённом источнике bytesocks отсутствует channelId API" >&2; return 1;
  }
  grep -Fq '<artifactId>Java-WebSocket</artifactId>' "$source_dir/pom.xml" || {
    echo "[e2e] В закреплённом источнике bytesocks отсутствует зависимость Java-WebSocket" >&2; return 1;
  }
  grep -Fq '<version>1.5.4</version>' "$source_dir/pom.xml" || {
    echo "[e2e] в закреплённом источнике bytesocks неожиданная версия Java-WebSocket" >&2; return 1;
  }

  (
    cd "$source_dir"
    mvn --batch-mode --no-transfer-progress -Dmaven.test.skip=true package
  )

  build_jar="$source_dir/target/bytesocks-java-client-${BYTESOCKS_BASE_VERSION}.jar"
  [[ -s "$build_jar" ]] || { echo "[e2e] отсутствует закреплённый артефакт сборки bytesocks: $build_jar" >&2; return 1; }
  local jar_contents="$RUNTIME_DIR/bytesocks-jar-contents.txt"
  jar tf "$build_jar" > "$jar_contents"
  grep -Fxq 'me/lucko/bytesocks/client/BytesocksClient.class' "$jar_contents" || {
    echo "[e2e] в закреплённом артефакте bytesocks отсутствует BytesocksClient.class" >&2; return 1;
  }
  grep -Fxq 'me/lucko/bytesocks/client/BytesocksClientImpl.class' "$jar_contents" || {
    echo "[e2e] в закреплённом артефакте bytesocks отсутствует BytesocksClientImpl.class" >&2; return 1;
  }
  rm -f "$jar_contents"

  # Gradle разрешает Maven snapshot с временной меткой через базовый каталог
  # SNAPSHOT, запрашивая файлы POM/JAR с датированными именами. Восстанавливайте
  # только эту отдельную зависимость сборки; не публикуйте её и не выдавайте
  # за криптографически проверенный исторический артефакт.
  maven_dir="$maven_repo/me/lucko/bytesocks-java-client/$BYTESOCKS_BASE_VERSION"
  mkdir -p "$maven_dir"
  installed_jar="$maven_dir/bytesocks-java-client-${BYTESOCKS_MAVEN_VERSION}.jar"
  install -m 0644 "$build_jar" "$installed_jar"
  cat > "$maven_dir/bytesocks-java-client-${BYTESOCKS_MAVEN_VERSION}.pom" <<POM
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>me.lucko</groupId>
  <artifactId>bytesocks-java-client</artifactId>
  <version>${BYTESOCKS_BASE_VERSION}</version>
  <dependencies>
    <dependency>
      <groupId>org.java-websocket</groupId>
      <artifactId>Java-WebSocket</artifactId>
      <version>1.5.4</version>
    </dependency>
  </dependencies>
</project>
POM
  artifact_sha="$(sha256sum "$installed_jar" | awk '{print $1}')"
  [[ "$artifact_sha" =~ ^[0-9a-f]{64}$ ]] || { echo "[e2e] неверный закреплённый SHA-256 bytesocks" >&2; return 1; }

  jq -n \
    --arg sourceRepository "$BYTESOCKS_SOURCE_REPOSITORY" \
    --arg sourceCommit "$BYTESOCKS_SOURCE_COMMIT" \
    --arg requestedMavenCoordinate "me.lucko:bytesocks-java-client:$BYTESOCKS_MAVEN_VERSION" \
    --arg sourcePomVersion "$BYTESOCKS_BASE_VERSION" \
    --arg sha256 "$artifact_sha" \
    '{sourceRepository:$sourceRepository,sourceCommit:$sourceCommit,requestedMavenCoordinate:$requestedMavenCoordinate,sourcePomVersion:$sourcePomVersion,reconstructionMode:"pinned-compatible-source",historicalArtifactOriginalVerified:false,apiContract:{factory:"BytesocksClient.create",channelId:"Socket.channelId",webSocketLibrary:"org.java-websocket:Java-WebSocket:1.5.4"},sha256:$sha256,buildTool:"maven",verified:true}' \
    > "$RUNTIME_DIR/bytesocks-build.json"

  rm -rf "$source_dir"
}

materialize_pinned_spark_paper_dependency() {
  local source_dir="$RUNTIME_DIR/spark-source" maven_repo="$RUNTIME_DIR/folia-build-maven"
  local bytesocks_repo="$RUNTIME_DIR/spark-build-maven" init_script="$RUNTIME_DIR/spark-build.init.gradle"
  local resolved_commit patch_count build_jar installed_jar artifact_sha

  materialize_pinned_bytesocks_dependency
  cat > "$init_script" <<'GRADLE'
def pinnedRepo = System.getenv("LAUNCHER_SPARK_BUILD_MAVEN_REPO")
if (pinnedRepo == null || pinnedRepo.trim().isEmpty()) {
    throw new GradleException("Требуется переменная LAUNCHER_SPARK_BUILD_MAVEN_REPO")
}
gradle.beforeProject { project ->
    project.repositories {
        maven {
            name = "launcherPinnedSparkBuild"
            url = project.uri(pinnedRepo)
            metadataSources {
                mavenPom()
                artifact()
            }
            content {
                includeModule("me.lucko", "bytesocks-java-client")
            }
        }
    }
}
GRADLE

  printf '[e2e] Подготовка закреплённой версии spark-paper %s из %s\n' "$SPARK_MAVEN_VERSION" "$SPARK_SOURCE_COMMIT"
  rm -rf "$source_dir" "$maven_repo"
  git init -q "$source_dir"
  git -C "$source_dir" remote add origin "$SPARK_SOURCE_REPOSITORY"
  # Получите полную историю предков точного коммита, чтобы система версий
  # spark на базе git-describe детерминированно воспроизвела patch-версию 105.
  git -C "$source_dir" fetch --quiet --no-tags origin "$SPARK_SOURCE_COMMIT"
  git -C "$source_dir" fetch --quiet origin "refs/tags/$SPARK_SOURCE_TAG:refs/tags/$SPARK_SOURCE_TAG"
  git -C "$source_dir" checkout --quiet --detach "$SPARK_SOURCE_COMMIT"
  resolved_commit="$(git -C "$source_dir" rev-parse HEAD)"
  [[ "$resolved_commit" == "$SPARK_SOURCE_COMMIT" ]] || { echo "[e2e] spark несовпадение коммита исходников: $resolved_commit" >&2; return 1; }
  git -C "$source_dir" merge-base --is-ancestor "$SPARK_SOURCE_TAG" HEAD || { echo "[e2e] тег spark $SPARK_SOURCE_TAG не является предком закреплённого коммита" >&2; return 1; }
  patch_count="$(git -C "$source_dir" rev-list --count "$SPARK_SOURCE_TAG..HEAD")"
  [[ "$patch_count" == "$SPARK_PATCH_VERSION" ]] || { echo "[e2e] версия патча spark не совпадает: $patch_count" >&2; return 1; }

  grep -Fq "me.lucko:bytesocks-java-client:$BYTESOCKS_MAVEN_VERSION" "$source_dir/spark-common/build.gradle" || {
    echo "[e2e] закреплённый исходник spark больше не требует ожидаемый снимок bytesocks" >&2; return 1;
  }

  (
    export LAUNCHER_SPARK_BUILD_MAVEN_REPO="$bytesocks_repo"
    cd "$source_dir"
    ./gradlew --no-daemon --stacktrace --init-script "$init_script" :spark-paper:shadowJar
  )

  build_jar="$source_dir/spark-paper/build/libs/spark-1.10.${SPARK_PATCH_VERSION}-paper.jar"
  [[ -s "$build_jar" ]] || { echo "[e2e] отсутствует закреплённый артефакт сборки spark-paper: $build_jar" >&2; return 1; }
  local maven_dir="$maven_repo/me/lucko/spark-paper/$SPARK_MAVEN_VERSION"
  mkdir -p "$maven_dir"
  installed_jar="$maven_dir/spark-paper-${SPARK_MAVEN_VERSION}.jar"
  install -m 0644 "$build_jar" "$installed_jar"
  cat > "$maven_dir/spark-paper-${SPARK_MAVEN_VERSION}.pom" <<POM
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>me.lucko</groupId>
  <artifactId>spark-paper</artifactId>
  <version>${SPARK_MAVEN_VERSION}</version>
  <dependencies/>
</project>
POM
  artifact_sha="$(sha256sum "$installed_jar" | awk '{print $1}')"
  [[ "$artifact_sha" =~ ^[0-9a-f]{64}$ ]] || { echo "[e2e] неверный закреплённый SHA-256 spark-paper" >&2; return 1; }

  jq -n \
    --arg sourceRepository "$SPARK_SOURCE_REPOSITORY" \
    --arg sourceCommit "$SPARK_SOURCE_COMMIT" \
    --arg sourceTag "$SPARK_SOURCE_TAG" \
    --arg patchVersion "$SPARK_PATCH_VERSION" \
    --arg mavenVersion "$SPARK_MAVEN_VERSION" \
    --arg sha256 "$artifact_sha" \
    '{sourceRepository:$sourceRepository,sourceCommit:$sourceCommit,sourceTag:$sourceTag,patchVersion:($patchVersion|tonumber),mavenCoordinate:("me.lucko:spark-paper:"+$mavenVersion),sha256:$sha256,buildTask:":spark-paper:shadowJar",pinnedBuildDependency:"me.lucko:bytesocks-java-client:1.0-20230828.145440-5",pinnedBuildDependencyEvidence:"bytesocks-build.json",verified:true}' \
    > "$RUNTIME_DIR/spark-paper-build.json"

  rm -rf "$source_dir" "$bytesocks_repo" "$init_script"
}

materialize_pinned_folia_runtime() {
  local source_dir="$RUNTIME_DIR/folia-source" output_jar="$RUNTIME_DIR/folia-runtime/$FOLIA_RUNTIME_NAME"
  local build_maven_repo="$RUNTIME_DIR/folia-build-maven" init_script="$RUNTIME_DIR/folia-build.init.gradle"
  local resolved_commit resolved_mc build_jar runtime_sha
  local -a candidates

  materialize_pinned_spark_paper_dependency
  cat > "$init_script" <<'GRADLE'
def pinnedRepo = System.getenv("LAUNCHER_FOLIA_BUILD_MAVEN_REPO")
if (pinnedRepo == null || pinnedRepo.trim().isEmpty()) {
    throw new GradleException("Требуется переменная LAUNCHER_FOLIA_BUILD_MAVEN_REPO")
}
gradle.beforeProject { project ->
    project.repositories {
        maven {
            name = "launcherPinnedFoliaBuild"
            url = project.uri(pinnedRepo)
            metadataSources {
                mavenPom()
                artifact()
            }
            content {
                includeModule("me.lucko", "spark-paper")
            }
        }
    }
}
GRADLE

  printf '[e2e] Подготовка закреплённого Runtime Folia %s из %s\n' "$FOLIA_MINECRAFT_VERSION" "$FOLIA_SOURCE_COMMIT"
  rm -rf "$source_dir"
  git init -q "$source_dir"
  git -C "$source_dir" remote add origin "$FOLIA_SOURCE_REPOSITORY"
  git -C "$source_dir" fetch --quiet --depth=1 origin "$FOLIA_SOURCE_COMMIT"
  git -C "$source_dir" checkout --quiet --detach FETCH_HEAD
  resolved_commit="$(git -C "$source_dir" rev-parse HEAD)"
  [[ "$resolved_commit" == "$FOLIA_SOURCE_COMMIT" ]] || { echo "[e2e] Folia несовпадение коммита исходников: $resolved_commit" >&2; return 1; }

  resolved_mc="$(sed -n 's/^mcVersion=//p' "$source_dir/gradle.properties" | head -n1 | tr -d '\r')"
  [[ "$resolved_mc" == "$FOLIA_MINECRAFT_VERSION" ]] || { echo "[e2e] исходный код Folia рассчитан на Minecraft $resolved_mc, ожидается $FOLIA_MINECRAFT_VERSION" >&2; return 1; }

  (
    # При применении патчей Paper/Folia paperweight создаёт вложенные Git-репозитории.
    # Экспортируйте идентичность через окружение процесса, чтобы все вложенные
    # git-процессы наследовали её без изменения глобальных настроек Git агента.
    export GIT_AUTHOR_NAME="Launcher E2E"
    export GIT_AUTHOR_EMAIL="launcher-e2e@invalid.local"
    export GIT_COMMITTER_NAME="Launcher E2E"
    export GIT_COMMITTER_EMAIL="launcher-e2e@invalid.local"
    export LAUNCHER_FOLIA_BUILD_MAVEN_REPO="$build_maven_repo"
    cd "$source_dir"
    ./gradlew --no-daemon --stacktrace --init-script "$init_script" applyPatches
    ./gradlew --no-daemon --stacktrace --init-script "$init_script" createMojmapPaperclipJar
  )

  # createMojmapPaperclipJar — задача paperweight корневого проекта. Её outputZip
  # находится в build/libs репозитория Folia, а не в Folia-Server/build/libs.
  # Проверяйте строго, чтобы устаревший или посторонний JAR не помог пройти запуск.
  mapfile -t candidates < <(find "$source_dir/build/libs" -maxdepth 1 -type f -name '*paperclip*.jar' -print | sort)
  if (( ${#candidates[@]} != 1 )); then
    echo "[e2e] ожидался ровно один JAR Folia paperclip, найдено ${#candidates[@]}" >&2
    printf '[e2e] кандидат сборки Folia: %s\n' "${candidates[@]:-<none>}" >&2
    return 1
  fi
  build_jar="${candidates[0]}"
  install -m 0644 "$build_jar" "$output_jar"
  runtime_sha="$(sha256sum "$output_jar" | awk '{print $1}')"
  [[ "$runtime_sha" =~ ^[0-9a-f]{64}$ ]] || { echo "[e2e] неверный SHA-256 Runtime Folia" >&2; return 1; }

  jq -n \
    --arg minecraftVersion "$FOLIA_MINECRAFT_VERSION" \
    --arg repository "$FOLIA_SOURCE_REPOSITORY" \
    --arg commit "$FOLIA_SOURCE_COMMIT" \
    --arg jar "$FOLIA_RUNTIME_NAME" \
    --arg sha256 "$runtime_sha" \
    '{minecraftVersion:$minecraftVersion,sourceRepository:$repository,sourceCommit:$commit,artifact:$jar,sha256:$sha256,buildTask:"createMojmapPaperclipJar",pinnedBuildDependency:"me.lucko:spark-paper:1.10.105-SNAPSHOT",pinnedBuildDependencyEvidence:"spark-paper-build.json",transitivePinnedBuildDependency:"me.lucko:bytesocks-java-client:1.0-20230828.145440-5",transitivePinnedBuildDependencyEvidence:"bytesocks-build.json",verified:true}' \
    > "$RUNTIME_DIR/folia-runtime.json"

  rm -rf "$source_dir" "$build_maven_repo" "$init_script"
}

printf '[e2e] сборка реальных артефактов ServerBridge\n'
bash "$ROOT/scripts/build/bridge-plugins.sh"
BRIDGE_ALLOWLIST_JSON="$(tr -d '\r\n' < "$ROOT/artifacts/plugins/BRIDGE_RELEASE_ALLOWLIST.json")"
write_env_file
cp "$ROOT/artifacts/plugins/launcher-paper-bridge-${VERSION}.jar" "$RUNTIME_DIR/plugins/paper/launcher-paper-bridge.jar"
if [[ "$MODE" == "full" ]]; then
  cp "$ROOT/artifacts/plugins/launcher-velocity-bridge-${VERSION}.jar" "$RUNTIME_DIR/plugins/velocity/launcher-velocity-bridge.jar"
  cp "$ROOT/artifacts/plugins/launcher-bungeecord-bridge-${VERSION}.jar" "$RUNTIME_DIR/plugins/bungeecord/launcher-bungeecord-bridge.jar"
  cp "$ROOT/artifacts/plugins/launcher-waterfall-bridge-${VERSION}.jar" "$RUNTIME_DIR/plugins/waterfall/launcher-waterfall-bridge.jar"
  cp "$ROOT/artifacts/plugins/launcher-spigot-bridge-${VERSION}.jar" "$RUNTIME_DIR/plugins/spigot/launcher-spigot-bridge.jar"
  cp "$ROOT/artifacts/plugins/launcher-purpur-bridge-${VERSION}.jar" "$RUNTIME_DIR/plugins/purpur/launcher-purpur-bridge.jar"
  cp "$ROOT/artifacts/plugins/launcher-folia-bridge-${VERSION}.jar" "$RUNTIME_DIR/plugins/folia/launcher-folia-bridge.jar"
  cp "$ROOT/artifacts/plugins/launcher-fabric-bridge-${VERSION}.jar" "$RUNTIME_DIR/plugins/fabric/launcher-fabric-bridge.jar"
  cp "$ROOT/artifacts/plugins/launcher-quilt-bridge-${VERSION}.jar" "$RUNTIME_DIR/plugins/quilt/launcher-quilt-bridge.jar"
  cp "$ROOT/artifacts/plugins/launcher-forge-bridge-${VERSION}.jar" "$RUNTIME_DIR/plugins/forge/launcher-forge-bridge.jar"
  cp "$ROOT/artifacts/plugins/launcher-neoforge-bridge-${VERSION}.jar" "$RUNTIME_DIR/plugins/neoforge/launcher-neoforge-bridge.jar"
  materialize_pinned_folia_runtime
fi

printf '[e2e] запуск PostgreSQL и явное применение промышленных миграций\n'
compose up -d postgres
wait_healthy postgres
(
  cd "$ROOT/cli"
  go build -trimpath -ldflags "-X main.version=${VERSION}" -o "$RUNTIME_DIR/nl" ./cmd/launcher
)
"$RUNTIME_DIR/nl" db migrate apply --dsn "$DB_DSN"

printf '[e2e] запуск API с промышленной конфигурацией и отключённой автоматической миграцией\n'
compose up -d --build launcher-api
wait_http "$API/health"
# Verify the actual public signer before uploading the complete game package.
# PEM is public, never print the private key or session credentials.
YGGDRASIL_METADATA="$(curl -fsS -H "User-Agent: $E2E_USER_AGENT" "$API/")"
jq -e --arg version "$VERSION" '.meta.implementationVersion == $version and (.signaturePublickey | type == "string")' <<<"$YGGDRASIL_METADATA" >/dev/null
[[ "$(jq -er '.signaturePublickey' <<<"$YGGDRASIL_METADATA")" == "$YGGDRASIL_PUBLIC_KEY" ]] || {
  echo '[e2e] Yggdrasil API не использует выделенный ключ подписи RSA' >&2; exit 1;
}

printf '[e2e] однократная начальная настройка и вход через канонический /api/v1\n'
curl -fsS -H "User-Agent: $E2E_USER_AGENT" -H 'Content-Type: application/json' -H "X-Launcher-Bootstrap-Token: $BOOTSTRAP_TOKEN" \
  -d "{\"email\":\"$ADMIN_EMAIL\",\"displayName\":\"E2E Owner\",\"password\":\"$ADMIN_PASSWORD\",\"actor\":\"github-actions\"}" \
  "$API/api/v1/install/bootstrap-admin" > "$RUNTIME_DIR/bootstrap.json"
# Paper and the other local Compose servers deliberately use offline-mode in this
# isolated E2E deployment. Seed the *new* fixture profile before the first login
# with exactly the UUID Java assigns to this username. Never rewrite an existing
# UUID, change production UUID generation, or relax ServerBridge's comparison.
E2E_FIXTURE_USER_ID="$(jq -er '.data | select(.status == "admin-created" and .bootstrapTokenConsumed == true) | .userId' "$RUNTIME_DIR/bootstrap.json")"
E2E_FIXTURE_USERNAME=E2EOwner
E2E_FIXTURE_UUID="$(python3 - "$E2E_FIXTURE_USERNAME" "$ROOT/e2e/scripts/minecraft-login-probe.py" <<'PYUUID'
import runpy, sys
probe = runpy.run_path(sys.argv[2])
print(probe['offline_uuid'](sys.argv[1]))
PYUUID
)"
# INSERT only, bound parameters, and the newly bootstrapped owner in the private
# test database. A duplicate/foreign profile aborts instead of being modified.
E2E_SEEDED_UUID="$(psql "$DB_DSN" -X -v ON_ERROR_STOP=1 -Atq \
  -v fixture_user="$E2E_FIXTURE_USER_ID" -v fixture_name="$E2E_FIXTURE_USERNAME" \
  -v fixture_uuid="$E2E_FIXTURE_UUID" -v fixture_email="$ADMIN_EMAIL" <<'SQL'
INSERT INTO minecraft_profiles(user_id,uuid,name,issuer,realm,subject,identity_version)
SELECT id, :'fixture_uuid', :'fixture_name', 'launcher','local', :'fixture_uuid', 'e2e-offline-v1'
FROM users
WHERE id = :'fixture_user' AND email = :'fixture_email' AND display_name = 'E2E Owner'
RETURNING uuid;
SQL
)"
[[ "$E2E_SEEDED_UUID" == "$E2E_FIXTURE_UUID" ]] || { echo '[e2e] Не удалось создать новый профиль Minecraft для изолированного offline-сервера' >&2; exit 1; }
LOGIN="$(curl -fsS -H "User-Agent: $E2E_USER_AGENT" -H 'Content-Type: application/json' -d "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PASSWORD\"}" "$API/api/v1/admin/login")"
ACCESS_TOKEN="$(jq -er '.token' <<<"$LOGIN")"

printf '[e2e] Привязка канонической сессии Launcher к реальному доверенному ключу устройства Ed25519 для игрового доверия версии 0.12.7\n'
DEVICE_KEY="$RUNTIME_DIR/device-trust-ed25519.pem"
DEVICE_MESSAGE="$RUNTIME_DIR/device-trust-message.bin"
DEVICE_SIGNATURE="$RUNTIME_DIR/device-trust-signature.bin"
openssl genpkey -algorithm Ed25519 -out "$DEVICE_KEY" >/dev/null 2>&1
DEVICE_PUBLIC_KEY="$(openssl pkey -in "$DEVICE_KEY" -pubout -outform DER 2>/dev/null | python3 -c 'import base64,sys; d=sys.stdin.buffer.read(); print(base64.urlsafe_b64encode(d[-32:]).decode().rstrip("="))')"
DEVICE_BEGIN="$(json_post "$API/api/v1/auth/devices/register/begin" "$ACCESS_TOKEN" "{\"name\":\"Minecraft E2E device\",\"platform\":\"linux\",\"clientVersion\":\"$VERSION\"}")"
jq -ej '.data.signingPayload' <<<"$DEVICE_BEGIN" > "$DEVICE_MESSAGE"
openssl pkeyutl -sign -rawin -inkey "$DEVICE_KEY" -in "$DEVICE_MESSAGE" -out "$DEVICE_SIGNATURE"
DEVICE_SIGNATURE_B64="$(python3 -c 'import base64,sys; print(base64.urlsafe_b64encode(open(sys.argv[1],"rb").read()).decode().rstrip("="))' "$DEVICE_SIGNATURE")"
DEVICE_COMPLETE="$(jq -cn \
  --arg challengeId "$(jq -er '.data.challengeId' <<<"$DEVICE_BEGIN")" \
  --arg deviceId "$(jq -er '.data.deviceId' <<<"$DEVICE_BEGIN")" \
  --arg challenge "$(jq -er '.data.challenge' <<<"$DEVICE_BEGIN")" \
  --arg publicKey "$DEVICE_PUBLIC_KEY" \
  --arg signature "$DEVICE_SIGNATURE_B64" \
  '{challengeId:$challengeId,deviceId:$deviceId,challenge:$challenge,publicKey:$publicKey,signature:$signature}')"
ACCESS_TOKEN="$(json_post "$API/api/v1/auth/devices/register/complete" "$ACCESS_TOKEN" "$DEVICE_COMPLETE" | jq -er '.data.accessToken')"

printf '[e2e] Регистрация реального ключа доступа WebAuthn P-256 для дополнительной проверки перед публикацией релиза\n'
PASSKEY_STATE="$RUNTIME_DIR/publish-passkey-state.json"
PASSKEY_KEY="$RUNTIME_DIR/publish-passkey-p256.pem"
PASSKEY_BEGIN="$(json_post "$API/api/v1/auth/passkeys/register/begin" "$ACCESS_TOKEN" '{}')"
PASSKEY_BODY="$(python3 "$WEBAUTHN" register \
  "--transaction-token=$(jq -er '.data.transactionToken' <<<"$PASSKEY_BEGIN")" \
  "--challenge=$(jq -er '.data.publicKey.challenge' <<<"$PASSKEY_BEGIN")" \
  "--rp-id=$(jq -er '.data.publicKey.rp.id' <<<"$PASSKEY_BEGIN")" \
  --origin "$API" \
  "--user-handle=$(jq -er '.data.publicKey.user.id' <<<"$PASSKEY_BEGIN")" \
  --state "$PASSKEY_STATE" --key "$PASSKEY_KEY" \
  --friendly-name "Minecraft compatibility E2E publish passkey")"
PASSKEY_COMPLETE="$(json_post "$API/api/v1/auth/passkeys/register/complete" "$ACCESS_TOKEN" "$PASSKEY_BODY")"
jq -e '.data.status == "registered" and .data.session.authStrength == "phishing-resistant" and (.data.accessToken | type == "string")' <<<"$PASSKEY_COMPLETE" >/dev/null
ACCESS_TOKEN="$(jq -er '.data.accessToken' <<<"$PASSKEY_COMPLETE")"

json_post "$API/api/v1/install/first-project" "$ACCESS_TOKEN" "{\"projectId\":\"e2e-project\",\"profileId\":\"$PROFILE_ID\",\"channel\":\"$E2E_CHANNEL\",\"version\":\"0.0.1-bootstrap\",\"actor\":\"github-actions\"}" > "$RUNTIME_DIR/first-project.json"

PAPER_NODE_KEY="$RUNTIME_DIR/node-keys/paper.pem"
VELOCITY_NODE_KEY="$RUNTIME_DIR/node-keys/velocity.pem"
BUNGEECORD_NODE_KEY="$RUNTIME_DIR/node-keys/bungeecord.pem"
WATERFALL_NODE_KEY="$RUNTIME_DIR/node-keys/waterfall.pem"
SPIGOT_NODE_KEY="$RUNTIME_DIR/node-keys/spigot.pem"
PURPUR_NODE_KEY="$RUNTIME_DIR/node-keys/purpur.pem"
FOLIA_NODE_KEY="$RUNTIME_DIR/node-keys/folia.pem"
FABRIC_NODE_KEY="$RUNTIME_DIR/node-keys/fabric.pem"
QUILT_NODE_KEY="$RUNTIME_DIR/node-keys/quilt.pem"
FORGE_NODE_KEY="$RUNTIME_DIR/node-keys/forge.pem"
NEOFORGE_NODE_KEY="$RUNTIME_DIR/node-keys/neoforge.pem"
serverbridge_node_generate "$PAPER_NODE_KEY" "$RUNTIME_DIR/node-identities/paper/node-identity.properties"
if [[ "$MODE" == "full" ]]; then
  serverbridge_node_generate "$VELOCITY_NODE_KEY" "$RUNTIME_DIR/node-identities/velocity/node-identity.properties"
  serverbridge_node_generate "$BUNGEECORD_NODE_KEY" "$RUNTIME_DIR/node-identities/bungeecord/node-identity.properties"
  serverbridge_node_generate "$WATERFALL_NODE_KEY" "$RUNTIME_DIR/node-identities/waterfall/node-identity.properties"
  serverbridge_node_generate "$SPIGOT_NODE_KEY" "$RUNTIME_DIR/node-identities/spigot/node-identity.properties"
  serverbridge_node_generate "$PURPUR_NODE_KEY" "$RUNTIME_DIR/node-identities/purpur/node-identity.properties"
  serverbridge_node_generate "$FOLIA_NODE_KEY" "$RUNTIME_DIR/node-identities/folia/node-identity.properties"
  serverbridge_node_generate "$FABRIC_NODE_KEY" "$RUNTIME_DIR/node-identities/fabric/node-identity.properties"
  serverbridge_node_generate "$QUILT_NODE_KEY" "$RUNTIME_DIR/node-identities/quilt/node-identity.properties"
  serverbridge_node_generate "$FORGE_NODE_KEY" "$RUNTIME_DIR/node-identities/forge/node-identity.properties"
  serverbridge_node_generate "$NEOFORGE_NODE_KEY" "$RUNTIME_DIR/node-identities/neoforge/node-identity.properties"
fi
PAPER_BRIDGE_SHA="$(sha256sum "$ROOT/artifacts/plugins/launcher-paper-bridge-${VERSION}.jar" | awk '{print $1}')"
VELOCITY_BRIDGE_SHA=""
BUNGEECORD_BRIDGE_SHA=""
WATERFALL_BRIDGE_SHA=""
SPIGOT_BRIDGE_SHA=""
PURPUR_BRIDGE_SHA=""
FOLIA_BRIDGE_SHA=""
FABRIC_BRIDGE_SHA=""
QUILT_BRIDGE_SHA=""
FORGE_BRIDGE_SHA=""
NEOFORGE_BRIDGE_SHA=""
if [[ "$MODE" == "full" ]]; then
  VELOCITY_BRIDGE_SHA="$(sha256sum "$ROOT/artifacts/plugins/launcher-velocity-bridge-${VERSION}.jar" | awk '{print $1}')"
  BUNGEECORD_BRIDGE_SHA="$(sha256sum "$ROOT/artifacts/plugins/launcher-bungeecord-bridge-${VERSION}.jar" | awk '{print $1}')"
  WATERFALL_BRIDGE_SHA="$(sha256sum "$ROOT/artifacts/plugins/launcher-waterfall-bridge-${VERSION}.jar" | awk '{print $1}')"
  SPIGOT_BRIDGE_SHA="$(sha256sum "$ROOT/artifacts/plugins/launcher-spigot-bridge-${VERSION}.jar" | awk '{print $1}')"
  PURPUR_BRIDGE_SHA="$(sha256sum "$ROOT/artifacts/plugins/launcher-purpur-bridge-${VERSION}.jar" | awk '{print $1}')"
  FOLIA_BRIDGE_SHA="$(sha256sum "$ROOT/artifacts/plugins/launcher-folia-bridge-${VERSION}.jar" | awk '{print $1}')"
  FABRIC_BRIDGE_SHA="$(sha256sum "$ROOT/artifacts/plugins/launcher-fabric-bridge-${VERSION}.jar" | awk '{print $1}')"
  QUILT_BRIDGE_SHA="$(sha256sum "$ROOT/artifacts/plugins/launcher-quilt-bridge-${VERSION}.jar" | awk '{print $1}')"
  FORGE_BRIDGE_SHA="$(sha256sum "$ROOT/artifacts/plugins/launcher-forge-bridge-${VERSION}.jar" | awk '{print $1}')"
  NEOFORGE_BRIDGE_SHA="$(sha256sum "$ROOT/artifacts/plugins/launcher-neoforge-bridge-${VERSION}.jar" | awk '{print $1}')"
fi
register_server() {
  local id="$1" kind="$2" key="$3" public_key body
  public_key="$(serverbridge_node_public "$key")"
  body="$(jq -cn --arg id "$id" --arg kind "$kind" --arg project "e2e-project" --arg profile "$PROFILE_ID" --arg publicKey "$public_key" '{id:$id,name:$id,kind:$kind,projectId:$project,profileId:$profile,keyAlgorithm:"ed25519",publicKey:$publicKey}')"
  json_post "$API/api/v1/server-bridge/servers/register" "$ACCESS_TOKEN" "$body" | jq -e '.data.status == "registered" and .data.nodeIdentity.keyAlgorithm == "ed25519" and .data.nodeIdentity.identityEpoch == 1' >/dev/null
}
register_server paper-e2e-p3 paper "$PAPER_NODE_KEY"
if [[ "$MODE" == "full" ]]; then
  register_server velocity-e2e-p3 velocity "$VELOCITY_NODE_KEY"
  register_server bungeecord-e2e-p3 bungeecord "$BUNGEECORD_NODE_KEY"
  register_server waterfall-e2e-p3 waterfall "$WATERFALL_NODE_KEY"
  register_server spigot-e2e-p3 spigot "$SPIGOT_NODE_KEY"
  register_server purpur-e2e-p3 purpur "$PURPUR_NODE_KEY"
  register_server folia-e2e-p3 folia "$FOLIA_NODE_KEY"
  register_server fabric-e2e-p3 fabric "$FABRIC_NODE_KEY"
  register_server quilt-e2e-p3 quilt "$QUILT_NODE_KEY"
  register_server forge-e2e-p3 forge "$FORGE_NODE_KEY"
  register_server neoforge-e2e-p3 neoforge "$NEOFORGE_NODE_KEY"
fi

if [[ "$MODE" == "full" ]]; then
  printf '[e2e] Запуск основных сред Paper и Velocity; вспомогательные Runtime мостов проверяются последовательно во избежание превышения памяти CI\n'
  compose up -d velocity paper
  SERVICES=(velocity paper)
else
  printf '[e2e] режим совместимости: запуск только реального Paper 1.21.1\n'
  compose up -d paper
  SERVICES=(paper)
fi
for service in "${SERVICES[@]}"; do
  if [[ "$service" == "paper" ]]; then
    wait_paper_healthy_with_bootstrap_recovery
  else
    wait_healthy "$service"
  fi
  wait_bridge_heartbeat "$service"
  capture_health_evidence "$service"
done

CLIENT_PACKAGE="$RUNTIME_DIR/client-package.json"
printf '[e2e] подготовка реального Minecraft %s / %s client\n' "$MINECRAFT_VERSION" "$LOADER"
PACKAGE_ARGS=(
  --minecraft "$MINECRAFT_VERSION"
  --client-dir "$RUNTIME_DIR/materialized-client"
  --project e2e-project
  --profile "$PROFILE_ID"
  --channel "$E2E_CHANNEL"
  --version "$RELEASE_VERSION"
  --output "$CLIENT_PACKAGE"
)
case "$LOADER" in
  vanilla)
    "$RUNTIME_DIR/nl" runtime vanilla-package "${PACKAGE_ARGS[@]}"
    ;;
  fabric|quilt)
    "$RUNTIME_DIR/nl" runtime "${LOADER}-package" "${PACKAGE_ARGS[@]}" --loader-version "$LOADER_VERSION_SELECTOR" --resolution-lock "$RUNTIME_DIR/materialized-client/.launcher/${LOADER}-resolution-lock.json"
    ;;
  forge|neoforge)
    "$RUNTIME_DIR/nl" runtime "${LOADER}-package" "${PACKAGE_ARGS[@]}" --loader-version "$LOADER_VERSION_SELECTOR" --resolution-lock "$RUNTIME_DIR/materialized-client/.launcher/${LOADER}-resolution-lock.json" --java "$JAVA_BIN"
    ;;
esac

RESOLUTION_LOCK_SHA256=""
RESOLUTION_REPRO_SHA256=""
RESOLUTION_SOURCE_SHA256=""
if [[ "$LOADER" != "vanilla" ]]; then
  FIRST_LOCK_SHA256="$(jq -er --arg loader "$LOADER" '.[$loader].resolutionLockSha256' "$CLIENT_PACKAGE")"
  FIRST_REPRO_SHA256="$(jq -er --arg loader "$LOADER" '.[$loader].reproducibilitySha256' "$CLIENT_PACKAGE")"
  case "$LOADER" in
    fabric|quilt)
      "$RUNTIME_DIR/nl" runtime "${LOADER}-package" "${PACKAGE_ARGS[@]}" --loader-version "$LOADER_VERSION_SELECTOR" --resolution-lock "$RUNTIME_DIR/materialized-client/.launcher/${LOADER}-resolution-lock.json"
      ;;
    forge|neoforge)
      "$RUNTIME_DIR/nl" runtime "${LOADER}-package" "${PACKAGE_ARGS[@]}" --loader-version "$LOADER_VERSION_SELECTOR" --resolution-lock "$RUNTIME_DIR/materialized-client/.launcher/${LOADER}-resolution-lock.json" --java "$JAVA_BIN"
      ;;
  esac
  cp "$RUNTIME_DIR/materialized-client/.launcher/${LOADER}-resolution-lock.json" "$RUNTIME_DIR/${LOADER}-resolution-lock.json"
  RESOLUTION_LOCK_SHA256="$(jq -er --arg loader "$LOADER" '.[$loader].resolutionLockSha256' "$CLIENT_PACKAGE")"
  RESOLUTION_REPRO_SHA256="$(jq -er --arg loader "$LOADER" '.[$loader].reproducibilitySha256' "$CLIENT_PACKAGE")"
  RESOLUTION_SOURCE_SHA256="$(jq -er --arg loader "$LOADER" '.[$loader].resolutionSourceSha256' "$CLIENT_PACKAGE")"
  jq -e --arg loader "$LOADER" --arg firstLock "$FIRST_LOCK_SHA256" --arg firstRepro "$FIRST_REPRO_SHA256"     '.[ $loader ].resolutionPinned == true and .[ $loader ].resolutionLockSha256 == $firstLock and .[ $loader ].reproducibilitySha256 == $firstRepro and (.[ $loader ].resolutionSourceSha256 | test("^[0-9a-f]{64}$"))'     "$CLIENT_PACKAGE" >/dev/null
  python3 - "$RUNTIME_DIR/${LOADER}-resolution-lock.json" "$RESOLUTION_LOCK_SHA256" "$RESOLUTION_REPRO_SHA256" <<'PYLOCK'
import hashlib, json, re, sys
path, expected_lock, expected_repro = sys.argv[1:]
raw = open(path, 'rb').read()
lock = json.loads(raw.decode('utf-8'))
actual = hashlib.sha256(raw).hexdigest()
if actual != expected_lock:
    raise SystemExit(f'SHA-256 файла блокировки загрузчика не совпадает: ожидалось {expected_lock}, получено {actual}')
if lock.get('reproducibilitySha256') != expected_repro:
    raise SystemExit('Идентификатор воспроизводимости закреплённого загрузчика не совпадает')
if lock.get('resolvedVersion') in ('', None, 'latest', 'latest-stable', 'stable', 'recommended'):
    raise SystemExit('В блокировке загрузчика отсутствует неизменяемый resolvedVersion')
for key in ('resolutionSourceSha256', 'payloadSha256', 'runtimeProfileSha256', 'materializationSha256', 'reproducibilitySha256'):
    if not re.fullmatch(r'[0-9a-f]{64}', str(lock.get(key) or '')):
        raise SystemExit(f'Некорректное поле файла блокировки загрузчика: {key}')
PYLOCK
fi

"$RUNTIME_DIR/nl" client verify \
  --package "$CLIENT_PACKAGE" \
  --client-dir "$RUNTIME_DIR/materialized-client" \
  --output "$RUNTIME_DIR/materialized-client-verify.json"
jq -e '.status == "valid" and .verify.valid == true and .verify.missing == [] and .verify.corrupted == []' "$RUNTIME_DIR/materialized-client-verify.json" >/dev/null
jq -e --arg mc "$MINECRAFT_VERSION" --arg loader "$LOADER" --arg profile "$PROFILE_ID" \
  '.manifestSettings.minecraft.version == $mc and .manifestSettings.minecraft.loader == $loader and .manifest.profileId == $profile and .manifestSettings.runtime.launch.classpathStrategy == "compatibility" and (.manifest.files | length) > 10' \
  "$CLIENT_PACKAGE" >/dev/null
RESOLVED_LOADER_VERSION="$(jq -r '.manifestSettings.minecraft.loaderVersion // ""' "$CLIENT_PACKAGE")"
if [[ "$LOADER" == "vanilla" ]]; then
  [[ -z "$RESOLVED_LOADER_VERSION" ]] || { echo "[e2e] для Vanilla неожиданно определена loaderVersion=$RESOLVED_LOADER_VERSION" >&2; exit 1; }
else
  [[ -n "$RESOLVED_LOADER_VERSION" ]] || { echo "[e2e] не удалось определить версию загрузчика" >&2; exit 1; }
  case "$(printf '%s' "$RESOLVED_LOADER_VERSION" | tr '[:upper:]' '[:lower:]')" in latest|latest-stable|stable|recommended) echo "[e2e] изменяемый селектор загрузчика попал в выпуск" >&2; exit 1 ;; esac

  # 0.17.8: сертификация больше не ограничивается клиентом. Запустите чистый
  # выделенный сервер с точной неизменяемой версией загрузчика выше и потребуйте
  # настоящего сетевого подключения от уже подготовленного клиента.
  LOADER_NATIVE_CLIENT_PROFILE_ID="$(jq -er --arg loader "$LOADER" '.[ $loader ].profileId' "$CLIENT_PACKAGE")"
  export LAUNCHER_E2E_RESOLVED_LOADER_VERSION="$RESOLVED_LOADER_VERSION"
  export LAUNCHER_E2E_LOADER_CLIENT_PROFILE_ID="$LOADER_NATIVE_CLIENT_PROFILE_ID"
  # Fabric and Quilt 1.21.1 produce the intermediary game JAR during their trusted
  # first launch. A clean signed release must contain those exact bytes;
  # never relax Guard's module allowlist for a mutable cache.
  if [[ ( "$LOADER" == fabric || "$LOADER" == quilt ) && "$MINECRAFT_VERSION" == 1.21.1 ]]; then
    python3 "$ROOT/e2e/scripts/seal_fabric_remap.py" preflight --loader "$LOADER" \
      --package "$CLIENT_PACKAGE" --root "$RUNTIME_DIR/materialized-client" \
      --receipt "$RUNTIME_DIR/${LOADER}-remap-preflight.json"
  fi
  bash "$ROOT/e2e/scripts/run-loader-native-e2e.sh"
  if [[ ( "$LOADER" == fabric || "$LOADER" == quilt ) && "$MINECRAFT_VERSION" == 1.21.1 ]]; then
    python3 "$ROOT/e2e/scripts/seal_fabric_remap.py" seal --loader "$LOADER" \
      --package "$CLIENT_PACKAGE" --root "$RUNTIME_DIR/materialized-client" \
      --receipt "$RUNTIME_DIR/${LOADER}-remap-preflight.json" \
      --runtime "$RUNTIME_DIR" --cli "$RUNTIME_DIR/nl"
    "$RUNTIME_DIR/nl" client verify --package "$CLIENT_PACKAGE" \
      --client-dir "$RUNTIME_DIR/materialized-client" \
      --output "$RUNTIME_DIR/materialized-client-verify.json"
    jq -e '.status == "valid" and .verify.valid == true and .verify.missing == [] and .verify.corrupted == []' \
      "$RUNTIME_DIR/materialized-client-verify.json" >/dev/null
  fi
fi

printf '[e2e] загрузка полного реального пакета Minecraft через канонический /api/v1 и публикация подписанного неизменяемого выпуска\n'
python3 "$ROOT/e2e/scripts/publish-client-package.py" \
  --api "$API" \
  --token "$ACCESS_TOKEN" \
  --package "$CLIENT_PACKAGE" \
  --client-dir "$RUNTIME_DIR/materialized-client" \
  --quick-play "127.0.0.1:25571" --x11-e2e \
  --webauthn-helper "$WEBAUTHN" \
  --webauthn-state "$PASSKEY_STATE" \
  --passkey-counter-file "$RUNTIME_DIR/publish-passkey-sign-count.json" \
  --refreshed-token-output "$RUNTIME_DIR/auth-token-after-base.private" \
  --output "$RUNTIME_DIR/published-client-package.json" \
  > "$RUNTIME_DIR/published-client-package.stdout.json"
ACCESS_TOKEN="$(cat "$RUNTIME_DIR/auth-token-after-base.private")"
rm -f "$RUNTIME_DIR/auth-token-after-base.private"
jq -e --arg channel "$E2E_CHANNEL" '.status == "published" and .channel == $channel' "$RUNTIME_DIR/published-client-package.json" >/dev/null
MANIFEST_URL="$(jq -er '.manifestUrl' "$RUNTIME_DIR/published-client-package.json")"
curl -fsS "$MANIFEST_URL" > "$RUNTIME_DIR/manifest.json"
jq -e --arg channel "$E2E_CHANNEL" --arg key "$PINNED_PUBLIC_KEY" --arg version "$RELEASE_VERSION" --arg mc "$MINECRAFT_VERSION" --arg loader "$LOADER" --arg resolved "$RESOLVED_LOADER_VERSION" \
  '.channel == $channel and .version == $version and .minecraft.version == $mc and .minecraft.loader == $loader and ((($loader == "vanilla") and ((.minecraft.loaderVersion // "") == "")) or (($loader != "vanilla") and .minecraft.loaderVersion == $resolved)) and .runtime.launch.classpathStrategy == "compatibility" and ((.runtime.launch.environmentAllowlist // []) | contains(["DISPLAY","XAUTHORITY","XDG_RUNTIME_DIR","LIBGL_ALWAYS_SOFTWARE"])) and ((.runtime.jvmArgs // []) | contains(["-Dio.netty.transport.noNative=true"])) and .signature.algorithm == "Ed25519" and .signature.publicKey == $key and (.signature.signature|length == 128)' \
  "$RUNTIME_DIR/manifest.json" >/dev/null

printf '[e2e] проверка закреплённого ключа Ed25519 в Runtime → чистая синхронизация с Backend → запуск реального клиента Minecraft\n'
(
  cd "$ROOT"
  "$RUNTIME_BIN" verify \
    --manifest "$RUNTIME_DIR/manifest.json" --pinned-public-key "$PINNED_PUBLIC_KEY" > "$RUNTIME_DIR/runtime-verify.json"
  rm -rf "$RUNTIME_DIR/client"
  mkdir -p "$RUNTIME_DIR/client"
  "$RUNTIME_BIN" sync \
    --manifest-url "$MANIFEST_URL" --pinned-public-key "$PINNED_PUBLIC_KEY" --root "$RUNTIME_DIR/client" > "$RUNTIME_DIR/runtime-sync.json"
)
jq -e '.status == "ready" and .signature.valid == true' "$RUNTIME_DIR/runtime-verify.json" >/dev/null
jq -e '.status == "ready" and .download.failed == 0 and (.files | length) > 10 and ([.files[] | select(.status != "ok")] | length) == 0' "$RUNTIME_DIR/runtime-sync.json" >/dev/null
# Чистый клиент Mojang перед Quick Play показывает первоначальные экраны доступности
# и предупреждение о мультиплеере. Это пользовательские настройки, а не обход
# безопасности: заранее подтвердите только два первых выбора в одноразовом профиле,
# чтобы настоящий клиент выполнил --quickPlayMultiplayer автоматически под Xvfb.
cat > "$RUNTIME_DIR/client/options.txt" <<'OPTIONS'
onboardAccessibility:false
skipMultiplayerWarning:true
joinedFirstServer:true
pauseOnLostFocus:false
OPTIONS

printf '[e2e] протокольная проверка сеанса Minecraft с P-256 и Guard (фикстура, не нативная аппаратная аттестация)\n'
HW_LOGIN="$(json_post "$API/api/v1/auth/login" '' "$(jq -cn --arg email "$ADMIN_EMAIL" --arg password "$ADMIN_PASSWORD" '{email:$email,password:$password,deviceId:"minecraft-compat-guard"}')")"
HW_ACCESS_PRE="$(jq -er '.data.tokens.accessToken' <<<"$HW_LOGIN")"
HW_REFRESH="$(jq -er '.data.tokens.refreshToken | select(type == "string" and length > 0)' <<<"$HW_LOGIN")"
HW_USER_ID="$(jq -er '.data.session.userId' <<<"$HW_LOGIN")"
HW_KEY="$RUNTIME_DIR/device-hardware-p256.pem"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$HW_KEY" >/dev/null 2>&1
HW_PUB="$(python3 "$DEVICE_CRYPTO" public --algorithm p256 --key "$HW_KEY")"
HW_BEGIN="$(json_post "$API/api/v1/auth/devices/register/begin" "$HW_ACCESS_PRE" "$(jq -cn --arg v "$VERSION" '{name:"Minecraft compatibility P-256 identity",platform:"linux",clientVersion:$v,keyAlgorithm:"p256",keyBinding:"hardware",hardwareProvider:"ci-protocol-p256"}')")"
HW_SIG="$(sign_payload p256 "$HW_KEY" "$(jq -er '.data.signingPayload' <<<"$HW_BEGIN")")"
HW_COMPLETE="$(json_post "$API/api/v1/auth/devices/register/complete" "$HW_ACCESS_PRE" "$(jq -cn --arg id "$(jq -er '.data.challengeId' <<<"$HW_BEGIN")" --arg dev "$(jq -er '.data.deviceId' <<<"$HW_BEGIN")" --arg ch "$(jq -er '.data.challenge' <<<"$HW_BEGIN")" --arg pub "$HW_PUB" --arg sig "$HW_SIG" '{challengeId:$id,deviceId:$dev,challenge:$ch,publicKey:$pub,signature:$sig}')")"
HW_ACCESS="$(jq -er '.data.accessToken' <<<"$HW_COMPLETE")"
HW_DEVICE="$(jq -er '.data.device.id' <<<"$HW_COMPLETE")"
HW_SESSION="$(jq -er '.data.session.id' <<<"$HW_COMPLETE")"
HW_EPOCH="$(jq -er '.data.session.bindingEpoch' <<<"$HW_COMPLETE")"
HW_FINGERPRINT="$(jq -er '.data.device.keyFingerprint' <<<"$HW_COMPLETE")"
jq -e '.data.device.keyAlgorithm=="p256" and .data.device.keyBinding=="hardware" and .data.device.attestationState=="unattested"' <<<"$HW_COMPLETE" >/dev/null

ATT_BEGIN="$(json_post "$API/api/v1/auth/devices/$HW_DEVICE/attest/begin" "$HW_ACCESS" '{}')"
ATT_SIG="$(sign_payload p256 "$HW_KEY" "$(jq -er '.data.signingPayload' <<<"$ATT_BEGIN")")"
ATT_BODY="$(jq -cn --arg id "$(jq -er '.data.challengeId' <<<"$ATT_BEGIN")" --arg ch "$(jq -er '.data.challenge' <<<"$ATT_BEGIN")" --arg sig "$ATT_SIG" '{challengeId:$id,challenge:$ch,signature:$sig}')"
ATT_OK="$(json_post "$API/api/v1/auth/devices/$HW_DEVICE/attest/complete" "$HW_ACCESS" "$ATT_BODY")"
HW_ACCESS_ATTESTED="$(jq -er '.data.accessToken' <<<"$ATT_OK")"
jq -e '.data.attestationState=="verified" and .data.device.assurance=="challenge-response-attested" and .data.authorizationElevation==false' <<<"$ATT_OK" >/dev/null

GUARD_BEGIN="$(json_guard_begin "$API/api/v1/auth/devices/$HW_DEVICE/guard-attest/begin" "$HW_ACCESS_ATTESTED" "$(jq -cn --arg v "$GUARD_E2E_VERSION" '{launcherVersion:$v}')")"
jq -e --arg v "$VERSION" '.data.launcherVersion==$v and .data.platform=="linux" and .data.releasePolicySchema=="2.0" and .data.guardProtocolVersion==4 and .data.oneTime==true' <<<"$GUARD_BEGIN" >/dev/null
GUARD_FIXTURE="$(python3 "$GUARD_EVIDENCE" \
  --challenge-id "$(jq -er '.data.challengeId' <<<"$GUARD_BEGIN")" \
  "--challenge=$(jq -er '.data.challenge' <<<"$GUARD_BEGIN")" \
  --challenge-expires-at "$(jq -er '.data.expiresAt' <<<"$GUARD_BEGIN")" \
  --launcher-version "$GUARD_E2E_VERSION" \
  --user-id "$HW_USER_ID" --device-id "$HW_DEVICE" --session-id "$HW_SESSION" \
  --binding-epoch "$HW_EPOCH" --fingerprint "$HW_FINGERPRINT")"
GUARD_SIG="$(sign_payload p256 "$HW_KEY" "$(jq -er '.signingPayload' <<<"$GUARD_FIXTURE")")"
GUARD_COMPLETE_BODY="$(jq -cn \
  --arg id "$(jq -er '.data.challengeId' <<<"$GUARD_BEGIN")" \
  --arg challenge "$(jq -er '.data.challenge' <<<"$GUARD_BEGIN")" \
  --arg expires "$(jq -er '.data.expiresAt' <<<"$GUARD_BEGIN")" \
  --arg launcher "$GUARD_E2E_VERSION" --arg signature "$GUARD_SIG" \
  --argjson attestation "$(jq -c '.attestation' <<<"$GUARD_FIXTURE")" \
  '{challengeId:$id,challenge:$challenge,challengeExpiresAt:$expires,launcherVersion:$launcher,attestation:$attestation,signature:$signature}')"
GUARD_OK="$(json_post "$API/api/v1/auth/devices/$HW_DEVICE/guard-attest/complete" "$HW_ACCESS_ATTESTED" "$GUARD_COMPLETE_BODY")"
GUARD_TICKET="$(jq -er '.data.launchTicket' <<<"$GUARD_OK")"
jq -e '.data.verified==true and .data.oneTime==true and .data.platform=="linux" and .data.guardProtocolVersion==4' <<<"$GUARD_OK" >/dev/null
MC_SESSION="$(json_post "$API/api/v1/minecraft/session" "$HW_ACCESS_ATTESTED" "$(jq -cn --arg ticket "$GUARD_TICKET" '{clientToken:"minecraft-compatibility-e2e",guardAttestationTicket:$ticket}')")"
MINECRAFT_ACCESS_TOKEN="$(jq -er '.data.accessToken' <<<"$MC_SESSION")"
PLAYER_USERNAME="$(jq -er '.data.profile.name' <<<"$MC_SESSION")"
# Prove the authenticated game identity is the fixture actually observed by Paper.
jq -e --arg uuid "${E2E_FIXTURE_UUID//-/}" --arg name "$E2E_FIXTURE_USERNAME" \
  '.data.profile.name == $name and (.data.profile.id | ascii_downcase | gsub("-"; "")) == $uuid' <<<"$MC_SESSION" >/dev/null
jq -e --arg v "$VERSION" --arg gh "$GUARD_SHA" --arg lh "$LAUNCHER_SHA" '.data.integrity.verified==true and .data.integrity.launcherVersion==$v and .data.integrity.guardSha256==$gh and .data.integrity.launcherSha256==$lh' <<<"$MC_SESSION" >/dev/null
# Все дальнейшие запросы соединения, аннулирования и топологии должны использовать тот же аппаратно
# аттестованный сеанс Launcher, которому принадлежит токен Minecraft с проверенной целостностью.
ACCESS_TOKEN="$HW_ACCESS_ATTESTED"
HW_LAST_REFRESH=$SECONDS
# The full bridge matrix and world backup may exceed the 15-minute JWT TTL.
# Rotate the original refresh family using the same P-256 device and epoch;
# re-login would detach the existing Minecraft token from its parent session.
refresh_hw_session() {
  local mode="${1:-due}" hash payload signature request response next_access next_refresh
  if [[ "$mode" == due ]] && (( SECONDS - HW_LAST_REFRESH < 480 )); then
    return 0
  fi
  hash="$(printf '%s' "$HW_REFRESH" | sha256sum | awk '{print $1}')" || return 1
  payload="$(printf 'Launcher Session Device Binding v1\npurpose=refresh\nuser=%s\nsession=%s\ndevice=%s\nbinding-epoch=%s\nrefresh-token-sha256=%s\n' "$HW_USER_ID" "$HW_SESSION" "$HW_DEVICE" "$HW_EPOCH" "$hash")" || return 1
  signature="$(sign_payload p256 "$HW_KEY" "$payload")" || return 1
  [[ -n "$signature" ]] || return 1
  request="$(jq -cn --arg refresh "$HW_REFRESH" --arg device "$HW_DEVICE" --arg sig "$signature" '{refreshToken:$refresh,deviceId:$device,deviceSignature:$sig}')" || return 1
  # No automatic retry: reusing a rotated refresh token compromises its family.
  response="$(json_post "$API/api/v1/auth/refresh" '' "$request")" || return 1
  jq -e --arg user "$HW_USER_ID" --arg session "$HW_SESSION" --arg device "$HW_DEVICE" --argjson epoch "$HW_EPOCH" '
    .data.status == "rotated" and (.data.session | .id == $session and .userId == $user and
    .trustedDeviceId == $device and .bindingEpoch == $epoch and .status == "active" and .deviceTrustState == "verified")' <<<"$response" >/dev/null || {
    echo '[e2e] refresh изменил привязку аппаратного сеанса' >&2; return 1;
  }
  next_access="$(jq -er '.data.tokens.accessToken | select(type == "string" and length > 0)' <<<"$response")" || return 1
  next_refresh="$(jq -er '.data.tokens.refreshToken | select(type == "string" and length > 0)' <<<"$response")" || return 1
  [[ "$next_refresh" != "$HW_REFRESH" ]] || { echo '[e2e] refresh не был ротирован' >&2; return 1; }
  ACCESS_TOKEN="$next_access"
  HW_REFRESH="$next_refresh"
  HW_LAST_REFRESH=$SECONDS
}
build_join_body() {
  local server_id="$1"
  jq -cn --arg username "$PLAYER_USERNAME" --arg server "$server_id" --arg profile "$PROFILE_ID" --arg token "$MINECRAFT_ACCESS_TOKEN" --arg channel "$E2E_CHANNEL" '{username:$username,serverId:$server,projectId:"e2e-project",profileId:$profile,channel:$channel,minecraftAccessToken:$token}'
}

# A used one-time ticket is already denied before /session/invalidate. Issue
# another real ticket, prove it is active in PostgreSQL, revoke it, and verify
# that this very ticket was invalidated without being consumed. Do not equate
# an idempotent zero-count response with evidence of a revocation.
revoke_fresh_join() {
  local id="$1" issued="$2" revoked="$3" ticket before after body
  [[ "$id" =~ ^[A-Za-z0-9_-]+$ ]] || return 1
  json_post "$API/api/v1/session/join" "$ACCESS_TOKEN" "$(build_join_body "$id")" > "$issued" || return 1
  ticket="$(jq -er --arg server "$id" '.data | select(.oneTime == true and .ticketVersion == 2 and .join.serverId == $server and .join.status == "active" and .join.id == .ticketId) | .ticketId | select(type == "string" and test("^jt_[A-Za-z0-9_-]{16,128}$"))' "$issued")" || return 1
  # Only the constrained ticket and server IDs above are interpolated in SQL.
  before="$(psql "$DB_DSN" -Atqc "SELECT status FROM server_bridge_join_tickets_v2 WHERE id='$ticket' AND server_id='$id' AND consumed_at IS NULL AND expires_at > now()")" || return 1
  [[ "$before" == active ]] || { echo '[e2e] билет перед отзывом не является действующим' >&2; return 1; }
  body="$(jq -cn --arg id "$id" '{serverId:$id,reason:"e2e-revoke"}')"
  json_post "$API/api/v1/session/invalidate" "$ACCESS_TOKEN" "$body" > "$revoked" || return 1
  jq -e '.data.status == "invalidated" and (.data.invalidated | type == "number" and . >= 1)' "$revoked" >/dev/null || {
    echo '[e2e] API не подтвердил отзыв действующего билета' >&2; return 1;
  }
  after="$(psql "$DB_DSN" -Atqc "SELECT status FROM server_bridge_join_tickets_v2 WHERE id='$ticket' AND server_id='$id' AND consumed_at IS NULL AND invalidated_at IS NOT NULL")" || return 1
  [[ "$after" == invalidated ]] || { echo '[e2e] точный билет не отозван в PostgreSQL' >&2; return 1; }
}

# Count exact events in this service's current log, not a prefix of a longer
# username. Require a new marker after each protocol probe, not old history.
count_join_events() {
  local service="$1" outcome="$2"
  [[ "$PLAYER_USERNAME" =~ ^[A-Za-z0-9_]{3,16}$ && "$outcome" =~ ^(allowed|denied)$ ]] || return 1
  compose logs --no-color "$service" 2>&1 | awk -v marker="launcher.join.$outcome username=$PLAYER_USERNAME" '
    { n=index($0, marker); if (n && substr($0,n+length(marker),1) !~ /[A-Za-z0-9_]/) count++ }
    END { print count+0 }'
}
wait_new_join_event() {
  local service="$1" outcome="$2" previous="$3" current
  [[ "$previous" =~ ^[0-9]+$ ]] || return 1
  for _ in $(seq 1 45); do
    current="$(count_join_events "$service" "$outcome")" || return 1
    [[ "$current" =~ ^[0-9]+$ ]] || return 1
    if (( current > previous )); then return 0; fi
    sleep 1
  done
  echo "[e2e] $service: не получено новое событие $outcome после сетевой проверки" >&2
  return 1
}

printf '[e2e] создание реального сеанса Launcher и подключение клиента Minecraft к Paper 1.21.1\n'
json_post "$API/api/v1/session/join" "$ACCESS_TOKEN" "$(build_join_body paper-e2e-p3)" > "$RUNTIME_DIR/join-paper-real-client.json"
jq -e '.data.oneTime == true and .data.ticketVersion == 2 and (.data.ticketId | startswith("jt_")) and .data.join.issuedIdentityEpoch >= 1 and (.data.join.issuedKeyFingerprint | length) == 64' "$RUNTIME_DIR/join-paper-real-client.json" >/dev/null
validate_join() {
  local id="$1" key="$2" plugin_sha="$3" expect="$4" runtime_id="${5:-}"
  local out="$RUNTIME_DIR/validate-${id}-${expect}.json" code body
  body="$(jq -cn --arg id "$id" --arg username "$PLAYER_USERNAME" --arg project "e2e-project" --arg profile "$PROFILE_ID" --arg version "$VERSION" --arg sha "$plugin_sha" --arg channel "$E2E_CHANNEL" '{protocolVersion:2,serverId:$id,username:$username,projectId:$project,profileId:$profile,channel:$channel,pluginVersion:$version,pluginSha256:$sha}')"
  if [[ -n "$runtime_id" ]]; then
    body="$(jq -ce --argjson features "$(serverbridge_v3_features)" --arg uuid "$PLAYER_AUTHORIZED_UUID" '.protocolVersion=3 | .features=$features | .uuid=$uuid' <<<"$body")" || return 1
  fi
  code="$(serverbridge_node_signed_request "$key" "$id" POST "$API/api/v1/server-bridge/validate-join" "$body" "$out" "$runtime_id")" || return 1
  if [[ "$expect" == allow ]]; then
    [[ "$code" == 200 ]] && jq -e '.data.allowed == true and (.data.nodeKeyFingerprint|length)==64 and .data.identityEpoch >= 1' "$out" >/dev/null
  else
    [[ "$code" == 403 ]] && jq -e '.data.allowed == false and (.data.reason == "launcher_session_or_handoff_missing_or_expired" or .data.reason == "launcher_session_missing_or_expired")' "$out" >/dev/null
  fi
}
# 0.39.8: настоящие отрицательные запросы ServerBridge к работающему API на
# PostgreSQL, подписанные зарегистрированным узлом Paper. Все должны отклоняться ДО
# погашения подлинного билета игрока; провал проверки прерывает тест настоящей JVM.
player_negative_0398() {
  local case_id="$1" reported_uuid="$2" reported_username="$3" reported_project="$4" reported_profile="$5" reported_channel="$6" reported_server="$7" expected_reason="$8"
  local request="$RUNTIME_DIR/player-0398-request-${case_id}.json"
  local response="$RUNTIME_DIR/player-0398-response-${case_id}.json"
  local http
  jq -cn --arg uuid "$reported_uuid" --arg username "$reported_username" \
    --arg project "$reported_project" --arg profile "$reported_profile" \
    --arg channel "$reported_channel" --arg server "$reported_server" \
    --arg version "$VERSION" --arg sha "$PAPER_BRIDGE_SHA" \
    '{protocolVersion:2,serverId:$server,username:$username,uuid:$uuid,projectId:$project,profileId:$profile,channel:$channel,pluginVersion:$version,pluginSha256:$sha}' > "$request"
  http="$(serverbridge_node_signed_request "$PAPER_NODE_KEY" paper-e2e-p3 POST \
    "$API/api/v1/server-bridge/validate-join" "$(cat "$request")" "$response")"
  printf '%s\n' "$http" > "$RUNTIME_DIR/player-0398-http-${case_id}.txt"
  [[ "$http" == 403 ]] || { echo "[player-0398] $case_id: ожидался HTTP 403, получен $http" >&2; return 1; }
  jq -e --arg reason "$expected_reason" \
    '.data.allowed == false and .data.reason == $reason and (.data.player == null)' \
    "$response" >/dev/null || { echo "[player-0398] $case_id: неверная причина отказа" >&2; return 1; }
}
PLAYER_AUTHORIZED_UUID="$(jq -er '.data.join.uuid' "$RUNTIME_DIR/join-paper-real-client.json")"
PLAYER_WRONG_UUID="$(python3 - "$PLAYER_AUTHORIZED_UUID" <<'PYUUID'
import re,sys
value=sys.argv[1].replace('-','').lower()
if not re.fullmatch(r'[0-9a-f]{32}',value): raise SystemExit('Некорректный UUID настоящего билета Minecraft')
print(('0' if value[0]!='0' else '1')+value[1:])
PYUUID
)"
player_negative_0398 uuid-mismatch "$PLAYER_WRONG_UUID" "$PLAYER_USERNAME" e2e-project "$PROFILE_ID" "$E2E_CHANNEL" paper-e2e-p3 serverbridge_player_uuid_mismatch
player_negative_0398 invalid-uuid 'not-a-minecraft-uuid' "$PLAYER_USERNAME" e2e-project "$PROFILE_ID" "$E2E_CHANNEL" paper-e2e-p3 serverbridge_player_uuid_invalid
player_negative_0398 project-mismatch "$PLAYER_AUTHORIZED_UUID" "$PLAYER_USERNAME" foreign-project "$PROFILE_ID" "$E2E_CHANNEL" paper-e2e-p3 project_mismatch
player_negative_0398 profile-mismatch "$PLAYER_AUTHORIZED_UUID" "$PLAYER_USERNAME" e2e-project wrong-profile "$E2E_CHANNEL" paper-e2e-p3 profile_mismatch
player_negative_0398 channel-mismatch "$PLAYER_AUTHORIZED_UUID" "$PLAYER_USERNAME" e2e-project "$PROFILE_ID" stable paper-e2e-p3 channel_mismatch
player_negative_0398 server-mismatch "$PLAYER_AUTHORIZED_UUID" "$PLAYER_USERNAME" e2e-project "$PROFILE_ID" "$E2E_CHANNEL" velocity-e2e-p3 serverbridge_node_server_id_mismatch
player_negative_0398 unissued-player "$PLAYER_AUTHORIZED_UUID" NotIssued0398 e2e-project "$PROFILE_ID" "$E2E_CHANNEL" paper-e2e-p3 launcher_session_or_handoff_missing_or_expired
validate_join paper-e2e-p3 "$PAPER_NODE_KEY" "$PAPER_BRIDGE_SHA" allow
# Тот же билет должен отклоняться при повторном погашении.
validate_join paper-e2e-p3 "$PAPER_NODE_KEY" "$PAPER_BRIDGE_SHA" deny

consumed_count="$(psql "$DB_DSN" -Atqc "SELECT count(*) FROM server_bridge_join_tickets_v2 WHERE server_id='paper-e2e-p3' AND status='consumed'")"
(( consumed_count >= 1 )) || { echo "[e2e] билет ServerBridge Protocol v2 не сохранён как использованный" >&2; exit 1; }
redemption_state="$(psql "$DB_DSN" -AtF '|' -qc "SELECT ticket_version,issued_identity_epoch,(issued_key_fingerprint=redeemed_key_fingerprint)::text,redeemed_identity_epoch,length(redeemed_nonce_hash),(redeemed_by_ip<>'')::text FROM server_bridge_join_tickets_v2 WHERE server_id='paper-e2e-p3' AND status='consumed' ORDER BY consumed_at DESC LIMIT 1")"
IFS='|' read -r redemption_version issued_epoch fingerprint_match redeemed_epoch nonce_hash_len redeemed_ip_present <<< "$redemption_state"
[[ "$redemption_version" == "2" && "$fingerprint_match" == "true" && "$redeemed_epoch" == "$issued_epoch" && "$nonce_hash_len" == "64" && "$redeemed_ip_present" == "true" ]] || { echo "[e2e] недействительное подтверждение использования одноразового билета: $redemption_state" >&2; exit 1; }
# Проба протокола выше уже израсходовала одноразовый билет. Выдайте новый для настоящего
# соединения Minecraft; единственным получателем должен быть серверный плагин.
refresh_hw_session
json_post "$API/api/v1/session/join" "$ACCESS_TOKEN" "$(build_join_body paper-e2e-p3)" > "$RUNTIME_DIR/join-paper-real-client-fresh.json"
jq -e '.data.oneTime == true and .data.ticketVersion == 2 and (.data.ticketId | startswith("jt_"))' "$RUNTIME_DIR/join-paper-real-client-fresh.json" >/dev/null

(
  cd "$ROOT"
  export LIBGL_ALWAYS_SOFTWARE=1
  export LAUNCHER_RESOLUTION_WIDTH=854
  export LAUNCHER_RESOLUTION_HEIGHT=480
  xvfb-run -a -s '-screen 0 1280x720x24 +extension GLX +render -noreset' \
    "$RUNTIME_BIN" launch \
      --manifest "$RUNTIME_DIR/manifest.json" \
      --pinned-public-key "$PINNED_PUBLIC_KEY" \
      --root "$RUNTIME_DIR/client" \
      --java "$JAVA_BIN" \
      --username "$PLAYER_USERNAME" \
      --max-runtime-seconds "${LAUNCHER_E2E_CLIENT_RUNTIME_SECONDS:-90}" \
      > "$RUNTIME_DIR/runtime-launch-minecraft.json"
)
jq -e '.timedOut == true or .success == true' "$RUNTIME_DIR/runtime-launch-minecraft.json" >/dev/null
wait_log paper "launcher.join.allowed username=$PLAYER_USERNAME"
wait_log paper "$PLAYER_USERNAME joined the game"

# Начиная с 0.36.4 реальный цикл игрока должен включать второй отдельный
# подписанный релиз сервера И фактическое транзакционное обновление/откат
# Go с присоединением JVM. Другие проверки совместимости имеют меньшую
# область; полный CI E2E не может пройти без этого пути.
if [[ "$MODE" == "full" && "$(printf '%s\n' '0.36.4' "$VERSION" | sort -V | head -1)" == "0.36.4" ]]; then
  printf '[e2e] выполнение реального промышленного жизненного цикла клиента 0.36.4 на файлах Mojang\n'
  cycle_args=(--root "$ROOT" --work "$RUNTIME_DIR" --package "$CLIENT_PACKAGE" --cli "$RUNTIME_DIR/nl" --version "$VERSION" --profile "$PROFILE_ID")
  python3 "$ROOT/e2e/scripts/game_cycle.py" prepare "${cycle_args[@]}" \
    --source "$RUNTIME_DIR/materialized-client" --release "$RELEASE_VERSION"
  refresh_hw_session
  python3 "$ROOT/e2e/scripts/publish-client-package.py" \
    --api "$API" --token "$ACCESS_TOKEN" \
    --package "$RUNTIME_DIR/cycle-package-update.json" \
    --client-dir "$RUNTIME_DIR/materialized-client" \
    --quick-play "127.0.0.1:25571" --x11-e2e \
    --webauthn-helper "$WEBAUTHN" --webauthn-state "$PASSKEY_STATE" \
    --passkey-counter-file "$RUNTIME_DIR/publish-passkey-sign-count.json" \
    --refreshed-token-output "$RUNTIME_DIR/auth-token-after-update.private" \
    --output "$RUNTIME_DIR/cycle-published-update.json" \
    > "$RUNTIME_DIR/cycle-published-update.stdout.json"
  ACCESS_TOKEN="$(cat "$RUNTIME_DIR/auth-token-after-update.private")"
  rm -f "$RUNTIME_DIR/auth-token-after-update.private"
  jq -e --arg channel "$E2E_CHANNEL" '.status == "published" and .channel == $channel' "$RUNTIME_DIR/cycle-published-update.json" >/dev/null
  UPDATE_URL="$(jq -er '.manifestUrl' "$RUNTIME_DIR/cycle-published-update.json")"
  curl -fsS "$UPDATE_URL" > "$RUNTIME_DIR/cycle-manifest-update.json"
  jq -e --arg channel "$E2E_CHANNEL" --arg version "${RELEASE_VERSION}-update" --arg key "$PINNED_PUBLIC_KEY" \
    '.channel == $channel and .version == $version and ((.runtime.launch.environmentAllowlist // []) | contains(["DISPLAY","XAUTHORITY","XDG_RUNTIME_DIR","LIBGL_ALWAYS_SOFTWARE"])) and ((.runtime.jvmArgs // []) | contains(["-Dio.netty.transport.noNative=true"])) and .signature.algorithm == "Ed25519" and .signature.publicKey == $key' \
    "$RUNTIME_DIR/cycle-manifest-update.json" >/dev/null
  (
    cd "$ROOT"
    "$RUNTIME_BIN" verify \
      --manifest "$RUNTIME_DIR/cycle-manifest-update.json" \
      --pinned-public-key "$PINNED_PUBLIC_KEY" > "$RUNTIME_DIR/cycle-runtime-verify-update.json"
  )
  jq -e '.status == "ready" and .signature.valid == true' "$RUNTIME_DIR/cycle-runtime-verify-update.json" >/dev/null
  # Эти настройки игрок записывает вне управляемого пакета;
  # транзакционный откат обязан оставить их нетронутыми.
  cp "$RUNTIME_DIR/client/options.txt" "$RUNTIME_DIR/cycle-client/options.txt"
  cycle_join_counts() {
    local kind="$1" log
    log="$(compose logs --no-color paper 2>&1)"
    if [[ "$kind" == allowed ]]; then
      grep -Fc "launcher.join.allowed username=$PLAYER_USERNAME" <<< "$log" || true
    else
      grep -Fc "$PLAYER_USERNAME joined the game" <<< "$log" || true
    fi
  }
  cycle_launch_and_join() {
    local stage="$1" manifest="$2" before_allowed before_joined after_allowed after_joined
    before_allowed="$(cycle_join_counts allowed)"
    before_joined="$(cycle_join_counts joined)"
    refresh_hw_session
    json_post "$API/api/v1/session/join" "$ACCESS_TOKEN" "$(build_join_body paper-e2e-p3)" \
      > "$RUNTIME_DIR/cycle-ticket-${stage}.json"
    jq -e '.data.oneTime == true and .data.ticketVersion == 2 and (.data.ticketId | startswith("jt_"))' \
      "$RUNTIME_DIR/cycle-ticket-${stage}.json" >/dev/null
    (
      cd "$ROOT"
      export LIBGL_ALWAYS_SOFTWARE=1
      export LAUNCHER_RESOLUTION_WIDTH=854
      export LAUNCHER_RESOLUTION_HEIGHT=480
      xvfb-run -a -s '-screen 0 1280x720x24 +extension GLX +render -noreset' \
        "$RUNTIME_BIN" launch \
          --manifest "$manifest" --pinned-public-key "$PINNED_PUBLIC_KEY" \
          --root "$RUNTIME_DIR/cycle-client" --java "$JAVA_BIN" \
          --username "$PLAYER_USERNAME" \
          --max-runtime-seconds "${LAUNCHER_E2E_CLIENT_RUNTIME_SECONDS:-90}" \
          > "$RUNTIME_DIR/cycle-runtime-launch-${stage}.json"
    )
    jq -e '.success == true or .timedOut == true' "$RUNTIME_DIR/cycle-runtime-launch-${stage}.json" >/dev/null
    test -s "$RUNTIME_DIR/cycle-client/logs/latest.log" || {
      echo "[e2e] отсутствует latest.log реальной JVM Minecraft после $stage" >&2; exit 2;
    }
    cp "$RUNTIME_DIR/cycle-client/logs/latest.log" "$RUNTIME_DIR/cycle-game-${stage}.log"
    compose logs --no-color paper > "$RUNTIME_DIR/cycle-join-${stage}.log" 2>&1
    after_allowed="$(cycle_join_counts allowed)"
    after_joined="$(cycle_join_counts joined)"
    (( after_allowed > before_allowed && after_joined > before_joined )) || {
      echo "[e2e] нет нового реального подключения JVM через ServerBridge/Paper после $stage" >&2
      exit 2
    }
    jq -n --argjson a "$before_allowed" --argjson b "$after_allowed" \
      --argjson c "$before_joined" --argjson d "$after_joined" \
      '{allowedBefore:$a,allowedAfter:$b,joinedBefore:$c,joinedAfter:$d}' \
      > "$RUNTIME_DIR/cycle-join-${stage}.json"
  }
  cycle_launch_and_join update "$RUNTIME_DIR/cycle-manifest-update.json"
  python3 "$ROOT/e2e/scripts/game_cycle.py" rollback "${cycle_args[@]}"
  cycle_launch_and_join rollback "$RUNTIME_DIR/manifest.json"
  python3 "$ROOT/e2e/scripts/game_cycle.py" finalize \
    --root "$ROOT" --work "$RUNTIME_DIR" --version "$VERSION" \
    --profile "$PROFILE_ID" --player "$PLAYER_USERNAME" \
    --java "$JAVA_BIN" --runtime "$RUNTIME_BIN" \
    --bridge "$ROOT/artifacts/plugins/launcher-paper-bridge-${VERSION}.jar"
fi

printf '[e2e] отзыв сеанса Launcher и проверка запрета последующих подключений\n'
refresh_hw_session
revoke_fresh_join paper-e2e-p3 "$RUNTIME_DIR/join-paper-revocation-target.json" "$RUNTIME_DIR/revoke-paper-real-client.json"
validate_join paper-e2e-p3 "$PAPER_NODE_KEY" "$PAPER_BRIDGE_SHA" deny
paper_deny_before="$(count_join_events paper denied)"
python3 "$ROOT/e2e/scripts/minecraft-login-probe.py" --port 25571 --username "$PLAYER_USERNAME" > "$RUNTIME_DIR/probe-paper-deny.txt"
wait_new_join_event paper denied "$paper_deny_before"
if [[ "$MODE" == "full" ]]; then
  record_live_serverbridge_04113 paper paper-e2e-p3 25571
fi

if [[ "$MODE" == "full" ]]; then
  printf '[e2e] проверка прокси без изменений → одноразовая передача Backend и топология, обнаруженная при выполнении\n'
  # These are the current runtime identities established by real signed
  # plugin heartbeats, not synthetic registration or direct DB mutations.
  wait_bridge_routable velocity velocity-e2e-p3
  wait_bridge_routable paper paper-e2e-p3
  velocity_runtime="$(psql "$DB_DSN" -Atqc "SELECT runtime_id FROM server_bridge_nodes_v2 WHERE id='velocity-e2e-p3' AND status='active' AND protocol_version=3 AND runtime_epoch>0")"
  paper_runtime="$(psql "$DB_DSN" -Atqc "SELECT runtime_id FROM server_bridge_nodes_v2 WHERE id='paper-e2e-p3' AND status='active' AND protocol_version=3 AND runtime_epoch>0")"
  [[ "$velocity_runtime" =~ ^[0-9a-f]{64}$ && "$paper_runtime" =~ ^[0-9a-f]{64}$ ]] || exit 1
  refresh_hw_session
  json_post "$API/api/v1/session/join" "$ACCESS_TOKEN" "$(build_join_body velocity-e2e-p3)" > "$RUNTIME_DIR/join-velocity-handoff-source.json"
  correlation="$(jq -er '.data.join | select(.protocolVersion == 3) | .sessionCorrelationId | select(type=="string" and test("^[0-9a-f]{64}$"))' "$RUNTIME_DIR/join-velocity-handoff-source.json")"
  validate_join velocity-e2e-p3 "$VELOCITY_NODE_KEY" "$VELOCITY_BRIDGE_SHA" allow "$velocity_runtime"
  jq -e --arg c "$correlation" '.data.sessionCorrelationId == $c and .data.sessionLifecycle == "active" and .data.authorization == "direct-ticket"' "$RUNTIME_DIR/validate-velocity-e2e-p3-allow.json" >/dev/null
  handoff_body="$(jq -cn --arg username "$PLAYER_USERNAME" --arg target "paper-e2e-p3" --arg correlation "$correlation" --argjson features "$(serverbridge_v3_features)" '{protocolVersion:3,features:$features,username:$username,targetServer:$target,sessionCorrelationId:$correlation}')"
  handoff_code="$(serverbridge_node_signed_request "$VELOCITY_NODE_KEY" velocity-e2e-p3 POST "$API/api/v1/server-bridge/handoff" "$handoff_body" "$RUNTIME_DIR/handoff-velocity-paper.json" "$velocity_runtime")"
  [[ "$handoff_code" == 201 ]] || { echo "[e2e] ожидался HTTP 201 для передачи сеанса, получено: $handoff_code" >&2; cat "$RUNTIME_DIR/handoff-velocity-paper.json" >&2; exit 1; }
  jq -e --arg c "$correlation" --arg source "$velocity_runtime" --arg target "$paper_runtime" '.data.status == "handoff-created" and .data.protocolVersion == 3 and .data.oneTime == true and (.data.handoffId | startswith("ho_")) and .data.sourceNodeId == "velocity-e2e-p3" and .data.targetNodeId == "paper-e2e-p3" and .data.sessionCorrelationId == $c and .data.sourceRuntimeId == $source and .data.targetRuntimeId == $target and .data.sourceRuntimeEpoch > 0 and .data.targetRuntimeEpoch > 0 and .data.transferSequence > 0' "$RUNTIME_DIR/handoff-velocity-paper.json" >/dev/null
  validate_join paper-e2e-p3 "$PAPER_NODE_KEY" "$PAPER_BRIDGE_SHA" allow "$paper_runtime"
  jq -e --arg c "$correlation" '.data.sessionCorrelationId == $c and .data.authorization == "proxy-handoff" and .data.transferSequence > 0 and .data.trustIntegrityRechecked == true' "$RUNTIME_DIR/validate-paper-e2e-p3-allow.json" >/dev/null
  validate_join paper-e2e-p3 "$PAPER_NODE_KEY" "$PAPER_BRIDGE_SHA" deny "$paper_runtime"
  handoff_state="$(psql "$DB_DSN" -AtF '|' -qc "SELECT status,(source_node_id='velocity-e2e-p3')::text,(target_node_id='paper-e2e-p3')::text,length(redeemed_nonce_hash),(consumed_at IS NOT NULL)::text FROM server_bridge_handoffs_v2 WHERE username_normalized=lower('$PLAYER_USERNAME') ORDER BY created_at DESC LIMIT 1")"
  [[ "$handoff_state" == consumed\|true\|true\|64\|true ]] || { echo "[e2e] неверное состояние использованного билета передачи сеанса: $handoff_state" >&2; exit 1; }
  topology_count="$(psql "$DB_DSN" -Atqc "SELECT count(*) FROM server_bridge_topology_edges_v2 WHERE source_node_id='velocity-e2e-p3' AND target_node_id='paper-e2e-p3' AND status='active'")"
  [[ "$topology_count" == "1" ]] || { echo "[e2e] ребро топологии Runtime не было сохранено" >&2; exit 1; }
  curl -fsS -H "User-Agent: $E2E_USER_AGENT" -H "Authorization: Bearer $ACCESS_TOKEN" "$API/api/v1/server-bridge/topology" > "$RUNTIME_DIR/serverbridge-topology.json"
  jq -e '.data.sourceOfTruth == "postgresql" and .data.mode == "runtime-learned-zero-patch" and ([.data.items[] | select(.sourceNodeId == "velocity-e2e-p3" and .targetNodeId == "paper-e2e-p3")] | length) == 1' "$RUNTIME_DIR/serverbridge-topology.json" >/dev/null

  printf '[e2e] сохранение протокольных проверок разрешения/отзыва для Velocity и всех серверных мостов\n'
  flow_for_server() {
    local id="$1" key="$2" plugin_sha="$3" service="$4" port="$5" join_body allow_before deny_before
    local -a allow_probe_mode=() deny_probe_mode=()
    case "$service" in
      forge)
        # Forge проверяет Launcher на этапе CONFIGURATION. Завершите LOGIN через
        # Login Acknowledged как для разрешённого, так и для отклонённого сценария.
        allow_probe_mode=(
          --enter-configuration
          --configuration-hold-seconds "${LAUNCHER_E2E_MODLOADER_PROBE_HOLD_SECONDS:-8}"
        )
        deny_probe_mode=("${allow_probe_mode[@]}")
        ;;
      neoforge)
        # NeoForge 1.21.1 публикует Launcher через RegisterConfigurationTasksEvent.
        # После Login Acknowledged начальная стадия Vanilla ждёт Pong(0), затем
        # SynchronizeRegistriesTask ожидает Select Known Packs. Отправляйте оба
        # нативных ответа протокола, чтобы серверная задача Launcher стала
        # текущей без клиентского мода NeoForge. При отозванном доступе отключение
        # возможно на более ранней стадии строгого отказа; обязательный маркер
        # отказа ниже остаётся решающим доказательством.
        allow_probe_mode=(
          --enter-configuration
          --drive-neoforge-configuration
          --configuration-hold-seconds "${LAUNCHER_E2E_MODLOADER_PROBE_HOLD_SECONDS:-8}"
        )
        deny_probe_mode=(
          "${allow_probe_mode[@]}"
          --allow-pre-configuration-disconnect
        )
        ;;
    esac
    join_body="$(build_join_body "$id")"
    refresh_hw_session
    json_post "$API/api/v1/session/join" "$ACCESS_TOKEN" "$join_body" > "$RUNTIME_DIR/join-$id.json"
    validate_join "$id" "$key" "$plugin_sha" allow
    validate_join "$id" "$key" "$plugin_sha" deny
    json_post "$API/api/v1/session/join" "$ACCESS_TOKEN" "$join_body" > "$RUNTIME_DIR/join-$id-fresh.json"
    allow_before="$(count_join_events "$service" allowed)"
    python3 "$ROOT/e2e/scripts/minecraft-login-probe.py" --port "$port" --username "$PLAYER_USERNAME" "${allow_probe_mode[@]}" > "$RUNTIME_DIR/probe-$id-allow.txt"
    wait_new_join_event "$service" allowed "$allow_before"
    refresh_hw_session
    revoke_fresh_join "$id" "$RUNTIME_DIR/join-$id-revocation-target.json" "$RUNTIME_DIR/revoke-$id.json"
    validate_join "$id" "$key" "$plugin_sha" deny
    case "$service" in
      velocity|bungeecord|waterfall)
        # Прокси ограничивают переподключения по IP до обработчиков
        # PreLogin. Сохраняйте защиту и ждите производственное
        # окно, чтобы проба отказа дошла до Launcher.
        sleep "${LAUNCHER_E2E_PROXY_RECONNECT_COOLDOWN_SECONDS:-5}"
        ;;
      spigot|paper|purpur|folia)
        # Среды Bukkit/Paper применяют своё ограничение подключений до
        # AsyncPlayerPreLoginEvent. Сохраняйте защиту и ждите установленное
        # окно, чтобы проба отозванного сеанса дошла до обработчика
        # отказа Launcher, а не до ограничения Bukkit.
        sleep "${LAUNCHER_E2E_BUKKIT_RECONNECT_COOLDOWN_SECONDS:-5}"
        ;;
    esac
    deny_before="$(count_join_events "$service" denied)"
    python3 "$ROOT/e2e/scripts/minecraft-login-probe.py" --port "$port" --username "$PLAYER_USERNAME" "${deny_probe_mode[@]}" > "$RUNTIME_DIR/probe-$id-deny.txt"
    wait_new_join_event "$service" denied "$deny_before"
    record_live_serverbridge_04113 "$service" "$id" "$port"
  }
  flow_for_server velocity-e2e-p3 "$VELOCITY_NODE_KEY" "$VELOCITY_BRIDGE_SHA" velocity 25570

  certify_aux_bridge() {
    local id="$1" key="$2" plugin_sha="$3" service="$4" port="$5"
    printf '[e2e] сертификация среды %s в изоляции с ограниченной памятью\n' "$service"
    compose up -d "$service"
    if [[ "$service" == "paper" ]]; then
      wait_paper_healthy_with_bootstrap_recovery
    else
      wait_healthy "$service"
    fi
    wait_bridge_heartbeat "$service"
    # Heartbeat может появиться до первого здорового образца телеметрии платформы.
    # Дожидайтесь свежего подписанного снимка маршрутизации, не обходите доверие v3.
    case "$service" in
      spigot|paper|purpur|folia|fabric|quilt|forge|neoforge)
        wait_bridge_routable "$service" "$id" ;;
    esac
    capture_health_evidence "$service"
    flow_for_server "$id" "$key" "$plugin_sha" "$service" "$port"
    compose stop "$service" >/dev/null
  }

  certify_aux_bridge bungeecord-e2e-p3 "$BUNGEECORD_NODE_KEY" "$BUNGEECORD_BRIDGE_SHA" bungeecord 25575
  certify_aux_bridge waterfall-e2e-p3 "$WATERFALL_NODE_KEY" "$WATERFALL_BRIDGE_SHA" waterfall 25576
  certify_aux_bridge spigot-e2e-p3 "$SPIGOT_NODE_KEY" "$SPIGOT_BRIDGE_SHA" spigot 25573
  certify_aux_bridge purpur-e2e-p3 "$PURPUR_NODE_KEY" "$PURPUR_BRIDGE_SHA" purpur 25572
  certify_aux_bridge folia-e2e-p3 "$FOLIA_NODE_KEY" "$FOLIA_BRIDGE_SHA" folia 25574
  certify_aux_bridge fabric-e2e-p3 "$FABRIC_NODE_KEY" "$FABRIC_BRIDGE_SHA" fabric 25577
  certify_aux_bridge forge-e2e-p3 "$FORGE_NODE_KEY" "$FORGE_BRIDGE_SHA" forge 25578
  certify_aux_bridge neoforge-e2e-p3 "$NEOFORGE_NODE_KEY" "$NEOFORGE_BRIDGE_SHA" neoforge 25579
  certify_aux_bridge quilt-e2e-p3 "$QUILT_NODE_KEY" "$QUILT_BRIDGE_SHA" quilt 25581
fi

# Реальная проверка GA: после подключения настоящего клиента штатно остановите Paper,
# сохраните через промышленный Host CLI данные UUID/playerdata и файлы плагинов,
# затем независимо проверьте восстановление. Только для версии от 0.29.0.
if [[ "$MODE" == "full" && "$(printf '%s\n' '0.29.0' "$VERSION" | sort -V | head -1)" == "0.29.0" ]]; then
  (cd "$ROOT/cli" && go build -trimpath -ldflags "-X main.version=${VERSION}" -o "$RUNTIME_DIR/nl-server-control-0290" ./cmd/launcher)
  python3 "$ROOT/e2e/scripts/verify-real-world-backup.py" \
    --cli "$RUNTIME_DIR/nl-server-control-0290" \
    --compose-file "$COMPOSE_FILE" --override-file "$GUARD_POLICY_OVERRIDE" \
    --env-file "$ENV_FILE" --version "$VERSION" --source-commit "${GITHUB_SHA:-}" \
    --output "$RUNTIME_DIR/world-backup-0290.json"
fi

# Refresh explicitly after the long backup; keep the exact authenticated session.
refresh_hw_session force
curl -fsS -H "User-Agent: $E2E_USER_AGENT" -H "Authorization: Bearer $ACCESS_TOKEN" "$API/api/v1/server-bridge/diagnostics" > "$RUNTIME_DIR/bridge-diagnostics.json"
jq -e '.data.protocolVersion == 3 and .data.summary.protocolVersion == 3 and .data.supportedProtocolVersions == [3,2] and .data.summary.supportedProtocolVersions == [3,2] and .data.summary.sourceOfTruth == "postgresql"' "$RUNTIME_DIR/bridge-diagnostics.json" >/dev/null
serverbridge_nodes="$(psql "$DB_DSN" -Atqc 'SELECT count(*) FROM server_bridge_nodes_v2')"
required_nodes=1
[[ "$MODE" == "full" ]] && required_nodes=11
(( serverbridge_nodes >= required_nodes )) || { echo "[e2e] не найдены ожидаемые узлы PostgreSQL ServerBridge" >&2; exit 1; }
VELOCITY_HEALTH="skipped"
BUNGEECORD_HEALTH="skipped"
WATERFALL_HEALTH="skipped"
SPIGOT_HEALTH="skipped"
PURPUR_HEALTH="skipped"
FOLIA_HEALTH="skipped"
FABRIC_HEALTH="skipped"
FORGE_HEALTH="skipped"
NEOFORGE_HEALTH="skipped"
LOADER_NATIVE_HEALTH="skipped"
if [[ "$LOADER" != "vanilla" ]]; then LOADER_NATIVE_HEALTH="healthy"; fi
if [[ "$MODE" == "full" ]]; then VELOCITY_HEALTH="healthy"; BUNGEECORD_HEALTH="healthy"; WATERFALL_HEALTH="healthy"; SPIGOT_HEALTH="healthy"; PURPUR_HEALTH="healthy"; FOLIA_HEALTH="healthy"; FABRIC_HEALTH="healthy"; FORGE_HEALTH="healthy"; NEOFORGE_HEALTH="healthy"; fi
# List evidence by the executed mode, not by whether files happen to exist.
# Full mode still requires every bridge and pinned dependency; compatibility
# runs Paper plus the selected native loader only. verify-game checks all listed bytes.
jq -n \
  --arg version "$VERSION" \
  --arg mode "$MODE" \
  --arg channel "$E2E_CHANNEL" \
  --arg mc "$MINECRAFT_VERSION" \
  --arg loader "$LOADER" \
  --arg loaderSelector "$LOADER_VERSION_SELECTOR" \
  --arg resolvedLoaderVersion "$RESOLVED_LOADER_VERSION" \
  --arg resolutionLockSha256 "$RESOLUTION_LOCK_SHA256" \
  --arg resolutionReproSha256 "$RESOLUTION_REPRO_SHA256" \
  --arg resolutionSourceSha256 "$RESOLUTION_SOURCE_SHA256" \
  --arg profile "$PROFILE_ID" \
  --arg velocity "$VELOCITY_HEALTH" \
  --arg bungeecord "$BUNGEECORD_HEALTH" \
  --arg waterfall "$WATERFALL_HEALTH" \
  --arg spigot "$SPIGOT_HEALTH" \
  --arg purpur "$PURPUR_HEALTH" \
  --arg folia "$FOLIA_HEALTH" \
  --arg fabric "$FABRIC_HEALTH" \
  --arg forge "$FORGE_HEALTH" \
  --arg neoforge "$NEOFORGE_HEALTH" \
  --arg loaderNative "$LOADER_NATIVE_HEALTH" \
  '{version:$version,status:"passed",mode:$mode,releaseChannel:$channel,stablePublicationVerified:false,minecraft:{version:$mc,loader:$loader,loaderSelector:$loaderSelector,resolvedLoaderVersion:$resolvedLoaderVersion,profileId:$profile,client:"actual-mojang-client",paperJoin:"passed",loaderNativeE2E:(if $loader == "vanilla" then "not-applicable" else "passed" end),loaderResolution:{lockSha256:$resolutionLockSha256,reproducibilitySha256:$resolutionReproSha256,sourceSha256:$resolutionSourceSha256,pinned:($loader != "vanilla")}},health:{velocity:$velocity,bungeecord:$bungeecord,waterfall:$waterfall,spigot:$spigot,paper:"healthy",purpur:$purpur,folia:$folia,fabric:$fabric,forge:$forge,neoforge:$neoforge,loaderNative:$loaderNative},checks:{packageVerified:true,signedManifest:true,cleanSync:true,actualClient:true,paperJoin:true,loaderNativeServer:($loader == "vanilla" or $loaderNative == "healthy"),loaderNativeClientJoin:($loader == "vanilla" or $loaderNative == "healthy"),loaderVersionMatched:($loader == "vanilla" or $loaderNative == "healthy"),bukkitFamilyRuntime:($mode == "full"),proxyFamilyRuntime:($mode == "full"),fabricServerBridge:($mode == "full"),forgeNeoForgeServerBridge:($mode == "full"),sessionRevokeDeny:true,foliaPinnedRuntime:($mode == "full"),foliaPinnedBuildDependency:($mode == "full"),bytesocksPinnedBuildDependency:($mode == "full")},evidence:(["materialized-client-verify.json","published-client-package.json","manifest.json","runtime-verify.json","runtime-sync.json","runtime-launch-minecraft.json","health-paper.json","bridge-diagnostics.json"] + (if $mode == "full" then ["folia-runtime.json","spark-paper-build.json","bytesocks-build.json","health-velocity.json","health-bungeecord.json","health-waterfall.json","health-spigot.json","health-purpur.json","health-folia.json","health-fabric.json","health-quilt.json","health-forge.json","health-neoforge.json"] else [] end) + (if $loader == "vanilla" then [] else ["loader-native-server.json","loader-native-client.json","loader-native-witness.json","loader-native-server.log","loader-native-server-artifacts.txt","loader-native-server-process.txt","health-loader-native.json"] end))}' \
  > "$RUNTIME_DIR/result.json"
if [[ "$MODE" == "full" && "$(printf '%s\n' '0.36.4' "$VERSION" | sort -V | head -1)" == "0.36.4" ]]; then
  jq -e --arg version "$VERSION" --arg sha "$GITHUB_SHA" \
    '.status == "passed" and .version == $version and .sourceCommit == $sha and
     .checks.productionGoTransactionalUpdate == true and
     .checks.updateMinecraftJVMJoin == true and .checks.productionGoTransactionalRollback == true and
     .checks.rollbackMinecraftJVMJoin == true' "$RUNTIME_DIR/game-cycle-0364-result.json" >/dev/null
  jq -c '.checks.realGameUpdateRollback=true | .evidence += ["game-cycle-0364-result.json"]' \
    "$RUNTIME_DIR/result.json" > "$RUNTIME_DIR/result-0364-tmp.json"
  mv "$RUNTIME_DIR/result-0364-tmp.json" "$RUNTIME_DIR/result.json"
fi
if [[ "$MODE" == "full" && "$(printf '%s\n' '0.29.0' "$VERSION" | sort -V | head -1)" == "0.29.0" ]]; then
  python3 "$ROOT/scripts/ga/verify_server_control.py" \
    --e2e-dir "$RUNTIME_DIR" --version "$VERSION" --source-commit "${GITHUB_SHA:-}"
  jq -c '.checks.realWorldBackupRestore=true | .evidence += ["world-backup-0290.json"]' \
    "$RUNTIME_DIR/result.json" > "$RUNTIME_DIR/result-0290-tmp.json"
  mv "$RUNTIME_DIR/result-0290-tmp.json" "$RUNTIME_DIR/result.json"
fi
if [[ "$MODE" == "full" ]]; then
  python3 "$ROOT/serverbridge/live_matrix.py" --scope core --root "$ROOT" \
    --runtime "$RUNTIME_DIR" --out "$RUNTIME_DIR/live-matrix-core-04113.json" >/dev/null
  jq -c '.checks.liveServerBridgeCore = true | .evidence += ["live-matrix-core-04113.json"]' \
    "$RUNTIME_DIR/result.json" > "$RUNTIME_DIR/result-04113-tmp.json"
  mv "$RUNTIME_DIR/result-04113-tmp.json" "$RUNTIME_DIR/result.json"
  # Validate the new native target using the same evidence verifier as the full matrix.
  python3 "$ROOT/serverbridge/live_matrix.py" --scope quilt --root "$ROOT" \
    --runtime "$RUNTIME_DIR" --out "$RUNTIME_DIR/live-matrix-quilt.json" >/dev/null
  jq -c '.checks.liveServerBridgeQuilt = true | .evidence += ["live-matrix-quilt.json"]' \
    "$RUNTIME_DIR/result.json" > "$RUNTIME_DIR/result-quilt-tmp.json"
  mv "$RUNTIME_DIR/result-quilt-tmp.json" "$RUNTIME_DIR/result.json"
  echo '[e2e] Проверки реальной JVM и сети пройдены для 10 основных целей и Quilt; Bukkit/Sponge/Vanilla остаются вне этого набора' >&2
fi
# 0.50.12: сохраните реальный журнал Paper, пока Docker ещё работает. Должны
# присутствовать и разрешение ServerBridge на вход, и настоящее соединение
# Minecraft; одного результата main-class клиента или фикстуры недостаточно.
compose logs --no-color paper > "$RUNTIME_DIR/paper-live-05012.log"
chmod 0600 "$RUNTIME_DIR/paper-live-05012.log"
python3 "$ROOT/scripts/guard_ci/adversarial_pilot.py" verify-game \
  --work "$RUNTIME_DIR" \
  --paper-log "$RUNTIME_DIR/paper-live-05012.log" \
  --username "$PLAYER_USERNAME" \
  --output "$RUNTIME_DIR/guard-real-game-05012.json"
printf '[e2e] PASS %s\n' "$(cat "$RUNTIME_DIR/result.json")"
