#!/usr/bin/env bash
# Общие производственные помощники Ed25519 для ServerBridge E2E. Подключайте
# этот файл через source. Требуются openssl, python3, curl, sha256sum.

serverbridge_node_public() {
  local key="$1"
  openssl pkey -in "$key" -pubout -outform DER 2>/dev/null | python3 -c 'import base64,sys; d=sys.stdin.buffer.read();
if len(d) < 32: raise SystemExit("Некорректный открытый ключ Ed25519")
print(base64.urlsafe_b64encode(d[-32:]).decode().rstrip("="))'
}

serverbridge_node_generate() {
  local key="$1" identity_file="$2" parent private_der public_der
  parent="$(dirname "$identity_file")"
  mkdir -p "$(dirname "$key")" "$parent"
  chmod 0700 "$(dirname "$key")" "$parent" 2>/dev/null || true
  openssl genpkey -algorithm Ed25519 -out "$key" >/dev/null 2>&1
  chmod 0600 "$key"
  private_der="$(mktemp)"
  public_der="$(mktemp)"
  trap 'rm -f "$private_der" "$public_der"' RETURN
  openssl pkcs8 -topk8 -nocrypt -in "$key" -outform DER -out "$private_der" >/dev/null 2>&1
  openssl pkey -in "$key" -pubout -outform DER -out "$public_der" >/dev/null 2>&1
  python3 - "$private_der" "$public_der" "$identity_file" <<'PY'
import base64, hashlib, pathlib, sys
private_der = pathlib.Path(sys.argv[1]).read_bytes()
public_der = pathlib.Path(sys.argv[2]).read_bytes()
if len(public_der) < 32:
    raise SystemExit("Некорректный открытый ключ Ed25519 X.509")
raw = public_der[-32:]
b64 = lambda data: base64.urlsafe_b64encode(data).decode().rstrip("=")
out = pathlib.Path(sys.argv[3])
out.write_text(
    "formatVersion=1\n"
    "keyAlgorithm=ed25519\n"
    f"publicKey={b64(raw)}\n"
    f"keyFingerprint={hashlib.sha256(raw).hexdigest()}\n"
    f"publicKeyX509={b64(public_der)}\n"
    f"privateKeyPkcs8={b64(private_der)}\n",
    encoding="ascii",
)
out.chmod(0o600)
PY
  rm -f "$private_der" "$public_der"
  trap - RETURN
}

serverbridge_node_sign() {
  local key="$1" canonical="$2" canonical_file signature_file signature
  canonical_file="$(mktemp)" || return 1
  signature_file="$(mktemp)" || { rm -f "$canonical_file"; return 1; }

  if ! printf '%s' "$canonical" > "$canonical_file"; then
    rm -f "$canonical_file" "$signature_file"
    return 1
  fi
  # В OpenSSL Ed25519 — однопроходный алгоритм. pkeyutl нужен входной файл с
  # позиционированием; передача канонических данных через stdin может дать ошибку
  # "Не удалось определить размер файла для однократной операции" и нулевой результат.
  if ! openssl pkeyutl -sign -rawin -inkey "$key" -in "$canonical_file" -out "$signature_file" >/dev/null 2>&1; then
    rm -f "$canonical_file" "$signature_file"
    return 1
  fi
  if ! signature="$(python3 - "$signature_file" <<'PY'
import base64, pathlib, sys
sig = pathlib.Path(sys.argv[1]).read_bytes()
if len(sig) != 64:
    raise SystemExit(f"Некорректная длина подписи Ed25519: {len(sig)}")
print(base64.urlsafe_b64encode(sig).decode().rstrip("="))
PY
  )"; then
    rm -f "$canonical_file" "$signature_file"
    return 1
  fi
  rm -f "$canonical_file" "$signature_file"
  printf '%s\n' "$signature"
}

# The v3 fixture uses the same node key and current runtime ID as the actual
# registered plugin, never a fabricated heartbeat or a downgraded signature.
serverbridge_v3_features() {
  printf '%s\n' '["protocol.capability-negotiation","protocol.feature-flags","topology.routing-v2","session.player-lifecycle-v3","security.protocol-v3-signing-domain","security.capability-downgrade-protection","security.command-signatures-v3","security.event-signatures-v3","security.runtime-instance-binding-v3","security.online-key-rotation-v1"]'
}

serverbridge_node_signed_request() {
  local key="$1" node_id="$2" method="$3" url="$4" body="$5" out="$6" runtime_id="${7:-}"
  local timestamp nonce target body_hash canonical signature fingerprint profile digest encoded_node
  timestamp="$(date +%s)" || return 1
  nonce="$(python3 -c 'import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(24)).decode().rstrip("="))')" || return 1
  target="$(python3 - "$url" <<'PYURL'
import sys, urllib.parse
u = urllib.parse.urlsplit(sys.argv[1])
t = u.path or "/"
if u.query:
    t += "?" + u.query
print(t)
PYURL
)" || return 1
  body_hash="$(printf '%s' "$body" | sha256sum | awk '{print $1}')" || return 1
  fingerprint="$(serverbridge_node_public "$key" | python3 -c 'import base64,hashlib,sys; s=sys.stdin.read().strip(); d=base64.urlsafe_b64decode(s+"="*((4-len(s)%4)%4)); assert len(d)==32; print(hashlib.sha256(d).hexdigest())')" || return 1
  local extra=()
  if [[ -n "$runtime_id" ]]; then
    [[ "$runtime_id" =~ ^[0-9a-f]{64}$ ]] || return 1
    profile=serverbridge3-security-01912
    digest="$(serverbridge_v3_features | python3 -c 'import json,sys,hashlib; fs=sorted(f for f in json.load(sys.stdin) if f.startswith("security.")); assert len(fs)==6; print(hashlib.sha256("\n".join(["Launcher-ServerBridge-Protocol-v3","capabilities","3","serverbridge3-security-01912",*fs]).encode()).hexdigest())')" || return 1
    encoded_node="$(python3 -c 'import base64,sys; print(base64.urlsafe_b64encode(sys.argv[1].encode()).decode().rstrip("="))' "$node_id")" || return 1
    canonical="$(printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s' Launcher-ServerBridge-Protocol-v3 node-request 3 "$profile" "$encoded_node" "$fingerprint" "${method^^}" "$target" "$timestamp" "$nonce" "$runtime_id" "$digest" "$body_hash")"
    extra=(-H 'X-Launcher-Protocol-Version: 3' -H "X-Launcher-Security-Profile: $profile" -H "X-Launcher-Runtime-Id: $runtime_id" -H "X-Launcher-Capability-Digest: $digest")
  else
    canonical="$(printf 'Launcher-ServerBridge-Node-v1\n%s\n%s\n%s\n%s\n%s\n%s' "$node_id" "${method^^}" "$target" "$timestamp" "$nonce" "$body_hash")"
  fi
  signature="$(serverbridge_node_sign "$key" "$canonical")" || return 1
  local args=(-sS -o "$out" -w '%{http_code}' -X "${method^^}"
    -H "X-Launcher-Node-Id: $node_id"
    -H "X-Launcher-Node-Key-Fingerprint: $fingerprint"
    -H "X-Launcher-Node-Timestamp: $timestamp"
    -H "X-Launcher-Node-Nonce: $nonce"
    -H "X-Launcher-Node-Signature: $signature")
  if [[ -n "$body" ]]; then
    args+=(-H 'Content-Type: application/json' --data-binary "$body")
  fi
  curl "${args[@]}" "${extra[@]}" "$url"
}
