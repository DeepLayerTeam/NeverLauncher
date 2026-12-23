#!/usr/bin/env python3
"""Exercise the actual Minecraft E2E fixture setup; no game/hardware certification."""
import json
from pathlib import Path
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPT = (HERE / 'run-minecraft-e2e.sh').read_text(encoding='utf-8')
DEVICE = (HERE / 'run-device-trust-e2e.sh').read_text(encoding='utf-8')
VERSION = (ROOT / 'VERSION').read_text().strip()


def shell(body, *args):
    return subprocess.run(['bash', '-euo', 'pipefail', '-c', body, 'test', *args],
                          capture_output=True, text=True, timeout=15)


def policy(script):
    line = next(s for s in script.splitlines() if s.startswith('GUARD_RELEASE_ALLOWLIST_JSON='))
    result = shell('VERSION="$1"; GUARD_SHA=$(printf "a%.0s" {1..64}); '
                   'LAUNCHER_SHA=$(printf "b%.0s" {1..64});\n' + line +
                   '\nprintf "%s" "$GUARD_RELEASE_ALLOWLIST_JSON"', VERSION)
    if result.returncode:
        raise RuntimeError(result.stderr)
    return json.loads(result.stdout)


class MinecraftE2ETrustTests(unittest.TestCase):
    def test_guard_begin_retries_only_explicit_auth_rate_limit(self):
        helper = SCRIPT[SCRIPT.index('json_guard_begin() {'):SCRIPT.index('sign_payload() {')]
        for status, scope, expected in ((429, 'auth', 2), (429, 'other', 1), (503, 'auth', 1)):
            requests = []
            class Handler(BaseHTTPRequestHandler):
                def do_POST(self):
                    requests.append(self.rfile.read(int(self.headers['Content-Length'])))
                    self.send_response(status if len(requests)==1 else 200)
                    self.send_header('X-RateLimit-Scope', scope)
                    self.send_header('X-RateLimit-Remaining', '0')
                    self.send_header('Retry-After', '1')
                    self.end_headers(); self.wfile.write(b'{}')
                def log_message(self, *_): pass
            with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
                thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
                try:
                    result=shell('RUNTIME_DIR="$1"; E2E_USER_AGENT=test; sleep(){ :; };\n'+helper+'\njson_guard_begin "$2" token "{}"',tmp,f'http://127.0.0.1:{server.server_port}/begin')
                    self.assertEqual(len(requests),expected)
                    self.assertEqual(result.returncode==0,expected==2,result.stderr)
                finally:
                    server.shutdown(); thread.join(timeout=3)

    def test_v3_handoff_request_is_runtime_bound_and_cryptographically_signed(self):
        import base64
        import hashlib
        requests = []
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                requests.append((self.path, dict(self.headers.items()),
                                 self.rfile.read(int(self.headers['Content-Length']))))
                self.send_response(201)
                self.end_headers()
                self.wfile.write(b'{}')
            def log_message(self, *_):
                pass
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key, public = root/'key.pem', root/'public.pem'
            subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(key)], check=True)
            subprocess.run(['openssl', 'pkey', '-in', str(key), '-pubout', '-out', str(public)], check=True)
            der = subprocess.check_output(['openssl', 'pkey', '-pubin', '-in', str(public), '-outform', 'DER'])
            fingerprint = hashlib.sha256(der[-32:]).hexdigest()
            features = sorted(('security.protocol-v3-signing-domain', 'security.capability-downgrade-protection',
                               'security.command-signatures-v3', 'security.event-signatures-v3',
                               'security.runtime-instance-binding-v3', 'security.online-key-rotation-v1'))
            domain = 'Launcher-ServerBridge-Protocol-v3'
            profile = 'serverbridge3-security-01912'
            digest = hashlib.sha256('\n'.join([domain, 'capabilities', '3', profile, *features]).encode()).hexdigest()
            runtime_id = 'a' * 64
            with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    url = f'http://127.0.0.1:{server.server_port}/api/v1/server-bridge/handoff?test=1'
                    body = r'''source "$1"
                    body="$(jq -cn --argjson features "$(serverbridge_v3_features)" '{protocolVersion:3,features:$features,username:"E2EOwner",targetServer:"paper-e2e-p3",sessionCorrelationId:("b"*64)}')"
                    serverbridge_node_signed_request "$2" velocity-e2e-p3 POST "$3" "$body" "$4" "$5"'''
                    for runtime, success in ((runtime_id, True), (runtime_id, True), ('bad', False), ('', True)):
                        result = shell(body, str(HERE/'serverbridge-node-crypto.sh'), str(key), url, str(root/'reply.json'), runtime)
                        self.assertEqual(result.returncode == 0, success, result.stderr)
                        if success:
                            self.assertEqual(result.stdout, '201')
                    self.assertEqual(len(requests), 3)
                finally:
                    server.shutdown(); thread.join(timeout=3)
            nonces = set()
            for i, (path, headers, raw) in enumerate(requests):
                h = {k.lower(): v for k,v in headers.items()}
                self.assertEqual(h['x-launcher-node-key-fingerprint'], fingerprint)
                nonce = h['x-launcher-node-nonce']
                self.assertNotIn(nonce, nonces); nonces.add(nonce)
                hash_body = hashlib.sha256(raw).hexdigest()
                if i < 2:
                    self.assertEqual(h['x-launcher-protocol-version'], '3')
                    self.assertEqual(h['x-launcher-security-profile'], profile)
                    self.assertEqual(h['x-launcher-runtime-id'], runtime_id)
                    self.assertEqual(h['x-launcher-capability-digest'], digest)
                    data = json.loads(raw)
                    self.assertTrue(set(features) <= set(data['features']))
                    self.assertTrue({'topology.routing-v2','session.player-lifecycle-v3'} <= set(data['features']))
                    canonical = '\n'.join([domain, 'node-request', '3', profile,
                        base64.urlsafe_b64encode(b'velocity-e2e-p3').decode().rstrip('='), fingerprint, 'POST', path,
                        h['x-launcher-node-timestamp'], nonce, runtime_id, digest, hash_body])
                else:
                    self.assertNotIn('x-launcher-security-profile', h)
                    canonical = '\n'.join(['Launcher-ServerBridge-Node-v1', 'velocity-e2e-p3', 'POST', path,
                                          h['x-launcher-node-timestamp'], nonce, hash_body])
                signed, sig = root/'canonical', root/'sig'
                signed.write_text(canonical)
                encoded = h['x-launcher-node-signature']
                sig.write_bytes(base64.urlsafe_b64decode(encoded + '='*((4-len(encoded)%4)%4)))
                verify = ['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',str(public),'-in',str(signed),'-sigfile',str(sig)]
                self.assertEqual(subprocess.run(verify, capture_output=True).returncode, 0)
                signed.write_text(canonical + ' ')
                self.assertNotEqual(subprocess.run(verify, capture_output=True).returncode, 0)

    def test_bound_refresh_rotates_same_session_and_rejects_bad_response(self):
        import base64
        import hashlib
        requests = []
        # The real shell helper signs a proof over the exact backend contract.
        # A local HTTP server independently verifies ECDSA and simulates
        # rotation; it is not evidence of live Backend or game certification.
        def der_integer(raw):
            raw = raw.lstrip(b'\x00') or b'\x00'
            if raw[0] & 128:
                raw = b'\x00' + raw
            return b'\x02' + bytes([len(raw)]) + raw

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / 'key.pem'
            public = root / 'public.pem'
            subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt',
                            'ec_paramgen_curve:P-256', '-out', str(key)], check=True)
            subprocess.run(['openssl', 'pkey', '-in', str(key), '-pubout', '-out', str(public)], check=True)

            class Handler(BaseHTTPRequestHandler):
                def do_POST(self):
                    body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                    token = body['refreshToken']
                    sig = base64.urlsafe_b64decode(body['deviceSignature'] + '==')
                    self.server.testcase.assertEqual(len(sig), 64)
                    encoded = der_integer(sig[:32]) + der_integer(sig[32:])
                    (root/'sig').write_bytes(b'\x30' + bytes([len(encoded)]) + encoded)
                    canonical = ('Launcher Session Device Binding v1\npurpose=refresh\n'
                                 'user=fixture-user\nsession=fixture-session\ndevice=fixture-device\n'
                                 'binding-epoch=2\nrefresh-token-sha256=' + hashlib.sha256(token.encode()).hexdigest() + '\n')
                    result = subprocess.run(['openssl','dgst','-sha256','-verify',str(public),
                                             '-signature',str(root/'sig')], input=canonical.encode(), capture_output=True)
                    valid = (result.returncode == 0 and self.path == '/api/v1/auth/refresh'
                             and body['deviceId'] == 'fixture-device' and not self.headers.get('Authorization'))
                    requests.append((token, valid))
                    mode = self.server.mode
                    session = dict(id='fixture-session', userId='fixture-user', trustedDeviceId='fixture-device',
                                   bindingEpoch=2, status='active', deviceTrustState='verified')
                    if mode == 'wrong-binding':
                        session['bindingEpoch'] = 3
                    if mode == 'wrong-session':
                        session['id'] = 'another-session'
                    if mode == 'unverified':
                        session['deviceTrustState'] = 'unverified'
                    new_token = token + '-next' if mode != 'reuse' else token
                    data = {'data': {'status': 'rotated', 'session': session,
                                     'tokens': {'accessToken': 'fresh-access', 'refreshToken': new_token}}}
                    if mode == 'no-access':
                        del data['data']['tokens']['accessToken']
                    status = 200 if valid and mode != 'unauthorized' else 401
                    self.send_response(status)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps(data).encode())
                def log_message(self, *_):
                    pass

            start = SCRIPT.index('json_post() {')
            helpers = SCRIPT[start:SCRIPT.index('materialize_pinned_bytesocks_dependency()', start)]
            start = SCRIPT.index('refresh_hw_session() {')
            helpers += SCRIPT[start:SCRIPT.index('build_join_body()', start)]
            setup = r'''API="$1"; RUNTIME_DIR="$2"; HW_KEY="$2/key.pem"; DEVICE_CRYPTO="$3"
            E2E_USER_AGENT=Launcher-E2E/test; HW_USER_ID=fixture-user; HW_SESSION=fixture-session
            HW_DEVICE=fixture-device; HW_EPOCH=2; HW_REFRESH=old-refresh; ACCESS_TOKEN=old-access
            HW_LAST_REFRESH=$SECONDS
            '''
            with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
                server.testcase = self
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    args = (f'http://127.0.0.1:{server.server_port}', tmp, str(HERE/'device-trust-crypto.py'))
                    server.mode = 'ok'
                    result = shell(setup + helpers + r'''
                    refresh_hw_session
                    [[ "$ACCESS_TOKEN" == old-access && "$HW_REFRESH" == old-refresh ]]
                    HW_LAST_REFRESH=$((SECONDS - 481))
                    refresh_hw_session
                    [[ "$ACCESS_TOKEN" == fresh-access && "$HW_REFRESH" == old-refresh-next ]]
                    refresh_hw_session
                    refresh_hw_session force
                    [[ "$ACCESS_TOKEN" == fresh-access && "$HW_REFRESH" == old-refresh-next-next ]]
                    ''', *args)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(requests, [('old-refresh', True), ('old-refresh-next', True)])
                    for mode in ('wrong-binding', 'wrong-session', 'unverified', 'reuse', 'no-access', 'unauthorized'):
                        with self.subTest(mode=mode):
                            server.mode = mode
                            previous = len(requests)
                            result = shell(setup + helpers + r'''
                            if refresh_hw_session force; then exit 9; fi
                            [[ "$ACCESS_TOKEN" == old-access && "$HW_REFRESH" == old-refresh ]]
                            ''', *args)
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertEqual(requests[previous:], [('old-refresh', True)])
                    previous = len(requests)
                    result = shell(setup + helpers + r'''
                    HW_KEY="$RUNTIME_DIR/missing.pem"
                    if refresh_hw_session force; then exit 9; fi
                    [[ "$ACCESS_TOKEN" == old-access && "$HW_REFRESH" == old-refresh ]]
                    ''', *args)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(len(requests), previous)
                finally:
                    server.shutdown(); thread.join(timeout=3)

    def test_native_build_requires_both_sibling_executables_before_upload(self):
        start = SCRIPT.index('RUNTIME_TARGET_DIR=')
        end = SCRIPT.index('readonly RUNTIME_BIN GUARD_BIN', start) + len('readonly RUNTIME_BIN GUARD_BIN')
        build = SCRIPT[start:end]
        self.assertLess(end, SCRIPT.index('publish-client-package.py'))
        self.assertEqual(SCRIPT.count('"$RUNTIME_BIN" launch'), 2)
        self.assertNotIn('cargo run --quiet --manifest-path runtime/runtime/Cargo.toml --bin runtime', SCRIPT)
        # Stub cargo only to exercise the shell's build/validation contract.
        # This is not a native Guard binary or a proof of native launch.
        for mode, expected in [('both', 0), ('runtime-only', 1), ('symlink', 1), ('build-fails', 7)]:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                result = shell('''ROOT="$1"; mode="$2"
                cargo() {
                  [[ "$*" == *'--bin runtime --bin guard' ]] || return 9
                  [[ "$mode" != build-fails ]] || return 7
                  mkdir -p "$ROOT/runtime/runtime/target/debug"
                  local bin="$ROOT/runtime/runtime/target/debug"
                  printf '#!/bin/sh\nexit 0\n' > "$bin/runtime"
                  chmod +x "$bin/runtime"
                  if [[ "$mode" == both ]]; then
                    cp "$bin/runtime" "$bin/guard"
                  elif [[ "$mode" == symlink ]]; then
                    ln -s runtime "$bin/guard"
                  fi
                }
                ''' + build, tmp, mode)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_policy_matches_device_trust_and_requires_windows_runtime_profile(self):
        generated = policy(SCRIPT)
        self.assertEqual(generated, policy(DEVICE))
        self.assertEqual(generated['schemaVersion'], '2.0')
        self.assertEqual(set(generated['releases']), {VERSION})
        release = generated['releases'][VERSION]
        self.assertEqual(release['protocolVersion'], 4)
        platforms = release['platforms']
        self.assertEqual(set(platforms), {'windows', 'linux', 'macos'})
        self.assertEqual(platforms['windows']['runtimeProfiles'],
                         [{'javaMajor': 21, 'moduleSetSha256': 'd' * 64}])
        self.assertTrue(platforms['windows']['artifacts'][0]['requireAuthenticode'])
        self.assertEqual(platforms['linux']['artifacts'],
                         [{'guardSha256': 'a' * 64, 'launcherSha256': 'b' * 64}])

    def test_distinct_private_rsa_fixture_and_readonly_mount(self):
        # Exercise the actual generation commands without privileged chown in
        # the unit test. The complete setup chowns to the API's 10001 UID.
        start = SCRIPT.index('(umask 077; openssl genpkey')
        end = SCRIPT.index('if [[ "$(id -u)"', start)
        generation = SCRIPT[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            keys = []
            for i in range(2):
                key = Path(tmp) / f'key-{i}.pem'
                result = shell('YGGDRASIL_RSA_KEY="$1"\n' + generation +
                               '\nprintf "%s" "$YGGDRASIL_PUBLIC_KEY"', str(key))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(key.stat().st_mode & 0o777, 0o400)
                self.assertIn('BEGIN PUBLIC KEY', result.stdout)
                self.assertNotIn('PRIVATE KEY', result.stdout)
                keys.append(result.stdout)
            self.assertNotEqual(*keys)
        self.assertIn('chown 10001:10001 "$YGGDRASIL_RSA_KEY"', SCRIPT)
        self.assertIn("'$YGGDRASIL_RSA_KEY:/run/launcher-e2e/yggdrasil-signing.pem:ro'", SCRIPT)
        self.assertIn("LAUNCHER_YGGDRASIL_RSA_KEY_FILE: '/run/launcher-e2e/yggdrasil-signing.pem'", SCRIPT)
        self.assertIn('mktemp -d /tmp/launcher-minecraft-e2e-rsa.', SCRIPT)

    def test_public_signer_preflight_accepts_only_expected_key_and_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / 'signing.pem'
            subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt',
                            'rsa_keygen_bits:2048', '-out', str(key)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            public = subprocess.check_output(['openssl', 'pkey', '-in', str(key), '-pubout'], text=True).rstrip('\n')
            start = SCRIPT.index('YGGDRASIL_METADATA="$(curl')
            end = SCRIPT.index("printf '[e2e] однократная", start)
            preflight = SCRIPT[start:end]
            response = {'meta': {'implementationVersion': VERSION}, 'signaturePublickey': public + '\n'}

            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps(response).encode())

                def log_message(self, *_):
                    pass

            with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    url = f'http://127.0.0.1:{server.server_port}'
                    body = 'API="$1"; VERSION="$2"; YGGDRASIL_PUBLIC_KEY="$3"; E2E_USER_AGENT=regression\n' + preflight
                    self.assertEqual(shell(body, url, VERSION, public).returncode, 0)
                    response['signaturePublickey'] = 'another-key'
                    self.assertNotEqual(shell(body, url, VERSION, public).returncode, 0)
                    response['signaturePublickey'] = public
                    response['meta']['implementationVersion'] = '0.0.0'
                    self.assertNotEqual(shell(body, url, VERSION, public).returncode, 0)
                finally:
                    server.shutdown()
                    thread.join(timeout=3)
        self.assertLess(SCRIPT.index('YGGDRASIL_METADATA='), SCRIPT.index('publish-client-package.py'))

    def test_offline_fixture_uses_observed_java_uuid_without_rewriting(self):
        import runpy
        probe = runpy.run_path(str(HERE / 'minecraft-login-probe.py'))
        expected = '9b848d9a-10a5-3053-9501-9d79d266aa16'
        self.assertEqual(str(probe['offline_uuid']('E2EOwner')), expected)
        start = SCRIPT.index('E2E_FIXTURE_USER_ID=')
        end = SCRIPT.index('LOGIN="$(curl', start)
        setup = SCRIPT[start:end]
        self.assertIn('INSERT INTO minecraft_profiles', setup)
        self.assertNotIn('UPDATE minecraft_profiles', setup)
        self.assertNotIn('ON CONFLICT', setup)
        self.assertIn('RETURNING uuid', setup)
        self.assertIn('ON_ERROR_STOP=1', setup)
        self.assertIn('E2E_SEEDED_UUID', setup)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / 'bootstrap.json').write_text(json.dumps({'data': {'status':'admin-created', 'bootstrapTokenConsumed':True, 'userId':'fixture-user'}}))
            body = ('ROOT="$1"; RUNTIME_DIR="$2"; DB_DSN=fixture; ADMIN_EMAIL=admin@launcher.local; '
                    'psql() { local sql; sql=$(cat); [[ "$*" == *"fixture_uuid='+expected+'"* && "$sql" == *"INSERT INTO minecraft_profiles"* ]] || return 7; printf "%s\n" "$3"; };\n')
            # Run the actual shell block with a fake psql that only echoes the
            # UUID returned by an INSERT; the SQL itself is not executed here.
            for returned, ok in [(expected, True), ('wrong-uuid', False)]:
                check = body.replace('"$3"; };', '"'+returned+'"; };')
                result = shell(check + setup, str(ROOT), str(path))
                self.assertEqual(result.returncode == 0, ok, result.stderr)


    def test_revocation_requires_fresh_active_ticket_and_exact_persisted_state(self):
        start = SCRIPT.index('revoke_fresh_join() {')
        end = SCRIPT.index('# Count exact events', start)
        helper = SCRIPT[start:end]
        # Exercise the actual shell contract with stubbed HTTP/SQL only. No
        # fixture output is accepted as proof of a real PostgreSQL server.
        fixture = r'''API=http://test; ACCESS_TOKEN=fixture; DB_DSN=fixture; mode="$1"; work="$2"
        build_join_body() { printf '%s' "$1"; }
        json_post() {
          case "$1" in
            */join)
              ticket=jt_abcdefghijklmnop
              server=paper-e2e-p3
              [[ "$mode" != bad-ticket ]] || ticket="unsafe'ticket"
              [[ "$mode" != wrong-server ]] || server=other
              jq -n --arg id "$ticket" --arg server "$server" '{data:{ticketId:$id,oneTime:true,ticketVersion:2,join:{id:$id,serverId:$server,status:"active"}}}' ;;
            */invalidate)
              n=1; [[ "$mode" != zero ]] || n=0
              jq -n --argjson n "$n" '{data:{status:"invalidated",invalidated:$n}}' ;;
            *) return 7 ;;
          esac
        }
        psql() {
          [[ "$*" == *"id='jt_abcdefghijklmnop'"* && "$*" == *"server_id='paper-e2e-p3'"* && "$*" == *"consumed_at IS NULL"* ]] || return 7
          if [[ "$*" == *"expires_at > now()"* ]]; then
            if [[ "$mode" == inactive ]]; then echo consumed; else echo active; fi
          elif [[ "$*" == *"invalidated_at IS NOT NULL"* ]]; then
            if [[ "$mode" == not-persisted ]]; then echo active; else echo invalidated; fi
          else return 7; fi
        }
        '''
        with tempfile.TemporaryDirectory() as d:
            for mode in ('ok', 'bad-ticket', 'wrong-server', 'zero', 'inactive', 'not-persisted'):
                with self.subTest(mode=mode):
                    result = shell(fixture + helper + '\nrevoke_fresh_join paper-e2e-p3 "$work/issued.json" "$work/revoked.json"', mode, d)
                    self.assertEqual(result.returncode == 0, mode == 'ok', result.stderr)

    def test_join_event_wait_requires_new_exact_marker(self):
        start = SCRIPT.index('count_join_events() {')
        end = SCRIPT.index("printf '[e2e] создание реального", start)
        helper = SCRIPT[start:end]
        fixture = r'''PLAYER_USERNAME=E2EOwner; mode="$1"; work="$2"
        compose() {
          printf '%s\n' 'launcher.join.denied username=E2EOwnerX' 'launcher.join.denied username=E2EOwner'
          if [[ "$mode" == fresh && -e "$work/new" ]]; then
            printf '%s\n' 'launcher.join.denied username=E2EOwner reason=fixture'
          fi
        }
        sleep() { :; }
        '''
        with tempfile.TemporaryDirectory() as d:
            for mode in ('fresh', 'stale'):
                with self.subTest(mode=mode):
                    result = shell(fixture + helper + '\ncount="$(count_join_events paper denied)"; [[ "$count" == 1 ]]; touch "$work/new"; wait_new_join_event paper denied "$count"', mode, d)
                    self.assertEqual(result.returncode == 0, mode == 'fresh', result.stderr)
                    (Path(d)/'new').unlink()

    def test_game_evidence_is_scoped_to_executed_mode(self):
        import re
        import runpy
        expression = next(line.strip().split("'", 2)[1] for line in SCRIPT.splitlines()
                          if line.strip().startswith("'{version:$version,status:"))
        common = {"materialized-client-verify.json", "published-client-package.json",
                  "manifest.json", "runtime-verify.json", "runtime-sync.json",
                  "runtime-launch-minecraft.json", "health-paper.json", "bridge-diagnostics.json"}
        full_only = {"folia-runtime.json", "spark-paper-build.json", "bytesocks-build.json",
                     *(f"health-{service}.json" for service in
                       ("velocity", "bungeecord", "waterfall", "spigot", "purpur", "folia", "fabric", "quilt", "forge", "neoforge"))}
        native = {"loader-native-server.json", "loader-native-client.json", "loader-native-witness.json",
                  "loader-native-server.log", "loader-native-server-artifacts.txt",
                  "loader-native-server-process.txt", "health-loader-native.json"}
        verify = runpy.run_path(str(ROOT / 'scripts/guard_ci/adversarial_pilot.py'))
        for mode in ('full', 'compatibility'):
            for loader in ('vanilla', 'fabric', 'quilt', 'forge', 'neoforge'):
                with self.subTest(mode=mode, loader=loader), tempfile.TemporaryDirectory() as tmp:
                    args = ['jq', '-n']
                    values = {'mode': mode, 'loader': loader, 'version': VERSION,
                              'mc': '1.21.1', 'loaderNative': 'healthy'}
                    for var in sorted(set(re.findall(r'\$([A-Za-z][A-Za-z0-9]*)', expression))):
                        args += ['--arg', var, values.get(var, '')]
                    result = json.loads(subprocess.check_output(args + [expression], text=True))
                    expected = common | (full_only if mode == 'full' else set()) | (native if loader != 'vanilla' else set())
                    self.assertEqual(set(result['evidence']), expected)
                    self.assertEqual(len(result['evidence']), len(expected))
                    self.assertEqual(result['checks']['foliaPinnedRuntime'], mode == 'full')
                    work = Path(tmp)
                    (work / 'result.json').write_text(json.dumps(result))
                    # Fixtures exercise the verifier only; they do not certify a live game.
                    for name in expected:
                        (work / name).write_text('{"success":true}')
                    paper = work / 'paper.log'
                    paper.write_text('launcher.join.allowed username=Steve\nSteve joined the game\n')
                    report = verify['verify_game'](work, paper, 'Steve')
                    self.assertEqual(set(report['evidenceSha256']), expected)
                    missing = 'folia-runtime.json' if mode == 'full' else 'health-paper.json'
                    (work / missing).unlink()
                    with self.assertRaises(verify['EvidenceError']):
                        verify['verify_game'](work, paper, 'Steve')


if __name__ == '__main__':
    unittest.main()
