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
                       ("velocity", "bungeecord", "waterfall", "spigot", "purpur", "folia", "fabric", "forge", "neoforge"))}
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
