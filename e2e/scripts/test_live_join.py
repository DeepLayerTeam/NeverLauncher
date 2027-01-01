#!/usr/bin/env python3
"""Только отрицательные сценарии безопасности; это НЕ реальный запуск игры и НЕ приёмка GA."""
import hashlib
import gzip
import struct
import shutil
import subprocess
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).parent))
import live_join as gate
from staged_matching import MatchingServer, read_legacy_world_time, BOOT_READY, JOIN, player_online


def put(path, doc):
    path.write_text(json.dumps(doc, sort_keys=True) + '\n', encoding='utf-8')


class LiveJoinNegativeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pins = self.root / 'pins.json'
        self.bundles = self.root / 'bundles'
        self.bundles.mkdir()
        self.zipped = self.bundles / 'server.zip'
        with zipfile.ZipFile(self.zipped, 'w') as archive:
            archive.writestr('server.jar', b'not-a-real-server-jar-negative-test')
        self.sha = gate.file_sha256(self.zipped)
        self.args = SimpleNamespace(target='fabric-1.20.1-linux-x64', minecraft='1.20.1',
                                    loader='fabric', loader_version='0.16.10',
                                    pins=str(self.pins), bundle_dir=str(self.bundles))
        self.entry = {'minecraft': '1.20.1', 'loader': 'fabric',
                      'loaderVersion': '0.16.10', 'file': 'server.zip', 'sha256': self.sha}
        self.persist_pins()

    def persist_pins(self):
        put(self.pins, {'schema': 'launcher.compatibility-server/0.52.4',
                        'targets': {self.args.target: self.entry}})

    def test_legacy_server_log_and_rcon(self):
        self.assertTrue(BOOT_READY.search('Done (3276500000ns)! For help, type "help" or "?"'))
        self.assertTrue(BOOT_READY.search('Done (3276ms)! For help, type "help" or "?"'))
        self.assertEqual(JOIN.findall('NL_Cert_Client[/127.0.0.1:1234] logged in with entity id 5'), ['NL_Cert_Client'])
        # Exact login format from real 1.2.5 job 160723191145.
        line = '2026-12-26 18:03:28 [INFO] NL_Cert_Client [/127.0.0.1:37598] logged in with entity id 0 at (269.5, 5.620000004768372, -244.5)'
        self.assertEqual(JOIN.findall(line), ['NL_Cert_Client'])
        self.assertNotIn('NL_Cert_Client', JOIN.findall('NL_Cert_Client2 [/127.0.0.1:37598] logged in with entity id 0'))
        self.assertNotIn('NL_Cert_Client', JOIN.findall('NL_Cert_Client\n[/127.0.0.1:37598] logged in with entity id 0'))
        self.assertTrue(player_online('There are 1/20 players online: NL_Cert_Client', 'NL_Cert_Client'))
        self.assertFalse(player_online('There are 0/20 players online: NL_Cert_Client', 'NL_Cert_Client'))
        self.assertFalse(player_online('There are 1/20 players online: NL_Cert_Client2', 'NL_Cert_Client'))

    def test_legacy_connected_players_requires_exact_authenticated_list(self):
        # Historical explicit-list grammar; not a captured 1.2.5 RCON reply.
        self.assertTrue(player_online('Connected players: NL_Cert_Client', 'NL_Cert_Client', legacy=True))
        self.assertTrue(player_online('Connected players: Other, NL_Cert_Client', 'NL_Cert_Client', legacy=True))
        for response in ('Connected players:', 'Connected players: NL_Cert_Client2',
                         'Connected players: NL_Cert_Client, NL_Cert_Client',
                         'Error: Connected players: NL_Cert_Client',
                         'Connected players: NL_Cert_Client\nUnknown command',
                         'There are 0/20 players online: NL_Cert_Client'):
            self.assertFalse(player_online(response, 'NL_Cert_Client', legacy=True))
        self.assertFalse(player_online('Connected players: NL_Cert_Client', 'NL_Cert_Client'))

    def test_console_shutdown_sends_eof_and_preserves_exit_code(self):
        for code in (0, 7):
            server = MatchingServer(self.root, 'java', 'cli', '1.21.9', 'forge', '59.0.5')
            server.process = subprocess.Popen([sys.executable, '-c',
                'import sys; sys.exit(int(sys.argv[1]) if sys.stdin.read() == "stop\\n" else 9)', str(code)],
                stdin=subprocess.PIPE)
            try:
                self.assertEqual(server.stop_gracefully(timeout=10), code == 0)
                self.assertTrue(server.process.stdin.closed)
                self.assertEqual(server.process.returncode, code)
                self.assertEqual(server.shutdown_reason, 'clean-exit' if code == 0 else 'nonzero-exit:7')
            finally:
                server.close()

    def test_legacy_world_ticks_from_nbt(self):
        path = self.root / 'level.dat'
        def data(ticks):
            return b'\x0a\x00\x00\x0a\x00\x04Data\x04\x00\x04Time' + struct.pack('>q', ticks) + b'\x00\x00'
        for tick in (120, 155):
            path.write_bytes(gzip.compress(data(tick)))
            self.assertEqual(read_legacy_world_time(path), tick)
        path.write_bytes(gzip.compress(data(-1)))
        with self.assertRaises(ValueError):
            read_legacy_world_time(path)
        path.write_bytes(gzip.compress(data(99)[:-1]))
        with self.assertRaises(ValueError):
            read_legacy_world_time(path)

    def test_private_console_shutdown_requires_clean_exit(self):
        # Real subprocess lifecycle regression, not a Minecraft certificate.
        for exit_code in (0, 7):
            with self.subTest(exit_code=exit_code):
                server = MatchingServer(self.root, 'java', 'cli', '1.14.4', 'vanilla', '')
                server.process = subprocess.Popen(
                    [sys.executable, '-c',
                     'import sys; sys.exit(int(sys.argv[1]) if sys.stdin.readline() == "stop\\n" else 9)',
                     str(exit_code)], stdin=subprocess.PIPE)
                try:
                    self.assertEqual(server.stop_gracefully(timeout=5), exit_code == 0)
                    self.assertEqual(server.process.returncode, exit_code)
                    self.assertFalse(server.stop_gracefully(timeout=1))  # no stale process
                finally:
                    server.close()

    @unittest.skipIf(sys.platform == 'win32', 'POSIX wrapper lifecycle')
    def test_posix_wrapper_private_console_shutdown_requires_clean_exit(self):
        # Exercise the production start/stop wiring with a small process fixture.
        # The stub boot and game_time are deliberately NOT game evidence.
        for exit_code in (0, 7):
            work = self.root / str(exit_code)
            java = work / 'jdk' / 'bin' / 'java'
            java.parent.mkdir(parents=True)
            java.write_text('#!/bin/sh\nprintf "%s\\n" "Starting minecraft server version 1.21.9" "Forge mod loading, version 59.0.5, for MC 1.21.9" "Done (1.0s)! For help, type help"\nread -r line || exit 9\n[ "$line" = stop ] || exit 9\nexit ' + str(exit_code) + '\n')
            java.chmod(0o700)
            server = MatchingServer(work, str(java), 'cli', '1.21.9', 'forge', '59.0.5', require_bridge=False)
            server.root.mkdir()
            (server.root / 'run.sh').write_text('#!/bin/bash\njava "$@"\n')
            server.entry = 'run.sh'
            try:
                with patch.object(server, 'game_time', return_value=42):
                    server.start(timeout=5)
                self.assertIsNotNone(server.process.stdin)
                self.assertEqual(server.stop_gracefully(timeout=5), exit_code == 0)
                self.assertEqual(server.process.returncode, exit_code)
            finally:
                server.close()

    def test_hung_console_shutdown_does_not_certify_forced_kill(self):
        from process_group import group_flags
        server = MatchingServer(self.root, 'java', 'cli', '1.14.4', 'vanilla', '')
        server.process = subprocess.Popen(
            [sys.executable, '-c', 'import sys,time; sys.stdin.readline(); time.sleep(20)'],
            stdin=subprocess.PIPE, **group_flags())
        try:
            self.assertFalse(server.stop_gracefully(timeout=0.2))
            self.assertIsNone(server.process.poll())
        finally:
            server.close()

    def test_receipt_is_published_only_after_complete_write(self):
        import os
        destination = self.root / 'receipt.json'
        payload = {'data': 'x' * 100000}
        real_link = os.link
        def observe_link(source, target):
            self.assertFalse(destination.exists())
            self.assertEqual(gate.read_json(source), payload)
            real_link(source, target)
        with patch.object(gate.os, 'link', side_effect=observe_link):
            gate.atomically_write(destination, payload)
        self.assertEqual(gate.read_json(destination), payload)
        self.assertEqual(list(self.root.glob('.live-receipt-*')), [])

    def test_receipt_never_overwrites_existing_file(self):
        destination = self.root / 'receipt.json'
        destination.write_text('existing', encoding='utf-8')
        with self.assertRaises(FileExistsError):
            gate.atomically_write(destination, {'data': 'new'})
        self.assertEqual(destination.read_text(encoding='utf-8'), 'existing')
        self.assertEqual(list(self.root.glob('.live-receipt-*')), [])

    def test_exact_server_bundle_pin_is_enforced(self):
        self.assertEqual(gate.load_pinned_bundle(self.args)[1], self.sha)
        self.entry['loaderVersion'] = 'latest'
        self.persist_pins()
        with self.assertRaisesRegex(RuntimeError, 'Версия загрузчика'):
            gate.load_pinned_bundle(self.args)

    def test_bundle_tampering_is_blocked(self):
        with self.zipped.open('ab') as handle:
            handle.write(b'tampered')
        with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
            gate.load_pinned_bundle(self.args)

    def test_directory_escape_blocked(self):
        self.entry['file'] = '../server.zip'
        self.persist_pins()
        with self.assertRaisesRegex(RuntimeError, 'закреплённое имя ZIP-файла'):
            gate.load_pinned_bundle(self.args)

    def test_loader_only_manifest_does_not_block_official_vanilla(self):
        self.args.loader = 'vanilla'
        self.args.loader_version = ''
        self.args.target = 'vanilla-1.20.1-linux-x64'
        self.assertEqual(gate.load_pinned_bundle(self.args), ('', '', '', ''))

    def test_missing_modded_distribution_is_blocked(self):
        self.args.pins = ''
        with self.assertRaisesRegex(RuntimeError, 'нужны закреплённые пакеты'):
            gate.load_pinned_bundle(self.args)

    def test_unmodified_default_bridge_policy_unchanged(self):
        server = MatchingServer(self.root, 'java', 'cli', '1.20.1', 'fabric', '0.16.10')
        self.assertTrue(server.requires_bridge)
        gate_server = MatchingServer(self.root, 'java', 'cli', '1.20.1', 'fabric', '0.16.10', require_bridge=False)
        self.assertFalse(gate_server.requires_bridge)

    def construct_fake_negative_fixture(self):
        # Доказательство намеренно подделано для проверки отклонения
        # вмешательства. Оно не поставляется как успешный результат совместимости.
        runtime = self.root / 'runtime'
        runtime.mkdir()
        ready = {'schema': 'launcher.compatibility-server-ready/0.52.4',
                 'targetId': self.args.target, 'minecraftVersion': '1.20.1',
                 'loader': 'fabric', 'loaderVersion': '0.16.10',
                 'port': 3333, 'serverPid': 1457,
                 'serverArtifactSha256': self.sha}
        witness = {'schema': 'launcher.compatibility-join-witness/0.52.4',
                   'targetId': self.args.target, 'minecraftVersion': '1.20.1',
                   'loader': 'fabric', 'loaderVersion': '0.16.10',
                   'port': 3333, 'serverPid': 1457,
                   'serverArtifactSha256': self.sha, 'username': 'NL_Cert_Client',
                   'joinedFromServerLog': True, 'playerOnlineViaRcon': True,
                   'tickBefore': 7, 'tickAfter': 8, 'joinedAtUnix': 1700000010}
        cert = {'status': 'passed', 'minecraftVersion': 'fabric-profile',
                'requiredJavaMajor': 17, 'detectedJavaMajor': 17,
                'matchingServer': '127.0.0.1', 'matchingServerPort': 3333,
                'success': True, 'classpathEntries': 8,
                'logPath': '/tmp/logs/runtime-vanilla-certification-fabric-profile-1700000000.log',
                'runtimeSeconds': 120}
        put(runtime / 'live-server-ready.json', ready)
        put(runtime / 'live-server-witness.json', witness)
        stopped = {'schema': 'launcher.compatibility-server-stopped/0.52.4',
                   'stoppedAfterLiveWitness': True, 'targetId': self.args.target,
                   'minecraftVersion': '1.20.1', 'loader': 'fabric',
                   'loaderVersion': '0.16.10', 'serverPid': 1457,
                   'serverPort': 3333, 'serverArtifactSha256': self.sha,
                   'serverLogSha256': hashlib.sha256(b'NL_Cert_Client joined the game\n').hexdigest()}
        put(runtime / 'live-server-stopped.json', stopped)
        put(runtime / 'fabric-certification.json', cert)
        (runtime / 'matching-server.log').write_text('NL_Cert_Client joined the game\n')
        for name in ('live-server-ready.json', 'live-server-witness.json',
                     'live-server-stopped.json'):
            evidence_file = runtime / name
            value = gate.read_json(evidence_file)
            value.update(gate.run_binding())
            put(evidence_file, value)
        args = SimpleNamespace(runtime=str(runtime), target=self.args.target,
                               minecraft='1.20.1', loader='fabric',
                               loader_version='0.16.10', profile='fabric-profile', java_major=17)
        return runtime, args

    def test_negative_fixture_validation_binds_actual_file_bytes(self):
        runtime, args = self.construct_fake_negative_fixture()
        self.assertEqual(gate.verify(args), 0)  # изолированный тестовый набор для парсера, не настоящая игра
        result = gate.read_json(runtime / 'live-join.json')
        self.assertEqual(result['serverLogSha256'], gate.file_sha256(runtime / 'matching-server.log'))
        self.assertEqual(result['clientCertificationSha256'], gate.file_sha256(runtime / 'fabric-certification.json'))

    def test_inconclusive_probe_requires_independent_multiplayer_witness(self):
        runtime, args = self.construct_fake_negative_fixture()
        cert = gate.read_json(runtime / 'fabric-certification.json')
        cert['status'] = 'inconclusive'
        put(runtime / 'fabric-certification.json', cert)
        self.assertEqual(gate.verify(args), 0)
        (runtime / 'live-join.json').unlink()
        witness = gate.read_json(runtime / 'live-server-witness.json')
        witness['playerOnlineViaRcon'] = False
        put(runtime / 'live-server-witness.json', witness)
        with self.assertRaisesRegex(RuntimeError, 'не подтвердили реальное подключение клиента'):
            gate.verify(args)

    def test_proxy_must_bind_client_to_original_server(self):
        runtime, args = self.construct_fake_negative_fixture()
        args.loader = 'vanilla'; args.loader_version = ''; args.minecraft = '1.19'
        for name in ('live-server-ready.json', 'live-server-witness.json', 'live-server-stopped.json'):
            doc = gate.read_json(runtime / name)
            doc.update(loader='vanilla', loaderVersion='', minecraftVersion=args.minecraft)
            put(runtime / name, doc)
        cert = gate.read_json(runtime / 'fabric-certification.json')
        cert.update(matchingServerPort=4444, minecraftVersion=args.minecraft,
                    logPath=f"/tmp/logs/runtime-vanilla-certification-{args.minecraft}-1700000000.log")
        args.profile = args.minecraft
        put(runtime / 'vanilla-certification.json', cert)
        proxy = {'schemaVersion':'1.0', 'status':'released', 'minecraftVersion':args.minecraft, 'profileId':args.profile,
                 'atlasReady':True, 'backendConnected':True, 'listenHost':'127.0.0.1',
                 'backendHost':'127.0.0.1', 'listenPort':4444, 'backendPort':3334}
        put(runtime / 'resource-ready-proxy.json', proxy)
        with self.assertRaisesRegex(RuntimeError, 'барьера ресурсов'):
            gate.verify(args)
        proxy['backendPort'] = 3333
        put(runtime / 'resource-ready-proxy.json', proxy)
        self.assertEqual(gate.verify(args), 0)
        live = gate.read_json(runtime / 'live-join.json')
        self.assertEqual(live['serverPort'], 3333)
        self.assertEqual(live['clientConnectPort'], 4444)
        self.assertEqual(live['resourceGateSha256'], gate.file_sha256(runtime / 'resource-ready-proxy.json'))

    def test_modded_proxy_requires_exact_profile_and_live_witness(self):
        runtime, args = self.construct_fake_negative_fixture()
        cert_path = runtime / 'fabric-certification.json'
        cert = gate.read_json(cert_path)
        cert.update(matchingServerPort=4444, status='inconclusive', timedOut=True, success=False)
        put(cert_path, cert)
        proxy = {'schemaVersion':'1.0', 'status':'released', 'minecraftVersion':args.minecraft,
                 'profileId':'wrong-profile', 'atlasReady':True, 'backendConnected':True,
                 'listenHost':'127.0.0.1', 'backendHost':'127.0.0.1', 'listenPort':4444, 'backendPort':3333}
        p = runtime / 'resource-ready-proxy.json'
        put(p, proxy)
        with self.assertRaisesRegex(RuntimeError, 'барьера ресурсов'):
            gate.verify(args)
        proxy['profileId'] = args.profile
        put(p, proxy)
        self.assertEqual(gate.verify(args), 0)
        live = gate.read_json(runtime / 'live-join.json')
        self.assertEqual(live['clientConnectPort'], 4444)
        self.assertEqual(live['resourceGateSha256'], gate.file_sha256(p))
        (runtime / 'live-join.json').unlink()
        cert.update(status='failed', timedOut=False, exitCode=255)
        put(cert_path, cert)
        with self.assertRaisesRegex(RuntimeError, 'не был направлен'):
            gate.verify(args)

    def test_forge_resource_gate_exact_targets(self):
        for version in ('1.14.2', '1.14.3', '1.14.4'):
            with self.subTest(version=version):
                runtime, args = self.construct_fake_negative_fixture()
                args.loader = 'forge'
                args.minecraft = version
                args.loader_version = '26.0.63'
                args.target = f'forge-{version}-linux-x64'
                args.profile = f'{version}-forge-{args.loader_version}'
                for name in ('live-server-ready.json', 'live-server-witness.json', 'live-server-stopped.json'):
                    p = runtime / name
                    doc = gate.read_json(p)
                    doc.update(loader=args.loader, loaderVersion=args.loader_version,
                               minecraftVersion=version, targetId=args.target)
                    put(p, doc)
                cert = gate.read_json(runtime / 'fabric-certification.json')
                cert.update(matchingServerPort=4444, minecraftVersion=args.profile,
                            logPath=f'/tmp/logs/runtime-vanilla-certification-{args.profile}-1700000000.log',
                            status='inconclusive', timedOut=True, success=False)
                put(runtime / 'forge-certification.json', cert)
                p = runtime / 'resource-ready-proxy.json'
                if p.exists():
                    p.unlink()
                if version in ('1.14.2', '1.14.3'):
                    with self.assertRaisesRegex(RuntimeError, 'барьера ресурсов'):
                        gate.verify(args)
                proxy = {'schemaVersion':'1.0', 'status':'released', 'minecraftVersion':version,
                         'profileId':args.profile, 'atlasReady':True, 'backendConnected':True,
                         'listenHost':'127.0.0.1', 'backendHost':'127.0.0.1',
                         'listenPort':4444, 'backendPort':3334}
                put(p, proxy)
                with self.assertRaisesRegex(RuntimeError, 'барьера ресурсов'):
                    gate.verify(args)
                proxy['backendPort'] = 3333
                put(p, proxy)
                if version == '1.14.4':
                    with self.assertRaisesRegex(RuntimeError, 'барьера ресурсов'):
                        gate.verify(args)
                else:
                    self.assertEqual(gate.verify(args), 0)
                    live = gate.read_json(runtime / 'live-join.json')
                    self.assertEqual(live['clientConnectPort'], 4444)
                    self.assertEqual(live['resourceGateSha256'], gate.file_sha256(p))
                    (runtime / 'live-join.json').unlink()
                # construct_fake_negative_fixture uses one shared fixture directory.
                shutil.rmtree(runtime)

    def test_failed_probe_rejected_even_with_online_witness(self):
        runtime, args = self.construct_fake_negative_fixture()
        cert = gate.read_json(runtime / 'fabric-certification.json')
        cert['status'] = 'failed'
        put(runtime / 'fabric-certification.json', cert)
        with self.assertRaisesRegex(RuntimeError, 'не был направлен'):
            gate.verify(args)

    def test_witness_from_first_failed_attempt_cannot_certify_retry(self):
        runtime, args = self.construct_fake_negative_fixture()
        cert_path = runtime / 'fabric-certification.json'
        cert = gate.read_json(cert_path)
        cert['status'] = 'inconclusive'
        cert['logPath'] = 'C:/logs/runtime-vanilla-certification-fabric-profile-1700000060.log'
        put(cert_path, cert)
        with self.assertRaisesRegex(RuntimeError, 'другому запуску клиента'):
            gate.verify(args)
        witness_path = runtime / 'live-server-witness.json'
        witness = gate.read_json(witness_path)
        witness['joinedAtUnix'] = 1700000070
        put(witness_path, witness)
        self.assertEqual(gate.verify(args), 0)

    def test_false_online_witness_blocked(self):
        runtime, args = self.construct_fake_negative_fixture()
        witness = gate.read_json(runtime / 'live-server-witness.json')
        witness['playerOnlineViaRcon'] = False
        put(runtime / 'live-server-witness.json', witness)
        with self.assertRaisesRegex(RuntimeError, 'не подтвердили реальное подключение клиента'):
            gate.verify(args)

    def test_wrong_java_or_client_port_blocked(self):
        runtime, args = self.construct_fake_negative_fixture()
        args.java_major = 21
        with self.assertRaisesRegex(RuntimeError, 'JVM'):
            gate.verify(args)
        args.java_major = 17
        cert = gate.read_json(runtime / 'fabric-certification.json')
        cert['matchingServerPort'] = 5555
        put(runtime / 'fabric-certification.json', cert)
        with self.assertRaisesRegex(RuntimeError, 'не был направлен'):
            gate.verify(args)

    def test_replayed_ci_run_identity_blocked(self):
        runtime, args = self.construct_fake_negative_fixture()
        original = gate.read_json(runtime / 'live-server-ready.json')
        original['ciRunId'] = 'a-previous-CI-run'
        put(runtime / 'live-server-ready.json', original)
        with self.assertRaisesRegex(RuntimeError, 'повторно использовано'):
            gate.verify(args)

    def test_stale_world_ticks_blocked(self):
        runtime, args = self.construct_fake_negative_fixture()
        witness = gate.read_json(runtime / 'live-server-witness.json')
        witness['tickAfter'] = 7
        put(runtime / 'live-server-witness.json', witness)
        with self.assertRaisesRegex(RuntimeError, 'не изменилось'):
            gate.verify(args)


if __name__ == '__main__':
    unittest.main()
