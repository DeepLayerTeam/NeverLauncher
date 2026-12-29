#!/usr/bin/env python3
"""Регрессионные тесты; синтетические сообщения никогда не подтверждают реальный игровой процесс."""

import hashlib
import gzip
import io
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from staged_matching import (
    MatchingServer,
    GameplayObserver,
    Rcon,
    safe_bundle_extract,
    verify_matching_server,
    player_online,
    parse_position,
    parse_gametime,
    changed_position,
)

VERSION = "1.21.1"
BOOT = '[Server thread/INFO]: Starting minecraft server version 1.21.1\n[Server thread/INFO]: Done (2.11s)! For help, type "help"\n'


class MatchingValidationTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == 'win32', 'POSIX executable fixture')
    def test_server_wrapper_uses_target_java_instead_of_build_tool_java(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            java = root/'jdk8'/'jre'/'bin'/'java'
            java.parent.mkdir(parents=True)
            java.write_text('#!/bin/sh\nexit 0\n')
            java.chmod(0o700)
            server = MatchingServer(root, str(java), 'cli', '1.12.2', 'forge', '14.23.5.2864')
            with patch.dict(os.environ, {'JAVA_HOME': '/tooling/java21', 'PATH': '/tooling/java21/bin'}):
                env = server.server_environment()
                self.assertEqual(env['JAVA_HOME'], str(java.parent.parent))
                self.assertEqual(env['PATH'].split(os.pathsep), [str(java.parent), '/tooling/java21/bin'])
                self.assertEqual(os.environ['JAVA_HOME'], '/tooling/java21')
            server.java = str(root/'missing'/'bin'/'java')
            with self.assertRaisesRegex(RuntimeError, 'Java сервера недоступен'):
                server.server_environment()

    def test_no_tcp_or_join_marker_can_prove_server(self):
        for message in [
            "",
            "joined the game",
            "Listening on 127.0.0.1:25565",
            'Starting minecraft server version 1.20.1\nDone (2.1s)! For help, type "help"',
        ]:
            with self.assertRaises(RuntimeError, msg=message):
                verify_matching_server(message, VERSION, "vanilla")

    def test_real_server_boot_loader_and_bridge_are_required(self):
        self.assertTrue(verify_matching_server(BOOT, VERSION, "vanilla"))
        with self.assertRaisesRegex(RuntimeError, "Загрузчик или версия сервера"):
            verify_matching_server(BOOT, VERSION, "fabric", "0.16.10", True)
        log = (
            BOOT
            + "[INFO] Fabric Loader 0.16.10\nLauncher Fabric Server Bridge 0.34.4 enabled\n"
        )
        self.assertTrue(
            verify_matching_server(log, VERSION, "fabric", "0.16.10", True, "0.34.4")
        )
        with self.assertRaisesRegex(RuntimeError, "ServerBridge"):
            verify_matching_server(
                BOOT + "[INFO] Fabric Loader 0.16.10\n",
                VERSION,
                "fabric",
                "0.16.10",
                True,
                "0.34.4",
            )
        with self.assertRaisesRegex(RuntimeError, "критической ошибки"):
            verify_matching_server(
                log + "Exception in server tick loop",
                VERSION,
                "fabric",
                "0.16.10",
                True,
                "0.34.4",
            )

    def test_forge_startup_evidence_from_real_ci_formats(self):
        cases = (
            ("forge", "1.7.10", "10.13.4.1614-1.7.10", "[11:07:56] [main/INFO] [FML]: Forge Mod Loader version 7.99.40.1614 for Minecraft 1.7.10 loading\n[11:07:59] [Server thread/INFO] [FML]: MinecraftForge v10.13.4.1614 Initialized"),
            ("forge", "1.12.2", "14.23.5.2864", "[11:08:15] [main/INFO] [FML]: Forge Mod Loader version 14.23.5.2864 for Minecraft 1.12.2 loading\n[11:08:19] [Server thread/INFO] [FML]: MinecraftForge v14.23.5.2864 Initialized"),
            ("forge", "1.20.1", "47.4.32", "[main/INFO]: Loading net.minecraftforge.fml\n[11:28:32] [modloading-worker-0/INFO] [ne.mi.co.ForgeMod/FORGEMOD]: Forge mod loading, version 47.4.32, for MC 1.20.1 with MCP 20230612.114412\n[11:28:32] [modloading-worker-0/INFO] [ne.mi.co.MinecraftForge/FORGE]: MinecraftForge v47.4.32 Initialized"),
            ("neoforge", "1.20.1", "1.20.1-47.1.106", "\x1b[32m[main/WARN]: libraries/net/neoforged/fancymodloader/core/47.2.2/core-47.2.2.jar\x1b[m\n[11:36:18] [modloading-worker-0/INFO] [ne.mi.co.ForgeMod/FORGEMOD]: NeoForge mod loading, version 47.1.106, for MC 1.20.1 with MCP 20230612.114412\n[11:36:18] [modloading-worker-0/INFO] [ne.mi.co.MinecraftForge/FORGE]: NeoForge v47.1.106 Initialized"),
            ("neoforge", "26.2", "26.2.0.95", "[main/INFO]: Starting FancyModLoader version 11.0.16\n[03:20:54] [modloading-worker-0/INFO] [ne.ne.ne.co.NeoForgeMod/NEOFORGE-MOD]: NeoForge mod loading, version 26.2.0.95, for MC 26.2"),
        )
        for loader, mc, version, marker in cases:
            with self.subTest(loader=loader, mc=mc):
                boot = BOOT.replace(VERSION, mc)
                self.assertTrue(verify_matching_server(marker + "\n" + boot, mc, loader, version))
                with self.assertRaises(RuntimeError):
                    verify_matching_server(marker + "\n" + boot, mc, loader, version + ".1")
                with self.assertRaises(RuntimeError):
                    verify_matching_server("[INFO]: downloading " + loader + "-" + version + ".jar\n" + boot, mc, loader, version)
        with self.assertRaises(RuntimeError):
            verify_matching_server(BOOT + "Forge mod loading, version 52.1.0, for MC 1.21.1\nMinecraftForge v52.1.1 Initialized\n", VERSION, "forge", "52.1.0")
        with self.assertRaises(RuntimeError):
            verify_matching_server(BOOT + "Forge mod loading, version 52.1.0, for MC 1.21.2\n", VERSION, "forge", "52.1.0")
        with self.assertRaises(RuntimeError):
            verify_matching_server(BOOT + "MinecraftForge v52.1.0 Initialized\n", VERSION, "neoforge", "52.1.0")

    def test_rcon_result_requires_enumerated_online_player_and_world(self):
        self.assertFalse(player_online("Client joined the game", "NL_Cert_Client"))
        self.assertFalse(
            player_online(
                "There are 0 of a max of 20 players online:", "NL_Cert_Client"
            )
        )
        self.assertTrue(
            player_online(
                "There are 1 of a max of 20 players online: NL_Cert_Client",
                "NL_Cert_Client",
            )
        )
        self.assertFalse(
            player_online(
                "There are 1 of a max of 20 players online: NL_Cert_Client_Other",
                "NL_Cert_Client",
            )
        )
        self.assertEqual(
            parse_position(
                "NL_Cert_Client has the following entity data: [7.5d, 64.0d, -8.125d]"
            ),
            (7.5, 64, -8.125),
        )
        self.assertEqual(parse_gametime("The time is 10440"), 10440)
        self.assertFalse(changed_position((0, 64, 0), (0, 64, 0)))
        self.assertTrue(changed_position((0, 64, 0), (0, 64, -2)))
        for message in ("Player joined the game", "The time is never"):
            with self.assertRaises(RuntimeError):
                parse_gametime(message)

    def test_legacy_time_fallback_reads_actual_persisted_total_ticks(self):
        with tempfile.TemporaryDirectory() as d:
            for version in ("1.2.5", "1.7.10", "1.8", "1.13.2"):
                with self.subTest(version=version):
                    server = MatchingServer(d, "java", "nl", version, "vanilla", "")
                    world = server.root / "world"
                    world.mkdir(parents=True, exist_ok=True)
                    path = world / "level.dat"
                    tick = 720

                    def query(command):
                        nonlocal tick
                        if command == "time query gametime":
                            return "Unexpected legacy time response"
                        self.assertEqual(command, "save-all")
                        tick += 20
                        path.write_bytes(gzip.compress(
                            b"\x0a\x00\x00\x0a\x00\x04Data\x04\x00\x04Time"
                            + struct.pack(">q", tick) + b"\x00\x00"))
                        return "Forcing save..\nSave complete." if version == "1.2.5" else "Saving...\nSaved the world"

                    server.rcon = Mock()
                    server.rcon.query.side_effect = query
                    self.assertEqual(server.game_time(), 740)
                    self.assertEqual(server.game_time(), 760)
                    # No wall-clock, stale JSON, or client log substitutes for a real save.
                    server.rcon.query.side_effect = None
                    server.rcon.query.return_value = "Saving..."
                    with patch("staged_matching.time.monotonic", side_effect=[0, 6]):
                        with self.assertRaisesRegex(RuntimeError, "не подтвердил сохранение"):
                            server.game_time()

    def test_historical_empty_authenticated_ack_still_requires_fresh_real_world(self):
        for version in ("1.0", "1.1", "1.2.1", "1.2.2", "1.2.3", "1.2.4", "1.2.5"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as d:
                server = MatchingServer(d, "java", "nl", version, "vanilla", "")
                path = server.root / "world" / "level.dat"
                path.parent.mkdir(parents=True)
                tick = 100

                def save(command):
                    nonlocal tick
                    self.assertEqual(command, "save-all")
                    tick += 20
                    path.write_bytes(gzip.compress(
                        b"\x0a\x00\x00\x0a\x00\x04Data\x04\x00\x04Time"
                        + struct.pack(">q", tick) + b"\x00\x00"))
                    return "" if tick == 120 else "Forcing save.."

                server.rcon = Mock()
                server.rcon.query.side_effect = save
                self.assertEqual(server.saved_world_time(), 120)
                self.assertEqual(server.saved_world_time(), 140)
                server.rcon.query.side_effect = None
                for response in ("", "Forcing save.."):
                    server.rcon.query.return_value = response
                    with patch("staged_matching.time.monotonic", side_effect=[0, 6]):
                        with self.assertRaisesRegex(RuntimeError, "нового состояния мира"):
                            server.saved_world_time()
                server.rcon.query.return_value = "Unknown command"
                with self.assertRaisesRegex(RuntimeError, "через RCON"):
                    server.saved_world_time()
                server.rcon.query.side_effect = PermissionError("RCON authentication rejected")
                with self.assertRaises(PermissionError):
                    server.saved_world_time()
        with tempfile.TemporaryDirectory() as d:
            for version, loader in (("1.3.1", "vanilla"), ("1.2.1", "forge")):
                other = MatchingServer(d, "java", "nl", version, loader, "")
                other.rcon = Mock()
                other.rcon.query.return_value = ""
                with self.assertRaisesRegex(RuntimeError, "через RCON"):
                    other.saved_world_time()

    def test_100_exact_historical_boot_version(self):
        log = 'Starting minecraft server version 1.0.0\nDone (361812381ns)! For help, type "help"'
        self.assertTrue(verify_matching_server(log, "1.0", "vanilla"))
        for version, loader in (("1.1", "vanilla"), ("1.0", "forge")):
            with self.assertRaisesRegex(RuntimeError, "точная версия"):
                verify_matching_server(log, version, loader)
        with self.assertRaisesRegex(RuntimeError, "точная версия"):
            verify_matching_server(log.replace("1.0.0", "1.0.1"), "1.0", "vanilla")
        with self.assertRaisesRegex(RuntimeError, "критической ошибки"):
            verify_matching_server(log + "\n2026-12-29 17:53:36 [SEVERE] Unexpected exception\njava.lang.NullPointerException", "1.0", "vanilla")

    def test_no_legacy_fallback_for_modern_or_modded_server_or_auth_failure(self):
        with tempfile.TemporaryDirectory() as d:
            for version, loader in (("1.14", "vanilla"), ("1.12.2", "forge"), ("26.3", "vanilla")):
                with self.subTest(version=version, loader=loader):
                    server = MatchingServer(d, "java", "nl", version, loader, "")
                    server.rcon = Mock()
                    server.rcon.query.return_value = "Invalid time response"
                    with self.assertRaisesRegex(RuntimeError, "не подтвердил продвижение"):
                        server.game_time()
                    server.rcon.query.assert_called_once_with("time query gametime")
            server = MatchingServer(d, "java", "nl", "1.8", "vanilla", "")
            server.rcon = Mock()
            server.rcon.query.side_effect = PermissionError("RCON authentication rejected")
            with self.assertRaises(PermissionError):
                server.game_time()
            server.rcon.query.assert_called_once_with("time query gametime")

    def test_versions_use_valid_normal_world_generator(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            bundle = base / "server.zip"
            with zipfile.ZipFile(bundle, "w") as archive:
                archive.writestr("server.jar", b"server package fixture")
            digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
            for version in ("1.0", "1.1", "1.2.1", "1.17", "1.17.1", "1.18"):
                root = base / version
                root.mkdir()
                server = MatchingServer(root, "java", "nl", version, "vanilla", "",
                                        bundle=str(bundle), bundle_sha=digest)
                server.prepare()
                props = dict(line.split("=", 1) for line in (server.root / "server.properties").read_text().splitlines())
                self.assertEqual(props["level-type"], "default" if version == "1.0" or version.startswith("1.17") else "flat")
                self.assertEqual(props.get("level-seed"), "3" if version == "1.0" else "1" if version.startswith("1.17") else None)
                self.assertEqual(props["server-ip"], "127.0.0.1")

    def test_pinned_distribution_and_zip_traversal(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            good = root / "server.zip"
            with zipfile.ZipFile(good, "w") as archive:
                archive.writestr("server.jar", b"exact jar bytes")
            target = root / "server"
            target.mkdir()
            safe_bundle_extract(good, target)
            self.assertEqual((target / "server.jar").read_bytes(), b"exact jar bytes")
            evil = root / "evil.zip"
            with zipfile.ZipFile(evil, "w") as archive:
                archive.writestr("../escape.jar", b"bad")
            with self.assertRaises(ValueError):
                safe_bundle_extract(evil, target)
            self.assertFalse((root / "escape.jar").exists())
            srv = MatchingServer(root, "java", "nl", VERSION, "fabric", "0.16.10")
            with self.assertRaisesRegex(RuntimeError, "полный закреплённый комплект сервера"):
                srv.prepare()

    def test_missing_binaries_and_pinned_server_hash_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            bundle = root / "server.zip"
            with zipfile.ZipFile(bundle, "w") as archive:
                archive.writestr("server.jar", b"example bytes")
            srv = MatchingServer(
                root, "java", "nl", VERSION, "vanilla", "", str(bundle), "0" * 64
            )
            with self.assertRaisesRegex(ValueError, "не соответствует закреплённой"):
                srv.prepare()

    def test_fake_join_with_no_player_position_or_client_action_not_pass(self):
        class FakeServer:
            minecraft = VERSION
            loader_version = ""
            bridge_version = ""
            requires_bridge = False
            artifact_sha = "0" * 64
            port = 25565
            process = type("Process", (), {"pid": 1, "poll": lambda _: None})()
            rcon = type(
                "RconFake",
                (),
                {
                    "query": lambda _, cmd: (
                        "There are 1 of a max of 20 players online: NL_Cert_Client"
                    )
                },
            )()

            def log_text(self):
                return BOOT + "NL_Cert_Client joined the game"

        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "logs").mkdir()
            (p / "logs" / "latest.log").write_text("Connecting to server")
            observer = GameplayObserver(
                FakeServer(),
                p,
                sys.executable,
                "vanilla",
                "NL_Cert_Client",
                p / "output",
                "run-01",
                0,
            )
            observer.root_pid = 1
            observer.tick()
            self.assertNotEqual(observer.status, "passed")
            self.assertFalse(observer.action_sent)
            self.assertFalse(
                observer.evidence()["serverJoinAndOnline"]
                and observer.evidence()["clientInputSent"]
            )

    def test_actual_world_observation_requires_movement_and_ticks(self):
        class FakeRcon:
            def __init__(self, movement=True):
                self.move = movement
                self.positions = 0
                self.times = 0

            def query(self, query):
                if query == "list":
                    return "There are 1 of a max of 20 players online: NL_Cert_Client"
                if query.startswith("data get entity"):
                    self.positions += 1
                    x = 0 if self.positions == 1 or not self.move else 2
                    return f"NL_Cert_Client has the following entity data: [{x}.0d, 64.0d, 0.0d]"
                if query == "time query gametime":
                    self.times += 1
                    return f"The time is {1000 + self.times * 20}"
                raise ValueError(query)

        class FakeServer:
            minecraft = VERSION
            loader_version = ""
            bridge_version = ""
            requires_bridge = False
            artifact_sha = "0" * 64
            port = 25565
            process = type("Process", (), {"pid": 1, "poll": lambda _: None})()

            def __init__(self, movement):
                self.rcon = FakeRcon(movement)

            def log_text(self):
                return BOOT + "NL_Cert_Client joined the game"

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "logs").mkdir()
            (root / "logs" / "latest.log").write_text("Connecting to server 127.0.0.1")
            for moves in (True, False):
                observer = GameplayObserver(
                    FakeServer(moves),
                    root,
                    sys.executable,
                    "vanilla",
                    "NL_Cert_Client",
                    root / ("yes" if moves else "no"),
                    "run",
                    0,
                )
                observer.root_pid = 12

                def test_cmd(args, *rest):
                    return ""

                with (
                    patch(
                        "staged_matching.find_window", return_value=("0x1234", 42)
                    ),
                    patch("staged_matching.command", side_effect=test_cmd),
                    patch("staged_matching.time.sleep", return_value=None),
                    patch.object(
                        GameplayObserver,
                        "screenshot",
                        side_effect=lambda wid, name: name,
                    ),
                ):
                    observer.tick()
                    observer.last_probe -= 4
                    observer.action_time -= 4
                    observer.tick()
                self.assertEqual(observer.status, "passed" if moves else "pending")
                self.assertTrue(observer.joined)
                self.assertTrue(observer.action_sent)
                self.assertEqual(observer.ticks_after > observer.ticks_before, True)
                self.assertEqual(observer.first_frame != observer.last_frame, True)

    def test_real_source_rcon_auth_and_query(self):
        with socket.socket() as listen:
            listen.bind(("127.0.0.1", 0))
            listen.listen(1)
            port = listen.getsockname()[1]
            err = []

            def run():
                try:
                    conn, _ = listen.accept()
                    with conn:

                        def pkt():
                            n = struct.unpack("<i", Rcon.recv_exact(conn, 4))[0]
                            return Rcon.recv_exact(conn, n)

                        auth = pkt()
                        self.assertIn(b"password", auth)
                        conn.sendall(
                            struct.pack("<i", 10) + struct.pack("<ii", 5, 0) + b"\0\0"
                        )
                        conn.sendall(
                            struct.pack("<i", 10) + struct.pack("<ii", 5, 2) + b"\0\0"
                        )
                        query = pkt()
                        self.assertIn(b"time query gametime", query)
                        body = struct.pack("<ii", 6, 0) + b"The time is 1234\0\0"
                        conn.sendall(struct.pack("<i", len(body)) + body)
                except Exception as exc:
                    err.append(exc)

            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.assertEqual(
                parse_gametime(Rcon(port, "password").query("time query gametime")),
                1234,
            )
            thread.join(2)
            self.assertFalse(err)


if __name__ == "__main__":
    unittest.main()
