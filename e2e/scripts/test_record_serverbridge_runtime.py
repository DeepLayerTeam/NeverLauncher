"""Автономные отрицательные сценарии для сборщика свидетельств живого Docker.

Имитированные ответы Docker используются ТОЛЬКО для проверки блокировки при ошибке; их никогда
нельзя подавать как сертификаты Runtime.
"""

import importlib.util
import json
import socket
import subprocess
import sys
import threading
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SOURCE = Path(__file__).with_name("record-serverbridge-runtime.py")
spec = importlib.util.spec_from_file_location(
    "record_serverbridge_runtime_04113", SOURCE
)
rec = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rec)


class RecorderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.runtime = Path(self.temp.name)
        for suffix in ("allow", "deny"):
            (self.runtime / f"probe-velocity-e2e-p3-{suffix}.txt").write_text(
                "probe host=127.0.0.1 port=25570 username=E2EPlayer responseBytes=0 terminal=reset"
            )
        self.artifact = self.runtime / "bridge.jar"
        self.artifact.write_bytes(b"actual-test-jar")
        self.recorded = []

    def docker(self, argv, **kwargs):
        self.recorded.append(argv)
        if argv[1] == "inspect":
            payload = [
                {
                    "State": {
                        "Running": True,
                        "Pid": 123,
                        "Health": {"Status": "healthy"},
                        "StartedAt": "2026-10-31T01:00:00Z",
                    },
                    "Image": "sha256:" + "b" * 64,
                    "Id": "a" * 64,
                }
            ]
            return mock.Mock(stdout=json.dumps(payload), stderr="", returncode=0)
        if argv[1] == "top":
            return mock.Mock(stdout="PID COMMAND\n555 java\n", stderr="", returncode=0)
        if argv[1] == "exec":
            return mock.Mock(
                stdout="", stderr='openjdk version "21.0.12"\n', returncode=0
            )
        if argv[1] == "logs":
            return mock.Mock(
                stdout="",
                stderr="Launcher Velocity Bridge: связь установлена; heartbeat=true serverId=velocity-e2e-p3\n"
                "launcher.join.allowed username=E2EPlayer\n"
                "launcher.join.denied username=E2EPlayer\n",
                returncode=0,
            )
        raise AssertionError(argv)

    def test_live_docker_invoked_and_evidence_hashed(self):
        with mock.patch.object(rec.subprocess, "run", side_effect=self.docker):
            proof = rec.record(
                "velocity",
                "velocity-e2e-p3",
                25570,
                "E2EPlayer",
                self.runtime,
                "a" * 64,
                "0.41.13",
                artifact=self.artifact,
            )
        self.assertEqual(proof["runtime"]["hostJavaPid"], 555)
        self.assertEqual(proof["runtime"]["javaMajor"], 21)
        self.assertEqual(proof["bridgeJarSha256"], rec.digest(self.artifact))
        self.assertEqual(len(self.recorded), 4)
        self.assertEqual(proof["observations"]["denyAfterRevocation"], True)

    def test_actual_probe_output_matches_recorder_contract(self):
        # Exercise the actual probe executable against a local TCP peer, not
        # a separately hard-coded representation of its stdout.
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(8)
            port = listener.getsockname()[1]
            def peer():
                with listener.accept()[0] as connection:
                    connection.settimeout(5)
                    connection.recv(4096)
            worker = threading.Thread(target=peer, daemon=True)
            worker.start()
            result = subprocess.run(
                [sys.executable, str(SOURCE.with_name("minecraft-login-probe.py")),
                 "--port", str(port), "--username", "E2EPlayer"],
                capture_output=True, text=True, timeout=10, check=True,
            )
            worker.join(timeout=8)
            self.assertFalse(worker.is_alive())
        # Use the same fail-closed parser as the recorder, including its
        # endpoint and terminal-state validation, not a retired regex.
        self.assertTrue(rec.probe_matches(result.stdout, port, "E2EPlayer"), result.stdout)
        self.assertFalse(rec.probe_matches(result.stdout, port + 1 if port < 65535 else port - 1, "E2EPlayer"))
        self.assertFalse(rec.probe_matches(result.stdout, port, "OtherPlayer"))

    def test_probe_wrong_player_or_port_rejected(self):
        for port, player in ((25571, "E2EPlayer"), (25570, "OtherPlayer")):
            with self.subTest(port=port, player=player):
                (self.runtime / "probe-velocity-e2e-p3-deny.txt").write_text(
                    f"probe host=127.0.0.1 port={port} username={player} responseBytes=0 terminal=reset"
                )
                with mock.patch.object(rec.subprocess, "run", side_effect=self.docker):
                    with self.assertRaisesRegex(ValueError, "сетевой проверки deny"):
                        rec.record("velocity", "velocity-e2e-p3", 25570, "E2EPlayer",
                                   self.runtime, "a" * 64, "0.41.13", artifact=self.artifact)

    def test_missing_docker_java_process_is_a_failure(self):
        def no_java(argv, **kwargs):
            value = self.docker(argv, **kwargs)
            if argv[1] == "top":
                value.stdout = "PID COMMAND\n555 sh\n"
            return value

        with mock.patch.object(rec.subprocess, "run", side_effect=no_java):
            with self.assertRaisesRegex(ValueError, "один активный процесс Java"):
                rec.record(
                    "velocity",
                    "velocity-e2e-p3",
                    25570,
                    "E2EPlayer",
                    self.runtime,
                    "a" * 64,
                    "0.41.13",
                    artifact=self.artifact,
                )

    def test_unhealthy_container_rejected(self):
        def unhealthy(argv, **kwargs):
            value = self.docker(argv, **kwargs)
            if argv[1] == "inspect":
                data = json.loads(value.stdout)
                data[0]["State"]["Health"]["Status"] = "unhealthy"
                value.stdout = json.dumps(data)
            return value

        with mock.patch.object(rec.subprocess, "run", side_effect=unhealthy):
            with self.assertRaisesRegex(ValueError, "неисправном состоянии"):
                rec.record(
                    "velocity",
                    "velocity-e2e-p3",
                    25570,
                    "E2EPlayer",
                    self.runtime,
                    "a" * 64,
                    "0.41.13",
                    artifact=self.artifact,
                )

    def test_missing_revocation_evidence_rejected(self):
        def missing_deny(argv, **kwargs):
            value = self.docker(argv, **kwargs)
            if argv[1] == "logs":
                value.stderr = "Launcher Velocity Bridge: связь установлена; heartbeat=true serverId=velocity-e2e-p3\nlauncher.join.allowed username=E2EPlayer\n"
            return value

        with mock.patch.object(rec.subprocess, "run", side_effect=missing_deny):
            with self.assertRaisesRegex(
                ValueError, "последовательность разрешения и отказа после отзыва"
            ):
                rec.record(
                    "velocity",
                    "velocity-e2e-p3",
                    25570,
                    "E2EPlayer",
                    self.runtime,
                    "a" * 64,
                    "0.41.13",
                    artifact=self.artifact,
                )


if __name__ == "__main__":
    unittest.main()
