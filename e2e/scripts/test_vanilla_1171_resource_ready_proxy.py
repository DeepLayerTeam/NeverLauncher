#!/usr/bin/env python3
"""Интеграционная регрессия строгой проверки готовности ресурсов; игровая сеть не требуется."""

import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

SCRIPT = Path(__file__).with_name("vanilla-1171-resource-ready-proxy.py")


class ResourceReadyProxyTests(unittest.TestCase):
    def test_waits_until_atlas_ready_1171(self):
        self.assert_gate_forwards_after_atlas('1.17.1')

    def test_waits_until_atlas_ready_119(self):
        self.assert_gate_forwards_after_atlas('1.19')

    def test_modded_waits_for_exact_profile_and_final_atlas(self):
        self.assert_gate_forwards_after_atlas('1.18.2', profile='quilt-loader-0.30.2-1.18.2')

    def assert_gate_forwards_after_atlas(self, version, profile=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / "logs"
            logs.mkdir()
            backend = socket.socket()
            backend.bind(("127.0.0.1", 0))
            backend.listen(1)
            backend.settimeout(10)
            bytes_received = []

            def echo_server():
                try:
                    with backend.accept()[0] as c:
                        c.settimeout(2)
                        data = c.recv(128)
                        bytes_received.append(data)
                        c.sendall(data)
                except OSError:
                    pass

            worker = threading.Thread(target=echo_server, daemon=True)
            worker.start()
            p = subprocess.Popen(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--minecraft", version,
                    "--profile", profile or version,
                    "--backend-port",
                    str(backend.getsockname()[1]),
                    "--logs",
                    str(logs),
                    "--port-file",
                    str(root / "port"),
                    "--evidence",
                    str(root / "evidence.json"),
                    "--timeout",
                    "5",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.monotonic() + 3
                while not (root / "port").exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                port = int((root / "port").read_text())
                with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
                    client.settimeout(0.15)
                    client.sendall(b"actual handshake bytes")
                    with self.assertRaises(socket.timeout):
                        client.recv(1)
                    self.assertFalse(bytes_received)
                    if profile:
                        (logs / f"runtime-vanilla-certification-{version}-123.log").write_text(
                            "Created: 1024x512x4 minecraft:textures/atlas/blocks.png-atlas\nCreated: 256x128x0 minecraft:textures/atlas/mob_effects.png-atlas\n")
                        with self.assertRaises(socket.timeout):
                            client.recv(1)
                    cert_log = logs / f"runtime-vanilla-certification-{profile or version}-123.log"
                    cert_log.write_text("Reloading ResourceManager: Default\n")
                    with self.assertRaises(socket.timeout):
                        client.recv(1)
                    cert_log.write_text(
                        "Created: 1024x512x4 minecraft:textures/atlas/blocks.png-atlas\n"
                    )
                    if profile:
                        with self.assertRaises(socket.timeout):
                            client.recv(1)
                        with cert_log.open('a') as f:
                            f.write("Created: 256x128x0 minecraft:textures/atlas/mob_effects.png-atlas\n")
                    client.settimeout(3)
                    self.assertEqual(client.recv(128), b"actual handshake bytes")
                self.assertEqual(bytes_received, [b"actual handshake bytes"])
                evidence = json.loads((root / "evidence.json").read_text())
                self.assertEqual(evidence["status"], "released")
                self.assertEqual(evidence["minecraftVersion"], version)
                self.assertEqual(evidence["profileId"], profile or version)
                self.assertTrue(evidence["atlasReady"])
                self.assertTrue(evidence["backendConnected"])
            finally:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                backend.close()
                worker.join(timeout=1)

    @unittest.skipIf(sys.platform == 'win32', 'POSIX termination signal')
    def test_termination_preserves_failed_receipt_and_drops_closed_client(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as backend:
            root = Path(tmp); logs = root / 'logs'; logs.mkdir()
            backend.bind(('127.0.0.1', 0)); backend.listen(1); backend.settimeout(.2)
            p = subprocess.Popen([sys.executable, str(SCRIPT), '--minecraft', '1.16.4',
                '--backend-port', str(backend.getsockname()[1]), '--logs', str(logs),
                '--port-file', str(root/'port'), '--evidence', str(root/'evidence.json'), '--timeout', '15'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 4
                while not (root/'port').exists() and time.monotonic() < deadline:
                    time.sleep(.02)
                port = int((root/'port').read_text())
                with socket.create_connection(('127.0.0.1', port), timeout=2):
                    pass  # closed before any readiness or handshake bytes
                while time.monotonic() < deadline:
                    receipt = json.loads((root/'evidence.json').read_text())
                    if receipt['closedBeforeReady']:
                        break
                    time.sleep(.02)
                self.assertEqual(receipt['closedBeforeReady'], 1)
                self.assertEqual(receipt['acceptedConnections'], 1)
                self.assertFalse(receipt['backendConnected'])
                (logs/'runtime-vanilla-certification-1.16.4-123.log').write_text(
                    'Created: 1024x1024x0 minecraft:textures/atlas/blocks.png-atlas\n')
                while time.monotonic() < deadline:
                    receipt = json.loads((root/'evidence.json').read_text())
                    if receipt['atlasReady']:
                        break
                    time.sleep(.02)
                self.assertTrue(receipt['atlasReady'])
                with self.assertRaises(socket.timeout):
                    backend.accept()
                p.terminate(); self.assertEqual(p.wait(timeout=4), 1)
                receipt = json.loads((root/'evidence.json').read_text())
                self.assertEqual(receipt['status'], 'failed')
                self.assertEqual(receipt['reason'], 'client-closed-or-stopped-before-upstream')
                self.assertEqual(receipt['upstreamAttempts'], 0)
            finally:
                if p.poll() is None:
                    p.kill(); p.wait(timeout=3)

    def test_status_ping_does_not_consume_game_connection(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as backend:
            root = Path(tmp); logs = root / 'logs'; logs.mkdir()
            (logs / 'runtime-vanilla-certification-1.16.4-123.log').write_text(
                'Created: 1024x1024x0 minecraft:textures/atlas/blocks.png-atlas\n')
            backend.bind(('127.0.0.1', 0)); backend.listen(2); backend.settimeout(5)
            received = []
            def echo():
                for _ in range(2):
                    with backend.accept()[0] as c:
                        c.settimeout(3)
                        data = c.recv(128); received.append(data); c.sendall(data)
            worker = threading.Thread(target=echo, daemon=True); worker.start()
            p = subprocess.Popen([sys.executable, str(SCRIPT), '--minecraft', '1.16.4',
                '--backend-port', str(backend.getsockname()[1]), '--logs', str(logs),
                '--port-file', str(root/'port'), '--evidence', str(root/'evidence.json'), '--timeout', '5'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 3
                while not (root/'port').exists() and time.monotonic() < deadline:
                    time.sleep(.02)
                port = int((root/'port').read_text())
                while not json.loads((root/'evidence.json').read_text())['atlasReady'] and time.monotonic() < deadline:
                    time.sleep(.02)
                # Readiness is recorded before any connection, but not success.
                initial = json.loads((root/'evidence.json').read_text())
                self.assertTrue(initial['atlasReady']); self.assertFalse(initial['backendConnected'])
                for payload in [b'status handshake', b'login handshake']:
                    with socket.create_connection(('127.0.0.1', port), timeout=3) as client:
                        client.settimeout(3); client.sendall(payload)
                        self.assertEqual(client.recv(128), payload)
                self.assertEqual(received, [b'status handshake', b'login handshake'])
                self.assertEqual(json.loads((root/'evidence.json').read_text())['status'], 'released')
            finally:
                p.terminate(); p.wait(timeout=3); worker.join(timeout=1)


if __name__ == "__main__":
    unittest.main()
