"""Строгие автономные регрессионные тесты проверяющего механизма действующих свидетельств (не игровые тесты)."""

import hashlib
import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "live_matrix.py"
spec = importlib.util.spec_from_file_location("live_matrix_04113", SOURCE)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
VERSION = "0.41.13"


class ComposeControlPinTests(unittest.TestCase):
    def setUp(self):
        self.compose = (SOURCE.parents[1] / "e2e/docker-compose.minecraft-e2e.yml").read_text(encoding="utf-8")
        self.pin = "LAUNCHER_CONTROL_BACKEND_PUBLIC_KEY: ${LAUNCHER_E2E_CONTROL_PUBLIC_KEY:"

    def test_all_current_bridges_including_quilt(self):
        mod.validate_compose_control_pins(self.compose)
        self.assertIn("quilt", mod.LIVE_TARGETS)

    def test_missing_pin_cannot_be_hidden_by_duplicate_or_comment(self):
        lines = self.compose.splitlines()
        index = next(i for i, line in enumerate(lines) if self.pin in line)
        original = lines[index]
        lines[index] = "      # " + original.strip()
        lines.insert(index + 1, "      # " + original.strip())
        with self.assertRaisesRegex(ValueError, "Missing required control signing key: velocity"):
            mod.validate_compose_control_pins("\n".join(lines))

    def test_optional_or_fixed_pin_fails(self):
        for replacement in ("${LAUNCHER_E2E_CONTROL_PUBLIC_KEY:-unsafe}", "fixed-key"):
            with self.subTest(replacement=replacement):
                altered = re.sub(r"\$\{LAUNCHER_E2E_CONTROL_PUBLIC_KEY:\?[^}]+\}", replacement, self.compose, count=1)
                with self.assertRaisesRegex(ValueError, "Missing required control signing key"):
                    mod.validate_compose_control_pins(altered)

    def test_wrong_identity_and_duplicate_key_fail(self):
        with self.assertRaisesRegex(ValueError, "Wrong bridge node identity: quilt"):
            mod.validate_compose_control_pins(self.compose.replace("LAUNCHER_SERVER_ID: quilt-e2e-p3", "LAUNCHER_SERVER_ID: fabric-e2e-p3"))
        original = next(line for line in self.compose.splitlines() if self.pin in line)
        with self.assertRaisesRegex(ValueError, "Duplicate environment key"):
            mod.validate_compose_control_pins(self.compose.replace(original, original + "\n" + original, 1))

    def test_unregistered_bridge_and_duplicate_services_fail(self):
        extra = ("  unknown-bridge:\n    environment:\n"
                 "      LAUNCHER_SERVER_ID: unknown-e2e-p3\n")
        with self.assertRaisesRegex(ValueError, "Unregistered Compose bridge"):
            mod.validate_compose_control_pins(self.compose.replace("  loader-native:\n", extra + "  loader-native:\n"))
        with self.assertRaisesRegex(ValueError, "Duplicate Compose services section"):
            mod.validate_compose_control_pins(self.compose + "\nservices:\n")

    def test_missing_service_fails(self):
        altered = re.sub(r"(?ms)^  quilt:\n.*?(?=^  forge:)", "", self.compose)
        with self.assertRaisesRegex(ValueError, "Missing Compose bridges.*quilt"):
            mod.validate_compose_control_pins(altered)


class MatrixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.runtime = self.root / "runtime"
        self.runtime.mkdir()
        (self.root / "serverbridge").mkdir()
        (self.root / "VERSION").write_text(VERSION)
        targets = list(mod.CORE) + ["bukkit", "quilt", "sponge", "vanilla"]
        (self.root / "serverbridge/targets.json").write_text(
            json.dumps(
                {
                    "productVersion": VERSION,
                    "targets": [{"id": i, "minecraft": "1.21.1"} for i in targets],
                }
            )
        )
        (self.runtime / "result.json").write_text(
            json.dumps(
                {
                    "version": VERSION,
                    "status": "passed",
                    "mode": "full",
                }
            )
        )
        (self.root / "artifacts/plugins").mkdir(parents=True)
        for service, (node, port) in mod.CORE.items():
            self.write_fixture(service, node, port)

    def write_fixture(self, service, node, port):
        jar = (
            self.root
            / "artifacts/plugins"
            / f"launcher-{service}-bridge-{VERSION}.jar"
        )
        jar.write_bytes(f"real-test-artifact-{service}".encode())
        log_file = self.runtime / f"live-{service}-04113.log"
        content = (
            f"Launcher {service} Bridge: связь установлена; heartbeat=true serverId={node}\n"
            "launcher.join.allowed username=E2EOwner\n"
            "E2EOwner joined the game\n"
            "launcher.join.denied username=E2EOwner\n"
        )
        log_file.write_text(content)
        proof = {
            "schemaVersion": "1.0",
            "productVersion": VERSION,
            "service": service,
            "nodeId": node,
            "minecraftPort": port,
            "bridgeJarSha256": hashlib.sha256(jar.read_bytes()).hexdigest(),
            "runtime": {
                "containerId": "a" * 64,
                "imageId": "sha256:" + "b" * 64,
                "hostJavaPid": 22,
                "javaMajor": 21,
                "startedAt": "2026-10-31T01:00:00Z",
                "health": "healthy",
            },
            "observations": {
                "signedBridgeHeartbeat": True,
                "allowAfterNetworkProbe": True,
                "denyAfterRevocation": True,
                "actualClientJoin": service == "paper",
            },
            "probes": {},
            "log": {
                "path": log_file.name,
                "sha256": hashlib.sha256(log_file.read_bytes()).hexdigest(),
            },
        }
        for kind in ("allow", "deny"):
            if service == "paper" and kind == "allow":
                name = "runtime-launch-minecraft.json"
                payload = '{"success":true}'
            else:
                name = (
                    "probe-paper-deny.txt"
                    if service == "paper"
                    else f"probe-{node}-{kind}.txt"
                )
                payload = f"Проверка: узел=127.0.0.1 порт={port} пользователь=E2EOwner responseBytes=0 terminal=reset\n"
            path = self.runtime / name
            path.write_text(payload)
            proof["probes"][kind] = {
                "path": name,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        (self.runtime / f"live-{service}-04113.json").write_text(json.dumps(proof))

    def test_core_evidence_passes_but_full_matrix_does_not(self):
        core = mod.certify(self.root, self.runtime, "core")
        self.assertEqual(core["status"], "core-passed-not-full-matrix")
        self.assertEqual(core["passedCount"], 10)
        full = mod.certify(self.root, self.runtime)
        self.assertEqual(full["status"], "incomplete")
        self.assertEqual(full["passedCount"], 10)
        for target in ("quilt", "bukkit", "sponge", "vanilla"):
            self.assertEqual(full["cases"][target]["status"], "not-certified")

    def test_quilt_is_verified_independently_and_full_still_requires_all_targets(self):
        missing = mod.certify(self.root, self.runtime, "quilt")
        self.assertEqual(missing["status"], "incomplete")
        node, port = mod.ADDITIONAL["quilt"]
        self.write_fixture("quilt", node, port)
        quilt = mod.certify(self.root, self.runtime, "quilt")
        self.assertEqual(quilt["status"], "quilt-passed-not-full-matrix")
        self.assertEqual(quilt["passedCount"], 1)
        full = mod.certify(self.root, self.runtime)
        self.assertEqual(full["passedCount"], 11)
        self.assertEqual(full["status"], "incomplete")
        self.assertEqual(mod.certify(self.root, self.runtime, "core")["passedCount"], 10)
        for name in ("bukkit", "sponge", "vanilla"):
            self.assertEqual(full["cases"][name]["status"], "not-certified")

    def test_quilt_requires_matching_runtime_and_fresh_network_evidence(self):
        node, port = mod.ADDITIONAL["quilt"]
        self.write_fixture("quilt", node, port)
        proof_path = self.runtime / "live-quilt-04113.json"
        proof = json.loads(proof_path.read_text())
        proof["minecraftPort"] = 25577  # Fabric is not Quilt.
        proof_path.write_text(json.dumps(proof))
        self.assertEqual(mod.certify(self.root, self.runtime, "quilt")["status"], "incomplete")
        self.write_fixture("quilt", node, port)
        (self.runtime / f"probe-{node}-deny.txt").unlink()
        self.assertEqual(mod.certify(self.root, self.runtime, "quilt")["status"], "incomplete")

    def test_missing_result_fails(self):
        (self.runtime / "result.json").unlink()
        self.assertEqual(
            mod.certify(self.root, self.runtime, "core")["status"], "incomplete"
        )

    def test_client_only_status_is_not_live(self):
        (self.runtime / "result.json").write_text(
            json.dumps(
                {"version": VERSION, "status": "passed", "mode": "compatibility"}
            )
        )
        self.assertEqual(
            mod.certify(self.root, self.runtime, "core")["status"], "incomplete"
        )

    def test_log_tampering_fails(self):
        (self.runtime / "live-velocity-04113.log").write_text("fake")
        self.assertEqual(
            mod.certify(self.root, self.runtime, "core")["cases"]["velocity"]["status"],
            "not-certified",
        )

    def test_probe_tampering_fails(self):
        (self.runtime / "probe-velocity-e2e-p3-allow.txt").write_text("fake")
        self.assertEqual(
            mod.certify(self.root, self.runtime, "core")["cases"]["velocity"]["status"],
            "not-certified",
        )

    def test_rehashed_wrong_host_or_player_does_not_count(self):
        path = self.runtime / "probe-velocity-e2e-p3-allow.txt"
        proof_path = self.runtime / "live-velocity-04113.json"
        proof = json.loads(proof_path.read_text())
        original = path.read_text()
        for text in (original.replace("127.0.0.1", "192.0.2.1"), original.replace("E2EOwner", "E2EOwnerX")):
            path.write_text(text)
            proof["probes"]["allow"]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            proof_path.write_text(json.dumps(proof))
            self.assertEqual(mod.certify(self.root, self.runtime, "core")["cases"]["velocity"]["status"], "not-certified")

    def test_tampered_actual_built_jar_fails(self):
        jar = (
            self.root / "artifacts/plugins" / f"launcher-velocity-bridge-{VERSION}.jar"
        )
        jar.write_bytes(b"different-live-binary")
        self.assertEqual(
            mod.certify(self.root, self.runtime, "core")["cases"]["velocity"]["status"],
            "not-certified",
        )

    def test_missing_bridge_digest_fails(self):
        path = self.runtime / "live-paper-04113.json"
        proof = json.loads(path.read_text())
        proof.pop("bridgeJarSha256")
        path.write_text(json.dumps(proof))
        self.assertEqual(
            mod.certify(self.root, self.runtime, "core")["cases"]["paper"]["status"],
            "not-certified",
        )

    def test_no_java_or_wrong_image_does_not_count(self):
        path = self.runtime / "live-paper-04113.json"
        proof = json.loads(path.read_text())
        proof["runtime"]["hostJavaPid"] = 0
        path.write_text(json.dumps(proof))
        self.assertEqual(
            mod.certify(self.root, self.runtime, "core")["cases"]["paper"]["status"],
            "not-certified",
        )

    def test_false_result_flags_do_not_count(self):
        path = self.runtime / "live-folia-04113.json"
        proof = json.loads(path.read_text())
        proof["observations"]["denyAfterRevocation"] = False
        path.write_text(json.dumps(proof))
        self.assertEqual(
            mod.certify(self.root, self.runtime, "core")["cases"]["folia"]["status"],
            "not-certified",
        )

    def test_missing_live_service_does_not_count(self):
        (self.runtime / "live-forge-04113.json").unlink()
        self.assertEqual(
            mod.certify(self.root, self.runtime, "core")["status"], "incomplete"
        )


if __name__ == "__main__":
    unittest.main()
