#!/usr/bin/env python3
from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "scripts" / "compatibility" / "matrix.py"
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
REPOSITORY_TARGETS = json.loads(
    (ROOT / "compatibility" / "targets.json").read_text(encoding="utf-8")
)


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["python3", str(TOOL), *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class MatrixToolTests(unittest.TestCase):
    def target_doc(self) -> dict:
        doc = copy.deepcopy(REPOSITORY_TARGETS)
        doc["productVersion"] = VERSION
        return doc

    def passing_result(self, target: dict, *, commit: str = "abc123") -> dict:
        client_scope = target["scope"] == "client"
        if client_scope:
            checks = {
                "materialized": True,
                "packageVerified": True,
                "runtimeResolved": True,
                "javaMatched": True,
                "actualClient": True,
                "platformMatched": True,
                "jreCertified": True,
            }
            if target["loader"] in {"fabric", "quilt", "forge", "neoforge"}:
                install_name = f"{target['loader']}-install.json"
                certification_name = f"{target['loader']}-certification.json"
            else:
                install_name = "vanilla-install.json"
                certification_name = "vanilla-certification.json"
            files = [
                "client-package.json",
                "materialized-client-verify.json",
                install_name,
                certification_name,
                "platform-runtime.json",
                "java-runtime.json",
                "result.json",
            ]
            checks["liveMultiplayerJoin"] = True
            files.extend(["live-join.json", "live-server-ready.json",
                          "live-server-witness.json", "live-server-stopped.json", "matching-server.log",
                          "live-server-execution.log"])
            if target["os"] == "linux" and ((target["loader"] == "vanilla" and re.fullmatch(r"1\.(14|15|16|17|18|19)(\.\d+)?", target["minecraft"])) or (target["loader"] in ("fabric", "quilt") and re.fullmatch(r"1\.(14|15|16|17|18)(\.\d+)?", target["minecraft"])) or (target["loader"] in ("fabric", "quilt") and target["minecraft"] == "1.19") or (target["loader"] == "forge" and target["minecraft"] in ("1.14.2", "1.14.3"))):
                files.append("resource-ready-proxy.json")
            if target.get("matchingServer") is True:
                checks.update(
                    {
                        "matchingServer": True,
                        "serverVersionMatched": True,
                        "serverHealthy": True,
                        "clientJoinedServer": True,
                    }
                )
                files.extend(
                    [
                        "vanilla-server-install.json",
                        "matching-server.json",
                        "matching-server.log",
                    ]
                )
        else:
            checks = {
                "actualClient": True,
                "packageVerified": True,
                "signedManifest": True,
                "cleanSync": True,
                "paperJoin": True,
                "integrationChannelVerified": True,
                "sessionRevokeDeny": True,
                "paperHealthy": True,
                "javaMatched": True,
                "platformMatched": True,
                "jreCertified": True,
            }
            files = [
                "result.json",
                "materialized-client-verify.json",
                "manifest.json",
                "runtime-verify.json",
                "runtime-sync.json",
                "runtime-launch-minecraft.json",
                "health-paper.json",
                "bridge-diagnostics.json",
                "platform-runtime.json",
                "java-runtime.json",
            ]
        if target["loader"] != "vanilla":
            checks.update({"loaderPinned": True, "reproducibleResolution": True})
            files.append(f"{target['loader']}-resolution-lock.json")
        if target["loader"] != "vanilla" and target["scope"] == "integration":
            checks.update(
                {
                    "loaderNativeServer": True,
                    "loaderVersionMatched": True,
                    "loaderServerHealthy": True,
                    "loaderNativeClientJoin": True,
                }
            )
            files.extend(
                [
                    "loader-native-server.json",
                    "loader-native-client.json",
                    "loader-native-witness.json",
                    "loader-native-server.log",
                    "loader-native-server-artifacts.txt",
                    "loader-native-server-process.txt",
                    "health-loader-native.json",
                ]
            )
        cross_anchors = {
            "fabric": "26.3",
            "quilt": "26.3",
            "forge": "26.3",
            "neoforge": "26.2",
        }
        if (
            target["loader"] in cross_anchors
            and target["minecraft"] == cross_anchors[target["loader"]]
            and target["scope"] == "client"
        ):
            checks.update(
                {
                    "loaderPlatformMaterialized": True,
                    "loaderNativesResolved": True,
                    "loaderPlatformLaunch": True,
                }
            )
            files.append("loader-platform.json")
            if target["os"] == "linux" and target["arch"] == "x86_64":
                checks.update(
                    {
                        "loaderCacheVerified": True,
                        "loaderUpstreamRecovery": True,
                    }
                )
                if target["loader"] in {"forge", "neoforge"}:
                    checks.update(
                        {
                            "loaderInstallerRecovery": True,
                            "loaderProcessorRecovery": True,
                        }
                    )
                files.extend(["loader-hardening.json", "loader-hardening-package.json"])
        files.append("compatibility-execution.log")
        return {
            "schemaVersion": "1.0",
            "productVersion": VERSION,
            "targetId": target["id"],
            "status": "passed",
            "minecraftVersion": target["minecraft"],
            "loader": target["loader"],
            "loaderSelector": target["loaderVersion"],
            "resolvedLoaderVersion": "" if target["loader"] == "vanilla" else "0.16.14",
            "resolutionLockSha256": "" if target["loader"] == "vanilla" else "b" * 64,
            "resolutionSourceSha256": "" if target["loader"] == "vanilla" else "c" * 64,
            "reproducibilitySha256": "" if target["loader"] == "vanilla" else "d" * 64,
            "os": target["os"],
            "arch": target["arch"],
            "javaMajor": target["javaMajor"],
            "detectedJavaMajor": target["javaMajor"],
            "jreVendor": "Eclipse Adoptium",
            "jreRuntimeVersion": f"{target['javaMajor']}.0.0+ga",
            "jreExecutableSha256": "a" * 64,
            "scope": target["scope"],
            "matchingServer": target.get("matchingServer", False),
            "commit": commit,
            "runId": "77",
            "runAttempt": 1,
            "exitCode": 0,
            "checks": checks,
            "evidence": {
                "manifestLoader": target["loader"],
                "javaRuntime": {
                    "expectedMajor": target["javaMajor"],
                    "detectedMajor": target["javaMajor"],
                    "expectedOS": target["os"],
                    "detectedOS": target["os"],
                    "expectedArch": target["arch"],
                    "detectedArch": target["arch"],
                    "matched": True,
                    "certified": True,
                    "vendor": "Eclipse Adoptium",
                    "runtimeVersion": f"{target['javaMajor']}.0.0+ga",
                    "vmName": "OpenJDK 64-Bit Server VM",
                    "javaHome": "/opt/java",
                    "executableSha256": "a" * 64,
                },
                "platformRuntime": {
                    "expectedOS": target["os"],
                    "expectedArch": target["arch"],
                    "detectedOS": target["os"],
                    "detectedArch": target["arch"],
                    "matched": True,
                },
                "files": list(dict.fromkeys(files)),
            },
        }

    def write_results(self, root: Path, doc: dict, mutate=None) -> None:
        for target in doc["targets"]:
            if not target["required"]:
                continue
            result = self.passing_result(target)
            if mutate is not None:
                mutate(target, result)
            case = root / target["id"] / "e2e"
            runtime = case / "runtime"
            report = case / "compatibility-result"
            runtime.mkdir(parents=True, exist_ok=True)
            report.mkdir(parents=True, exist_ok=True)
            fingerprints = {}
            for name in result["evidence"]["files"]:
                destination = (
                    report
                    if name in {"java-runtime.json", "platform-runtime.json", "compatibility-execution.log"}
                    else runtime
                ) / name
                # Байты реально создаются, а не только заявляются списком путей.
                contents = f"{target['id']}:{name}:proof".encode()
                destination.write_bytes(contents)
                fingerprints[name] = hashlib.sha256(contents).hexdigest()
            result["evidence"]["sha256"] = fingerprints
            (report / "compatibility-result.json").write_text(
                json.dumps(result), encoding="utf-8"
            )

    def aggregate(
        self, tmp: Path, doc: dict, mutate=None
    ) -> subprocess.CompletedProcess[str]:
        targets = tmp / "targets.json"
        targets.write_text(json.dumps(doc), encoding="utf-8")
        results = tmp / "results"
        self.write_results(results, doc, mutate)
        return run(
            "aggregate",
            "--targets",
            str(targets),
            "--results-root",
            str(results),
            "--output-dir",
            str(tmp / "out"),
            "--commit",
            "abc123",
            "--run-id",
            "77",
            "--attempt",
            "1",
            "--repository",
            "DeepLayerTeam/Launcher",
        )

    def test_04010_rejects_missing_evidence_artifact_after_successful_runner(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = self.target_doc()
            self.write_results(root / "results", doc)
            target = next(t for t in doc["targets"] if t["required"])
            artifact = (
                root / "results" / target["id"] / "e2e/runtime/client-package.json"
            )
            artifact.unlink()
            (root / "targets.json").write_text(json.dumps(doc), encoding="utf-8")
            proc = run(
                "aggregate",
                "--targets",
                str(root / "targets.json"),
                "--results-root",
                str(root / "results"),
                "--output-dir",
                str(root / "out"),
                "--commit",
                "abc123",
                "--run-id",
                "77",
                "--repository",
                "DeepLayerTeam/Launcher",
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(
                "Артефакт доказательства отсутствует или небезопасен: client-package.json", proc.stderr
            )

    def test_04010_rejects_tampered_installer_after_result_emitted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = self.target_doc()
            self.write_results(root / "results", doc)
            target = next(
                t for t in doc["targets"] if t["required"] and t["loader"] == "forge"
            )
            artifact = (
                root / "results" / target["id"] / "e2e/runtime/forge-install.json"
            )
            artifact.write_bytes(b"attacker-replaced-installer-proof")
            (root / "targets.json").write_text(json.dumps(doc), encoding="utf-8")
            proc = run(
                "aggregate",
                "--targets",
                str(root / "targets.json"),
                "--results-root",
                str(root / "results"),
                "--output-dir",
                str(root / "out"),
                "--commit",
                "abc123",
                "--run-id",
                "77",
                "--repository",
                "DeepLayerTeam/Launcher",
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(
                "Несовпадение sha256 артефакта доказательства: forge-install.json", proc.stderr
            )

    def test_04010_rejects_evidence_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = self.target_doc()
            self.write_results(root / "results", doc)
            target = next(t for t in doc["targets"] if t["required"])
            artifact = (
                root / "results" / target["id"] / "e2e/runtime/client-package.json"
            )
            original = artifact.read_bytes()
            copied = root / "elsewhere.json"
            copied.write_bytes(original)
            artifact.unlink()
            artifact.symlink_to(copied)
            (root / "targets.json").write_text(json.dumps(doc), encoding="utf-8")
            proc = run(
                "aggregate",
                "--targets",
                str(root / "targets.json"),
                "--results-root",
                str(root / "results"),
                "--output-dir",
                str(root / "out"),
                "--commit",
                "abc123",
                "--run-id",
                "77",
                "--repository",
                "DeepLayerTeam/Launcher",
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(
                "Артефакт доказательства отсутствует или небезопасен: client-package.json", proc.stderr
            )

    def test_upstream_blockers_are_explicit_and_excluded_from_ci_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = self.target_doc()
            blocked = [t for t in doc["targets"] if "unavailableReason" in t]
            self.assertEqual(len(blocked), 12)
            self.assertTrue(all(t["required"] is False for t in blocked))
            path = Path(tmp) / "targets.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("plan", "--targets", str(path))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            planned = json.loads(proc.stdout)["include"]
            self.assertEqual(len(planned), len(doc["targets"]) - 12)
            self.assertFalse({t["id"] for t in blocked} & {t["id"] for t in planned})

    def test_windows_mesa_installer_has_unambiguous_variable_interpolation(
        self,
    ) -> None:
        """Выявлять ошибку парсера PowerShell, которая блокировала все сегменты Windows E2E."""
        script = (ROOT / "scripts/compatibility/install-windows-mesa.ps1").read_text(
            encoding="utf-8"
        )
        self.assertIn("для ${arch} не совпадает: $actual", script)
        self.assertNotRegex(script, r"\$[A-Za-z_][A-Za-z_0-9]*:(?![A-Za-z_])")
        workflow = (ROOT / ".github/workflows/compatibility.yml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(workflow.count("Проверка синтаксиса установщика Mesa для Windows"), 2)
        self.assertIn("System.Management.Automation.Language.Parser", workflow)

    def test_canonical_upstream_catalogue_policies(self) -> None:
        """Сохранять все 292 заявленные цели, не выдавая 12 недоступных за успешно прошедшие."""
        for rel in (
            "scripts/smoke/offline/quilt-compatibility-II.py",
            "scripts/smoke/offline/neoforge-compatibility-II.py",
            "scripts/smoke/offline/loader-compatibility-rc.py",
            "scripts/smoke/offline/loader-compatibility-ga.py",
        ):
            proc = subprocess.run(
                ["python3", str(ROOT / rel)],
                cwd=ROOT,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertEqual(proc.returncode, 0, f"{rel}: {proc.stdout} {proc.stderr}")
            self.assertRegex(proc.stdout, r"NOT CERTIFIED|не сертифицировано")

    def test_cannot_rebrand_upstream_blocked_as_certified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = self.target_doc()
            blocked = next(t for t in doc["targets"] if "unavailableReason" in t)
            blocked["required"] = True
            path = Path(tmp) / "targets.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("upstream", proc.stderr)

    def test_cannot_inject_fabricated_pass_for_upstream_blocked_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = self.target_doc()
            path = Path(tmp)
            output = self.aggregate(path, doc)
            self.assertEqual(output.returncode, 0, output.stderr)
            result_dir = path / "results"
            blocked = next(t for t in doc["targets"] if "unavailableReason" in t)
            injected = result_dir / blocked["id"]
            injected.mkdir(parents=True)
            (injected / "compatibility-result.json").write_text(
                json.dumps(self.passing_result(blocked)), encoding="utf-8"
            )
            proc = run(
                "aggregate",
                "--targets",
                str(path / "targets.json"),
                "--results-root",
                str(result_dir),
                "--output-dir",
                str(path / "out2"),
                "--commit",
                "abc123",
                "--run-id",
                "77",
                "--repository",
                "DeepLayerTeam/Launcher",
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("неожиданно предоставила доказательства сертификации", proc.stderr)

    def test_approved_server_selector_is_exact_and_preserves_catalog_identity(self) -> None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("matrix_pinned_selector", TOOL)
        matrix = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(matrix)
        target = next(row for row in self.target_doc()["targets"]
                      if row["required"] and row["scope"] == "client" and row["loader"] == "forge"
                      and row["loaderVersion"] == "latest-stable")
        result = self.passing_result(target)
        result.update(effectiveLoaderSelector=result["resolvedLoaderVersion"],
                      approvedServerManifestSha256="e" * 64)
        self.assertEqual(matrix.verify_result(target, result, commit="abc123", run_id="77"), [])
        for update in ({"approvedServerManifestSha256": ""},
                       {"approvedServerManifestSha256": "bad"},
                       {"effectiveLoaderSelector": "latest-stable"},
                       {"effectiveLoaderSelector": "0.16.15"}):
            with self.subTest(update=update):
                self.assertTrue(matrix.verify_result(target, {**result, **update}, commit="abc123", run_id="77"))

    def test_integration_requires_explicit_dev_channel_evidence(self) -> None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("matrix_channel_regression", TOOL)
        matrix = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(matrix)
        target = next(row for row in self.target_doc()["targets"]
                      if row["required"] and row["scope"] == "integration" and row["loader"] == "vanilla")
        result = self.passing_result(target)
        self.assertEqual(matrix.verify_result(target, result, commit="abc123", run_id="77"), [])
        for value in (False, None):
            with self.subTest(value=value):
                result["checks"]["integrationChannelVerified"] = value
                self.assertTrue(any("integrationChannelVerified" in error for error in
                                    matrix.verify_result(target, result, commit="abc123", run_id="77")))

    def test_validate_0178_requires_loader_native_integration_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["id"] == "quilt-1.21.1-linux-x64":
                    target["scope"] = "client"
                    break
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertTrue(
                "Loader-native E2E 0.17.8" in proc.stderr
                or "Quilt 1.21.1" in proc.stderr
            )

    def test_validate_0179_requires_all_loader_platforms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target
                for target in doc["targets"]
                if target["id"] != "fabric-26.3-windows-arm64"
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Кроссплатформенные загрузчики 0.17.9", proc.stderr)

    def test_validate_0179_rejects_wrong_loader_platform_java(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["id"] == "neoforge-26.2-macos-arm64":
                    target["javaMajor"] = 21
                    break
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("требуется Java 25", proc.stderr)

    def test_aggregate_0179_requires_native_platform_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "quilt-26.3-macos-arm64":
                    result["checks"]["loaderNativesResolved"] = False

            proc = self.aggregate(Path(tmp), doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("loaderNativesResolved", proc.stderr)

    def test_aggregate_0179_requires_loader_platform_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "forge-26.3-windows-x64":
                    result["evidence"]["files"].remove("loader-platform.json")

            proc = self.aggregate(Path(tmp), doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Неполный набор файлов доказательств", proc.stderr)

    def test_validate_rejects_manual_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"][0]["status"] = "passed"
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("plan", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("неизвестные поля", proc.stderr)

    def test_validate_rejects_missing_vanilla_baseline_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target for target in doc["targets"] if target["minecraft"] != "1.17.1"
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("базовой проверки совместимости Vanilla II", proc.stderr)

    def test_validate_rejects_missing_legacy_release_line_0163(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target for target in doc["targets"] if target["minecraft"] != "1.8.9"
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("ранних версий Vanilla 0.16.3", proc.stderr)

    def test_validate_rejects_missing_pre17_release_line_0164(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target for target in doc["targets"] if target["minecraft"] != "1.2.5"
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Ранние версии Vanilla 0.16.4", proc.stderr)

    def test_validate_rejects_missing_complete_legacy_grid_0170v1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target for target in doc["targets"] if target["minecraft"] != "1.8.8"
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Ранние версии Vanilla 0.17.0v1", proc.stderr)

    def test_validate_rejects_wrong_java_complete_legacy_grid_0170v1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["loader"] == "vanilla" and target["minecraft"] == "1.16.4":
                    target["javaMajor"] = 17
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("0.17.0v1 требуется Java 8", proc.stderr)

    def test_validate_rejects_missing_java16_17_grid_0170v2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target
                for target in doc["targets"]
                if not (
                    target["loader"] == "vanilla" and target["minecraft"] == "1.19.2"
                )
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Java 16/17 Vanilla 0.17.0v2", proc.stderr)

    def test_validate_rejects_wrong_java16_17_grid_0170v2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["loader"] == "vanilla" and target["minecraft"] == "1.17":
                    target["javaMajor"] = 17
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("0.17.0v2 требуется Java 16", proc.stderr)

    def test_validate_rejects_missing_java21_25_grid_0170v3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target
                for target in doc["targets"]
                if not (
                    target["loader"] == "vanilla" and target["minecraft"] == "1.21.11"
                )
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Java 21/25 Vanilla 0.17.0v3", proc.stderr)

    def test_validate_rejects_wrong_java21_25_grid_0170v3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["loader"] == "vanilla" and target["minecraft"] == "26.2":
                    target["javaMajor"] = 21
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("0.17.0v3 требуется Java 25", proc.stderr)

    def test_validate_accepts_fabric_compatibility_ii_0171_grid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_validate_rejects_missing_fabric_release_0171(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target
                for target in doc["targets"]
                if not (target["loader"] == "fabric" and target["minecraft"] == "1.14")
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Fabric Compatibility II 0.17.1", proc.stderr)

    def test_validate_rejects_wrong_fabric_java_0171(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["loader"] == "fabric" and target["minecraft"] == "1.17":
                    target["javaMajor"] = 17
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Fabric 1.17", proc.stderr)

    def test_validate_rejects_duplicate_fabric_release_0171(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            duplicate = next(
                target.copy()
                for target in doc["targets"]
                if target["loader"] == "fabric" and target["minecraft"] == "1.14"
            )
            duplicate["id"] = "fabric-1.14-linux-x64-duplicate"
            doc["targets"].append(duplicate)
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("ровно одна обязательная цель", proc.stderr)

    def test_validate_accepts_quilt_compatibility_ii_0172_grid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_validate_rejects_missing_quilt_release_0172(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target
                for target in doc["targets"]
                if not (target["loader"] == "quilt" and target["minecraft"] == "1.14")
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Совместимость Quilt II 0.17.2", proc.stderr)

    def test_validate_rejects_wrong_quilt_java_0172(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["loader"] == "quilt" and target["minecraft"] == "1.17":
                    target["javaMajor"] = 17
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Quilt 1.17", proc.stderr)

    def test_validate_rejects_duplicate_quilt_release_0172(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            duplicate = next(
                target.copy()
                for target in doc["targets"]
                if target["loader"] == "quilt" and target["minecraft"] == "1.14"
            )
            duplicate["id"] = "quilt-1.14-linux-x64-duplicate"
            doc["targets"].append(duplicate)
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("ровно одна цель каталога", proc.stderr)

    def test_validate_accepts_forge_modern_0173_grid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_validate_rejects_missing_forge_release_0173(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target
                for target in doc["targets"]
                if not (target["loader"] == "forge" and target["minecraft"] == "1.13.2")
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Forge Сетка релизов Modern 0.17.3", proc.stderr)

    def test_validate_rejects_wrong_forge_java_0173(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["loader"] == "forge" and target["minecraft"] == "1.17.1":
                    target["javaMajor"] = 17
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Forge 1.17.1", proc.stderr)

    def test_validate_rejects_duplicate_forge_release_0173(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            duplicate = next(
                target.copy()
                for target in doc["targets"]
                if target["loader"] == "forge" and target["minecraft"] == "1.13.2"
            )
            duplicate["id"] = "forge-1.13.2-linux-x64-duplicate"
            doc["targets"].append(duplicate)
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("ровно одна обязательная цель", proc.stderr)

    def test_validate_accepts_forge_legacy_1122_0174(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_validate_rejects_missing_forge_legacy_1122_0174(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target
                for target in doc["targets"]
                if not (target["loader"] == "forge" and target["minecraft"] == "1.12.2")
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Forge Legacy 1.12.2 0.17.4", proc.stderr)

    def test_validate_rejects_wrong_forge_legacy_java_0174(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["loader"] == "forge" and target["minecraft"] == "1.12.2":
                    target["javaMajor"] = 17
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Forge Legacy 1.12.2 0.17.4 требуется Java 8", proc.stderr)

    def test_validate_accepts_forge_legacy_1710_0175(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_validate_rejects_missing_forge_legacy_1710_0175(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target
                for target in doc["targets"]
                if not (target["loader"] == "forge" and target["minecraft"] == "1.7.10")
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Forge Legacy 1.7.10 0.17.5", proc.stderr)

    def test_validate_rejects_wrong_forge_legacy_java_0175(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["loader"] == "forge" and target["minecraft"] == "1.7.10":
                    target["javaMajor"] = 17
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Forge Legacy 1.7.10 0.17.5 требуется Java 8", proc.stderr)

    def test_validate_accepts_neoforge_compatibility_ii_0176(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_validate_rejects_missing_neoforge_release_0176(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target
                for target in doc["targets"]
                if not (
                    target["loader"] == "neoforge" and target["minecraft"] == "1.20.1"
                )
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Совместимость NeoForge II 0.17.6", proc.stderr)

    def test_validate_rejects_wrong_neoforge_java_0176(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["loader"] == "neoforge" and target["minecraft"] == "26.2":
                    target["javaMajor"] = 21
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("NeoForge 26.2", proc.stderr)

    def test_validate_rejects_duplicate_neoforge_release_0176(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            duplicate = next(
                target.copy()
                for target in doc["targets"]
                if target["loader"] == "neoforge" and target["minecraft"] == "1.20.1"
            )
            duplicate["id"] = "neoforge-1.20.1-linux-x64-duplicate"
            doc["targets"].append(duplicate)
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("ровно одна обязательная цель", proc.stderr)

    def test_validate_rejects_missing_java16_17_release_line_0166(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target for target in doc["targets"] if target["minecraft"] != "1.20.2"
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Java 16/17 Vanilla 0.16.6", proc.stderr)

    def test_validate_rejects_wrong_java16_17_major_0166(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["minecraft"] == "1.19.4" and target["loader"] == "vanilla":
                    target["javaMajor"] = 16
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("требуется Java 17", proc.stderr)

    def test_validate_rejects_missing_java21_release_line_0167(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target
                for target in doc["targets"]
                if not (
                    target["loader"] == "vanilla" and target["minecraft"] == "1.21.10"
                )
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Java 21 Vanilla 0.16.7", proc.stderr)

    def test_validate_rejects_wrong_java21_major_0167(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["minecraft"] == "1.21.9" and target["loader"] == "vanilla":
                    target["javaMajor"] = 17
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("требуется Java 21", proc.stderr)

    def test_validate_rejects_missing_java25_release_line_0168(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                target
                for target in doc["targets"]
                if not (target["loader"] == "vanilla" and target["minecraft"] == "26.3")
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Java 25 Vanilla 0.16.8", proc.stderr)

    def test_validate_rejects_wrong_java25_major_0168(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["minecraft"] == "26.1.2" and target["loader"] == "vanilla":
                    target["javaMajor"] = 21
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("требуется Java 25", proc.stderr)

    def test_validate_rejects_missing_cross_platform_0169(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            doc["targets"] = [
                t for t in doc["targets"] if t["id"] != "vanilla-26.3-windows-arm64"
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Кроссплатформенная Vanilla 0.16.9", proc.stderr)

    def test_validate_rejects_missing_matching_server_target_01610(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            doc = self.target_doc()
            for target in doc["targets"]:
                if target["id"] == "vanilla-1.20.4-linux-x64":
                    target["matchingServer"] = False
            path.write_text(json.dumps(doc), encoding="utf-8")
            proc = run("validate", "--targets", str(path))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("реальных E2E-проверок клиента II 0.16.10", proc.stderr)

    def test_aggregate_rejects_matching_server_without_real_join_01610(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if (
                    target.get("matchingServer") is True
                    and target["minecraft"] == "1.17.1"
                ):
                    result["checks"]["clientJoinedServer"] = False

            proc = self.aggregate(tmp, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("clientJoinedServer", proc.stderr)

    def test_plan_binds_hosted_runner_and_java_distribution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "targets.json"
            path.write_text(json.dumps(self.target_doc()), encoding="utf-8")
            proc = run("plan", "--targets", str(path))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rows = {row["id"]: row for row in json.loads(proc.stdout)["include"]}
            self.assertEqual(
                rows["vanilla-26.3-linux-arm64"]["runner"], "ubuntu-24.04-arm"
            )
            self.assertEqual(
                rows["vanilla-26.3-windows-arm64"]["runner"], "windows-11-arm"
            )
            self.assertEqual(
                rows["vanilla-26.3-windows-arm64"]["javaDistribution"], "microsoft"
            )
            self.assertEqual(rows["vanilla-26.3-macos-x64"]["runner"], "macos-15-intel")
            self.assertEqual(rows["vanilla-26.3-macos-arm64"]["runner"], "macos-15")

    def test_aggregate_rejects_platform_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "vanilla-26.3-macos-arm64":
                    result["checks"]["platformMatched"] = False
                    result["evidence"]["platformRuntime"]["matched"] = False

            proc = self.aggregate(tmp, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("platformMatched", proc.stderr)

    def test_aggregate_accepts_bound_multiversion_java_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            doc = self.target_doc()
            proc = self.aggregate(tmp, doc)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            matrix = json.loads(
                (tmp / "out" / "matrix.json").read_text(encoding="utf-8")
            )
            self.assertEqual(matrix["status"], "passed")
            self.assertEqual(len(matrix["targets"]), len(doc["targets"]))
            # Неподдерживаемые комбинации издателя не имеют настоящего дайджеста
            # свидетельства сертификации; он есть только у реально выполненных целей.
            for target, row in zip(doc["targets"], matrix["targets"]):
                if target["required"]:
                    self.assertRegex(row["evidenceSha256"], r"^[0-9a-f]{64}$")
                else:
                    self.assertEqual(row["status"], "unsupported")
                    self.assertEqual(
                        row["unavailableReason"], target["unavailableReason"]
                    )
                    self.assertNotIn("evidenceSha256", row)

    def test_ga_aggregate_rejects_missing_jre_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "vanilla-1.20.4-linux-x64":
                    result["checks"]["jreCertified"] = False
                    result["evidence"]["javaRuntime"]["certified"] = False

            proc = self.aggregate(tmp, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("jreCertified", proc.stderr)

    def test_ga_matrix_contains_certified_jre_base(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            doc = self.target_doc()
            proc = self.aggregate(tmp, doc)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            matrix = json.loads(
                (tmp / "out" / "matrix.json").read_text(encoding="utf-8")
            )
            self.assertTrue(matrix["jreBase"])
            self.assertEqual(
                {row["javaMajor"] for row in matrix["jreBase"]}, {8, 16, 17, 21, 25}
            )
            self.assertTrue(
                all(
                    re.fullmatch(r"[0-9a-f]{64}", row["executableSha256"])
                    for row in matrix["jreBase"]
                )
            )

    def test_aggregate_rejects_mutable_resolved_loader(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["loader"] == "fabric":
                    result["resolvedLoaderVersion"] = "latest-stable"

            proc = self.aggregate(tmp, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("конкретную неизменяемую версию", proc.stderr)

    def test_aggregate_rejects_commit_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["minecraft"] == "1.12.2" and target["loader"] == "vanilla":
                    result["commit"] = "other"

            proc = self.aggregate(tmp, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("commit", proc.stderr)

    def test_aggregate_rejects_java_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["minecraft"] == "1.17.1" and target["loader"] == "vanilla":
                    result["detectedJavaMajor"] = 17
                    result["checks"]["javaMatched"] = False
                    result["evidence"]["javaRuntime"]["detectedMajor"] = 17
                    result["evidence"]["javaRuntime"]["matched"] = False

            proc = self.aggregate(tmp, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Java", proc.stderr)

    def test_aggregate_rejects_failed_health_even_with_pass_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["loader"] == "fabric" and target["scope"] == "integration":
                    result["checks"]["paperHealthy"] = False

            proc = self.aggregate(tmp, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("paperHealthy", proc.stderr)

    def test_0177_aggregate_rejects_missing_loader_resolution_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["loader"] == "fabric":
                    result["resolutionLockSha256"] = ""
                    result["checks"]["loaderPinned"] = False

            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertTrue(
                "resolutionLockSha256" in proc.stderr or "loaderPinned" in proc.stderr
            )

    def test_0177_aggregate_rejects_missing_resolution_lock_evidence_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["loader"] == "quilt":
                    result["evidence"]["files"] = [
                        item
                        for item in result["evidence"]["files"]
                        if item != "quilt-resolution-lock.json"
                    ]

            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Неполный набор файлов доказательств", proc.stderr)

    def test_vanilla_119_requires_resource_gate_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()
            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "vanilla-1.19-linux-x64":
                    result["evidence"]["files"].remove("resource-ready-proxy.json")
            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Неполный набор файлов доказательств", proc.stderr)

    def test_modded_118_requires_resource_gate_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()
            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "quilt-1.18.2-linux-x64":
                    result["evidence"]["files"].remove("resource-ready-proxy.json")
            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Неполный набор файлов доказательств", proc.stderr)

    def test_old_forge_requires_resource_gate_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()
            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "forge-1.14.2-linux-x64":
                    result["evidence"]["files"].remove("resource-ready-proxy.json")
            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Неполный набор файлов доказательств", proc.stderr)

    def test_fabric_119_requires_resource_gate_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()
            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "fabric-1.19-linux-x64":
                    result["evidence"]["files"].remove("resource-ready-proxy.json")
            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Неполный набор файлов доказательств", proc.stderr)

    def test_quilt_119_requires_resource_gate_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()
            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "quilt-1.19-linux-x64":
                    result["evidence"]["files"].remove("resource-ready-proxy.json")
            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Неполный набор файлов доказательств", proc.stderr)

    def test_0178_aggregate_rejects_missing_loader_native_join(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "fabric-1.21.1-linux-x64":
                    result["checks"]["loaderNativeClientJoin"] = False

            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("loaderNativeClientJoin", proc.stderr)

    def test_vanilla_ci_reuses_pinned_target_jdk_without_redundant_download(
        self,
    ) -> None:
        # Каждый сегмент должен сохранить целевой JDK (исполняемый файл
        # закреплён LAUNCHER_E2E_JAVA), но для чистых заданий
        # сертификации Vanilla Go/Rust не нужно заново скачивать Java 21.
        workflow = (ROOT / ".github" / "workflows" / "compatibility.yml").read_text(
            encoding="utf-8"
        )
        restore_blocks = re.findall(
            r"(?m)^      - name: Восстановление Java 21 для инструментов загрузчика и Gradle\n"
            r"((?:^        .*\n|^          .*\n)+)",
            workflow,
        )
        self.assertEqual(
            len(restore_blocks), 2, "Обе части матрицы должны использовать одно правило выбора Java"
        )
        for block in restore_blocks:
            self.assertIn(
                "if: matrix.loader != 'vanilla' && matrix.javaMajor != 21", block
            )
            self.assertIn("uses: actions/setup-java@v5", block)
            self.assertIn("id: java21_tooling", block)
            self.assertIn("java-version: '21'", block)
        self.assertEqual(
            workflow.count("- name: Установка целевой Java ${{ matrix.javaMajor }}"), 2
        )
        self.assertEqual(workflow.count("LAUNCHER_E2E_JAVA=%s"), 2)
        self.assertEqual(workflow.count("id: target_java"), 2)
        retry_blocks = re.findall(r"(?m)^      - name: Повторная установка целевой Java после сетевого сбоя\n((?:^        .*\n)+)", workflow)
        self.assertEqual(len(retry_blocks), 2)
        for block in retry_blocks:
            self.assertIn("if: steps.target_java.outcome == 'failure'", block)
            self.assertIn("distribution: ${{ matrix.javaDistribution }}", block)
            self.assertIn("'8.0.312+7' || matrix.javaMajor", block)
            self.assertIn("architecture: ${{ matrix.arch == 'x86_64' && 'x64' || 'aarch64' }}", block)
            self.assertNotIn("continue-on-error", block)

    def test_0178_aggregate_rejects_missing_loader_native_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "neoforge-1.21.1-linux-x64":
                    result["evidence"]["files"] = [
                        item
                        for item in result["evidence"]["files"]
                        if item != "loader-native-server.json"
                    ]

            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Неполный набор файлов доказательств", proc.stderr)

    def test_aggregate_rejects_missing_loader_native_witness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "fabric-1.21.1-linux-x64":
                    result["evidence"]["files"].remove("loader-native-witness.json")

            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Неполный набор файлов доказательств", proc.stderr)

    def test_01710_aggregate_rejects_missing_loader_cache_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "fabric-26.3-linux-x64":
                    result["checks"]["loaderCacheVerified"] = False

            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("loaderCacheVerified", proc.stderr)

    def test_01710_aggregate_rejects_missing_processor_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "forge-26.3-linux-x64":
                    result["checks"]["loaderProcessorRecovery"] = False

            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("loaderProcessorRecovery", proc.stderr)

    def test_01710_aggregate_requires_hardening_evidence_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            doc = self.target_doc()

            def mutate(target: dict, result: dict) -> None:
                if target["id"] == "neoforge-26.2-linux-x64":
                    result["evidence"]["files"] = [
                        x
                        for x in result["evidence"]["files"]
                        if x != "loader-hardening.json"
                    ]

            proc = self.aggregate(path, doc, mutate)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Неполный набор файлов доказательств", proc.stderr)


class EvidenceUploadRetryContractTests(unittest.TestCase):
    def test_fail_closed_upload_retry_for_both_client_shards(self) -> None:
        workflow = (ROOT / ".github/workflows/compatibility.yml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(workflow.count("id: compatibility_evidence_upload"), 2)
        self.assertEqual(
            workflow.count(
                "continue-on-error: true\n        uses: actions/upload-artifact@v4"
            ),
            2,
        )
        self.assertEqual(
            workflow.count("steps.compatibility_evidence_upload.outcome == 'failure'"),
            2,
        )
        self.assertIn("with: &compatibility_evidence_a", workflow)
        self.assertIn("with: *compatibility_evidence_a", workflow)
        self.assertIn("with: &compatibility_evidence_b", workflow)
        self.assertIn("with: *compatibility_evidence_b", workflow)
        # У повторной попытки нет continue-on-error: она должна
        # провалиться, если CreateArtifact GitHub остаётся недоступен.
        for block in workflow.split(
            "- name: Retry transient compatibility evidence upload"
        )[1:]:
            self.assertIn(
                "uses: actions/upload-artifact@v4", block.split("      - name:", 1)[0]
            )
            self.assertNotIn("continue-on-error", block.split("      - name:", 1)[0])


if __name__ == "__main__":
    unittest.main()
