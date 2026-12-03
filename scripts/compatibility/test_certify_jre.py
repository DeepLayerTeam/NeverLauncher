#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import os
import platform
import re
import subprocess
import textwrap
import stat
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "scripts" / "compatibility" / "certify-jre.py"
spec = importlib.util.spec_from_file_location("certify_jre", TOOL)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class CertifyJRETests(unittest.TestCase):
    def test_normalization(self) -> None:
        self.assertEqual(mod.normalize_os("Mac OS X"), "macos")
        self.assertEqual(mod.normalize_os("Windows 11"), "windows")
        self.assertEqual(mod.normalize_arch("amd64"), "x86_64")
        self.assertEqual(mod.normalize_arch("arm64"), "aarch64")

    def test_parse_major(self) -> None:
        self.assertEqual(mod.parse_major("1.8.0_442"), 8)
        self.assertEqual(mod.parse_major("17.0.15+6"), 17)
        self.assertEqual(mod.parse_major("25"), 25)
        self.assertIsNone(mod.parse_major("bad"))

    @unittest.skipIf(os.name == "nt", "POSIX Git Bash fixture")
    def test_workflow_pins_selected_jdk_not_path_shim(self) -> None:
        workflow = (ROOT / '.github/workflows/compatibility.yml').read_text(encoding='utf-8')
        blocks = re.findall(r'(?m)^      - name: Закрепление исполняемого файла Java для клиента Minecraft\n'
                            r'        shell: bash\n        run: \|\n((?:^          .*\n)+)', workflow)
        self.assertEqual(len(blocks), 2)
        os_name = {'Linux': 'linux', 'Darwin': 'macos'}.get(platform.system())
        arch = mod.normalize_arch(platform.machine())
        if os_name not in {'linux', 'macos'} or arch not in {'x86_64', 'aarch64'}:
            self.skipTest('unsupported test host')
        for block in blocks:
            body = textwrap.dedent(block).replace('${{ matrix.javaMajor }}', '25').replace('${{ matrix.os }}', os_name).replace('${{ matrix.arch }}', arch)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for name, major in [('selected jdk', 25), ('system', 21)]:
                    home = root / name
                    java = home / 'bin/java'
                    java.parent.mkdir(parents=True)
                    java.write_text(f"#!/bin/sh\ncat >&2 <<'EOF'\n    java.home = {home}\n    java.runtime.version = {major}.0.1\n    java.vendor = Test Vendor\n    java.vm.name = Test VM\n    os.name = {'Linux' if os_name == 'linux' else 'Mac OS X'}\n    os.arch = {arch}\nopenjdk version \"{major}.0.1\"\nEOF\n", encoding='utf-8')
                    java.chmod(0o700)
                env_path = root / 'github-env'
                env = dict(os.environ, JAVA_HOME=str(root / 'selected jdk'), PATH=str(root / 'system/bin') + os.pathsep + os.environ['PATH'], RUNNER_OS='Linux' if os_name == 'linux' else 'macOS', GITHUB_ENV=str(env_path), RUNNER_TEMP=tmp)
                result = subprocess.run(['bash', '-c', body], env=env, cwd=ROOT, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(env_path.read_text(), f"LAUNCHER_E2E_JAVA={root / 'selected jdk/bin/java'}\n")
                env_path.unlink()
                env['JAVA_HOME'] = str(root / 'system')
                result = subprocess.run(['bash', '-c', body], env=env, cwd=ROOT, capture_output=True, text=True, timeout=15)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(env_path.exists())

    @unittest.skipIf(os.name == "nt", "POSIX fake executable fixture")
    def test_certify_binds_binary_hash_and_runtime_identity(self) -> None:
        os_name = {"Linux": "linux", "Darwin": "macos"}.get(platform.system(), platform.system().lower())
        arch = mod.normalize_arch(platform.machine())
        if os_name not in {"linux", "macos"} or arch not in {"x86_64", "aarch64"}:
            self.skipTest("Текущая система не поддерживается этим тестом")
        with tempfile.TemporaryDirectory() as tmp:
            java_home = Path(tmp) / "jdk"
            java = java_home / "bin" / "java"
            java.parent.mkdir(parents=True)
            java.write_text(
                "#!/bin/sh\n"
                "cat >&2 <<'EOF'\n"
                "Property settings:\n"
                f"    java.home = {java_home}\n"
                "    java.runtime.version = 21.0.8+9-LTS\n"
                "    java.vendor = Test Vendor\n"
                "    java.vm.name = Test OpenJDK VM\n"
                f"    os.name = {'Linux' if os_name == 'linux' else 'Mac OS X'}\n"
                f"    os.arch = {'amd64' if arch == 'x86_64' else 'aarch64'}\n"
                "openjdk version \"21.0.8\" 2026-07-15\n"
                "EOF\n"
                "exit 0\n",
                encoding="utf-8",
            )
            java.chmod(java.stat().st_mode | stat.S_IXUSR)
            result = mod.certify(str(java), 21, os_name, arch)
            self.assertTrue(result["certified"], result)
            self.assertEqual(result["vendor"], "Test Vendor")
            self.assertEqual(result["runtimeVersion"], "21.0.8+9-LTS")
            self.assertRegex(result["executableSha256"], r"^[0-9a-f]{64}$")
            self.assertGreater(result["executableSize"], 0)

    @unittest.skipIf(os.name == "nt", "POSIX fake executable fixture")
    def test_certify_rejects_wrong_major(self) -> None:
        os_name = {"Linux": "linux", "Darwin": "macos"}.get(platform.system(), platform.system().lower())
        arch = mod.normalize_arch(platform.machine())
        if os_name not in {"linux", "macos"} or arch not in {"x86_64", "aarch64"}:
            self.skipTest("Текущая система не поддерживается этим тестом")
        with tempfile.TemporaryDirectory() as tmp:
            java = Path(tmp) / "java"
            java.write_text(
                "#!/bin/sh\n"
                "cat >&2 <<'EOF'\n"
                "    java.home = /tmp/java\n"
                "    java.runtime.version = 17.0.12+7\n"
                "    java.vendor = Test Vendor\n"
                "    java.vm.name = Test VM\n"
                f"    os.name = {'Linux' if os_name == 'linux' else 'Mac OS X'}\n"
                f"    os.arch = {'amd64' if arch == 'x86_64' else 'aarch64'}\n"
                "openjdk version \"17.0.12\"\n"
                "EOF\n",
                encoding="utf-8",
            )
            java.chmod(java.stat().st_mode | stat.S_IXUSR)
            result = mod.certify(str(java), 21, os_name, arch)
            self.assertFalse(result["certified"])
            self.assertEqual(result["detectedMajor"], 17)


if __name__ == "__main__":
    unittest.main()
