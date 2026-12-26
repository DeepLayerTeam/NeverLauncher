#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "scripts" / "compatibility" / "verify-loader-platform.py"


class LoaderPlatformVerifierTests(unittest.TestCase):
    def run_case(self, os_name: str = "windows", arch: str = "aarch64", *, native_path: str | None = None, runtime_dir: str | None = None):
        internal_os = "osx" if os_name == "macos" else os_name
        native_path = native_path or f"natives/{internal_os}/{arch}/lwjgl.dll"
        runtime_dir = runtime_dir or f"C:/work/client/natives/{internal_os}/{arch}"
        install = {
            "status": "installed-and-verified",
            "loader": "fabric",
            "minecraftVersion": "26.3",
            "loaderVersion": "0.19.5",
            "vanilla": {
                "status": "installed-and-verified",
                "targets": [{"os": internal_os, "arch": arch}],
                "files": [{"kind": "native", "path": native_path, "size": 12, "sha256": "a" * 64}],
            },
        }
        cert = {
            "status": "passed",
            "nativesDirectory": runtime_dir,
            "classpathEntries": 12,
            "mainClass": "net.fabricmc.loader.impl.launch.knot.KnotClient",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            install_p, cert_p, out_p = tmp / "install.json", tmp / "cert.json", tmp / "out.json"
            install_p.write_text(json.dumps(install), encoding="utf-8")
            cert_p.write_text(json.dumps(cert), encoding="utf-8")
            proc = subprocess.run([
                "python3", str(TOOL), "--install", str(install_p), "--certification", str(cert_p),
                "--loader", "fabric", "--os", os_name, "--arch", arch, "--output", str(out_p),
            ], cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            payload = json.loads(out_p.read_text(encoding="utf-8")) if out_p.exists() else None
            return proc, payload

    def test_accepts_exact_windows_arm64_native_tree(self):
        proc, payload = self.run_case()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(payload["targetOS"], "windows")
        self.assertEqual(payload["targetArch"], "aarch64")
        self.assertEqual(payload["nativeFileCount"], 1)
        self.assertRegex(payload["nativeTreeSha256"], r"^[0-9a-f]{64}$")

    def test_maps_macos_to_osx_materializer_tree(self):
        proc, payload = self.run_case("macos", "aarch64", native_path="natives/osx/aarch64/liblwjgl.dylib", runtime_dir="/tmp/client/natives/osx/aarch64")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(payload["materializerOS"], "osx")

    def test_rejects_foreign_arch_native(self):
        proc, _ = self.run_case(native_path="natives/windows/x86_64/lwjgl.dll")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("посторонний путь к нативной библиотеке", proc.stderr)

    def test_old_fabric_proxy_requires_hash_bound_profile_and_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            install = {"status":"installed-and-verified", "loader":"fabric", "minecraftVersion":"1.14.3", "loaderVersion":"0.20.1",
                       "vanilla":{"status":"installed-and-verified", "targets":[{"os":"linux","arch":"x86_64"}],
                                  "files":[{"kind":"native","path":"natives/linux/x86_64/liblwjgl.so","size":12,"sha256":"a"*64}]}}
            cert = {"status":"inconclusive","timedOut":True,"success":False,"requiredJavaMajor":8,"detectedJavaMajor":8,
                    "minecraftVersion":"fabric-loader-0.20.1-1.14.3","matchingServer":"127.0.0.1","matchingServerPort":4444,
                    "nativesDirectory":"/tmp/natives/linux/x86_64","classpathEntries":42,"mainClass":"net.fabricmc.loader.impl.launch.knot.KnotClient"}
            live = {"schema":"launcher.compatibility-live-join/0.52.4","status":"passed","loader":"fabric","loaderVersion":"0.20.1",
                    "minecraftVersion":"1.14.3","profileId":cert["minecraftVersion"],"javaMajor":8,"serverPort":3333,"clientConnectPort":4444,
                    "playerJoined":True,"playerOnlineViaRcon":True,"worldTicksAdvanced":True}
            proxy = {"schemaVersion":"1.0","status":"released","minecraftVersion":"1.14.3","profileId":cert["minecraftVersion"],
                     "atlasReady":True,"backendConnected":True,"listenHost":"127.0.0.1","backendHost":"127.0.0.1","listenPort":4444,"backendPort":3333}
            def put(name, value):
                path=root/name; path.write_text(json.dumps(value),encoding="utf-8"); return hashlib.sha256(path.read_bytes()).hexdigest()
            put("install.json",install)
            live["clientCertificationSha256"]=put("cert.json",cert)
            live["resourceGateSha256"]=put("resource-ready-proxy.json",proxy)
            put("live-join.json",live)
            def run():
                return subprocess.run(["python3",str(TOOL),"--install",str(root/"install.json"),"--certification",str(root/"cert.json"),
                    "--live-join",str(root/"live-join.json"),"--loader","fabric","--os","linux","--arch","x86_64","--output",str(root/"out.json")],capture_output=True,text=True)
            proc=run(); self.assertEqual(proc.returncode,0,proc.stderr)
            proxy["profileId"]="wrong-profile"
            live["resourceGateSha256"]=put("resource-ready-proxy.json",proxy); put("live-join.json",live)
            self.assertNotEqual(run().returncode,0)
            proxy["profileId"]=cert["minecraftVersion"]
            live["resourceGateSha256"]=put("resource-ready-proxy.json",proxy); put("live-join.json",live)
            cert["status"]="failed"; cert["timedOut"]=False
            live["clientCertificationSha256"]=put("cert.json",cert); put("live-join.json",live)
            self.assertNotEqual(run().returncode,0)

    def test_fabric_119_proxy_requires_hash_bound_profile_and_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            install = {"status":"installed-and-verified", "loader":"fabric", "minecraftVersion":"1.19", "loaderVersion":"0.20.1",
                       "vanilla":{"status":"installed-and-verified", "targets":[{"os":"linux","arch":"x86_64"}],
                                  "files":[{"kind":"native","path":"natives/linux/x86_64/liblwjgl.so","size":12,"sha256":"a"*64}]}}
            cert = {"status":"inconclusive","timedOut":True,"success":False,"requiredJavaMajor":17,"detectedJavaMajor":17,
                    "minecraftVersion":"fabric-loader-0.20.1-1.19","matchingServer":"127.0.0.1","matchingServerPort":4444,
                    "nativesDirectory":"/tmp/natives/linux/x86_64","classpathEntries":42,"mainClass":"net.fabricmc.loader.impl.launch.knot.KnotClient"}
            live = {"schema":"launcher.compatibility-live-join/0.52.4","status":"passed","loader":"fabric","loaderVersion":"0.20.1",
                    "minecraftVersion":"1.19","profileId":cert["minecraftVersion"],"javaMajor":17,"serverPort":3333,"clientConnectPort":4444,
                    "playerJoined":True,"playerOnlineViaRcon":True,"worldTicksAdvanced":True}
            proxy = {"schemaVersion":"1.0","status":"released","minecraftVersion":"1.19","profileId":cert["minecraftVersion"],
                     "atlasReady":True,"backendConnected":True,"listenHost":"127.0.0.1","backendHost":"127.0.0.1","listenPort":4444,"backendPort":3333}
            def put(name, value):
                path=root/name; path.write_text(json.dumps(value),encoding="utf-8"); return hashlib.sha256(path.read_bytes()).hexdigest()
            put("install.json",install)
            live["clientCertificationSha256"]=put("cert.json",cert)
            live["resourceGateSha256"]=put("resource-ready-proxy.json",proxy)
            put("live-join.json",live)
            def run():
                return subprocess.run(["python3",str(TOOL),"--install",str(root/"install.json"),"--certification",str(root/"cert.json"),
                    "--live-join",str(root/"live-join.json"),"--loader","fabric","--os","linux","--arch","x86_64","--output",str(root/"out.json")],capture_output=True,text=True)
            proc=run(); self.assertEqual(proc.returncode,0,proc.stderr)
            proxy["profileId"]="wrong-profile"
            live["resourceGateSha256"]=put("resource-ready-proxy.json",proxy); put("live-join.json",live)
            self.assertNotEqual(run().returncode,0)
            proxy["profileId"]=cert["minecraftVersion"]
            live["resourceGateSha256"]=put("resource-ready-proxy.json",proxy); put("live-join.json",live)
            cert["status"]="failed"; cert["timedOut"]=False
            live["clientCertificationSha256"]=put("cert.json",cert); put("live-join.json",live)
            self.assertNotEqual(run().returncode,0)

    def test_quilt_119_proxy_requires_hash_bound_profile_and_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            install = {"status":"installed-and-verified", "loader":"quilt", "minecraftVersion":"1.19", "loaderVersion":"0.30.2",
                       "vanilla":{"status":"installed-and-verified", "targets":[{"os":"linux","arch":"x86_64"}],
                                  "files":[{"kind":"native","path":"natives/linux/x86_64/liblwjgl.so","size":12,"sha256":"a"*64}]}}
            cert = {"status":"inconclusive","timedOut":True,"success":False,"requiredJavaMajor":17,"detectedJavaMajor":17,
                    "minecraftVersion":"quilt-loader-0.30.2-1.19","matchingServer":"127.0.0.1","matchingServerPort":4444,
                    "nativesDirectory":"/tmp/natives/linux/x86_64","classpathEntries":42,"mainClass":"org.quiltmc.loader.impl.launch.knot.KnotClient"}
            live = {"schema":"launcher.compatibility-live-join/0.52.4","status":"passed","loader":"quilt","loaderVersion":"0.30.2",
                    "minecraftVersion":"1.19","profileId":cert["minecraftVersion"],"javaMajor":17,"serverPort":3333,"clientConnectPort":4444,
                    "playerJoined":True,"playerOnlineViaRcon":True,"worldTicksAdvanced":True}
            proxy = {"schemaVersion":"1.0","status":"released","minecraftVersion":"1.19","profileId":cert["minecraftVersion"],
                     "atlasReady":True,"backendConnected":True,"listenHost":"127.0.0.1","backendHost":"127.0.0.1","listenPort":4444,"backendPort":3333}
            def put(name, value):
                path=root/name; path.write_text(json.dumps(value),encoding="utf-8"); return hashlib.sha256(path.read_bytes()).hexdigest()
            put("install.json",install)
            live["clientCertificationSha256"]=put("cert.json",cert)
            live["resourceGateSha256"]=put("resource-ready-proxy.json",proxy)
            put("live-join.json",live)
            def run():
                return subprocess.run(["python3",str(TOOL),"--install",str(root/"install.json"),"--certification",str(root/"cert.json"),
                    "--live-join",str(root/"live-join.json"),"--loader","quilt","--os","linux","--arch","x86_64","--output",str(root/"out.json")],capture_output=True,text=True)
            proc=run(); self.assertEqual(proc.returncode,0,proc.stderr)
            proxy["profileId"]="wrong-profile"
            live["resourceGateSha256"]=put("resource-ready-proxy.json",proxy); put("live-join.json",live)
            self.assertNotEqual(run().returncode,0)
            proxy["profileId"]=cert["minecraftVersion"]
            live["resourceGateSha256"]=put("resource-ready-proxy.json",proxy); put("live-join.json",live)
            cert["status"]="failed"; cert["timedOut"]=False
            live["clientCertificationSha256"]=put("cert.json",cert); put("live-join.json",live)
            self.assertNotEqual(run().returncode,0)

    def test_rejects_runtime_native_directory_mismatch(self):
        proc, _ = self.run_case(runtime_dir="C:/work/client/natives/windows/x86_64")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("nativesDirectory", proc.stderr)


if __name__ == "__main__":
    unittest.main()
