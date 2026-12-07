#!/usr/bin/env python3
"""Packaging regressions only: the fixture JARs are not Minecraft certification."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from live_join import file_sha256, run_binding
from seal_fabric_remap import CACHES, LOADER_JARS, MC, preflight, seal, validate_jar


class FabricRemapSealTests(unittest.TestCase):
    kind = "fabric"
    loader_version = "0.20.1"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.runtime = Path(temp.name)
        self.root = self.runtime / 'client'
        self.root.mkdir()
        self.package = self.runtime / 'package.json'
        self.receipt = self.runtime / 'preflight.json'
        self.loader = self.loader_version
        self.profile = f'{self.kind}-loader-{self.loader}-{MC}'
        self.originals = [f'versions/{MC}/{MC}.jar',
                          f'libraries/net/fabricmc/intermediary/{MC}/intermediary-{MC}.jar',
                          f'{LOADER_JARS[self.kind]}/{self.loader}/{self.kind}-loader-{self.loader}.jar']
        for name in self.originals:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
        self.manifest = dict(projectId='project', profileId='profile', channel='dev', version='1.3.0',
                             packageId='project:profile:dev:1.3.0',
                             files=[self.entry(self.root, name) for name in self.originals])
        self.data = dict(manifest=self.manifest, manifestSha256='a'*64,
                         manifestSettings={'minecraft':dict(version=MC, loader=self.kind, loaderVersion=self.loader)},
                         **{self.kind: dict(minecraftVersion=MC, loaderVersion=self.loader,
                                           profileId=self.profile, javaMajorVersion=21,
                                           resolutionPinned=True, status='installed-and-verified')})
        self.write(self.package, self.data)
        self.relative = f'{CACHES[self.kind]}/minecraft-{MC}-{self.loader}/client-intermediary.jar'
        self.generated = self.root / self.relative

    @staticmethod
    def write(path, data):
        path.write_text(json.dumps(data), encoding='utf-8')

    @staticmethod
    def entry(root, name):
        p = root / name
        group = 'libraries' if name.startswith('libraries/') else 'runtime' if name.startswith('versions/') else 'root'
        return dict(path=name, size=p.stat().st_size, sha256=file_sha256(p), required=True, group=group)

    def create_evidence(self):
        client = self.runtime / 'loader-native-client.json'
        self.write(client, dict(status='inconclusive', minecraftVersion=self.profile, requiredJavaMajor=21,
                                detectedJavaMajor=21, matchingServer='127.0.0.1', matchingServerPort=25580,
                                classpathEntries=57, runtimeSeconds=150, timedOut=True, success=False, exitCode=None))
        self.write(self.runtime / 'loader-native-witness.json', dict(schema='launcher.loader-native-witness/1',
                    **run_binding(), profileId=self.profile, containerId='b'*64, username='NL_Cert_Client',
                    playerOnlineViaRcon=True, tickBefore=100, tickAfter=124, clientEvidenceSha256=file_sha256(client)))

    def create_jar(self, entries=None):
        self.generated.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(self.generated, 'w') as archive:
            for name, raw in (entries or {'net/minecraft/class_310.class':b'\xca\xfe\xba\xbe fixture'}).items():
                archive.writestr(name, raw)

    def fake_build(self, args, **kwargs):
        stage = Path(args[args.index('--client-dir')+1])
        output = Path(args[args.index('--output')+1])
        names = sorted(p.relative_to(stage).as_posix() for p in stage.rglob('*') if p.is_file())
        self.assertEqual(set(names), set(self.originals) | {self.relative})
        manifest = {**self.manifest, 'files':[self.entry(stage, name) for name in names]}
        self.write(output, dict(manifest=manifest, manifestSha256='c'*64))

    def perform_seal(self):
        cli = os.environ.get('NL_TEST_CLI')
        if cli:
            seal(self.package, self.root, self.receipt, self.runtime, Path(cli), self.kind)
        else:
            with patch('seal_fabric_remap.subprocess.run', side_effect=self.fake_build):
                seal(self.package, self.root, self.receipt, self.runtime, Path('/fixture/nl'), self.kind)

    def ready(self):
        preflight(self.package, self.root, self.receipt, self.kind)
        self.create_jar()
        self.create_evidence()

    def test_exact_jar_is_packaged_without_runtime_userdata(self):
        self.ready()
        (self.root/'options.txt').write_text('private runtime options')
        (self.root/'logs').mkdir(); (self.root/'logs/latest.log').write_text('runtime log')
        self.perform_seal()
        result = json.loads(self.package.read_text())
        self.assertEqual(result['manifestSettings'], self.data['manifestSettings'])
        self.assertEqual(result[self.kind], self.data[self.kind])
        self.assertEqual(set(f['path'] for f in result['manifest']['files']), set(self.originals) | {self.relative})
        self.assertEqual(result[f'{self.kind}Remap']['sha256'], file_sha256(self.generated))

    def test_existing_cache_is_rejected(self):
        self.create_jar()
        with self.assertRaises(RuntimeError):
            preflight(self.package, self.root, self.receipt, self.kind)

    def test_modified_input_and_stale_package_are_rejected(self):
        self.ready()
        (self.root/self.originals[0]).write_bytes(b'tampered')
        with self.assertRaises(RuntimeError):
            self.perform_seal()
        (self.root/self.originals[0]).write_bytes(self.originals[0].encode())
        self.package.write_text(self.package.read_text()+'\n')
        with self.assertRaises(RuntimeError):
            self.perform_seal()

    def test_unwitnessed_and_additional_cache_are_rejected(self):
        self.ready()
        witness = self.runtime/'loader-native-witness.json'
        raw = witness.read_bytes(); witness.unlink()
        with self.assertRaises(OSError):
            self.perform_seal()
        witness.write_bytes(raw)
        (self.generated.parent/'untrusted.jar').write_bytes(b'unknown')
        with self.assertRaises(RuntimeError):
            self.perform_seal()

    def test_cache_ancestor_symlink_is_rejected(self):
        outside = self.runtime / 'outside'
        outside.mkdir()
        (self.root / CACHES[self.kind].split('/')[0]).symlink_to(outside, target_is_directory=True)
        with self.assertRaises(RuntimeError):
            preflight(self.package, self.root, self.receipt, self.kind)
        self.assertFalse(self.receipt.exists())

    def test_receipt_must_be_for_exact_loader(self):
        self.ready()
        original = json.loads(self.receipt.read_text())
        self.write(self.receipt, {**original, 'loader': 'quilt' if self.kind == 'fabric' else 'fabric'})
        with self.assertRaises(RuntimeError):
            self.perform_seal()

    def test_invalid_archive_is_rejected(self):
        self.create_jar({'net/minecraft/class_310.class':b'not a class'})
        with self.assertRaises(RuntimeError):
            validate_jar(self.generated)
        self.create_jar({'net/minecraft/class_310.class':b'\xca\xfe\xba\xbe', '../escape':b'bad'})
        with self.assertRaises(RuntimeError):
            validate_jar(self.generated)


class QuiltRemapSealTests(FabricRemapSealTests):
    kind = 'quilt'
    loader_version = '0.30.2'


if __name__ == '__main__':
    unittest.main()
