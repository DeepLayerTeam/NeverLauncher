import json
import io
from pathlib import Path
import tempfile
import unittest
import zipfile
import hashlib
from unittest.mock import patch
from live_join import file_sha256

from build_server_candidates import (build, candidate_command, resolve_server_entry, validated_specs,
                                     reviewed_image_for, installer_java_major, clean_installer_metadata,
                                     package_container_log4j_agent,
                                     HISTORICAL_VANILLA, HISTORICAL_BASE, HistoricalNoRedirect)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.row = {'id': 'fabric-1.21-linux-x64', 'scope': 'client', 'os': 'linux', 'arch': 'x86_64', 'minecraft': '1.21', 'loader': 'fabric', 'loaderVersion': 'latest-stable'}
        self.spec = {'image': 'itzg/minecraft-server@sha256:'+'a'*64, 'loaderVersion': '0.20.1', 'serverEntry': 'server.jar'}

    def test_exact_loader_and_digest(self):
        cmd = candidate_command(self.row, self.spec, Path('/tmp/test'))
        self.assertIn('FABRIC_LOADER_VERSION=0.20.1', cmd)
        self.assertIn('SETUP_ONLY=TRUE', cmd)
        self.assertIn('ENABLE_RCON=false', cmd)
        self.assertEqual(cmd[-1], self.spec['image'])
        for field, bad in [('image', 'itzg/minecraft-server:latest'), ('loaderVersion', 'latest-stable'), ('loaderVersion', 'recommended'), ('serverEntry', '../server.jar')]:
            with self.assertRaises(RuntimeError):
                candidate_command(self.row, {**self.spec, field: bad}, Path('/tmp/test'))

    def test_native_candidate_requires_compatible_entry(self):
        windows = {**self.row, 'os': 'windows', 'arch': 'aarch64'}
        command = candidate_command(windows, {**self.spec, 'serverEntry': 'run.bat'}, Path('/tmp/test'))
        self.assertIn('linux/arm64', command)
        with self.assertRaisesRegex(RuntimeError, 'OS mismatch'):
            candidate_command(windows, {**self.spec, 'serverEntry': 'run.sh'}, Path('/tmp/test'))
        with self.assertRaisesRegex(RuntimeError, 'OS mismatch'):
            candidate_command({**self.row, 'os': 'macos'}, {**self.spec, 'serverEntry': 'run.bat'}, Path('/tmp/test'))

    def test_plan_validates_entire_batch_before_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            targets = root/'targets.json'; targets.write_text(json.dumps({'targets': [self.row]}))
            spec = root/'spec.json'; spec.write_text(json.dumps({self.row['id']: self.spec}))
            _, specs = validated_specs(targets, spec)
            self.assertEqual(list(specs), [self.row['id']])
            with self.assertRaisesRegex(RuntimeError, 'absent'):
                build(targets, spec, root/'out', target='missing', run=lambda *a, **k: self.fail('unexpected Docker invocation'))
            spec.write_text(json.dumps({self.row['id']: self.spec, 'unknown': self.spec}))
            with self.assertRaisesRegex(RuntimeError, 'Invalid target'):
                validated_specs(targets, spec)

    def test_automatic_entry_selects_only_recognized_actual_launcher(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            auto = {**self.spec, 'serverEntry': 'auto'}
            def jar(name):
                with zipfile.ZipFile(root / name, 'w') as archive:
                    archive.writestr('fixture', 'packaging fixture')
            jar('server.jar')  # the underlying Vanilla server is not Fabric
            jar('fabric-installer.jar')
            with self.assertRaisesRegex(RuntimeError, 'Expected one recognized'):
                resolve_server_entry(self.row, auto, root)
            jar('fabric-server-launch.jar')
            self.assertEqual(resolve_server_entry(self.row, auto, root), 'fabric-server-launch.jar')
            jar('fabric-server-mc.1.21-loader.0.20.1-launcher.1.0.0.jar')
            with self.assertRaisesRegex(RuntimeError, 'Expected one recognized'):
                resolve_server_entry(self.row, auto, root)

    def test_automatic_entry_uses_target_os_and_exact_forge_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            row = {**self.row, 'loader': 'forge', 'minecraft': '1.12.2'}
            auto = {**self.spec, 'serverEntry': 'auto', 'loaderVersion': '1.12.2-14.23.5.2864'}
            self.assertIn('FORGE_VERSION=14.23.5.2864', candidate_command(row, auto, root))
            with zipfile.ZipFile(root / 'forge-1.12.2-14.23.5.2864-universal.jar', 'w') as archive:
                archive.writestr('fixture', 'packaging fixture')
            (root/'run.bat').write_text('fixture')
            self.assertEqual(resolve_server_entry(row, auto, root), 'forge-1.12.2-14.23.5.2864-universal.jar')
            self.assertEqual(resolve_server_entry({**row, 'os': 'windows'}, auto, root), 'run.bat')
            (root/'run.sh').write_text('fixture')
            self.assertEqual(resolve_server_entry(row, auto, root), 'run.sh')

    def test_automatic_entry_rejects_empty_or_invalid_jar(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root/'fabric-server-launch.jar'
            auto = {**self.spec, 'serverEntry': 'auto'}
            path.touch()
            with self.assertRaisesRegex(RuntimeError, 'Unsafe or empty'):
                resolve_server_entry(self.row, auto, root)
            path.write_text('not a JAR')
            with self.assertRaisesRegex(RuntimeError, 'not a JAR'):
                resolve_server_entry(self.row, auto, root)

    def test_reviewed_vanilla_release_jar_is_packaged_without_execution(self):
        row = {**self.row, 'id': 'vanilla-1.2.2-linux-x64', 'loader': 'vanilla',
               'minecraft': '1.2.2', 'loaderVersion': ''}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jar = root/'historical.jar'
            with zipfile.ZipFile(jar, 'w') as archive:
                archive.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\n')
            spec = {'releaseTag': 'historical-reviewed', 'jarAsset': 'historical.jar', 'jarSha256': file_sha256(jar)}
            targets = root/'targets.json'; targets.write_text(json.dumps({'targets': [row]}))
            specs = root/'spec.json'; specs.write_text(json.dumps({row['id']: spec}))
            calls = []
            def fetch(cmd, **kwargs):
                calls.append(cmd)
                self.assertEqual(cmd[:3], ['gh', 'release', 'download'])
                self.assertEqual(cmd[3], spec['releaseTag'])
                self.assertEqual(cmd[cmd.index('--repo')+1], 'DeepLayerTeam/NeverLauncher')
                self.assertEqual(cmd[cmd.index('--pattern')+1], spec['jarAsset'])
                (Path(cmd[cmd.index('--dir')+1])/spec['jarAsset']).write_bytes(jar.read_bytes())
            with patch.dict('os.environ', {'GITHUB_REPOSITORY': 'DeepLayerTeam/NeverLauncher'}):
                build(targets, specs, root/'out', run=fetch)
                with zipfile.ZipFile(root/'out'/(row['id']+'.zip')) as bundle:
                    self.assertEqual(bundle.namelist(), ['server.jar'])
                    self.assertEqual(hashlib.sha256(bundle.read('server.jar')).hexdigest(), spec['jarSha256'])
                self.assertEqual(len(calls), 1)
                specs.write_text(json.dumps({row['id']: {**spec, 'jarSha256': '0'*64}}))
                with self.assertRaisesRegex(RuntimeError, 'SHA-256 mismatch'):
                    build(targets, specs, root/'bad', run=fetch)
                self.assertFalse((root/'bad').exists())
            for invalid in ({**spec, 'releaseTag': '../unsafe'}, {**spec, 'jarAsset': '*.jar'}, {**spec, 'jarSha256': 'unknown'}):
                with self.assertRaises(RuntimeError):
                    candidate_command(row, invalid, root)
            with self.assertRaises(RuntimeError):
                candidate_command(self.row, spec, root)

    def test_historical_catalog_is_explicit_and_exact(self):
        expected = {'1.0', '1.1', '1.2.1', '1.2.2', '1.2.3', '1.2.4'}
        self.assertEqual(set(HISTORICAL_VANILLA), expected)
        spec = {'historicalArchive': 'betacraft'}
        for version in expected:
            row = {**self.row, 'id': f'vanilla-{version}-linux-x64', 'loader': 'vanilla',
                   'minecraft': version, 'loaderVersion': ''}
            self.assertIsNone(candidate_command(row, spec, Path('/tmp/test')))
            for invalid in ({**row, 'os': 'windows'}, {**row, 'arch': 'aarch64'},
                            {**row, 'id': 'wrong-target'}, {**row, 'matchingServer': True},
                            {**row, 'minecraft': '1.2.5'}, {**row, 'loader': 'fabric'}):
                with self.assertRaises(RuntimeError):
                    candidate_command(invalid, spec, Path('/tmp/test'))
            for invalid in ({'historicalArchive': 'other'},
                            {**spec, 'url': 'https://other.invalid/file.jar'}):
                with self.assertRaises(RuntimeError):
                    candidate_command(row, invalid, Path('/tmp/test'))

    def test_historical_jar_packaging_and_failure_modes(self):
        row = {**self.row, 'id': 'vanilla-1.2.2-linux-x64', 'loader': 'vanilla',
               'minecraft': '1.2.2', 'loaderVersion': ''}
        spec = {'historicalArchive': 'betacraft'}
        path = '1.2/1.2.2.jar'
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as archive:
            archive.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\n')
            archive.writestr('fixture', 'not executable')
        raw = buf.getvalue()
        expected_url = HISTORICAL_BASE + path
        class Response(io.BytesIO):
            def geturl(self):
                return self.url
        def download(data, url=expected_url):
            response = Response(data)
            response.url = url
            return response
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            targets = root/'targets.json'; targets.write_text(json.dumps({'targets': [row]}))
            specs = root/'spec.json'; specs.write_text(json.dumps({row['id']: spec}))
            with patch.dict(HISTORICAL_VANILLA, {'1.2.2': (path, len(raw), hashlib.sha1(raw).hexdigest())}):
                with patch('build_server_candidates.build_opener') as opener:
                    opener.return_value.open.return_value = download(raw)
                    build(targets, specs, root/'out', run=lambda *a, **k: self.fail('unexpected execution'))
                    req = opener.return_value.open.call_args.args[0]
                    self.assertEqual(req.full_url, expected_url)
                    self.assertEqual(opener.return_value.open.call_args.kwargs['timeout'], 30)
                    with zipfile.ZipFile(root/'out'/(row['id']+'.zip')) as bundle:
                        self.assertEqual(bundle.namelist(), ['server.jar'])
                        self.assertEqual(bundle.read('server.jar'), raw)
                    for i, (data, url, error) in enumerate(((raw+b'x', expected_url, 'size mismatch'),
                        (raw[:-1], expected_url, 'size mismatch'), (bytes([raw[0]^1])+raw[1:], expected_url, 'SHA-1 mismatch'),
                        (raw, 'https://other.invalid/1.2.2.jar', 'Unexpected historical source URL'))):
                        with self.subTest(error=error):
                            opener.return_value.open.return_value = download(data, url)
                            dest = root/f'bad-{i}'
                            with self.assertRaisesRegex(RuntimeError, error):
                                build(targets, specs, dest, run=lambda *a, **k: self.fail('unexpected execution'))
                            self.assertFalse(dest.exists())
            for i, data in enumerate((b'not a zip', io.BytesIO().getvalue())):
                # A matching historical digest is still insufficient for an invalid JAR.
                with patch.dict(HISTORICAL_VANILLA, {'1.2.2': (path, len(data), hashlib.sha1(data).hexdigest())}),                      patch('build_server_candidates.build_opener') as opener:
                    opener.return_value.open.return_value = download(data)
                    with self.assertRaisesRegex(RuntimeError, 'not a ZIP'):
                        build(targets, specs, root/f'invalid-{i}')
            with self.assertRaisesRegex(RuntimeError, 'redirect'):
                HistoricalNoRedirect().redirect_request(None, None, 302, '', {}, 'https://other.invalid/')

    def test_quilt_installer_java_is_separate_from_game_java(self):
        images = {str(j): {'image': 'itzg/minecraft-server@sha256:'+str(j)[0]*64,
                           'serverEntries': {'quilt': {'linux': 'auto'}}} for j in (8, 17, 21)}
        for java, expected in ((8, 17), (16, 17), (17, 17), (21, 21)):
            row = {**self.row, 'loader': 'quilt', 'javaMajor': java}
            self.assertEqual(installer_java_major(row), expected)
            self.assertEqual(reviewed_image_for(row, images), (images[str(expected)]['image'], 'auto'))
            self.assertEqual(row['javaMajor'], java)
        with self.assertRaisesRegex(RuntimeError, 'Java 17'):
            reviewed_image_for({**self.row, 'loader': 'quilt', 'javaMajor': 8}, {'8': images['8']})

    def test_real_installer_layouts_package_only_server_files(self):
        # Reproduce exact entry names and dotfile names observed in GitHub's
        # 2026-12-25 SETUP_ONLY logs. These are format fixtures, not real JARs.
        cases = [('fabric', '1.14.4', '0.20.1', 'linux', 'fabric-server-mc.1.14.4-loader.0.20.1-launcher.2.0.1.jar'),
                 ('quilt', '1.20.5', '0.30.2', 'linux', 'quilt-server-1.20.5-0.30.2-launcher.jar'),
                 ('forge', '26.3', '66.1.13', 'windows', 'run.bat'),
                 ('neoforge', '1.21.4', '21.4.161', 'linux', 'run.sh')]
        sidecars = {'fabric': '.install-fabric.env', 'quilt': '.quilt.env',
                    'forge': '.run-forge.env', 'neoforge': '.run-neoforge.env'}
        for loader, minecraft, version, os_name, entry in cases:
            with self.subTest(loader=loader), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                row = {**self.row, 'loader': loader, 'minecraft': minecraft, 'os': os_name}
                targets = root/'targets.json'; targets.write_text(json.dumps({'targets': [row]}))
                spec = root/'spec.json'; spec.write_text(json.dumps({row['id']: {**self.spec, 'loaderVersion': version, 'serverEntry': 'auto'}}))
                def installer(cmd, **kwargs):
                    path = Path(next(x for x in cmd if x.startswith('type=bind,source=')).split('source=')[1].split(',target=')[0])
                    if entry.endswith('.jar'):
                        with zipfile.ZipFile(path/entry, 'w') as jar:
                            jar.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\n')
                    else:
                        (path/entry).write_text('fixture launch script')
                    (path/('.'+loader+'-manifest.json')).write_text('{}')
                    (path/sidecars[loader]).write_text('SERVER=launcher.jar')
                    # Fixtures include both generated credential files, even
                    # when the acquisition container is told not to create them.
                    (path/'.rcon-cli.env').write_text('password=fixture-secret')
                    (path/'.rcon-cli.yaml').write_text('password: fixture-secret')
                    (path/'server.properties').write_text('rcon.password=fixture-secret')
                    (path/'eula.txt').write_text('eula=true')
                    (path/'libraries').mkdir()
                    (path/'libraries'/'dependency.jar').write_bytes(b'fixture')
                out = root/'out'
                digest = build(targets, spec, out, run=installer)
                self.assertEqual(digest, file_sha256(out/'compatibility-server-pins.json'))
                with zipfile.ZipFile(out/(row['id']+'.zip')) as archive:
                    self.assertEqual(set(archive.namelist()), {entry, 'libraries/dependency.jar'})
                self.assertEqual(json.loads((out/'compatibility-server-pins.json').read_text())['targets'][row['id']]['serverEntry'], entry)

    def test_unexpected_hidden_and_nested_data_remain_blocked(self):
        for bad in ('.secret', '.forge-manifest.json', '.run-forge.env',
                    'libraries/.fabric-manifest.json', 'libraries/.install-fabric.env',
                    'libraries/.rcon-cli.env', 'libraries/playerdata', '.fabric-manifest.json'):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                targets = root/'targets.json'; targets.write_text(json.dumps({'targets': [self.row]}))
                spec = root/'spec.json'; spec.write_text(json.dumps({self.row['id']: {**self.spec, 'serverEntry': 'auto'}}))
                def installer(cmd, **kwargs):
                    path = Path(next(x for x in cmd if x.startswith('type=bind,source=')).split('source=')[1].split(',target=')[0])
                    with zipfile.ZipFile(path/'fabric-server-launch.jar', 'w') as jar:
                        jar.writestr('fixture', 'fixture')
                    rejected = path/bad; rejected.parent.mkdir(parents=True, exist_ok=True)
                    if bad == '.fabric-manifest.json':
                        rejected.symlink_to(path/'fabric-server-launch.jar')
                    else:
                        rejected.write_text('must not be packaged')
                with self.assertRaisesRegex(RuntimeError, 'Live/private|Unsafe generated'):
                    build(targets, spec, root/'out', run=installer)
                self.assertFalse((root/'out').exists())

    def test_metadata_removal_refuses_symlinks_hardlinks_and_directories(self):
        for name in ('.install-fabric.env', '.rcon-cli.env', '.rcon-cli.yaml'):
            for kind in ('symlink', 'hardlink', 'directory'):
                with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    original = root/'server.jar'; original.write_bytes(b'fixture')
                    sidecar = root/name
                    if kind == 'symlink':
                        sidecar.symlink_to(original)
                    elif kind == 'hardlink':
                        sidecar.hardlink_to(original)
                    else:
                        sidecar.mkdir()
                    with self.assertRaisesRegex(RuntimeError, 'Unsafe generated installer metadata'):
                        clean_installer_metadata(root, 'fabric')
                    self.assertEqual(original.read_bytes(), b'fixture')
                    self.assertTrue(sidecar.exists())

    def test_quilt_entry_requires_exact_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); row = {**self.row, 'loader': 'quilt', 'minecraft': '1.20.5'}
            spec = {**self.spec, 'loaderVersion': '0.30.2', 'serverEntry': 'auto'}
            with zipfile.ZipFile(root/'quilt-server-1.20.5-0.30.1-launcher.jar', 'w') as jar:
                jar.writestr('fixture', 'fixture')
            with self.assertRaisesRegex(RuntimeError, 'Expected one recognized'):
                resolve_server_entry(row, spec, root)
            with zipfile.ZipFile(root/'quilt-server-1.20.5-0.30.2-launcher.jar', 'w') as jar:
                jar.writestr('fixture', 'fixture')
            self.assertEqual(resolve_server_entry(row, spec, root), 'quilt-server-1.20.5-0.30.2-launcher.jar')

    def test_portable_forge_log4j_agent_remains_pinned_and_packaged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            row = {**self.row, 'loader': 'forge', 'minecraft': '1.17.1', 'id': 'forge-1.17.1-linux-x64'}
            spec = {**self.spec, 'loaderVersion': '37.1.1', 'serverEntry': 'run.sh'}
            targets = root/'targets.json'; targets.write_text(json.dumps({'targets': [row]}))
            config = root/'spec.json'; config.write_text(json.dumps({row['id']: spec}))
            calls = []
            def installer(cmd, **kwargs):
                calls.append(cmd)
                folder = Path(next(x for x in cmd if x.startswith('type=bind,source=')).split('source=')[1].split(',target=')[0])
                if '--entrypoint' in cmd:
                    self.assertIn(spec['image'], cmd)
                    self.assertIn('none', cmd)
                    with zipfile.ZipFile(folder/'Log4jPatcher.jar', 'w') as archive:
                        archive.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\nPremain-Class: fixture.Agent\n')
                else:
                    (folder/'run.sh').write_text('java @user_jvm_args.txt')
                    (folder/'user_jvm_args.txt').write_bytes(b'-Xmx1G\r\n-javaagent:/image/Log4jPatcher.jar=fixture\r\n')
            out = root/'out'
            build(targets, config, out, run=installer)
            self.assertEqual(len(calls), 2)
            with zipfile.ZipFile(out/(row['id']+'.zip')) as archive:
                self.assertIn('Log4jPatcher.jar', archive.namelist())
                self.assertEqual(archive.read('user_jvm_args.txt'), b'-Xmx1G\r\n-javaagent:Log4jPatcher.jar=fixture\r\n')

    def test_missing_agent_does_not_remove_security_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = root/'user_jvm_args.txt'
            original = b'-javaagent:/image/Log4jPatcher.jar\n'
            args.write_bytes(original)
            with self.assertRaises((RuntimeError, OSError)):
                package_container_log4j_agent({**self.row, 'loader': 'forge'}, self.spec,
                                              root, run=lambda *a, **k: None)
            self.assertEqual(args.read_bytes(), original)

    def test_acquisition_and_packaging_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            targets = root/'targets.json'; targets.write_text(json.dumps({'targets': [self.row]}))
            spec = root/'spec.json'; spec.write_text(json.dumps({self.row['id']: {**self.spec, 'serverEntry': 'auto'}}))
            def installer(cmd, **kwargs):
                path = Path(next(x for x in cmd if x.startswith('type=bind,source=')).split('source=')[1].split(',target=')[0])
                with zipfile.ZipFile(path/'fabric-server-launch.jar', 'w') as jar:
                    jar.writestr('fixture', 'not a real server; packaging unit test')
                (path/'server.properties').write_text('test only')
            out = root/'out'
            digest = build(targets, spec, out, run=installer, target=self.row['id'])
            self.assertEqual(len(digest), 64)
            with zipfile.ZipFile(out/(self.row['id']+'.zip')) as archive:
                self.assertEqual(archive.namelist(), ['fabric-server-launch.jar'])
            self.assertEqual(json.loads((out/'compatibility-server-pins.json').read_text())['targets'][self.row['id']]['serverEntry'], 'fabric-server-launch.jar')


if __name__ == '__main__':
    unittest.main()
