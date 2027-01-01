import json
from pathlib import Path
import tempfile
import unittest
import zipfile
from prepare_server_bundle import prepare
from fetch_server_bundle import ASSET
from live_join import file_sha256

class PrepareServerBundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.target = 'fabric-1.21-linux-x64'
        self.targets = self.root / 'targets.json'
        self.targets.write_text(json.dumps({'targets':[{'id':self.target,'scope':'client','os':'linux','minecraft':'1.21','loader':'fabric','loaderVersion':'latest-stable'}]}))
        self.source = self.root / 'source'; self.source.mkdir()
        # Format-only packaging fixture, not a runnable Minecraft server.
        with zipfile.ZipFile(self.source/'server.jar','w') as jar:
            jar.writestr('META-INF/MANIFEST.MF','Manifest-Version: 1.0\n')
        self.spec = self.root/'spec.json'
        self.row = {'directory':'source','loaderVersion':'0.16.14','serverEntry':'server.jar'}
    def run_prepare(self):
        self.spec.write_text(json.dumps({self.target:self.row}))
        return prepare(self.targets,self.spec,self.root/'out')
    def test_manifest_exact_hashes(self):
        digest = self.run_prepare(); out = self.root/'out'; manifest=out/ASSET
        self.assertEqual(digest,file_sha256(manifest))
        row=json.loads(manifest.read_text())['targets'][self.target]
        self.assertEqual(row['sha256'],file_sha256(out/row['file']))
        self.assertEqual(row['loaderVersion'],'0.16.14')
    def test_reject_latest(self):
        self.row['loaderVersion']='latest-stable'
        with self.assertRaisesRegex(RuntimeError,'Exact resolved'): self.run_prepare()
        self.assertFalse((self.root/'out').exists())
    def test_reject_live_data(self):
        (self.source/'server.properties').write_text('rcon.password=secret')
        with self.assertRaisesRegex(RuntimeError,'Live/private'): self.run_prepare()
        self.assertFalse((self.root/'out').exists())
    def test_all_private_paths_reported_without_reading_contents(self):
        # The generic packer must reject these even though a disposable
        # acquisition directory may be sanitized before invoking it.
        for name in ('.rcon-cli.env', '.rcon-cli.yaml', '.install-fabric.env', 'server.properties'):
            (self.source/name).write_text('fixture-password-must-not-be-printed')
        (self.source/'libraries').mkdir()
        (self.source/'libraries'/'.quilt.env').write_text('fixture-password-must-not-be-printed')
        with self.assertRaises(RuntimeError) as error:
            self.run_prepare()
        message = str(error.exception)
        for name in ('.rcon-cli.env', '.rcon-cli.yaml', '.install-fabric.env', 'server.properties', 'libraries/.quilt.env'):
            self.assertIn(name, message)
        self.assertNotIn('fixture-password-must-not-be-printed', message)
        self.assertFalse((self.root/'out').exists())
    def test_reject_nonjar(self):
        (self.source/'server.jar').write_bytes(b'not a jar')
        with self.assertRaisesRegex(RuntimeError,'JAR'): self.run_prepare()

    def test_reject_container_only_log4j_agent(self):
        (self.source/'user_jvm_args.txt').write_text('-javaagent:/image/Log4jPatcher.jar\n')
        with self.assertRaisesRegex(RuntimeError, 'independently approve'):
            self.run_prepare()
        self.assertFalse((self.root/'out').exists())

    def test_portable_log4j_agent_required_and_preserved(self):
        args = b'-javaagent:Log4jPatcher.jar=example\n'
        (self.source/'user_jvm_args.txt').write_bytes(args)
        with self.assertRaisesRegex(RuntimeError, 'Missing or unsafe'):
            self.run_prepare()
        with zipfile.ZipFile(self.source/'Log4jPatcher.jar','w') as jar:
            jar.writestr('META-INF/MANIFEST.MF','Manifest-Version: 1.0\n')
        with self.assertRaisesRegex(RuntimeError, 'Invalid Log4jPatcher agent manifest'):
            self.run_prepare()
        with zipfile.ZipFile(self.source/'Log4jPatcher.jar','w') as jar:
            jar.writestr('META-INF/MANIFEST.MF','Manifest-Version: 1.0\nPremain-Class: fixture.Agent\n')
        self.run_prepare()
        out = self.root/'out'
        row=json.loads((out/ASSET).read_text())['targets'][self.target]
        with zipfile.ZipFile(out/row['file']) as bundle:
            self.assertEqual(bundle.read('user_jvm_args.txt'), args)
            self.assertEqual(bundle.read('Log4jPatcher.jar'), (self.source/'Log4jPatcher.jar').read_bytes())

if __name__=='__main__': unittest.main()
