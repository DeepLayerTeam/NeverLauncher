import importlib.util
from pathlib import Path
import tempfile
import tomllib
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / 'e2e/scripts/prepare-neoforge-ci-display.py'
spec = importlib.util.spec_from_file_location('prepare_neoforge_ci_display', SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class NeoForgeCIDisplayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_exact_target_and_idempotence(self):
        for version, os_name in [('26.2', 'linux'), ('26.3', 'macos'), ('1.21.1', 'macos')]:
            self.assertFalse(module.prepare(self.root, version, os_name))
        self.assertFalse((self.root / 'config').exists())
        self.assertTrue(module.prepare(self.root, '26.2', 'macos'))
        self.assertEqual(tomllib.loads((self.root / 'config/fml.toml').read_text()), {'earlyWindowControl': False})
        self.assertFalse(module.prepare(self.root, '26.2', 'macos'))

    def test_existing_configuration_preserved(self):
        (self.root / 'config').mkdir()
        config = self.root / 'config/fml.toml'
        config.write_text('earlyWindowControl = true\n')
        with self.assertRaises(ValueError):
            module.prepare(self.root, '26.2', 'macos')
        self.assertEqual(config.read_text(), 'earlyWindowControl = true\n')

    def test_symlink_rejected(self):
        (self.root / 'outside').mkdir()
        (self.root / 'config').symlink_to(self.root / 'outside', target_is_directory=True)
        with self.assertRaises(ValueError):
            module.prepare(self.root, '26.2', 'macos')
        self.assertFalse((self.root / 'outside/fml.toml').exists())

    def test_wired_between_verification_and_actual_launch(self):
        script = (SCRIPT.parent / 'run-neoforge-certification-case.sh').read_text()
        index = script.index('prepare-neoforge-ci-display.py')
        self.assertLess(script.index('"$NL_BIN" client verify'), index)
        self.assertLess(index, script.index('certification_run_client "$TARGET_OS"'))
        self.assertGreater(script.index('certification_live_finish neoforge'), index)


if __name__ == '__main__':
    unittest.main()
