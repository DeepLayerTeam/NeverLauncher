"""Check CI-only Compose interpolation inputs without pretending to start services."""
import re
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
PRODUCTION = ROOT / 'deploy/production'
FIXTURE = Path(__file__).with_name('compose-ci.env')


def values(path):
    return dict(line.split('=', 1) for line in path.read_text().splitlines() if line and not line.startswith('#') and '=' in line)


class ComposeCIEnvTests(unittest.TestCase):
    def test_required_interpolations_nonempty(self):
        effective = {**values(PRODUCTION/'env.production.example'), **values(FIXTURE)}
        for name in ('docker-compose.yml', 'docker-compose.network-ha.yml'):
            required = re.findall(r'\$\{([A-Z0-9_]+):\?', (PRODUCTION/name).read_text())
            self.assertTrue(required, name)
            self.assertEqual([key for key in required if not effective.get(key)], [], name)

    def test_fixture_does_not_authorize_production(self):
        example = values(PRODUCTION/'env.production.example')
        fixture = values(FIXTURE)
        for key in ('LAUNCHER_GUARD_RELEASE_ALLOWLIST_JSON', 'LAUNCHER_BRIDGE_RELEASE_ALLOWLIST_JSON'):
            self.assertEqual(example[key], '')
            self.assertEqual(fixture[key], '{}')
        self.assertIn('.invalid', fixture['LAUNCHER_STORAGE_S3_ENDPOINT'])
        self.assertTrue(fixture['LAUNCHER_STORAGE_S3_SECRET_KEY'].startswith('CI_CONFIG_ONLY_'))


if __name__ == '__main__':
    unittest.main()
