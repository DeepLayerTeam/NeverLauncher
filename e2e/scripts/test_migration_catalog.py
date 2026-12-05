import hashlib
import json
from pathlib import Path
import re
import tempfile
import unittest
import zipfile

from migration_catalog import ROOT, catalog, historical_plan, read_shipping_sql


class MigrationCatalogTests(unittest.TestCase):
    def test_real_shipping_catalog_and_all_scenarios(self):
        rows = catalog(ROOT)
        self.assertGreaterEqual(len(rows), 121)
        self.assertEqual(len({row[1] for row in rows}), len(rows))
        self.assertEqual(historical_plan(rows, 20)[-1][1],
                         '0020_guard_migration_compatibility_stabilization_01310')
        scripts = sorted(p for p in (ROOT / 'e2e/scripts').glob('run-*-migration*-e2e.sh')
                         if 'migration_catalog.py' in p.read_text())
        self.assertEqual(len(scripts), 10)
        for path in scripts:
            with self.subTest(path=path.name):
                script = path.read_text()
                cutoff = int(re.search(r'migration_catalog\.py" --through (\d+)', script)[1])
                expected = re.search(r'\[\[ "\$latest_before" == "([^"]+)"', script)[1]
                plan = historical_plan(rows, cutoff)
                self.assertEqual(plan[-1][1], expected)
                self.assertIn('done <<< "$migration_plan"', script)
                self.assertIn('migration_catalog.py" --latest', script)
                for name, _, sha in plan:
                    data = (ROOT / 'services/api/internal/dbmigrate/sql' / name).read_bytes()
                    self.assertEqual(hashlib.sha256(data).hexdigest(), sha)
        with self.assertRaises(ValueError):
            historical_plan(rows, 9999)

    def fixture(self, root, mapping, entries):
        src = root / 'services/api/internal/dbmigrate'
        (src / 'sql').mkdir(parents=True)
        (src / 'sql/0001_base.sql').write_bytes(b'SELECT 1;')
        (src / 'migration_names.json').write_text(json.dumps(mapping))
        zpath = root / 'cli/internal/dbmigrate/catalog.zip'
        zpath.parent.mkdir(parents=True)
        with zipfile.ZipFile(zpath, 'w') as archive:
            for name, data in entries:
                archive.writestr(name, data)

    def test_alias_and_checksum(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.fixture(root, {'0001_base.sql': '0001_base_010.sql'},
                         [('sql/0001_base_010.sql', b'SELECT 1;')])
            self.assertEqual(catalog(root), [('0001_base.sql', '0001_base_010',
                                              hashlib.sha256(b'SELECT 1;').hexdigest())])

    def test_read_shipping_sql_resolves_alias_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.fixture(root, {'0001_base.sql': '0001_base_010.sql'},
                         [('sql/0001_base_010.sql', b'SELECT 1;')])
            self.assertEqual(read_shipping_sql(root, '0001_base.sql'), 'SELECT 1;')
            with self.assertRaisesRegex(ValueError, 'Unknown migration'):
                read_shipping_sql(root, '0001_base_010.sql')
            (root / 'services/api/internal/dbmigrate/sql/0001_base.sql').write_bytes(b'SELECT 2;')
            with self.assertRaisesRegex(ValueError, 'bytes differ'):
                read_shipping_sql(root, '0001_base.sql')

    def test_rejects_mismatched_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.fixture(root, {}, [('sql/0001_base.sql', b'SELECT 2;')])
            with self.assertRaisesRegex(ValueError, 'bytes differ'):
                catalog(root)

    def test_rejects_missing_or_extra_entries(self):
        for entries in ([], [('sql/0001_base.sql', b'SELECT 1;'), ('sql/0002_other.sql', b'SELECT 2;')]):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                self.fixture(root, {}, entries)
                with self.assertRaisesRegex(ValueError, 'catalogs differ'):
                    catalog(root)

    def test_rejects_unknown_or_invalid_mapping(self):
        for mapping in ({'0002_missing.sql':'0002_missing_010.sql'},
                        {'0001_base.sql':'../0001_base.sql'}, {'0001_base.sql':'0002_base.sql'}):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                self.fixture(root, mapping, [('sql/0001_base.sql', b'SELECT 1;')])
                with self.assertRaises(ValueError):
                    catalog(root)


if __name__ == '__main__':
    unittest.main()
