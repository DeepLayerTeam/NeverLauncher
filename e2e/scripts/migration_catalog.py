#!/usr/bin/env python3
"""Build a historical E2E migration plan from the actual shipping SQL catalog."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile

ROOT = Path(__file__).resolve().parents[2]
NAME = re.compile(r"[0-9]{4}_[A-Za-z0-9_]+\.sql\Z")


def catalog(root: Path) -> list[tuple[str, str, str]]:
    source = root / 'services/api/internal/dbmigrate'
    names = json.loads((source / 'migration_names.json').read_text(encoding='utf-8'))
    paths = {p.name: p for p in (source / 'sql').glob('*.sql')}
    if not paths or not isinstance(names, dict) or set(names) - set(paths):
        raise ValueError('Missing SQL files or unknown migration aliases')
    expected = {}
    for name, path in paths.items():
        canonical = names.get(name, name)
        if (not NAME.fullmatch(name) or not isinstance(canonical, str)
                or not NAME.fullmatch(canonical) or canonical[:4] != name[:4]
                or canonical in expected or path.is_symlink()):
            raise ValueError(f'Invalid or duplicate migration mapping: {name}')
        expected[canonical] = (name, path.read_bytes())
    with zipfile.ZipFile(root / 'cli/internal/dbmigrate/catalog.zip') as archive:
        members = archive.namelist()
        if len(members) != len(set(members)) or set(members) != {'sql/' + n for n in expected}:
            raise ValueError('Embedded CLI and Backend migration catalogs differ')
        result = []
        for canonical, (name, data) in sorted(expected.items()):
            if archive.read('sql/' + canonical) != data:
                raise ValueError(f'Migration bytes differ: {name}')
            result.append((name, canonical.removesuffix('.sql'), hashlib.sha256(data).hexdigest()))
    return result


def read_shipping_sql(root: Path, source_name: str) -> str:
    """Resolve an old source name against the validated, canonical CLI catalog."""
    for name, canonical, digest in catalog(root):
        if name == source_name:
            with zipfile.ZipFile(root / 'cli/internal/dbmigrate/catalog.zip') as archive:
                data = archive.read('sql/' + canonical + '.sql')
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f'Migration bytes changed during validation: {name}')
            return data.decode('utf-8')
    raise ValueError(f'Unknown migration source name: {source_name}')


def historical_plan(rows: list[tuple[str, str, str]], through: int):
    selected = [row for row in rows if int(row[1][:4]) <= through]
    if not selected or int(selected[-1][1][:4]) != through:
        raise ValueError(f'Unknown historical migration boundary: {through}')
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--through', type=int)
    mode.add_argument('--latest', action='store_true')
    args = parser.parse_args()
    try:
        rows = catalog(args.root)
        if args.latest:
            print(rows[-1][1])
        else:
            for row in historical_plan(rows, args.through):
                print('\t'.join(row))
    except (ValueError, OSError, zipfile.BadZipFile) as exc:
        parser.exit(2, f'migration-catalog: {exc}\n')


if __name__ == '__main__':
    main()
