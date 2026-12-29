#!/usr/bin/env python3
"""Assemble metadata from one complete candidate run; NEVER approve the bytes."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from build_server_candidates import automatic_entry_allowed, historical_jar_source, release_jar_source, validated_specs
from fetch_server_bundle import ASSET
from live_join import SHA, file_sha256, read_json, require


def assemble(targets, spec, pins_dir, output):
    rows, specs = validated_specs(targets, spec)
    merged = {}
    pins_dir = Path(pins_dir)
    expected = {'server-candidate-pin-' + target for target in specs}
    require({p.name for p in pins_dir.iterdir()} == expected, 'Candidate pin artifacts do not match exact acquisition plan')
    for target, candidate in sorted(specs.items()):
        folder = pins_dir / ('server-candidate-pin-' + target)
        pin = folder / ASSET
        require(folder.is_dir() and not folder.is_symlink() and pin.is_file() and not pin.is_symlink()
                and pin.stat().st_size <= 8 * 1024**2, 'Invalid candidate pin artifact: ' + target)
        doc = read_json(pin)
        require(doc.get('schema') == 'launcher.compatibility-server/0.52.4' and
                type(doc.get('targets')) is dict and set(doc['targets']) == {target}, 'Invalid candidate pin scope: ' + target)
        entry = doc['targets'][target]
        row = rows[target]
        require(type(entry) is dict and set(entry) == {'loader', 'minecraft', 'loaderVersion', 'file', 'sha256', 'serverEntry'}, 'Invalid pin entry: ' + target)
        direct_jar = release_jar_source(row, candidate) or historical_jar_source(row, candidate)
        resolved = '' if direct_jar else candidate['loaderVersion']
        expected_entry = 'server.jar' if direct_jar else candidate['serverEntry']
        require(entry['loader'] == row['loader'] and entry['minecraft'] == row['minecraft'] and
                entry['loaderVersion'] == resolved and
                (automatic_entry_allowed(row, resolved, entry['serverEntry']) if expected_entry == 'auto' else entry['serverEntry'] == expected_entry) and
                entry['file'] == target + '.zip' and type(entry['sha256']) is str and SHA.fullmatch(entry['sha256']),
                'Candidate pin does not match acquisition plan: ' + target)
        merged[target] = entry
    output = Path(output)
    with output.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(json.dumps({'schema': 'launcher.compatibility-server/0.52.4', 'targets': merged}, ensure_ascii=False, sort_keys=True, indent=2) + '\n')
    return file_sha256(output)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets', type=Path, default=Path('compatibility/targets.json'))
    p.add_argument('--spec', type=Path, required=True)
    p.add_argument('--pins-dir', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    print('UNAPPROVED candidate manifest SHA-256:', assemble(args.targets, args.spec, args.pins_dir, args.output))


if __name__ == '__main__':
    main()
