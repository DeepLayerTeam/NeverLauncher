#!/usr/bin/env python3
"""Merge downloaded candidate artifacts, without approving or publishing them.

This produces one candidate manifest from distinct target ZIPs. The operator must
still independently review the distributions, licenses and SHA-256 before use.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace

from fetch_server_bundle import ASSET
from live_join import file_sha256, load_pinned_bundle, read_json, require
from prepare_server_bundle import VERSION, ENTRY


def merge(targets_path, directories, output, *, require_all_modded=False):
    targets = {row['id']: row for row in read_json(targets_path)['targets']}
    output = Path(output).absolute()
    require(not output.exists(), 'Output already exists')
    output.parent.mkdir(parents=True, exist_ok=True)
    merged = {}
    with tempfile.TemporaryDirectory(prefix='nl-server-merge-', dir=output.parent) as tmp:
        stage = Path(tmp) / 'release'
        stage.mkdir()
        for directory in directories:
            directory = Path(directory).absolute()
            require(directory.is_dir() and not directory.is_symlink(), 'Unsafe candidate directory')
            directory = directory.resolve(strict=True)
            pins = directory / ASSET
            require(pins.is_file() and not pins.is_symlink() and pins.stat().st_size <= 8 * 1024**2, 'Invalid candidate manifest')
            manifest = read_json(pins)
            require(manifest.get('schema') == 'launcher.compatibility-server/0.52.4', 'Invalid candidate schema')
            entries = manifest.get('targets')
            require(type(entries) is dict and entries, 'Empty candidate manifest')
            for target, entry in sorted(entries.items()):
                require(target in targets and target not in merged, 'Unknown or duplicate candidate target: ' + target)
                row = targets[target]
                require(row['scope'] == 'client' and not row.get('matchingServer'), 'Invalid candidate scope: ' + target)
                require(type(entry) is dict and set(entry) == {'loader', 'minecraft', 'loaderVersion', 'file', 'sha256', 'serverEntry'}, 'Invalid candidate entry: ' + target)
                version = entry['loaderVersion']
                require(type(version) is str and ((row['loader'] == 'vanilla' and version == '') or
                    (row['loader'] != 'vanilla' and VERSION.fullmatch(version) and version not in ('latest', 'latest-stable', 'stable', 'recommended'))), 'Exact loader version required: ' + target)
                require(row.get('loaderVersion', '') in ('', 'latest', 'latest-stable', version), 'Loader selector mismatch: ' + target)
                server_entry = entry['serverEntry']
                require(type(server_entry) is str and ENTRY.fullmatch(server_entry) and server_entry.endswith(('.jar', '.sh', '.bat')), 'Invalid server entry: ' + target)
                require((row['os'] == 'windows' and not server_entry.endswith('.sh')) or (row['os'] != 'windows' and not server_entry.endswith('.bat')), 'Server entry OS mismatch: ' + target)
                path, sha, _, _ = load_pinned_bundle(SimpleNamespace(target=target, loader=row['loader'], minecraft=row['minecraft'], loader_version=version, pins=str(pins), bundle_dir=str(directory)))
                # Copy the verified bytes under the canonical unique target name.
                name = target + '.zip'
                require(Path(path).stat().st_size < 2 * 1024**3, 'GitHub release asset exceeds 2 GiB: ' + target)
                shutil.copyfile(path, stage / name)
                require(file_sha256(stage / name) == sha, 'Candidate changed during copy: ' + target)
                merged[target] = {**entry, 'file': name}
        require(merged, 'No candidates')
        missing = sorted(r['id'] for r in targets.values() if r['scope'] == 'client' and not r.get('matchingServer') and r['loader'] != 'vanilla' and r['id'] not in merged)
        if require_all_modded:
            require(not missing, 'Missing modded targets: ' + ', '.join(missing))
        manifest = stage / ASSET
        manifest.write_text(json.dumps({'schema': 'launcher.compatibility-server/0.52.4', 'targets': merged}, ensure_ascii=False, sort_keys=True, indent=2) + '\n', encoding='utf-8')
        digest = file_sha256(manifest)
        stage.rename(output)
    return digest, missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--targets', type=Path, default=Path('compatibility/targets.json'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--require-all-modded', action='store_true')
    parser.add_argument('directories', nargs='+', type=Path)
    args = parser.parse_args()
    digest, missing = merge(args.targets, args.directories, args.output, require_all_modded=args.require_all_modded)
    print('UNAPPROVED candidate manifest SHA-256:', digest)
    print(json.dumps({'missingModdedTargets': missing}, ensure_ascii=False))


if __name__ == '__main__':
    main()
