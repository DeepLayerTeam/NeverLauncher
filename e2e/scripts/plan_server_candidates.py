#!/usr/bin/env python3
"""Derive unapproved installer candidates from real client resolution artifacts.

No archive here is a server approval. The image digest and entry points are
operator inputs; old Vanilla without official metadata needs a separate source.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

from build_server_candidates import candidate_command
from live_join import SHA, file_sha256, read_json, require


def bounded_json(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 8 * 1024**2,
            'Missing or unsafe evidence: ' + str(path))
    result = read_json(path)
    require(type(result) is dict, 'Invalid JSON object: ' + str(path))
    return result


def evidence_file(folder, name):
    paths = [p for p in folder.rglob(name) if p.is_file() and not p.is_symlink()]
    require(len(paths) == 1, 'Expected exactly one ' + name)
    require(paths[0].resolve().is_relative_to(folder.resolve()), 'Unsafe evidence path')
    return paths[0]


def resolved_version(row, folder, run_id, commit, version):
    result = bounded_json(evidence_file(folder, 'compatibility-result.json'))
    expected = dict(targetId=row['id'], minecraftVersion=row['minecraft'], loader=row['loader'],
                    loaderSelector=row['loaderVersion'], os=row['os'], arch=row['arch'],
                    javaMajor=row['javaMajor'], scope='client', matchingServer=False,
                    schemaVersion='1.0', productVersion=version, runId=run_id, commit=commit)
    require(all(result.get(k) == v for k, v in expected.items()), 'Evidence identity mismatch')
    checks = result.get('checks')
    require(type(checks) is dict and all(checks.get(k) is True for k in
            ('materialized', 'packageVerified', 'loaderPinned', 'reproducibleResolution', 'platformMatched', 'jreCertified')),
            'Verified materialization and reproducible loader resolution required')
    name = row['loader'] + '-resolution-lock.json'
    lock_path = evidence_file(folder, name)
    lock = bounded_json(lock_path)
    digest = file_sha256(lock_path)
    require(result.get('resolutionLockSha256') == digest and
            (result.get('evidence') or {}).get('sha256', {}).get(name) == digest,
            'Resolution lock digest mismatch')
    resolved = result.get('resolvedLoaderVersion')
    require(type(resolved) is str and lock.get('resolvedVersion') == resolved and
            lock.get('selector') == row['loaderVersion'], 'Resolution lock version/selector mismatch')
    for key in ('resolutionSourceSha256', 'reproducibilitySha256'):
        require(type(result.get(key)) is str and SHA.fullmatch(result[key]), 'Missing resolution digest: ' + key)
    require(lock.get('reproducibilitySha256') == result['reproducibilitySha256'], 'Reproducibility digest mismatch')
    return resolved


def plan(targets_path, artifacts, images_path, overrides_path, run_id, commit, version):
    require(re.fullmatch(r'[1-9][0-9]*', run_id) and re.fullmatch(r'[0-9a-f]{40}', commit), 'Invalid source run identity')
    rows = {r['id']: r for r in bounded_json(Path(targets_path))['targets']}
    images = bounded_json(Path(images_path))
    overrides = bounded_json(Path(overrides_path))
    specs = {}
    missing = {}
    # Manual overrides can specify unusual/legacy installations, but they are
    # subject to exactly the same digest, exact-version and entry validation.
    for target, spec in sorted(overrides.items()):
        require(target in rows and type(spec) is dict, 'Invalid manual target: ' + target)
        candidate_command(rows[target], spec, Path('/tmp/nl-plan'))
        specs[target] = spec
    for target, row in sorted(rows.items()):
        if target in specs or row['scope'] != 'client' or row.get('matchingServer') or row['loader'] == 'vanilla':
            continue
        if row['os'] != 'linux':
            missing[target] = 'Native server distribution must be prepared separately'
            continue
        try:
            folder = Path(artifacts) / ('compatibility-' + target)
            require(folder.is_dir() and not folder.is_symlink(), 'Missing source artifact')
            resolved = resolved_version(row, folder, run_id, commit, version)
            # Select an operator-reviewed digest and entry per Java major and loader.
            image = images.get(str(row['javaMajor']))
            require(type(image) is dict and set(image) == {'image', 'serverEntries'}, 'Missing approved installer image for Java ' + str(row['javaMajor']))
            entries = image['serverEntries']
            require(type(entries) is dict and row['loader'] in entries, 'Missing server entry for loader')
            spec = dict(image=image['image'], loaderVersion=resolved, serverEntry=entries[row['loader']])
            candidate_command(row, spec, Path('/tmp/nl-plan'))
            specs[target] = spec
        except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
            missing[target] = str(exc)
    return specs, missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--targets', type=Path, default=Path('compatibility/targets.json'))
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--images', type=Path, required=True)
    parser.add_argument('--overrides', type=Path, required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    specs, missing = plan(args.targets, args.artifacts, args.images, args.overrides, args.run_id, args.commit, args.version)
    args.report.write_text(json.dumps({'sourceRunId': args.run_id, 'sourceCommit': args.commit,
        'candidateCount': len(specs), 'unpreparedModdedTargets': missing,
        'approval': 'required', 'legacyVanilla': 'requires explicitly verified source'}, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    require(specs, 'No candidates could be prepared; inspect the plan report')
    require(len(specs) <= 256, 'Split candidate acquisition into batches of at most 256')
    args.output.write_text(json.dumps(specs, sort_keys=True, separators=(',', ':'))+'\n', encoding='utf-8')


if __name__ == '__main__':
    main()
