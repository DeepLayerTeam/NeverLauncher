#!/usr/bin/env python3
"""Derive unapproved installer candidates from real client resolution artifacts.

No archive here is a server approval. The image digest and entry points are
operator inputs; old Vanilla without official metadata needs a separately reviewed source.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

from build_server_candidates import candidate_command, reviewed_image_for
from live_join import ID, SHA, file_sha256, read_json, require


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


def verified_result(row, folder, run_id, commit, version, run_attempt=None):
    result = bounded_json(evidence_file(folder, 'compatibility-result.json'))
    expected = dict(targetId=row['id'], minecraftVersion=row['minecraft'], loader=row['loader'],
                    loaderSelector=row['loaderVersion'], os=row['os'], arch=row['arch'],
                    javaMajor=row['javaMajor'], scope='client', matchingServer=False,
                    schemaVersion='1.0', productVersion=version, runId=run_id, commit=commit)
    require(all(result.get(k) == v for k, v in expected.items()), 'Evidence identity mismatch')
    if run_attempt is not None:
        require(type(result.get('runAttempt')) is int and result['runAttempt'] == run_attempt, 'Evidence run attempt mismatch')
    return result


def resolved_version(row, folder, run_id, commit, version, run_attempt=None):
    result = verified_result(row, folder, run_id, commit, version, run_attempt)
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
    effective = result.get('effectiveLoaderSelector', row['loaderVersion'])
    approved = result.get('approvedServerManifestSha256', '')
    require((effective == row['loaderVersion'] and not approved) or
            (type(approved) is str and SHA.fullmatch(approved) and type(resolved) is str and
             re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}", resolved) and
             resolved.lower() not in ("latest", "latest-stable", "stable", "recommended") and effective == resolved and
             row['loaderVersion'] in ('latest', 'latest-stable', 'stable', 'recommended', resolved)),
            'Invalid approved loader selection')
    require(type(resolved) is str and lock.get('resolvedVersion') == resolved and
            lock.get('selector') == effective, 'Resolution lock version/selector mismatch')
    for key in ('resolutionSourceSha256', 'reproducibilitySha256'):
        require(type(result.get(key)) is str and SHA.fullmatch(result[key]), 'Missing resolution digest: ' + key)
    require(lock.get('reproducibilitySha256') == result['reproducibilitySha256'], 'Reproducibility digest mismatch')
    return resolved


def missing_official_vanilla(row, folder, run_id, commit, version, run_attempt=None):
    """Use actual failed installation evidence, not a guessed version cutoff."""
    result = verified_result(row, folder, run_id, commit, version, run_attempt)
    checks = result.get('checks')
    require(type(checks) is dict and all(checks.get(k) is True for k in
            ('materialized', 'packageVerified', 'platformMatched', 'jreCertified')),
            'Verified Vanilla materialization required')
    if result.get('status') != 'failed' or checks.get('liveMultiplayerJoin') is not False:
        return False
    hashes = (result.get('evidence') or {}).get('sha256', {})
    name = 'live-server-execution.log'
    if name not in hashes:
        return False
    log = evidence_file(folder, name)
    require(log.stat().st_size <= 8 * 1024**2 and file_sha256(log) == hashes[name],
            'Vanilla server log digest mismatch')
    # Match the CLI's explicit diagnostic. A general timeout, JVM failure or
    # unrelated download error must not trigger acquisition of a different server.
    return 'отсутствуют проверяемые сведения downloads.server' in log.read_text(encoding='utf-8', errors='replace')


def plan(targets_path, artifacts, images_path, overrides_path, run_id, commit, version, run_attempt=None, loader_family="all", target_ids=None):
    require(re.fullmatch(r'[1-9][0-9]*', run_id) and re.fullmatch(r'[0-9a-f]{40}', commit), 'Invalid source run identity')
    require(run_attempt is None or (type(run_attempt) is int and run_attempt > 0), 'Invalid source run attempt')
    require(loader_family in ('all', 'vanilla', 'fabric', 'quilt', 'forge', 'neoforge'), 'Invalid candidate loader family')
    rows = {r['id']: r for r in bounded_json(Path(targets_path))['targets']
            if loader_family == 'all' or r['loader'] == loader_family}
    if target_ids is not None:
        require(type(target_ids) is list and len(target_ids) <= 32 and all(
            type(t) is str and ID.fullmatch(t) for t in target_ids
        ), 'Invalid target selection: expected at most 32 target IDs')
        require(len(set(target_ids)) == len(target_ids), 'Duplicate selected target')
        if target_ids:
            require(all(t in rows and rows[t]['scope'] == 'client' and not rows[t].get('matchingServer')
                        for t in target_ids), 'Selected target is unknown, not a client, or outside loader family')
            rows = {t: rows[t] for t in target_ids}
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
        if target in specs or row['scope'] != 'client' or row.get('matchingServer'):
            continue
        vanilla = row['loader'] == 'vanilla'
        try:
            folder = Path(artifacts) / ('compatibility-' + target)
            if row['os'] != 'linux' and not folder.is_dir():
                if not vanilla or target_ids:
                    missing[target] = 'Native target requires its own verified source artifact'
                continue
            if vanilla:
                # Only request legacy acquisition when the verified official CLI
                # explicitly reports missing server metadata. Other Vanilla jobs
                # continue to use their normal, official server source.
                if not folder.is_dir() or folder.is_symlink():
                    if target_ids:
                        missing[target] = 'Missing or unsafe source artifact'
                    continue
                if not missing_official_vanilla(row, folder, run_id, commit, version, run_attempt):
                    if target_ids:
                        missing[target] = 'No verified missing official server metadata; use an explicit reviewed override if needed'
                    continue
                resolved = ''
            else:
                require(folder.is_dir() and not folder.is_symlink(), 'Missing source artifact')
                resolved = resolved_version(row, folder, run_id, commit, version, run_attempt)
            # Select an operator-reviewed digest and entry per Java major and loader.
            image, entry = reviewed_image_for(row, images)
            spec = dict(image=image, loaderVersion=resolved, serverEntry=entry)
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
    parser.add_argument('--run-attempt', type=int, help='Exact completed source attempt; recommended for CI')
    parser.add_argument('--version', required=True)
    parser.add_argument('--loader-family', choices=('all', 'vanilla', 'fabric', 'quilt', 'forge', 'neoforge'), default='all',
                        help='Prepare one loader family as a separate reviewable batch; does not change certification targets')
    parser.add_argument('--target-ids-json', type=Path, help='JSON array of up to 32 explicit client target IDs; empty means all in family')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    selected = None
    if args.target_ids_json is not None:
        require(args.target_ids_json.is_file() and not args.target_ids_json.is_symlink() and args.target_ids_json.stat().st_size <= 8192, 'Invalid target selection file')
        selected = read_json(args.target_ids_json)
    specs, missing = plan(args.targets, args.artifacts, args.images, args.overrides, args.run_id, args.commit, args.version, args.run_attempt, args.loader_family, selected)
    args.report.write_text(json.dumps({'sourceRunId': args.run_id, 'sourceCommit': args.commit, 'sourceRunAttempt': args.run_attempt,
        'loaderFamily': args.loader_family, 'selectedTargetIds': selected or [], 'candidateCount': len(specs), 'unpreparedModdedTargets': {k: v for k, v in missing.items() if not k.startswith('vanilla-')},
        'unpreparedVanillaTargets': {k: v for k, v in missing.items() if k.startswith('vanilla-')},
        'approval': 'required', 'legacyVanilla': 'requires explicitly verified source'}, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    if selected:
        require(set(specs) == set(selected), 'Selected batch is incomplete; inspect the plan report')
    require(specs, 'No candidates could be prepared; inspect the plan report')
    require(len(specs) <= 256, 'Split candidate acquisition into batches of at most 256')
    args.output.write_text(json.dumps(specs, sort_keys=True, separators=(',', ':'))+'\n', encoding='utf-8')


if __name__ == '__main__':
    main()
