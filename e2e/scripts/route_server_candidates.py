#!/usr/bin/env python3
"""Route multiple independently approved candidate batches to exact CI targets.

Only metadata is downloaded in matrix planning. Every runner still verifies
its selected manifest and actual server ZIP again with fetch_server_bundle.
No target is removed and no result is certified here.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import tempfile

from fetch_server_bundle import ASSET, REPO, TAG, download, download_artifact, verify_candidate_run
from live_join import ID, SHA, file_sha256, no_duplicates, read_json, require

RUN = re.compile(r'[1-9][0-9]{0,19}\Z')
ENTRY = re.compile(r'[A-Za-z0-9._-]{1,80}\Z')
VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,95}\Z')


def route(matrix, sources, repo, *, verify_run=verify_candidate_run, downloader=download_artifact, release_downloader=download):
    require(type(matrix) is dict and type(matrix.get('include')) is list, 'Invalid compatibility matrix')
    rows = matrix['include']
    require(all(type(row) is dict and type(row.get('id')) is str and ID.fullmatch(row['id']) for row in rows), 'Invalid target identity')
    by_id = {row['id']: row for row in rows}
    require(len(by_id) == len(rows), 'Duplicate matrix target')
    require(all(not ({'serverCandidateRun', 'serverReleaseTag', 'serverPinsSha256'} & set(row)) for row in rows), 'Matrix contains untrusted route fields')
    require(type(sources) is list and len(sources) <= 64, 'Expected at most 64 candidate sources')
    require(type(repo) is str and REPO.fullmatch(repo), 'Invalid GitHub repository')
    seen_sources = set()
    routes = {}
    for source in sources:
        require(type(source) is dict and set(source) in ({'runId', 'manifestSha256'}, {'releaseTag', 'manifestSha256'}), 'Invalid candidate source')
        digest = source['manifestSha256']
        require(type(digest) is str and SHA.fullmatch(digest), 'Expected independently approved manifest SHA-256')
        if 'runId' in source:
            run = source['runId']
            require(type(run) is str and RUN.fullmatch(run) and ('run', run) not in seen_sources, 'Invalid or duplicate candidate run ID')
            seen_sources.add(('run', run))
            verify_run(repo, run)
            locator = {'serverCandidateRun': run}
        else:
            tag = source['releaseTag']
            require(type(tag) is str and TAG.fullmatch(tag) and '..' not in tag and ('release', tag) not in seen_sources, 'Invalid or duplicate server release tag')
            seen_sources.add(('release', tag))
            locator = {'serverReleaseTag': tag}
        with tempfile.TemporaryDirectory(prefix='nl-approved-candidate-') as tmp:
            folder = Path(tmp)
            if 'runId' in source:
                downloader(repo, run, 'server-candidate-manifest', folder)
            else:
                release_downloader(repo, tag, ASSET, folder)
            manifest = folder / ASSET
            require(manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size <= 8 * 1024**2, 'Missing or unsafe candidate manifest')
            require(file_sha256(manifest) == digest, 'Candidate manifest SHA-256 mismatch')
            doc = read_json(manifest)
            require(type(doc) is dict and doc.get('schema') == 'launcher.compatibility-server/0.52.4', 'Invalid candidate manifest schema')
            targets = doc.get('targets')
            require(type(targets) is dict and targets, 'Empty candidate manifest')
            for target, entry in targets.items():
                require(target in by_id and target not in routes, 'Unknown or duplicate approved target: ' + target)
                row = by_id[target]
                require(row.get('scope') == 'client' and not row.get('matchingServer'), 'Invalid approved target scope: ' + target)
                require(type(entry) is dict and set(entry) == {'loader', 'minecraft', 'loaderVersion', 'file', 'sha256', 'serverEntry'}, 'Invalid approved entry: ' + target)
                require(entry['loader'] == row.get('loader') and entry['minecraft'] == row.get('minecraft'), 'Approved loader or Minecraft mismatch: ' + target)
                version = entry['loaderVersion']
                require(type(version) is str and ((row['loader'] == 'vanilla' and version == '') or
                    (row['loader'] != 'vanilla' and VERSION.fullmatch(version) and version not in ('latest', 'latest-stable', 'stable', 'recommended'))), 'Approved loader version is not exact: ' + target)
                require(row.get('loaderVersion', '') in ('', 'latest', 'latest-stable', version), 'Approved loader selector mismatch: ' + target)
                require(entry['file'] == target + '.zip' and type(entry['sha256']) is str and SHA.fullmatch(entry['sha256']), 'Invalid approved ZIP: ' + target)
                point = entry['serverEntry']
                require(type(point) is str and ENTRY.fullmatch(point) and point.endswith(('.jar', '.sh', '.bat')), 'Invalid approved server entry: ' + target)
                require((row['os'] == 'windows' and not point.endswith('.sh')) or (row['os'] != 'windows' and not point.endswith('.bat')), 'Approved server entry platform mismatch: ' + target)
                routes[target] = {**locator, 'serverPinsSha256': digest}
    # No approved source is not success: the corresponding real client job
    # still executes and its existing fail-closed server verification applies.
    return {**matrix, 'include': [{**row, **routes.get(row['id'], {})} for row in rows]}


def acquisition_batches(matrix):
    """Plan acquisitions only. Vanilla requires separate missing-download evidence."""
    batches = []
    for loader in ('fabric', 'quilt', 'forge', 'neoforge'):
        targets = sorted(row['id'] for row in matrix['include']
                         if row.get('loader') == loader and row.get('scope') == 'client'
                         and not row.get('matchingServer') and not ({'serverCandidateRun', 'serverReleaseTag'} & row.keys()))
        for start in range(0, len(targets), 32):
            batches.append({'loader_family': loader, 'target_ids_json': targets[start:start+32]})
    return batches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--sources', type=Path, required=True)
    parser.add_argument('--acquisition-summary', type=Path, help='Write a missing modded-server acquisition plan to a CI step summary')
    args = parser.parse_args()
    require(args.sources.is_file() and not args.sources.is_symlink() and args.sources.stat().st_size <= 65536, 'Invalid approved sources file')
    matrix = json.load(sys.stdin, object_pairs_hook=no_duplicates)
    sources = read_json(args.sources)
    result = route(matrix, sources, args.repo)
    if sources:
        routed = sum(bool({'serverCandidateRun', 'serverReleaseTag'} & row.keys()) for row in result['include'])
        print(f'Approved source routing: {routed}/{len(result["include"])} targets; remaining targets still execute', file=sys.stderr)
    if args.acquisition_summary:
        batches = acquisition_batches(result)
        if batches:
            with args.acquisition_summary.open('a', encoding='utf-8') as out:
                out.write('\n### Modded server candidate acquisitions still needed\n\n')
                out.write('Use a completed Compatibility run with genuine target evidence, independently reviewed image pins and explicit EULA acceptance. Each line is a separate dispatch; independently approve the resulting manifest before configuring its source. No CI target is skipped.\n\n')
                for batch in batches:
                    out.write('```json\n' + json.dumps(batch, separators=(',', ':')) + '\n```\n')
    print(json.dumps(result, separators=(',', ':')))


if __name__ == '__main__':
    main()
