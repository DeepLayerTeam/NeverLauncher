#!/usr/bin/env python3
"""Readiness only: inspect all required targets before native builds.

Never emits compatibility certificates. Approved manifests are validated by the
router; asset presence is rechecked here, actual ZIP/JAR bytes are verified by
fetch_server_bundle/live_join on the native runner. Official Vanilla metadata
is verified against Mojang's version-manifest SHA-1, just like the CLI.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from live_join import ID, no_duplicates, read_json, require
from fetch_server_bundle import REPO

MANIFEST = 'https://piston-meta.mojang.com/mc/game/version_manifest_v2.json'
METADATA_HOSTS = {'piston-meta.mojang.com', 'launchermeta.mojang.com'}
SHA1 = re.compile(r'[0-9a-f]{40}\Z')
MAX_METADATA = 8 * 1024**2
MAX_BUNDLE = 3 * 1024**3
READY_CODES = {'ready-integration', 'ready-approved-source', 'ready-official-metadata'}
ACQUISITION_CODES = {'missing-approved-bundle', 'missing-official-server-metadata'}


def valid_url(url, hosts=None):
    if not isinstance(url, str):
        return False
    try:
        p = urlsplit(url)
        return (p.scheme == 'https' and bool(p.hostname) and not p.username and
                not p.password and p.port in (None, 443) and not p.fragment and
                (hosts is None or p.hostname in hosts))
    except ValueError:
        return False


class MetadataRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(valid_url(newurl, METADATA_HOSTS), 'Unsafe Mojang metadata redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get_metadata(url):
    require(valid_url(url, METADATA_HOSTS), 'Unsafe Mojang metadata URL')
    for attempt in range(3):
        try:
            with build_opener(MetadataRedirect()).open(Request(url, headers={'User-Agent': 'NeverLauncher-CI-Preflight'}), timeout=15) as response:
                require(valid_url(response.geturl(), METADATA_HOSTS), 'Unsafe Mojang metadata response')
                raw = response.read(MAX_METADATA + 1)
                require(len(raw) <= MAX_METADATA, 'Mojang metadata exceeds size limit')
                return raw
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2**attempt)


def decode(raw):
    obj = json.loads(raw, object_pairs_hook=no_duplicates)
    require(type(obj) is dict, 'Expected JSON object')
    return obj


def vanilla_status(versions, version, fetch=get_metadata):
    """Use actual upstream metadata, not a guessed historical version cutoff."""
    try:
        item = versions.get(version)
        require(type(item) is dict and isinstance(item.get('sha1'), str) and SHA1.fullmatch(item['sha1']), 'Missing pinned version metadata')
        raw = fetch(item['url'])
        require(hashlib.sha1(raw).hexdigest() == item['sha1'], 'Version metadata SHA-1 mismatch')
        metadata = decode(raw)
        require(metadata.get('id', version) == version, 'Version metadata identity mismatch')
        server = (metadata.get('downloads') or {}).get('server')
        if (type(server) is not dict or not valid_url(server.get('url')) or
                not isinstance(server.get('sha1'), str) or not SHA1.fullmatch(server['sha1']) or
                type(server.get('size')) is not int or server['size'] <= 0):
            return 'missing-official-server-metadata'
        return 'ready-official-metadata'
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError):
        return 'official-metadata-unverified'


def inspect_vanilla(versions, fetch=get_metadata):
    if not versions:
        return {}
    try:
        manifest = decode(fetch(MANIFEST))
        rows = manifest.get('versions')
        require(type(rows) is list and all(type(r) is dict and type(r.get('id')) is str for r in rows), 'Invalid Mojang version manifest')
        by_id = {r['id']: r for r in rows}
        require(len(by_id) == len(rows), 'Duplicate Mojang version')
    except (OSError, ValueError, RuntimeError, TypeError, KeyError):
        return dict.fromkeys(versions, 'official-metadata-unverified')
    with ThreadPoolExecutor(max_workers=8) as pool:
        values = pool.map(lambda v: vanilla_status(by_id, v, fetch), versions)
        return dict(zip(versions, values))


def gh_json(args):
    result = subprocess.run(['gh', *args], check=True, capture_output=True, timeout=120)
    require(len(result.stdout) <= 16 * 1024**2, 'GitHub asset inventory exceeds limit')
    return json.loads(result.stdout, object_pairs_hook=no_duplicates)


def asset_inventory(repo, kind, value):
    require(REPO.fullmatch(repo), 'Invalid GitHub repository')
    if kind == 'run':
        require(re.fullmatch(r'[1-9][0-9]{0,19}', value), 'Invalid run ID')
        pages = gh_json(['api', '--paginate', '--slurp', f'repos/{repo}/actions/runs/{value}/artifacts?per_page=100'])
        rows = [r for page in pages for r in page['artifacts'] if r.get('expired') is False]
        key = 'size_in_bytes'
    else:
        # The tag has already been validated by route_server_candidates.
        from fetch_server_bundle import TAG
        require(TAG.fullmatch(value) and '..' not in value, 'Invalid release tag')
        rows = gh_json(['release', 'view', value, '--repo', repo, '--json', 'assets'])['assets']
        rows = [r for r in rows if r.get('state', 'uploaded') == 'uploaded']
        key = 'size'
    names = Counter(r['name'] for r in rows)
    # Ambiguous assets fail closed. Candidate artifact may include its small pin
    # manifest in addition to the ZIP; allow overhead for the outer archive.
    return {r['name'] for r in rows if names[r['name']] == 1 and
            type(r.get(key)) is int and 0 < r[key] <= MAX_BUNDLE + 16 * 1024**2}


def source_for(row):
    if row.get('serverCandidateRun'):
        return ('run', row['serverCandidateRun'])
    if row.get('serverReleaseTag'):
        return ('release', row['serverReleaseTag'])
    return None


def readiness(matrix, repo, *, inspect=inspect_vanilla, assets=asset_inventory):
    rows = matrix['include']
    require(type(rows) is list and rows and all(type(r) is dict and type(r.get('id')) is str and ID.fullmatch(r['id']) for r in rows), 'Invalid preflight target list')
    require(len({r['id'] for r in rows}) == len(rows), 'Duplicate preflight target')
    versions = sorted({r['minecraft'] for r in rows if r['loader'] == 'vanilla' and r['scope'] == 'client' and not source_for(r)})
    official = inspect(versions)
    inventories = {}
    for source in sorted({s for row in rows if (s := source_for(row))}):
        try:
            inventories[source] = assets(repo, *source)
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, subprocess.SubprocessError):
            inventories[source] = None
    outcomes = []
    for row in rows:
        source = source_for(row)
        if row['scope'] != 'client':
            code = 'ready-integration'
        elif source:
            inventory = inventories[source]
            name = 'unapproved-server-' + row['id'] if source[0] == 'run' else row['id'] + '.zip'
            code = ('approved-source-unavailable' if inventory is None else
                    'ready-approved-source' if name in inventory else 'approved-asset-missing')
        elif row['loader'] != 'vanilla':
            code = 'missing-approved-bundle'
        else:
            code = official.get(row['minecraft'], 'official-metadata-unverified')
        outcomes.append({**row, 'serverPreflight': code})
    return {**matrix, 'include': outcomes}


def report(matrix):
    rows = matrix['include']
    blockers = [dict(target=r['id'], loader=r['loader'], minecraft=r['minecraft'], reason=r['serverPreflight'])
                for r in rows if r['serverPreflight'] not in READY_CODES]
    acquisition = defaultdict(list)
    for row in rows:
        if row['serverPreflight'] in ACQUISITION_CODES and not row.get('matchingServer'):
            acquisition[row['loader']].append(row['id'])
    batches = [dict(loader_family=loader, target_ids_json=ids[start:start+32])
               for loader, values in sorted(acquisition.items()) for ids in [sorted(values)] for start in range(0,len(ids),32)]
    return {'schemaVersion': 1, 'kind': 'dependency-readiness-not-certification', 'targetCount': len(rows),
            'readyCount': len(rows)-len(blockers), 'blockedCount': len(blockers),
            'status': 'blocked' if blockers else 'ready', 'counts': dict(Counter(r['serverPreflight'] for r in rows)),
            'blockers': blockers, 'acquisitionBatches': batches}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True)
    p.add_argument('--report', required=True, type=Path)
    p.add_argument('--summary', type=Path)
    args = p.parse_args()
    result = readiness(json.load(sys.stdin, object_pairs_hook=no_duplicates), args.repo)
    summary = report(result)
    summary.update(commit=os.environ.get("GITHUB_SHA", "local"), runId=os.environ.get("GITHUB_RUN_ID", "local"),
                   runAttempt=int(os.environ.get("GITHUB_RUN_ATTEMPT", "0")))
    args.report.write_text(json.dumps(summary, indent=2, sort_keys=True)+'\n', encoding='utf-8')
    if args.summary:
        with args.summary.open('a', encoding='utf-8') as out:
            out.write(f"\n## Dependency readiness (not certification)\n\nReady: {summary['readyCount']}/{summary['targetCount']}; blocked: {summary['blockedCount']}.\n\n")
            for code, count in sorted(summary['counts'].items()):
                out.write(f'- `{code}`: {count}\n')
            out.write('\nAll required jobs remain in the matrix. Blocked jobs fail before expensive setup; diagnostic runs can collect genuine acquisition evidence for missing sources.\n')
            for batch in summary['acquisitionBatches']:
                out.write('\n```json\n'+json.dumps(batch, separators=(',', ':'))+'\n```\n')
    print(json.dumps(result, separators=(',', ':')))


if __name__ == '__main__':
    main()
