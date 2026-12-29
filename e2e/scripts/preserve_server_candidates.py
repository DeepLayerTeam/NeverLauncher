#!/usr/bin/env python3
"""Preserve independently pinned Actions server bundles before artifact expiry.

This copies existing approved bytes, verifies every original pin and prepares a
new consolidated manifest for independent review. It does NOT publish, change
repository variables, run a Minecraft server, or issue a certificate. Only use
it on storage where you have permission to keep the distributions.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace

from fetch_server_bundle import ASSET, download_artifact, verify_candidate_run
from live_join import file_sha256, load_pinned_bundle, read_json, require, no_duplicates, SHA
from route_server_candidates import route, RUN


def real_dir(path):
    require(not path.is_symlink(), 'Unsafe preservation directory: ' + path.name)
    path.mkdir(exist_ok=True, parents=True)
    require(path.is_dir() and not path.is_symlink(), 'Unsafe preservation directory: ' + path.name)
    return path


def copy_approved_manifest(path, destination, digest):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 8 * 1024**2,
            'Missing or unsafe source manifest')
    require(file_sha256(path) == digest, 'Candidate manifest SHA-256 mismatch')
    with path.open('rb') as src, destination.open('xb') as dst:
        shutil.copyfileobj(src, dst, 1024 * 1024)
    require(file_sha256(destination) == digest, 'Source manifest changed during copy')


def preserve(targets_path, sources_path, repo, output, *, downloader=download_artifact, verify_run=verify_candidate_run):
    sources_path = Path(sources_path)
    require(sources_path.is_file() and not sources_path.is_symlink() and sources_path.stat().st_size <= 65536,
            'Invalid approved sources file')
    sources = json.loads(sources_path.read_text(encoding='utf-8'), object_pairs_hook=no_duplicates)
    require(type(sources) is list and 0 < len(sources) <= 64, 'Expected 1–64 approved Actions sources')
    by_run = {}
    for item in sources:
        require(type(item) is dict and set(item) == {'runId', 'manifestSha256'}, 'Only pinned Actions sources are supported')
        run, digest = item['runId'], item['manifestSha256']
        require(type(run) is str and RUN.fullmatch(run) and run not in by_run and
                type(digest) is str and SHA.fullmatch(digest), 'Invalid or duplicate approved source')
        by_run[run] = digest
    matrix = {'include': [r for r in read_json(targets_path)['targets'] if r['required']]}
    output = Path(output).absolute()
    require(not output.exists() and not output.is_symlink(), 'Output already exists')
    partial = real_dir(output.with_name(output.name + '.partial'))
    files = real_dir(partial / 'files')
    manifests = real_dir(partial / 'source-pins')
    # Resume only from original manifests whose SHA-256 matches the supplied
    # independent pins. Cache does not waive successful-run verification.
    def manifest_download(repository, run, artifact, folder):
        require(artifact == 'server-candidate-manifest' and run in by_run, 'Unexpected manifest acquisition')
        cached = manifests / (run + '.json')
        if cached.exists() or cached.is_symlink():
            copy_approved_manifest(cached, folder / ASSET, by_run[run])
        else:
            downloader(repository, run, artifact, folder)
            # Write a complete cache file before publishing its name.
            with tempfile.TemporaryDirectory(prefix='manifest-', dir=manifests) as tmp:
                fresh = Path(tmp) / 'manifest.json'
                copy_approved_manifest(folder / ASSET, fresh, by_run[run])
                fresh.rename(cached)

    routed = route(matrix, sources, repo, verify_run=verify_run, downloader=manifest_download)
    rows = routed['include']
    required = {r['id'] for r in rows if r.get('scope') == 'client' and not r.get('matchingServer') and r.get('loader') != 'vanilla'}
    selected = {r['id']: r for r in rows if r.get('serverCandidateRun')}
    require(required <= selected.keys(), 'Missing required modded targets: ' + ', '.join(sorted(required-selected.keys())))
    require(selected, 'No routed server sources')
    docs = {run: read_json(manifests / (run + '.json')) for run in by_run}
    entries = {target: docs[row['serverCandidateRun']]['targets'][target] for target, row in selected.items()}
    expected_names = {entry['file'] for entry in entries.values()}
    # A previous interrupted run may have left verified ZIPs. Never overwrite
    # an unexpected file or reuse a ZIP solely on its name or size.
    require({p.name for p in files.iterdir()} <= expected_names | {ASSET}, 'Unexpected file in preservation workspace')
    old_final = files / ASSET
    require(not old_final.is_symlink(), 'Unsafe staged manifest')
    if old_final.exists():
        # A previous attempt may have completed all copying before interruption.
        require(old_final.is_file(), 'Unsafe staged manifest')
        old_final.unlink()
    for index, (target, row) in enumerate(sorted(selected.items()), 1):
        run = row['serverCandidateRun']
        entry = entries[target]
        pins = manifests / (run + '.json')
        name = entry['file']
        dest = files / name
        def verify(folder):
            require(file_sha256(pins) == by_run[run], 'Source manifest changed during preservation')
            return load_pinned_bundle(SimpleNamespace(target=target, loader=entry['loader'], minecraft=entry['minecraft'],
                loader_version=entry['loaderVersion'], pins=str(pins), bundle_dir=str(folder)))[0]
        if dest.exists() or dest.is_symlink():
            verify(files)
        else:
            with tempfile.TemporaryDirectory(prefix='bundle-', dir=partial) as tmp:
                folder = Path(tmp)
                downloader(repo, run, 'unapproved-server-' + target, folder)
                path = Path(verify(folder))
                require(path.stat().st_size < 2 * 1024**3, 'Bundle exceeds release asset limit')
                path.rename(dest)
        require(dest.stat().st_size < 2 * 1024**3, 'Bundle exceeds release asset limit')
        print(f'[{index}/{len(selected)}] verified {target}', flush=True)
    # Publish a manifest only for a complete, verified set. No source JAR is
    # extracted or run and the new SHA-256 is never automatically approved.
    with (files / ASSET).open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(json.dumps({'schema': 'launcher.compatibility-server/0.52.4', 'targets': entries},
                                ensure_ascii=False, sort_keys=True, indent=2) + '\n')
    digest = file_sha256(files / ASSET)
    require(not output.exists() and not output.is_symlink(), 'Output already exists')
    files.rename(output)
    return digest, len(selected)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True)
    p.add_argument('--targets', type=Path, default=Path('compatibility/targets.json'))
    p.add_argument('--sources', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--accept-minecraft-eula', action='store_true')
    args = p.parse_args()
    if not args.accept_minecraft_eula:
        p.error('Preservation requires explicit EULA acceptance and storage rights')
    digest, count = preserve(args.targets, args.sources, args.repo, args.output)
    print(f'Preserved {count} verified bundles; UNAPPROVED consolidated manifest SHA-256: {digest}')


if __name__ == '__main__':
    main()
