#!/usr/bin/env python3
"""Materialize one independently pinned server bundle from a GitHub release or Actions run.

The release tag selects storage only. The operator-pinned manifest SHA-256 and
per-target ZIP SHA-256 establish the trust boundary; no digest is inferred from
an untrusted download. No archive is extracted here.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import shutil
import tempfile
from types import SimpleNamespace

from live_join import ID, SHA, file_sha256, load_pinned_bundle, read_json, require

ASSET = 'compatibility-server-pins.json'
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip\Z')
REPO = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z')
TAG = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z')


def download(repo, tag, name, destination):
    subprocess.run(['gh', 'release', 'download', tag, '--repo', repo,
                    '--pattern', name, '--dir', str(destination)],
                   check=True, timeout=900)


def fetch(repo, tag, manifest_sha, target, directory, *, downloader=download):
    require(REPO.fullmatch(repo) is not None, 'Invalid GitHub repository')
    require(TAG.fullmatch(tag) is not None and '..' not in tag, 'Invalid release tag')
    return fetch_pinned(manifest_sha, target, directory,
                        lambda name, dest: downloader(repo, tag, name, dest))


def verify_candidate_run(repo, run_id):
    result = subprocess.run(['gh', 'api', f'repos/{repo}/actions/runs/{run_id}'],
                            check=True, capture_output=True, text=True, timeout=60)
    run = json.loads(result.stdout)
    require(str(run.get('id')) == run_id and run.get('status') == 'completed' and
            run.get('conclusion') == 'success' and
            (run.get('head_repository') or {}).get('full_name', '').lower() == repo.lower() and
            run.get('path', '').split('@', 1)[0] == '.github/workflows/compatibility-server-candidates.yml',
            'Expected a successful completed server candidate run in this repository')


def download_artifact(repo, run_id, artifact, destination):
    subprocess.run(['gh', 'run', 'download', run_id, '--repo', repo,
                    '--name', artifact, '--dir', str(destination)], check=True, timeout=900)


def fetch_artifact(repo, run_id, manifest_sha, target, directory, *,
                   downloader=download_artifact, verify_run=verify_candidate_run):
    require(REPO.fullmatch(repo) is not None, 'Invalid GitHub repository')
    require(re.fullmatch(r'[1-9][0-9]{0,19}', run_id) is not None, 'Invalid candidate run ID')
    require(SHA.fullmatch(manifest_sha) is not None, 'Expected independently approved manifest SHA-256')
    require(ID.fullmatch(target) is not None, 'Invalid compatibility target')
    verify_run(repo, run_id)

    def get(name, destination):
        artifact = 'server-candidate-manifest' if name == ASSET else 'unapproved-server-' + target
        # Never overwrite the independently pinned aggregate with the per-target manifest.
        with tempfile.TemporaryDirectory(prefix='nl-server-artifact-', dir=destination) as tmp:
            downloader(repo, run_id, artifact, Path(tmp))
            src = Path(tmp) / name
            require(src.is_file() and not src.is_symlink() and src.resolve().parent == Path(tmp).resolve(),
                    'Missing or unsafe candidate artifact: ' + name)
            limit = 8 * 1024**2 if name == ASSET else 3 * 1024**3
            require(src.stat().st_size <= limit, 'Candidate artifact exceeds size limit')
            with src.open('rb') as inp, (destination / name).open('xb') as out:
                shutil.copyfileobj(inp, out, 1024 * 1024)

    return fetch_pinned(manifest_sha, target, directory, get)


def fetch_pinned(manifest_sha, target, directory, downloader):
    require(SHA.fullmatch(manifest_sha) is not None, 'Expected independently approved manifest SHA-256')
    require(ID.fullmatch(target) is not None, 'Invalid compatibility target')
    directory = Path(directory).absolute()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    pins = directory / ASSET
    downloader(ASSET, directory)
    require(pins.is_file() and not pins.is_symlink() and pins.stat().st_size <= 8 * 1024 * 1024,
            'Missing or unsafe server pin manifest')
    require(file_sha256(pins) == manifest_sha, 'Server pin manifest SHA-256 mismatch')
    manifest = read_json(pins)
    require(manifest.get('schema') == 'launcher.compatibility-server/0.52.4', 'Invalid server pin schema')
    targets = manifest.get('targets')
    require(type(targets) is dict, 'Invalid server pin targets')
    # Official Mojang metadata remains independently verified by vanilla-server.
    # Never allow a missing modded or malformed existing entry to fall back.
    if target.startswith('vanilla-') and target not in targets:
        return pins, directory
    require(type(targets.get(target)) is dict, 'No approved server bundle for ' + target)
    entry = targets[target]
    name = entry.get('file')
    require(type(name) is str and NAME.fullmatch(name) and '..' not in name, 'Unsafe server bundle asset name')
    downloader(name, directory)
    # Apply exactly the same constraints as the runtime verifier before making
    # paths available to the matrix. The actual client loader version is checked
    # again by live_join when it resolves the real installation.
    load_pinned_bundle(SimpleNamespace(target=target, loader=entry.get('loader'),
        minecraft=entry.get('minecraft'), loader_version=entry.get('loaderVersion', ''),
        pins=str(pins), bundle_dir=str(directory)))
    return pins, directory


# Keep the catalog selector for matrix identity; use the independently approved
# server version for materialization. A mutable upstream selector may advance
# after the server bundle was built and approved.
CLIENT_VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z')
MUTABLE = {'latest', 'latest-stable', 'stable', 'recommended'}


def resolve_client_selector(pins, manifest_sha, target, loader, minecraft, selector):
    require(loader in ('fabric', 'quilt', 'forge', 'neoforge'), 'Invalid modded loader')
    require(type(selector) is str and CLIENT_VERSION.fullmatch(selector), 'Invalid catalog loader selector')
    require(type(target) is str and ID.fullmatch(target), 'Invalid compatibility target')
    require(type(manifest_sha) is str and SHA.fullmatch(manifest_sha), 'Expected independently approved manifest SHA-256')
    pins = Path(pins)
    require(pins.is_file() and not pins.is_symlink() and pins.stat().st_size <= 8 * 1024**2,
            'Missing or unsafe server pin manifest')
    require(file_sha256(pins) == manifest_sha, 'Server pin manifest SHA-256 mismatch')
    manifest = read_json(pins)
    require(type(manifest) is dict and manifest.get('schema') == 'launcher.compatibility-server/0.52.4',
            'Invalid server pin schema')
    targets = manifest.get('targets')
    require(type(targets) is dict and type(targets.get(target)) is dict, 'No approved server bundle for ' + target)
    entry = targets[target]
    require(entry.get('loader') == loader and entry.get('minecraft') == minecraft,
            'Approved server loader or Minecraft mismatch')
    version = entry.get('loaderVersion')
    require(type(version) is str and CLIENT_VERSION.fullmatch(version) and version.lower() not in MUTABLE,
            'Approved server loader version is not exact')
    require(selector.lower() in MUTABLE or selector == version,
            'Approved server loader version conflicts with exact catalog selector')
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--tag')
    source.add_argument('--run-id')
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--target', required=True)
    parser.add_argument('--directory', required=True, type=Path)
    args = parser.parse_args()
    if args.run_id:
        pins, directory = fetch_artifact(args.repo, args.run_id, args.manifest_sha256, args.target, args.directory)
    else:
        pins, directory = fetch(args.repo, args.tag, args.manifest_sha256, args.target, args.directory)
    output = os.environ.get('GITHUB_OUTPUT')
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write(f'pins={pins}\nbundle_dir={directory}\n')
    print(f'Verified server pin manifest for {args.target}')


if __name__ == '__main__':
    main()
