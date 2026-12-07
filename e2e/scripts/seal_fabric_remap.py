#!/usr/bin/env python3
"""Seal the verified Fabric or Quilt 1.21.1 build's generated intermediary JAR.

This is a CI packaging step for the freshly materialized, witnessed native
client, not a way to trust an arbitrary installed player's cache. The original
verified package is immutable; only the exact generated game JAR is added.
The ordinary CLI builds the new manifest and the normal Backend signs it.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
import zipfile

from live_join import read_json, file_sha256, require
from observe_loader_native import verify

MC = '1.21.1'
CACHE = '.fabric/remappedJars'
CACHES = {'fabric': CACHE, 'quilt': '.cache/quilt_loader/remappedJars'}
LOADER_JARS = {'fabric': 'libraries/net/fabricmc/fabric-loader',
               'quilt': 'libraries/org/quiltmc/quilt-loader'}


def checked_path(root, relative):
    require(isinstance(relative, str) and relative and '\\' not in relative and ':' not in relative,
            'Invalid package path')
    parts = relative.split('/')
    require(all(p not in ('', '.', '..') for p in parts), 'Invalid package path')
    path = root
    for part in parts:
        path = path / part
        require(not path.is_symlink(), 'Symlink in loader build: ' + relative)
    return path


def checked_file(root, relative):
    path = checked_path(root, relative)
    require(path.is_file() and stat.S_ISREG(path.stat().st_mode), 'Missing package file: ' + relative)
    return path


def package_inputs(package, root, kind='fabric'):
    require(kind in CACHES, 'Unsupported remap loader')
    manifest = package['manifest']
    result = package[kind]
    minecraft = package['manifestSettings']['minecraft']
    loader = result['loaderVersion']
    require(minecraft['version'] == result['minecraftVersion'] == MC and minecraft['loader'] == kind
            and minecraft['loaderVersion'] == loader and re.fullmatch(r'[0-9][A-Za-z0-9.+-]{0,63}', loader)
            and result['resolutionPinned'] is True and result['status'] == 'installed-and-verified',
            'Loader package identity or resolution pin mismatch')
    files = {}
    for row in manifest['files']:
        relative = row['path']
        require(relative not in files and not any(relative == c or relative.startswith(c + '/') for c in CACHES.values()), 'Duplicate or pre-existing remapped cache')
        path = checked_file(root, relative)
        require(type(row['size']) is int and row['size'] == path.stat().st_size
                and re.fullmatch(r'[0-9a-f]{64}', row['sha256']) and file_sha256(path) == row['sha256'],
                'Changed original loader package file: ' + relative)
        files[relative] = row
    for relative in (f'versions/{MC}/{MC}.jar',
                     f'libraries/net/fabricmc/intermediary/{MC}/intermediary-{MC}.jar',
                     f'{LOADER_JARS[kind]}/{loader}/{kind}-loader-{loader}.jar'):
        require(relative in files and files[relative]['required'] is True, 'Missing verified remap input: ' + relative)
    return loader, files


def preflight(package_path, root, receipt, kind='fabric'):
    require(not root.is_symlink() and root.is_dir(), 'Invalid build root')
    require(kind in CACHES, 'Unsupported remap loader')
    cache = checked_path(root, CACHES[kind])
    require(not cache.exists(), 'Loader remap cache must be absent before native execution')
    package = read_json(package_path)
    package_inputs(package, root, kind)
    with receipt.open('x', encoding='utf-8') as out:
        json.dump({'packageSha256': file_sha256(package_path), 'loader': kind}, out)


def validate_jar(path):
    require(0 < path.stat().st_size <= 256 * 1024**2, 'Invalid generated loader JAR size')
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        require(0 < len(entries) <= 100000, 'Invalid generated loader JAR entry count')
        seen = set()
        total = 0
        for item in entries:
            name = item.filename.rstrip('/')
            parts = name.split('/')
            require(name and '\\' not in name and ':' not in name and all(p not in ('', '.', '..') for p in parts)
                    and name not in seen and not stat.S_ISLNK(item.external_attr >> 16), 'Unsafe generated loader JAR entry')
            seen.add(name)
            total += item.file_size
            require(total <= 512 * 1024**2, 'Generated loader JAR exceeds decompression limit')
        require('net/minecraft/class_310.class' in seen, 'Generated JAR does not contain the intermediary Minecraft client')
        with archive.open('net/minecraft/class_310.class') as stream:
            require(stream.read(4) == b'\xca\xfe\xba\xbe', 'Invalid generated intermediary class')
        require(archive.testzip() is None, 'Corrupted generated loader JAR')


def seal(package_path, root, receipt, runtime, cli, kind='fabric'):
    require(not root.is_symlink() and root.is_dir(), 'Invalid build root')
    require(kind in CACHES, 'Unsupported remap loader')
    preflight_receipt = read_json(receipt)
    require(preflight_receipt.get('packageSha256') == file_sha256(package_path)
            and preflight_receipt.get('loader') == kind, 'Loader package changed since preflight')
    package = read_json(package_path)
    loader, original = package_inputs(package, root, kind)
    profile = package[kind]['profileId']
    java = package[kind]['javaMajorVersion']
    verify(runtime / 'loader-native-client.json', runtime / 'loader-native-witness.json', profile, java, 25580)
    relative = f'{CACHES[kind]}/minecraft-{MC}-{loader}/client-intermediary.jar'
    generated = checked_file(root, relative)
    # The exact cache directory and output name are derived by the selected loader.
    # No other cache, logs, options or mods from the executed client may enter
    # the new package. Refuse extra remapped files rather than guessing.
    cache = checked_path(root, CACHES[kind])
    require(set(p.relative_to(root).as_posix() for p in cache.rglob('*') if not p.is_dir() or p.is_symlink()) == {relative},
            'Unexpected generated loader cache files')
    validate_jar(generated)
    digest = file_sha256(generated)
    manifest = package['manifest']
    # Build only the original manifest inputs + the validated generated JAR;
    # do not walk the whole game tree after running Minecraft.
    with tempfile.TemporaryDirectory(prefix=f'{kind}-seal-', dir=runtime) as tmp:
        stage = Path(tmp) / 'client'
        stage.mkdir()
        for name in sorted([*original, relative]):
            source = checked_file(root, name)
            dest = stage.joinpath(*PurePosixPath(name).parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            os.link(source, dest)
        output = Path(tmp) / 'package.json'
        subprocess.run([str(cli), 'client', 'package-build', '--client-dir', str(stage),
                        '--project', manifest['projectId'], '--profile', manifest['profileId'],
                        '--channel', manifest['channel'], '--version', manifest['version'],
                        '--output', str(output)], check=True, timeout=180)
        rebuilt = read_json(output)
        new = {item['path']: item for item in rebuilt['manifest']['files']}
        require(len(new) == len(rebuilt['manifest']['files']) and set(new) == set(original) | {relative},
                'Rebuilt package changed the file set')
        require(all(new[name] == row for name, row in original.items()), 'Rebuilt package changed original manifest entries')
        require(new[relative]['sha256'] == digest and new[relative]['size'] == generated.stat().st_size
                and new[relative]['required'] is True, 'Generated JAR was not pinned in rebuilt manifest')
        for field in ('projectId', 'profileId', 'channel', 'version', 'packageId'):
            require(rebuilt['manifest'][field] == manifest[field], 'Rebuilt package identity changed')
        package['manifest'] = rebuilt['manifest']
        package['manifestSha256'] = rebuilt['manifestSha256']
        package[f'{kind}Remap'] = {'path': relative, 'sha256': digest, 'size': generated.stat().st_size,
                                  'sourcePackageSha256': preflight_receipt['packageSha256']}
        # Do not publish a partially written manifest if the process is interrupted.
        temporary = Path(tmp) / 'sealed.json'
        temporary.write_text(json.dumps(package, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        os.replace(temporary, package_path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('preflight', 'seal'))
    parser.add_argument('--loader', choices=tuple(CACHES), default='fabric')
    parser.add_argument('--package', type=Path, required=True)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    parser.add_argument('--runtime', type=Path)
    parser.add_argument('--cli', type=Path)
    args = parser.parse_args()
    if args.mode == 'preflight':
        preflight(args.package, args.root, args.receipt, args.loader)
    else:
        require(args.runtime is not None and args.cli is not None, 'Seal requires native evidence and CLI')
        seal(args.package, args.root, args.receipt, args.runtime, args.cli, args.loader)
    print(f'[{args.loader}-remap] ' + args.mode + ': verified')


if __name__ == '__main__':
    main()
