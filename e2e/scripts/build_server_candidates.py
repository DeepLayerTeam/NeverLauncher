#!/usr/bin/env python3
"""Build reviewable server distributions in disposable, digest-pinned installer containers.

This is an acquisition step, NOT an approval or gameplay certificate. No release is published.
The operator must review each distribution before preparing the trusted pin manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile
from urllib.request import HTTPRedirectHandler, Request, build_opener

from prepare_server_bundle import VERSION, ENTRY, FORBIDDEN, prepare
from live_join import ID, SHA, file_sha256, read_json, require
from fetch_server_bundle import REPO, TAG

IMAGE = re.compile(r'(?:docker\.io/)?itzg/minecraft-server@sha256:[0-9a-f]{64}\Z')
LOADER_ENV = {'fabric': 'FABRIC_LOADER_VERSION', 'quilt': 'QUILT_LOADER_VERSION',
              'forge': 'FORGE_VERSION', 'neoforge': 'NEOFORGE_VERSION'}


# The installer JVM and the final game's JVM are separate requirements.
# Quilt's installer requires Java >=17 even for Java 8/16 Minecraft targets.
def installer_java_major(row):
    major = row['javaMajor']
    require(type(major) is int and major in (8, 16, 17, 21, 25), 'Invalid target Java major')
    return max(17, major) if row['loader'] == 'quilt' else major


# Exact, top-level setup-only sidecars from the reviewed itzg image.
# Source revision observed in the canary logs: 4bbd21d4a1cd18b3846e2c6db06b812255be6d19
# scripts/start-deploy{Fabric,Quilt,Forge,NeoForge} and start-configuration.
# These are container bookkeeping, not server runtime dependencies. RCON
# sidecars may contain passwords: never read, print, or archive their contents.
INSTALLER_METADATA = {
    'fabric': ('.fabric-manifest.json', '.install-fabric.env'),
    'quilt': ('.quilt-manifest.json', '.quilt.env'),
    'forge': ('.forge-manifest.json', '.run-forge.env'),
    'neoforge': ('.neoforge-manifest.json', '.run-neoforge.env'),
}
CONTAINER_CREDENTIAL_FILES = ('.rcon-cli.env', '.rcon-cli.yaml')


def clean_installer_metadata(destination, loader):
    # Only the disposable container output is cleaned; the generic reviewed
    # source packer still rejects ALL dotfiles, including these exact names.
    paths = []
    for name in (*INSTALLER_METADATA.get(loader, ()), *CONTAINER_CREDENTIAL_FILES):
        path = destination / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                'Unsafe generated installer metadata: ' + name)
        paths.append(path)
    # Validate the full set before changing it, and do not follow links.
    for path in paths:
        path.unlink()


def package_container_log4j_agent(row, spec, destination, *, run=subprocess.run):
    """Make the exact image's Forge Log4j patch portable, without removing it.

    SETUP_ONLY can leave /image/Log4jPatcher.jar in user_jvm_args.txt.
    Acquire the same agent from the digest-pinned installer image and include
    it in the reviewed bundle. This is not permission to change an approved ZIP.
    """
    if row['loader'] not in ('forge', 'neoforge'):
        return
    args_path = destination / 'user_jvm_args.txt'
    try:
        info = args_path.lstat()
    except FileNotFoundError:
        return
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 1024 * 1024,
            'Unsafe generated JVM argument file')
    args = args_path.read_bytes()
    old = b'-javaagent:/image/Log4jPatcher.jar'
    # Match the exact agent token, preserving any agent options and CRLF.
    pattern = rb'(?<![^\s"\'])' + re.escape(old) + rb'(?=[=\s"\']|$)'
    if not re.search(pattern, args):
        return
    agent = destination / 'Log4jPatcher.jar'
    require(not agent.exists() and not agent.is_symlink(), 'Unexpected existing Log4j patch agent')
    image = spec['image']
    require(IMAGE.fullmatch(image), 'Installer image must be pinned by SHA-256')
    run(['docker', 'run', '--rm', '--network', 'none',
         '--platform', 'linux/amd64' if row['arch'] == 'x86_64' else 'linux/arm64',
         '--user', f'{os.getuid()}:{os.getgid()}',
         '--mount', f'type=bind,source={destination},target=/data',
         '--entrypoint', '/bin/cp', image, '/image/Log4jPatcher.jar', '/data/Log4jPatcher.jar'],
        check=True, timeout=120)
    info = agent.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 64 * 1024**2
            and zipfile.is_zipfile(agent), 'Invalid Log4j patch agent from installer image')
    with zipfile.ZipFile(agent) as archive:
        require('META-INF/MANIFEST.MF' in archive.namelist(), 'Missing Log4j patch agent manifest')
        require(archive.getinfo('META-INF/MANIFEST.MF').file_size <= 1024 * 1024, 'Oversized Log4j patch agent manifest')
        manifest = archive.read('META-INF/MANIFEST.MF')
        require(re.search(rb'(?mi)^Premain-Class:[ \t]*[^\s]+', manifest), 'Missing Log4j patch premain class')
    args_path.write_bytes(re.sub(pattern, b'-javaagent:Log4jPatcher.jar', args))


def reviewed_image_for(row, images):
    """One validated image/entry selection across both acquisition planners."""
    major = installer_java_major(row)
    image = images.get(str(major))
    require(type(image) is dict and set(image) in ({'image','serverEntries'}, {'image','serverEntries','architectures'}),
            'Missing reviewed installer image for Java '+str(major))
    require(type(image['image']) is str and IMAGE.fullmatch(image['image']), 'Installer image must be pinned by SHA-256')
    if 'architectures' in image:
        arches = image['architectures']
        require(type(arches) is list and arches and all(type(a) is str and a in ('x86_64','aarch64') for a in arches)
                and len(set(arches)) == len(arches), 'Invalid reviewed installer architectures')
        require(row['arch'] in arches, 'No reviewed installer image for '+row['arch'])
    entries = image['serverEntries']
    require(type(entries) is dict and row['loader'] in entries, 'Missing server entry for loader')
    entry = entries[row['loader']]
    if isinstance(entry, dict):
        require(row['os'] in entry, 'Missing OS-specific entry for '+row['os'])
        entry = entry[row['os']]
    else:
        require(row['os']=='linux', 'Native target requires an explicit OS-specific server entry')
    require(type(entry) is str and (entry == 'auto' or (ENTRY.fullmatch(entry) and entry.endswith(('.jar','.sh','.bat')))), 'Invalid server entry')
    require((row['os']=='windows' and not entry.endswith('.sh')) or
            (row['os']!='windows' and not entry.endswith('.bat')), 'Server entry OS mismatch')
    return image['image'], entry


def release_jar_source(row, spec):
    """An operator-reviewed historical Vanilla JAR already stored as a release asset.

    This acquisition path does not trust a tag or infer a checksum. The bytes
    must match the independent JAR digest, and the resulting bundle still needs
    its own independent manifest approval before compatibility CI can use it.
    """
    if not isinstance(spec, dict) or set(spec) != {'releaseTag', 'jarAsset', 'jarSha256'}:
        return False
    require(row.get('loader') == 'vanilla' and row.get('scope') == 'client' and not row.get('matchingServer'),
            'Raw release JAR acquisition is restricted to ordinary Vanilla client targets')
    tag, asset, digest = spec['releaseTag'], spec['jarAsset'], spec['jarSha256']
    require(isinstance(tag, str) and TAG.fullmatch(tag) and '..' not in tag, 'Invalid source release tag')
    require(isinstance(asset, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,126}\.jar', asset) and '..' not in asset,
            'Invalid source JAR asset name')
    require(isinstance(digest, str) and SHA.fullmatch(digest), 'Expected independently reviewed source JAR SHA-256')
    return True


def acquire_release_jar(row, spec, destination, *, run=subprocess.run):
    require(release_jar_source(row, spec), 'Invalid release JAR source')
    repo = os.environ.get('GITHUB_REPOSITORY', '')
    require(REPO.fullmatch(repo), 'GITHUB_REPOSITORY is required for same-repository release acquisition')
    # Download a single exact name to the isolated candidate folder; never run it.
    run(['gh', 'release', 'download', spec['releaseTag'], '--repo', repo,
         '--pattern', spec['jarAsset'], '--dir', str(destination)], check=True, timeout=900)
    source = destination / spec['jarAsset']
    require(source.is_file() and not source.is_symlink() and source.resolve().parent == destination.resolve()
            and 0 < source.stat().st_size <= 1024**3, 'Missing or unsafe source JAR')
    require(file_sha256(source) == spec['jarSha256'], 'Source JAR SHA-256 mismatch')
    require(zipfile.is_zipfile(source), 'Source JAR is not a ZIP archive')
    with zipfile.ZipFile(source) as jar:
        require('META-INF/MANIFEST.MF' in jar.namelist(), 'Source JAR has no manifest')
    if source.name != 'server.jar':
        source.rename(destination / 'server.jar')
    return {'directory': str(destination), 'loaderVersion': '', 'serverEntry': 'server.jar'}


# Explicit recovery candidates only. These are historical community archives,
# NOT Mojang metadata or an automatic trust root. The independent checksum
# catalogue predates the archive file timestamps. SHA-1 and size detect ordinary
# version mismatches; independent review and a SHA-256 pin remain mandatory.
# https://apocalyptech.com/games/minecraft/ (server checksum table, 2017-11-09)
# https://files.betacraft.uk/server-archive/release/{1.0,1.1,1.2}/
HISTORICAL_VANILLA = {
    '1.0': ('1.0/1.0.0.jar', 745974, '38cafa1bf1e927c5cdb4cfb8cc6a34dfdcfab2b8'),
    '1.1': ('1.1/1.1.jar', 1254515, '3dbadea4e8a0923ac5fde9f4b9e98a244ea2589a'),
    '1.2.1': ('1.2/1.2.1.jar', 1345638, '50bbca507680a248c4d8e965c800593dc5853026'),
    '1.2.2': ('1.2/1.2.2.jar', 1345638, '673f50223b363c4c474d520c99104bd8481f0ce6'),
    '1.2.3': ('1.2/1.2.3.jar', 1345637, 'd0e0dab53361e16e154f5b6cba2a7d8e4323fb8e'),
    '1.2.4': ('1.2/1.2.4.jar', 1350940, 'ab5203296605bdb3a020b8b4ea6c8d03fd3a3e66'),
}
HISTORICAL_BASE = 'https://files.betacraft.uk/server-archive/release/'


def historical_jar_source(row, spec):
    if not isinstance(spec, dict) or set(spec) != {'historicalArchive'}:
        return False
    version = row.get('minecraft')
    require(spec['historicalArchive'] == 'betacraft', 'Unknown historical archive')
    require(row.get('loader') == 'vanilla' and row.get('scope') == 'client'
            and not row.get('matchingServer') and row.get('loaderVersion', '') == ''
            and row.get('os') == 'linux' and row.get('arch') == 'x86_64'
            and isinstance(version, str) and version in HISTORICAL_VANILLA
            and row.get('id') == 'vanilla-' + version + '-linux-x64',
            'Historical archive is restricted to the six exact Vanilla client targets')
    return True


class HistoricalNoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError('Historical archive redirect requires independent review')


def acquire_historical_jar(row, spec, destination):
    require(historical_jar_source(row, spec), 'Invalid historical JAR source')
    path, size, sha1 = HISTORICAL_VANILLA[row['minecraft']]
    url = HISTORICAL_BASE + path
    # No operator-controlled URL, no HTTP fallback, no credential forwarding,
    # no redirects. Never execute a downloaded historical JAR during acquisition.
    request = Request(url, headers={'User-Agent': 'NeverLauncher-Historical-Candidates'})
    with build_opener(HistoricalNoRedirect()).open(request, timeout=30) as response:
        require(response.geturl() == url, 'Unexpected historical source URL')
        raw = response.read(size + 1)
    require(len(raw) == size, 'Historical JAR size mismatch')
    require(hashlib.sha1(raw).hexdigest() == sha1, 'Historical JAR SHA-1 mismatch')
    source = destination / 'server.jar'
    with source.open('xb') as stream:
        stream.write(raw)
    require(zipfile.is_zipfile(source), 'Historical JAR is not a ZIP archive')
    with zipfile.ZipFile(source) as jar:
        require('META-INF/MANIFEST.MF' in jar.namelist(), 'Historical JAR has no manifest')
    print('UNAPPROVED historical source:', json.dumps({
        'target': row['id'], 'url': url, 'size': size, 'sha1': sha1,
        'jarSha256': file_sha256(source), 'checksumCatalogue': 'https://apocalyptech.com/games/minecraft/',
    }, sort_keys=True))
    return {'directory': str(destination), 'loaderVersion': '', 'serverEntry': 'server.jar'}


def candidate_command(row, spec, destination):
    require(row['scope'] == 'client' and not row.get('matchingServer') and row['os'] in ('linux', 'windows', 'macos') and row['arch'] in ('x86_64', 'aarch64'),
            'Candidate installer supports ordinary client targets only')
    if release_jar_source(row, spec) or historical_jar_source(row, spec):
        return None  # direct historical JAR acquisition never uses a Docker installer
    require(set(spec) == {'image', 'loaderVersion', 'serverEntry'}, 'Unexpected candidate fields')
    image, version, entry = spec['image'], spec['loaderVersion'], spec['serverEntry']
    require(type(image) is str and IMAGE.fullmatch(image), 'Installer image must be pinned by SHA-256')
    require(type(version) is str and ((row['loader'] == 'vanilla' and version == '') or
            (row['loader'] in LOADER_ENV and VERSION.fullmatch(version) and version not in ('latest', 'latest-stable', 'stable', 'recommended'))),
            'Exact resolved loader version required')
    require(type(entry) is str and (entry == 'auto' or (ENTRY.fullmatch(entry) and entry.endswith(('.jar', '.sh', '.bat')))), 'Invalid server entry')
    require((row['os'] == 'windows' and not entry.endswith('.sh')) or
            (row['os'] != 'windows' and not entry.endswith('.bat')), 'Server entry OS mismatch')
    require(row.get('loaderVersion', '') in ('', 'latest', 'latest-stable', version), 'Loader selector mismatch')
    require(VERSION.fullmatch(row['minecraft']), 'Invalid Minecraft version')
    # Linux containers only acquire candidate bytes. A native target must still
    # provide an explicitly reviewed entry and pass the real native certification.
    cmd = ['docker', 'run', '--rm', '--platform', 'linux/amd64' if row['arch'] == 'x86_64' else 'linux/arm64',
           '--mount', f'type=bind,source={destination},target=/data',
           '-e', 'EULA=TRUE', '-e', 'SETUP_ONLY=TRUE',
           # Acquisition never runs the game; MatchingServer.prepare creates
           # fresh RCON credentials and enables RCON for real gameplay evidence.
           '-e', 'ENABLE_RCON=false', '-e', 'TYPE='+row['loader'].upper(),
           '-e', 'VERSION='+row['minecraft'], '-e', f'UID={os.getuid()}', '-e', f'GID={os.getgid()}']
    if version:
        # Legacy loader resolvers can include the Minecraft release in the exact ID.
        # Retain the exact ID in the candidate pin; the upstream installer expects the loader component.
        installer_version = version
        if row['loader'] == 'forge':
            installer_version = version.removeprefix(row['minecraft']+'-').removesuffix('-'+row['minecraft'])
        if row['loader'] == 'neoforge' and version.startswith(row['minecraft']+'-'):
            installer_version = version.removeprefix(row['minecraft']+'-')
        cmd += ['-e', LOADER_ENV[row['loader']]+'='+installer_version]
    return cmd + [image]


def automatic_entry_allowed(row, version, name):
    """Recognize only actual server launchers, never generic modded JARs/installers.

    This is candidate selection, not evidence that the file is trustworthy.
    The resulting concrete entry and complete bundle still require approval.
    """
    if not isinstance(name, str) or not ENTRY.fullmatch(name):
        return False
    loader = row['loader']
    mc = re.escape(row['minecraft'])
    ver = re.escape(version)
    if loader in ('forge', 'neoforge') and name == ('run.bat' if row['os'] == 'windows' else 'run.sh'):
        return True
    if loader == 'vanilla':
        return bool(re.fullmatch(r'(?:server|minecraft_server[.-]' + mc + r')\.jar', name))
    if loader == 'fabric':
        return bool(re.fullmatch(r'fabric-server-launch\.jar|fabric-server-mc\.' + mc + r'-loader\.' + ver + r'-launcher\.[0-9A-Za-z._+-]+\.jar', name))
    if loader == 'quilt':
        return (name in ('quilt-server-launch.jar', 'quilt-server.jar') or
                bool(re.fullmatch(r'quilt-server-' + mc + r'-' + ver + r'-launcher\.jar', name)))
    if loader == 'forge':
        # The verified lock can carry either the pure loader version or an
        # exact Minecraft-prefixed/suffixed Forge coordinate.
        resolved = version.removeprefix(row['minecraft'] + '-').removesuffix('-' + row['minecraft'])
        return bool(re.fullmatch(r'forge-' + mc + '-' + re.escape(resolved) + r'(?:-universal|-server|-shim)?\.jar', name))
    if loader == 'neoforge':
        resolved = version.removeprefix(row['minecraft'] + '-')
        return bool(re.fullmatch(r'neoforge-' + re.escape(resolved) + r'(?:-server|-shim)\.jar', name))
    return False


def resolve_server_entry(row, spec, directory):
    if spec['serverEntry'] != 'auto':
        return spec['serverEntry']
    directory = Path(directory)
    candidates = []
    for path in directory.iterdir():
        if not automatic_entry_allowed(row, spec['loaderVersion'], path.name):
            continue
        require(path.is_file() and not path.is_symlink() and path.stat().st_size > 0,
                'Unsafe or empty automatic server entry: ' + path.name)
        if path.suffix == '.jar':
            require(zipfile.is_zipfile(path), 'Automatic server entry is not a JAR: ' + path.name)
        candidates.append(path.name)
    wrapper = 'run.bat' if row['os'] == 'windows' else 'run.sh'
    if wrapper in candidates:
        # Official Forge/NeoForge launcher scripts select the installed module
        # path; the legacy JAR is not an equivalent modern launch command.
        return wrapper
    require(len(candidates) == 1, 'Expected one recognized server entry; supply explicit serverEntry for ' + row['id'])
    return candidates[0]


def validated_specs(targets_path, spec_path):
    targets = {r['id']: r for r in read_json(targets_path)['targets']}
    specs = read_json(spec_path)
    require(type(specs) is dict and 0 < len(specs) <= 256, 'Expected 1–256 target specifications')
    for target, spec in sorted(specs.items()):
        require(type(target) is str and ID.fullmatch(target) and target in targets and type(spec) is dict, 'Invalid target specification')
        candidate_command(targets[target], spec, Path('/tmp/nl-candidate-validation'))
    return targets, specs


def build(targets_path, spec_path, output, *, run=subprocess.run, target=None):
    targets, specs = validated_specs(targets_path, spec_path)
    if target is not None:
        require(target in specs, 'Requested target absent from specification')
        specs = {target: specs[target]}
    output = Path(output).absolute()
    require(not output.exists(), 'Output already exists')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='nl-server-candidates-', dir=output.parent) as tmp:
        root = Path(tmp)
        sources = {}
        for target, spec in sorted(specs.items()):
            require(type(target) is str and ID.fullmatch(target) and target in targets and type(spec) is dict, 'Invalid target specification')
            destination = root / target
            destination.mkdir()
            command = candidate_command(targets[target], spec, destination)
            if command is None:
                if historical_jar_source(targets[target], spec):
                    sources[target] = acquire_historical_jar(targets[target], spec, destination)
                else:
                    sources[target] = acquire_release_jar(targets[target], spec, destination, run=run)
                continue
            run(command, check=True, timeout=1800)
            clean_installer_metadata(destination, targets[target]['loader'])
            package_container_log4j_agent(targets[target], spec, destination, run=run)
            # Only remove generated top-level configuration; never package player/world data.
            # Any nested private files or symlinks are rejected by prepare_server_bundle.
            for name in FORBIDDEN | {'eula.txt'}:
                path = destination / name
                if path.is_symlink():
                    raise RuntimeError('Unexpected symbolic link: '+name)
                if path.is_dir():
                    shutil.rmtree(path)
                elif path.is_file():
                    path.unlink()
            sources[target] = {'directory': str(destination), 'loaderVersion': spec['loaderVersion'],
                               'serverEntry': resolve_server_entry(targets[target], spec, destination)}
        source_spec = root / 'sources.json'
        source_spec.write_text(json.dumps(sources), encoding='utf-8')
        return prepare(targets_path, source_spec, output)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets', type=Path, default=Path('compatibility/targets.json'))
    p.add_argument('--spec', type=Path, required=True)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--output', type=Path)
    mode.add_argument('--plan', action='store_true', help='Validate all specs without executing Docker')
    p.add_argument('--target', help='Build only one target from the validated batch')
    p.add_argument('--accept-minecraft-eula', action='store_true')
    args = p.parse_args()
    if args.plan:
        if args.target:
            p.error('--target requires --output')
        targets, specs = validated_specs(args.targets, args.spec)
        print(json.dumps({'include': [{'target': target, 'runner': 'ubuntu-24.04-arm' if targets[target]['arch'] == 'aarch64' else 'ubuntu-24.04'} for target in sorted(specs)]}, separators=(',', ':')))
        return
    if not args.accept_minecraft_eula:
        p.error('Building requires --accept-minecraft-eula')
    print('UNAPPROVED candidate manifest SHA-256:', build(args.targets, args.spec, args.output, target=args.target))


if __name__ == '__main__':
    main()
