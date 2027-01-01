#!/usr/bin/env python3
"""Configure only the disposable NeoForge 26.2 macOS certification client.

The optional early loading window fails with NSGL 0x10009 on the macOS
runner. The Minecraft window, native checks and real multiplayer evidence
remain mandatory. Never change a player's existing configuration.
"""
from pathlib import Path
import argparse
import tomllib


def prepare(root: Path, minecraft: str, os_name: str) -> bool:
    if (minecraft, os_name) != ('26.2', 'macos'):
        return False
    if root.is_symlink() or not root.is_dir():
        raise ValueError('Unsafe disposable NeoForge client root')
    directory = root / 'config'
    if directory.is_symlink():
        raise ValueError('Unsafe NeoForge config directory')
    directory.mkdir(exist_ok=True)
    config = directory / 'fml.toml'
    if config.is_symlink():
        raise ValueError('Unsafe NeoForge configuration')
    try:
        with config.open('x', encoding='utf-8') as stream:
            stream.write('earlyWindowControl = false\n')
    except FileExistsError:
        if not config.is_file() or config.stat().st_size > 1024 * 1024:
            raise ValueError('Unsafe existing NeoForge configuration')
        if tomllib.loads(config.read_text(encoding='utf-8')).get('earlyWindowControl') is not False:
            raise ValueError('Existing NeoForge configuration is not the isolated CI workaround; refusing to overwrite it')
        return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('minecraft')
    parser.add_argument('os_name')
    args = parser.parse_args()
    if prepare(args.root, args.minecraft, args.os_name):
        print('[neoforge-cert] macOS 26.2: optional early display disabled in disposable client; actual game and live join remain required')


if __name__ == '__main__':
    main()
