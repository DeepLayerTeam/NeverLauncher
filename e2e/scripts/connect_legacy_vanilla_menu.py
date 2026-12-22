#!/usr/bin/env python3
"""Drive only the real, isolated legacy Minecraft GUI on the CI Xvfb display.

The runtime and matching-server RCON witness remain mandatory. No protocol
client, injected code, fabricated GUI receipt or altered Minecraft JAR is used.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

VERSIONS = ('1.16.4', '1.16.5', '1.17')


def nbt_string(value: str) -> bytes:
    raw = value.encode('ascii')
    return struct.pack('>H', len(raw)) + raw


def server_list(port: int) -> bytes:
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid loopback server port')
    # servers.dat is the vanilla uncompressed NBT compound, containing one
    # list of server compounds. No saved credentials or external addresses.
    return (b'\x0a\x00\x00\x09' + nbt_string('servers') + b'\x0a' + struct.pack('>i', 1)
            + b'\x08' + nbt_string('name') + nbt_string('NeverLauncher CI')
            + b'\x08' + nbt_string('ip') + nbt_string(f'127.0.0.1:{port}')
            + b'\x00\x00')


def prepare_servers(root: Path, port: int) -> None:
    if not root.is_dir() or root.is_symlink():
        raise ValueError('Expected isolated client root')
    # Never overwrite a user's existing multiplayer list.
    with (root / 'servers.dat').open('xb') as stream:
        stream.write(server_list(port))


def click_positions(width: int, height: int) -> tuple[tuple[int, int], tuple[int, int]]:
    # options.txt pins GUI scale 2 and a windowed 854x480 client. Minecraft
    # computes title-screen buttons from GUI height/4 + 48, and the second
    # 20 px button starts 24 px below it. Server entries start at GUI y=32.
    if not 640 <= width <= 1280 or not 480 <= height <= 900:
        raise ValueError('Unexpected Minecraft window dimensions')
    gui_width, gui_height = (width + 1) // 2, (height + 1) // 2
    return ((gui_width, (gui_height // 4 + 48 + 24 + 10) * 2),
            (gui_width, 100))


def xdotool(*args: str) -> str:
    return subprocess.run(['xdotool', *args], check=True, capture_output=True,
                          text=True, timeout=5).stdout.strip()


def find_window(version: str) -> str | None:
    try:
        result = xdotool('search', '--onlyvisible', '--name',
                         '^Minecraft[*]? ' + version.replace('.', '[.]') + '[*]?$')
    except subprocess.CalledProcessError:
        return None
    ids = result.splitlines()
    if len(ids) != 1 or not ids[0].isdecimal():
        return None
    return ids[0]


def held_click(window: str, position: tuple[int, int]) -> None:
    # XTest can enqueue a press/release in the same frame on slow Java 8
    # software-rendered clients. Hold the button across multiple render ticks.
    # Legacy GLFW callbacks use the last processed cursor coordinates. A
    # combined motion/press can click the previous widget before the render
    # thread consumes the motion. Let a frame process the move first.
    xdotool('mousemove', '--window', window, str(position[0]), str(position[1]))
    time.sleep(.35)
    xdotool('mousedown', '1')
    try:
        time.sleep(.35)
    finally:
        xdotool('mouseup', '1')


def navigate(window: str, version: str, port: int) -> None:
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid loopback server port')
    geometry = xdotool('getwindowgeometry', '--shell', window)
    width = re.search(r'^WIDTH=(\d+)$', geometry, re.MULTILINE)
    height = re.search(r'^HEIGHT=(\d+)$', geometry, re.MULTILINE)
    if not width or not height:
        raise ValueError('Could not determine Minecraft window size')
    menu, server = click_positions(int(width[1]), int(height[1]))
    xdotool('windowfocus', '--sync', window)
    if version in ('1.16.4', '1.16.5'):
        held_click(window, menu)
        time.sleep(3)
        # Use the actual Direct Connection screen. The previous saved-server
        # selection could fail before even a status ping reached the loopback
        # gateway (observed in the 1.16.4/1.16.5 CI artifacts). Direct Connect
        # avoids dependence on server-list selection and asynchronous ping state.
        gui_width, gui_height = (int(width[1]) + 1) // 2, (int(height[1]) + 1) // 2
        direct = (gui_width, (gui_height - 42) * 2)
        held_click(window, direct)
        time.sleep(2)
        # DirectConnectionScreen's address input starts at GUI y=116.
        held_click(window, (gui_width, 252))
        xdotool('key', '--clearmodifiers', 'ctrl+a')
        xdotool('type', '--clearmodifiers', '--delay', '80', f'127.0.0.1:{port}')
        time.sleep(.5)
        xdotool('key', '--clearmodifiers', 'Return')
        print(f'[legacy-menu] Direct Connect input sent to loopback port {port}; window {width[1]}x{height[1]}',
              file=sys.stderr, flush=True)
    else:
        xdotool('mousemove', '--window', window, str(menu[0]), str(menu[1]), 'click', '1')
        time.sleep(2)
        xdotool('mousemove', '--window', window, str(server[0]), str(server[1]),
                 'click', '--repeat', '2', '--delay', '100', '1')


def resources_ready(path: Path, version: str, port: int) -> bool:
    # The existing proxy is the authoritative live resource gate. It may
    # record atlas readiness before any TCP connection; we do not manufacture
    # its success receipt or interpret GUI navigation as an online witness.
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 8192:
        return False
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return False
    return (data.get('minecraftVersion') == version and data.get('listenHost') == '127.0.0.1'
            and data.get('listenPort') == port and data.get('atlasReady') is True)


def run(args) -> int:
    if args.version not in VERSIONS or not 30 <= args.seconds <= 240 or not args.command:
        raise ValueError('Unsupported menu certification arguments')
    if not os.environ.get('DISPLAY'):
        raise RuntimeError('Menu certification must run on the isolated Xvfb display')
    prepare_servers(args.root, args.port)
    # xvfb-run may merge stderr into its own stdout on hosted runners. Keep
    # machine-readable Runtime output on a separate, exclusive file descriptor.
    with args.output.open('xb') as output:
        proc = subprocess.Popen(args.command, stdin=subprocess.DEVNULL, stdout=output)
    try:
        deadline = time.monotonic() + args.seconds
        while proc.poll() is None and time.monotonic() < deadline:
            if resources_ready(args.proxy, args.version, args.port):
                window = find_window(args.version)
                if window:
                    # Atlas creation precedes the final resource reload callback.
                    # Give the genuine title screen time to become interactive.
                    time.sleep(5)
                    if proc.poll() is None and find_window(args.version) == window:
                        navigate(window, args.version, args.port)
                        print('[legacy-menu] GUI input sent; awaiting independent live-join witness', file=sys.stderr, flush=True)
                        return proc.wait(timeout=args.seconds + 20)
            time.sleep(.25)
        print('[legacy-menu] resources/window unavailable before deadline', file=sys.stderr, flush=True)
        proc.wait(timeout=20)
        return 3
    finally:
        # Runtime normally owns and terminates the real JVM at its deadline.
        # If GUI automation failed, allow that cleanup rather than orphaning it.
        if proc.poll() is None:
            try:
                proc.wait(timeout=args.seconds + 20)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=10)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', required=True, type=Path)
    p.add_argument('--version', required=True, choices=VERSIONS)
    p.add_argument('--port', required=True, type=int)
    p.add_argument('--proxy', required=True, type=Path)
    p.add_argument('--seconds', required=True, type=int)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('command', nargs=argparse.REMAINDER)
    args = p.parse_args()
    if args.command[:1] == ['--']:
        args.command = args.command[1:]
    try:
        return run(args)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f'[legacy-menu] blocked: {type(exc).__name__}', file=sys.stderr)
        return 3


if __name__ == '__main__':
    raise SystemExit(main())
