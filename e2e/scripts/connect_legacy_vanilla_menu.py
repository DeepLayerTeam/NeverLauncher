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

MODERN_VERSIONS = ('1.16.4', '1.16.5', '1.17')
APPLET_VERSIONS = ('1.3.1', '1.3.2', '1.4.2', '1.4.4', '1.4.5', '1.4.6', '1.4.7', '1.5', '1.5.1', '1.5.2', '1.2.5')
VERSIONS = APPLET_VERSIONS + MODERN_VERSIONS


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
    # Pin GUI scale 1 in the isolated options file: the screen and X11
    # coordinates then use the same units. The previous scaled coordinates
    # opened Singleplayer (CI 1.16.4 log showed an integrated server).
    if not 640 <= width <= 1280 or not 480 <= height <= 900:
        raise ValueError('Unexpected Minecraft window dimensions')
    return ((width // 2, height // 4 + 48 + 24 + 10), (width // 2, 50))


def xdotool(*args: str) -> str:
    return subprocess.run(['xdotool', *args], check=True, capture_output=True,
                          text=True, timeout=5).stdout.strip()


def find_window(version: str) -> str | None:
    try:
        # Legacy LWJGL 2 applet windows may be titled just Minecraft. The
        # dedicated Xvfb display contains no other Minecraft process.
        title = ('^Minecraft( ' + version.replace('.', '[.]') + ')?$'
                 if version in APPLET_VERSIONS else
                 '^Minecraft[*]? ' + version.replace('.', '[.]') + '[*]?$')
        result = xdotool('search', '--onlyvisible', '--name', title)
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


def navigate(window: str, version: str, port: int, proxy: Path | None = None) -> None:
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid loopback server port')
    geometry = xdotool('getwindowgeometry', '--shell', window)
    width = re.search(r'^WIDTH=(\d+)$', geometry, re.MULTILINE)
    height = re.search(r'^HEIGHT=(\d+)$', geometry, re.MULTILINE)
    if not width or not height:
        raise ValueError('Could not determine Minecraft window size')
    width, height = int(width[1]), int(height[1])
    menu, server = click_positions(width, height)
    xdotool('windowfocus', '--sync', window)
    held_click(window, menu)
    # The saved server list has only our loopback entry. Require an actual
    # status connection through the resource proxy before selecting it on
    # modern clients; never type an address into an unverified screen.
    if version in MODERN_VERSIONS:
        if proxy is None:
            raise ValueError('Missing resource proxy evidence')
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if proxy_connected(proxy, version, port):
                break
            time.sleep(.25)
        else:
            raise RuntimeError('Multiplayer list did not contact the dedicated server')
    else:
        time.sleep(3)
    held_click(window, server)
    time.sleep(1)
    # The first bottom-row button is Join Server, not Direct Connect.
    held_click(window, (width // 2 - 104, height - 42))
    print(f'[legacy-menu] selected saved loopback server {port}; window {width}x{height}',
          file=sys.stderr, flush=True)


def proxy_connected(path: Path, version: str, port: int) -> bool:
    if not resources_ready(path, version, port):
        return False
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return False
    return data.get('backendConnected') is True and data.get('status') == 'released'


def applet_ready(root: Path, version: str) -> bool:
    logs = root / 'logs'
    for path in logs.glob(f'runtime-vanilla-certification-{version}-*.log'):
        if not path.is_file() or path.is_symlink():
            continue
        with path.open('rb') as stream:
            stream.seek(max(0, path.stat().st_size - 256 * 1024))
            if b'OpenAL initialized' in stream.read(256 * 1024):
                return True
    return False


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
            if (applet_ready(args.root, args.version) if args.version in APPLET_VERSIONS
                    else resources_ready(args.proxy, args.version, args.port)):
                window = find_window(args.version)
                if window:
                    # Atlas creation precedes the final resource reload callback.
                    # Give the genuine title screen time to become interactive.
                    time.sleep(5)
                    if proc.poll() is None and find_window(args.version) == window:
                        navigate(window, args.version, args.port, args.proxy)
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
