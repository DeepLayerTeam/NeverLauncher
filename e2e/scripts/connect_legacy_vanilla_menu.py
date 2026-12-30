#!/usr/bin/env python3
"""Drive only the real, isolated legacy Minecraft GUI on the CI Xvfb display.

The runtime and matching-server RCON witness remain mandatory. No protocol
client, injected code, fabricated GUI receipt or altered Minecraft JAR is used.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
from pathlib import Path
import re
import struct
import collections
import subprocess
import sys
import time

MODERN_VERSIONS = ('1.16.4', '1.16.5', '1.17')
HISTORICAL_APPLET_VERSIONS = ('1.0', '1.1', '1.2.1', '1.2.2', '1.2.3', '1.2.4')
APPLET_VERSIONS = HISTORICAL_APPLET_VERSIONS + ('1.3.1', '1.3.2', '1.4.2', '1.4.4', '1.4.5', '1.4.6', '1.4.7', '1.5', '1.5.1', '1.5.2', '1.2.5')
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


def prepare_options(root: Path, version: str) -> None:
    """Set only the disposable profile; old applets use case-sensitive en_US."""
    if version not in VERSIONS or not root.is_dir() or root.is_symlink():
        raise ValueError('Expected isolated supported client root')
    path = root / 'options.txt'
    if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_size > 1024**2)):
        raise ValueError('Unsafe isolated client options')
    options = dict(guiScale='1', fullscreen='false',
                   lang='en_US' if version in APPLET_VERSIONS else 'en_us')
    lines = path.read_text(encoding='utf-8').splitlines() if path.exists() else []
    # Remove earlier duplicate overrides, which can select the wrong locale or
    # GUI scale depending on the options reader in the particular release.
    lines = [line for line in lines if line.partition(':')[0] not in options]
    lines += [f'{key}:{value}' for key, value in options.items()]
    path.write_text('\n'.join(lines)+'\n', encoding='utf-8')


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


OCR_SCALE = 3


def label_centres(tsv: str, labels: tuple[str, ...], width: int, height: int,
                  scale: int = OCR_SCALE) -> dict[str, tuple[int, int]]:
    """Return unique, exact visible labels in window-relative coordinates.

    Tesseract TSV rows describe actual captured pixels. Group words by line;
    do not infer coordinates from a Minecraft version or from a previous screen.
    """
    def key(text):
        return re.sub(r'[^a-z0-9]', '', text.casefold())
    expected = {key(label): label for label in labels}
    lines = collections.defaultdict(list)
    for row in csv.DictReader(io.StringIO(tsv), delimiter='\t'):
        try:
            if row['level'] != '5' or float(row['conf']) < 25 or not key(row['text']):
                continue
            x, y, w, h = (int(row[k]) for k in ('left','top','width','height'))
            if min(x,y,w,h) < 0 or w == 0 or h == 0 or x+w > width*scale or y+h > height*scale:
                continue
            line = tuple(row[k] for k in ('page_num','block_num','par_num','line_num'))
            lines[line].append((x,y,w,h,row['text']))
        except (KeyError, TypeError, ValueError):
            continue
    matches = collections.defaultdict(set)
    for words in lines.values():
        words.sort(key=lambda word:word[0])
        for start in range(len(words)):
            for end in range(start+1,min(len(words),start+5)+1):
                subset=words[start:end]
                joined=key(' '.join(word[4] for word in subset))
                if joined not in expected:
                    continue
                left=min(word[0] for word in subset); right=max(word[0]+word[2] for word in subset)
                top=min(word[1] for word in subset); bottom=max(word[1]+word[3] for word in subset)
                # Reject words from widely separated buttons sharing an OCR line.
                if any(b[0]-(a[0]+a[2]) > 25*scale for a,b in zip(subset,subset[1:])):
                    continue
                matches[expected[joined]].add(((left+right)//(2*scale),(top+bottom)//(2*scale)))
    return {label:next(iter(points)) for label,points in matches.items() if len(points)==1}


def active_title_buttons(gray: bytes, width: int, height: int) -> list[tuple[int, int, int, int]]:
    """Detect the actual bordered 200x20 controls of a GUI-scale-1 title screen.

    This is not a coordinate fallback: both horizontal borders and both side
    borders must exist in the current captured image. A dark inactive button
    is excluded, and the caller must still recognize its exact text.
    """
    if len(gray) != width * height or not 640 <= width <= 1280 or not 480 <= height <= 900:
        return []
    bw, bh = 200, 20
    x = (width - bw) // 2
    right = x + bw - 1
    boxes = []
    for y in range(height // 4, height * 3 // 4 - bh):
        top = gray[y*width+x:y*width+x+bw]
        bottom = gray[(y+bh-1)*width+x:(y+bh-1)*width+x+bw]
        if sum(v <= 16 for v in top) < bw-2 or sum(v <= 16 for v in bottom) < bw-2:
            continue
        if any(gray[row*width+x] > 16 or gray[row*width+right] > 16
               for row in range(y+1, y+bh-1)):
            continue
        interior = gray[(y+2)*width+x+10:(y+2)*width+right-9]
        # The disabled Multiplayer control in the actual 1.16.4 evidence
        # has dark fill (~43); active old title buttons have fill > 100.
        if not interior or sum(interior)/len(interior) < 75:
            continue
        boxes.append((x, y, bw, bh))
    # Ambiguous non-title geometry is not a reason to click.
    return boxes if 1 <= len(boxes) <= 5 else []


def title_multiplayer_fallback(png: bytes, width: int, height: int) -> dict[str, tuple[int,int]]:
    """Recognize pixel-font text in actual detected controls, never guess a row."""
    gray = subprocess.run(['convert','png:-','-colorspace','gray','-depth','8','gray:-'],
                          input=png,check=True,capture_output=True,timeout=8).stdout
    matches = []
    for x,y,w,h in active_title_buttons(gray,width,height):
        # Isolate the label from the noisy textured button/background, then
        # preserve the original pixel font at a larger integer scale.
        crop = f'{w-20}x{h-4}+{x+10}+{y+2}'
        prepared = subprocess.run(['convert','png:-','-crop',crop,'+repage',
                                   '-colorspace','gray','-threshold','65%','-negate',
                                   '-filter','point','-resize','800%',
                                   '-bordercolor','white','-border','20','png:-'],
                                  input=png,check=True,capture_output=True,timeout=8).stdout
        result = subprocess.run(['tesseract','stdin','stdout','-l','eng','--psm','7'],
                                input=prepared,check=True,capture_output=True,timeout=5).stdout.decode('utf-8','replace')
        if result.strip().casefold() == 'multiplayer':
            matches.append((x+w//2,y+h//2))
    return {'Multiplayer':matches[0]} if len(matches)==1 else {}



# Small controls on historical server-list and Direct Connect screens are
# difficult for sparse full-window OCR. Locate the visible active control by
# its own borders, then recognize its cropped pixel-font label. Never use a
# fixed button coordinate or treat a disabled control as an input target.
DIALOG_BUTTON_LABELS = frozenset(('Direct Connect', 'Join Server', 'Proceed'))


def active_dialog_buttons(gray: bytes, width: int, height: int) -> list[tuple[int, int, int, int]]:
    if len(gray) != width * height or not 640 <= width <= 1280 or not 480 <= height <= 900:
        return []
    boxes = []
    # Some pre-1.6 applet clients render at GUI scale 2 despite the
    # disposable options file specifying guiScale:1. Derive scale from
    # the observed rectangle, not from the requested option or version.
    for scale in (1, 2):
        bh = 20 * scale
        for y in range(height - bh + 1):
            inner = (y + scale) * width
            for bw in (98 * scale, 100 * scale, 150 * scale, 200 * scale):
                for x in range(width - bw + 1):
                    right = x + bw - 1
                    if (gray[inner+x] > 16 or gray[inner+right] > 16
                            or gray[inner+x+scale] < 75 or gray[inner+right-scale] < 75):
                        continue
                    if any(gray[row*width+x] > 16 or gray[row*width+right] > 16
                           for row in range(y+scale, y+bh-scale)):
                        continue
                    borders = [gray[row*width+x:row*width+x+bw]
                               for row in (*range(y,y+scale), *range(y+bh-scale,y+bh))]
                    if any(sum(v <= 16 for v in edge) < bw-2 for edge in borders):
                        continue
                    if any(gray[row*width+x+offset] > 16 or gray[row*width+right-offset] > 16
                           for row in range(y+scale,y+bh-scale) for offset in range(1,scale)):
                        continue
                    fill = gray[(y+2*scale)*width+x+10*scale:(y+2*scale)*width+right-10*scale+1]
                    if fill and sum(fill)/len(fill) >= 75:
                        boxes.append((x, y, bw, bh))
                        if len(boxes) > 12:
                            return []
    return boxes


def dialog_button_fallback(png: bytes, labels: tuple[str, ...], width: int, height: int) -> dict[str, tuple[int, int]]:
    expected = {label.casefold(): label for label in labels if label in DIALOG_BUTTON_LABELS}
    if not expected:
        return {}
    gray = subprocess.run(['convert','png:-','-colorspace','gray','-depth','8','gray:-'],
                          input=png,check=True,capture_output=True,timeout=8).stdout
    matches = collections.defaultdict(set)
    for x,y,w,h in active_dialog_buttons(gray,width,height):
        scale = h // 20
        crop = f'{w-20*scale}x{h-4*scale}+{x+10*scale}+{y+2*scale}'
        prepared = subprocess.run(['convert','png:-','-crop',crop,'+repage',
                                   '-colorspace','gray','-threshold','65%','-negate',
                                   '-filter','point','-resize',f'{800//scale}%',
                                   '-bordercolor','white','-border','20','png:-'],
                                  input=png,check=True,capture_output=True,timeout=8).stdout
        result = subprocess.run(['tesseract','stdin','stdout','-l','eng','--psm','7'],
                                input=prepared,check=True,capture_output=True,timeout=5).stdout.decode('utf-8','replace')
        label = expected.get(result.strip().casefold())
        if label:
            matches[label].add((x+w//2,y+h//2))
    return {label:next(iter(points)) for label,points in matches.items() if len(points)==1}

def address_field(gray: bytes, width: int, height: int,
                  label: tuple[int, int]) -> tuple[int, int] | None:
    """Find the visible text box below the recognized Server Address label.

    Old applets may ignore guiScale:1. The input border is light on a dark
    interior at either scale; the OCR label alone is not an input coordinate.
    Ambiguous, broken or absent input geometry must fail closed.
    """
    if len(gray) != width * height or not 640 <= width <= 1280 or not 480 <= height <= 900:
        return None
    lx, ly = label
    if not (0 <= lx < width and 0 <= ly < height):
        return None
    candidates = set()
    for y in range(ly + 5, min(ly + 65, height - 19)):
        # Locate contiguous bright horizontal borders in the actual capture.
        row = gray[y*width:(y+1)*width]
        for match in re.finditer(rb'[\x80-\xff]{180,430}', row):
            x, right = match.span()
            if not x <= lx < right or right - x < 180:
                continue
            if all(v >= 128 for v in gray[(y-1)*width+x:(y-1)*width+right]):
                continue  # second row of a scaled border
            for scale in (1, 2):
                h = 22 * scale
                if y+h >= height or not 180*scale <= right-x <= 215*scale:
                    continue
                if any(min(gray[r*width+x:r*width+right]) < 128
                       for r in (*range(y,y+scale), *range(y+h-scale,y+h))):
                    continue
                if all(v >= 128 for v in gray[(y+h)*width+x:(y+h)*width+right]):
                    continue
                if any(min(gray[r*width+x:r*width+x+scale]) < 128 or
                       min(gray[r*width+right-scale:r*width+right]) < 128
                       for r in range(y+scale,y+h-scale)):
                    continue
                interior = b''.join(gray[r*width+x+scale:r*width+right-scale]
                                    for r in range(y+scale,y+h-scale))
                if sum(v <= 32 for v in interior) < len(interior)*0.85:
                    continue
                candidates.add(((x+right)//2, y+h//2))
    return next(iter(candidates)) if len(candidates) == 1 else None


def observed_controls(visible: dict[str, tuple[int, int]], gray: bytes,
                      width: int, height: int) -> dict[str, tuple[int, int]]:
    """OCR establishes text identity, pixels establish whether it can be clicked."""
    result = dict(visible)
    if 'Server Address' in result:
        field = address_field(gray,width,height,result.pop('Server Address'))
        if field is not None:
            result['Server Address'] = field
    buttons = DIALOG_BUTTON_LABELS | {'Multiplayer'}
    if buttons.intersection(result):
        boxes = active_dialog_buttons(gray,width,height)
        for label in buttons.intersection(result):
            px, py = result.pop(label)
            matches = [(x+w//2,y+h//2) for x,y,w,h in boxes
                       if x <= px < x+w and y <= py < y+h]
            if len(matches) == 1:
                result[label] = matches[0]
    return result


def capture_labels(window: str, labels: tuple[str, ...], width: int, height: int,
                   evidence: Path | None = None) -> dict[str, tuple[int,int]]:
    # The caller runs in a dedicated Xvfb display. Capture the selected game
    # window, never the whole desktop or another process, and do not send pixels
    # to an external service. ImageMagick and Tesseract are local CI tools.
    if not window.isdecimal():
        raise ValueError('Invalid X11 window identity')
    png=subprocess.run(['import','-silent','-window',window,'png:-'],check=True,
                       capture_output=True,timeout=8).stdout
    if (not png.startswith(b'\x89PNG\r\n\x1a\n') or not 24 <= len(png)<=4*1024**2
            or png[12:16] != b'IHDR' or struct.unpack('>II',png[16:24]) != (width,height)):
        raise RuntimeError('Invalid game-window capture or geometry mismatch')
    if evidence is not None:
        # Last capture only; contains the isolated offline test game UI.
        if evidence.is_symlink():
            raise ValueError('Unsafe GUI evidence file')
        evidence.write_bytes(png)
    prepared=subprocess.run(['convert','png:-','-filter','point','-resize','300%',
                             '-colorspace','gray','-auto-level','png:-'],input=png,
                            check=True,capture_output=True,timeout=8).stdout
    tsv=subprocess.run(['tesseract','stdin','stdout','-l','eng','--psm','11','tsv'],
                       input=prepared,check=True,capture_output=True,timeout=12).stdout.decode('utf-8','replace')
    visible = label_centres(tsv,labels,width,height)
    if (DIALOG_BUTTON_LABELS | {'Multiplayer','Server Address'}).intersection(visible):
        gray = subprocess.run(['convert','png:-','-colorspace','gray','-depth','8','gray:-'],
                              input=png,check=True,capture_output=True,timeout=8).stdout
        visible = observed_controls(visible,gray,width,height)
    if labels == ('Multiplayer',) and not visible:
        # Full-window OCR is known to miss the small pixel-font title in
        # actual historical clients. Only recognize an active observed button.
        return title_multiplayer_fallback(png,width,height)
    if not visible and DIALOG_BUTTON_LABELS.intersection(labels):
        return dialog_button_fallback(png,labels,width,height)
    return visible


def wait_label(window: str, labels: tuple[str, ...], width: int, height: int,
               deadline: float, evidence: Path | None = None) -> tuple[str, tuple[int,int]]:
    last_error = None
    while time.monotonic() < deadline:
        try:
            visible=capture_labels(window,labels,width,height,evidence)
            last_error = None
        except (subprocess.SubprocessError, OSError) as exc:
            # The X11 window can be briefly unavailable during the real
            # loading transition. Retry a capture, never a blind click.
            visible = {}
            last_error = type(exc).__name__
        for label in labels:  # explicit preference when both choices are visible
            if label in visible:
                return label, visible[label]
        time.sleep(.8)
    raise RuntimeError('Visible GUI label not found: '+', '.join(labels)
                       + (f' ({last_error})' if last_error else ''))


def navigate(window: str, version: str, port: int, proxy: Path | None = None,
             *, deadline: float | None = None, evidence: Path | None = None) -> None:
    if version not in VERSIONS or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid loopback server port or menu version')
    geometry = xdotool('getwindowgeometry', '--shell', window)
    width = re.search(r'^WIDTH=(\d+)$', geometry, re.MULTILINE)
    height = re.search(r'^HEIGHT=(\d+)$', geometry, re.MULTILINE)
    if not width or not height:
        raise ValueError('Could not determine Minecraft window size')
    width, height = int(width[1]), int(height[1])
    if not 640 <= width <= 1280 or not 480 <= height <= 900:
        raise ValueError('Unexpected Minecraft window dimensions')
    if version in MODERN_VERSIONS and (proxy is None or not resources_ready(proxy,version,port)):
        raise ValueError('Missing actual resource proxy evidence')
    deadline=deadline if deadline is not None else time.monotonic()+75
    def visible(*labels, limit=30):
        return wait_label(window,labels,width,height,min(deadline,time.monotonic()+limit),evidence)
    xdotool('windowfocus','--sync',window)
    _,pos=visible('Multiplayer',limit=180)
    held_click(window,pos)
    # Modern first-run confirmation may appear despite a saved option. Only
    # interact with recognized actual controls, never a hard-coded screen row.
    label,pos=visible('NeverLauncher CI','Direct Connect','Proceed')
    if label=='Proceed':
        held_click(window,pos)
        label,pos=visible('NeverLauncher CI','Direct Connect')
    held_click(window,pos)
    if label=='Direct Connect':
        # capture_labels returns the observed textbox centre, never a label offset.
        _,field=visible('Server Address')
        if not (0<=field[0]<width and 0<=field[1]<height):
            raise RuntimeError('Server address field outside selected window')
        held_click(window,field)
        xdotool('key','--clearmodifiers','ctrl+a')
        xdotool('type','--clearmodifiers',f'127.0.0.1:{port}')
    _,join=visible('Join Server')
    held_click(window,join)
    # The proxy is a transparent gate for a real connection. A status ping
    # may not happen before the user selects Join Server; check it afterwards.
    # The independent RCON witness in certification_live_finish is unchanged.
    if version in MODERN_VERSIONS:
        limit=min(deadline,time.monotonic()+35)
        while time.monotonic()<limit:
            if proxy_connected(proxy,version,port):
                break
            time.sleep(.25)
        else:
            raise RuntimeError('No real connection to the dedicated server after Join Server')
    print(f'[legacy-menu] selected loopback server {port}; window {width}x{height}',
          file=sys.stderr,flush=True)


def proxy_connected(path: Path, version: str, port: int) -> bool:
    if not resources_ready(path, version, port):
        return False
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return False
    return data.get('backendConnected') is True and data.get('status') == 'released'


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
    prepare_options(args.root, args.version)
    # xvfb-run may merge stderr into its own stdout on hosted runners. Keep
    # machine-readable Runtime output on a separate, exclusive file descriptor.
    with args.output.open('xb') as output:
        proc = subprocess.Popen(args.command, stdin=subprocess.DEVNULL, stdout=output)
    try:
        deadline = time.monotonic() + args.seconds
        while proc.poll() is None and time.monotonic() < deadline:
            if (args.version in APPLET_VERSIONS or resources_ready(args.proxy, args.version, args.port)):
                window = find_window(args.version)
                if window:
                    if proc.poll() is None and find_window(args.version) == window:
                        navigate(window, args.version, args.port, args.proxy, deadline=deadline,
                                 evidence=args.output.parent/'legacy-menu-last.png')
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
        print(f'[legacy-menu] blocked: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 3


if __name__ == '__main__':
    raise SystemExit(main())
