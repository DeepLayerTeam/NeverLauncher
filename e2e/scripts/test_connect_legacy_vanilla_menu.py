#!/usr/bin/env python3
import json
from pathlib import Path
import struct
import re
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

import connect_legacy_vanilla_menu as menu


class LegacyMenuTests(unittest.TestCase):
    def test_server_list_is_exact_vanilla_nbt_and_loopback(self):
        data = menu.server_list(25565)
        # Independently decode the complete NBT list, not just string presence.
        pos = 0
        def take(n):
            nonlocal pos
            out = data[pos:pos+n]; pos += n
            self.assertEqual(len(out), n)
            return out
        def text():
            return take(struct.unpack('>H', take(2))[0]).decode('ascii')
        self.assertEqual(take(1), b'\x0a'); self.assertEqual(text(), '')
        self.assertEqual(take(1), b'\x09'); self.assertEqual(text(), 'servers')
        self.assertEqual(take(1), b'\x0a'); self.assertEqual(struct.unpack('>i', take(4))[0], 1)
        self.assertEqual(take(1), b'\x08'); self.assertEqual(text(), 'name')
        self.assertEqual(text(), 'NeverLauncher CI')
        self.assertEqual(take(1), b'\x08'); self.assertEqual(text(), 'ip')
        self.assertEqual(text(), '127.0.0.1:25565')
        self.assertEqual(take(2), b'\x00\x00'); self.assertEqual(pos, len(data))
        for port in (0, 65536, -1, True, '25565'):
            with self.assertRaises(ValueError):
                menu.server_list(port)

    def test_existing_server_list_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); menu.prepare_servers(root, 12345)
            original = (root / 'servers.dat').read_bytes()
            with self.assertRaises(FileExistsError):
                menu.prepare_servers(root, 25565)
            self.assertEqual((root / 'servers.dat').read_bytes(), original)

    def test_visible_label_geometry_and_window_scope(self):
        header='level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n'
        def word(n,x,y,w,h,txt,line=1,conf=95):
            return f'5\t1\t1\t1\t{line}\t{n}\t{x}\t{y}\t{w}\t{h}\t{conf}\t{txt}\n'
        tsv=header+word(1,1110,600,300,30,'Multiplayer')+word(1,900,120,240,30,'NeverLauncher',2)+word(2,1150,120,40,30,'CI',2)
        self.assertEqual(menu.label_centres(tsv,('Multiplayer','NeverLauncher CI'),854,480),
                         {'Multiplayer':(420,205),'NeverLauncher CI':(348,45)})
        self.assertEqual(menu.label_centres(tsv+word(1,600,900,300,30,'Multiplayer',3),('Multiplayer',),854,480),{})
        self.assertEqual(menu.label_centres(header+word(1,100,100,100,20,'Multiplayer',conf=10),('Multiplayer',),854,480),{})
        self.assertEqual(menu.label_centres(header+word(1,2500,100,300,20,'Multiplayer'),('Multiplayer',),854,480),{})
        with patch.object(menu, 'xdotool', return_value='12345') as cmd:
            self.assertEqual(menu.find_window('1.17'), '12345')
            cmd.assert_called_once_with('search', '--onlyvisible', '--name', '^Minecraft[*]? 1[.]17[*]?$')
        with patch.object(menu, 'xdotool', return_value='12\n34'):
            self.assertIsNone(menu.find_window('1.17'))

    def test_title_fallback_requires_real_active_borders_and_unique_text(self):
        width,height=854,480
        pixels=bytearray([90])*(width*height)
        x=327
        def button(y,fill):
            for row in range(y,y+20):
                pixels[row*width+x:row*width+x+200] = (bytes(200) if row in (y,y+19)
                    else b'\0'+bytes([fill])*198+b'\0')
        button(168,105);button(192,105);button(216,43)
        self.assertEqual(menu.active_title_buttons(bytes(pixels),width,height),
                         [(327,168,200,20),(327,192,200,20)])
        def command(args,**kwargs):
            if args[-1]=='gray:-': return SimpleNamespace(stdout=bytes(pixels))
            if args[0]=='convert': return SimpleNamespace(stdout=b'prepared')
            return SimpleNamespace(stdout=b'Multiplayer\n')
        with patch.object(menu.subprocess,'run',side_effect=command):
            self.assertEqual(menu.title_multiplayer_fallback(b'png',width,height),{})
        outputs=iter([b'Singleplayer\n',b'Multiplayer\n'])
        def recognize(args,**kwargs):
            if args[0]=='tesseract': return SimpleNamespace(stdout=next(outputs))
            return command(args,**kwargs)
        with patch.object(menu.subprocess,'run',side_effect=recognize):
            self.assertEqual(menu.title_multiplayer_fallback(b'png',width,height),{'Multiplayer':(427,202)})
        # Damage both active borders: no coordinate is returned, even with
        # a recognizer that would otherwise claim Multiplayer.
        pixels[168*width+x:168*width+x+200]=bytes([90])*200
        pixels[192*width+x:192*width+x+200]=bytes([90])*200
        self.assertEqual(menu.active_title_buttons(bytes(pixels),width,height),[])

    def test_direct_connection_label_is_a_verified_dialog_control(self):
        width, height = 854, 480
        pixels = bytearray([32]) * (width * height)
        x, y = 327, 400
        for row in range(y, y + 20):
            pixels[row*width+x:row*width+x+200] = (bytes(200) if row in (y, y+19)
                else b'\0'+bytes([105])*198+b'\0')
        self.assertEqual(menu.observed_controls({'Direct Connection': (427, 410)},
                         bytes(pixels), width, height), {'Direct Connection': (427, 410)})
        pixels[y*width+x:y*width+x+200] = bytes([90])*200
        self.assertEqual(menu.observed_controls({'Direct Connection': (427, 410)},
                         bytes(pixels), width, height), {})

    def test_title_scale_two_uses_observed_active_controls(self):
        width, height = 854, 480
        pixels = bytearray([90]) * (width * height)
        x = 226  # integer rounding in the actual 1.2.4 capture
        for y, fill in ((216,105),(264,105),(312,43)):
            for row in range(y,y+40):
                pixels[row*width+x:row*width+x+400] = (bytes(400) if row < y+2 or row >= y+38
                    else bytes(2)+bytes([fill])*396+bytes(2))
        self.assertEqual(menu.active_title_buttons(bytes(pixels),width,height),
                         [(226,216,400,40),(226,264,400,40)])
        labels = iter([b'Singleplayer\n',b'Multiplayer\n'])
        def recognize(args,**kwargs):
            if args[-1]=='gray:-': return SimpleNamespace(stdout=bytes(pixels))
            if args[0]=='convert':
                self.assertIn('400%',args)
                self.assertIn(args[args.index('-crop')+1],('360x32+246+220','360x32+246+268'))
                return SimpleNamespace(stdout=b'prepared')
            return SimpleNamespace(stdout=next(labels))
        with patch.object(menu.subprocess,'run',side_effect=recognize):
            self.assertEqual(menu.title_multiplayer_fallback(b'png',width,height),
                             {'Multiplayer':(426,284)})
        # Damage the second side-border pixel of the Multiplayer control.
        pixels[280*width+x+1] = 105
        self.assertEqual(menu.active_title_buttons(bytes(pixels),width,height),
                         [(226,216,400,40)])

    def test_dialog_fallback_recognizes_only_active_unique_bordered_buttons(self):
        width,height=854,480
        pixels=bytearray([32])*(width*height)
        def button(x,y,w,fill):
            for row in range(y,y+20):
                pixels[row*width+x:row*width+x+w] = (bytes(w) if row in (y,y+19)
                    else b'\0'+bytes([fill])*(w-2)+b'\0')
        button(273,428,100,43)  # disabled Join Server
        button(377,428,100,105)
        button(481,428,100,105)
        self.assertEqual(menu.active_dialog_buttons(bytes(pixels),width,height),
                         [(377,428,100,20),(481,428,100,20)])
        def recognize(args,**kwargs):
            if args[-1]=='gray:-': return SimpleNamespace(stdout=bytes(pixels))
            if args[0]=='convert': return SimpleNamespace(stdout=b'prepared')
            return SimpleNamespace(stdout=next(outputs))
        outputs=iter([b'Direct Connect\n',b'Add server\n'])
        with patch.object(menu.subprocess,'run',side_effect=recognize):
            self.assertEqual(menu.dialog_button_fallback(b'png',('Join Server','Direct Connect'),width,height),
                             {'Direct Connect':(427,438)})
        outputs=iter([b'Direct Connect\n',b'Direct Connect\n'])
        with patch.object(menu.subprocess,'run',side_effect=recognize):
            self.assertEqual(menu.dialog_button_fallback(b'png',('Direct Connect',),width,height),{})
        # A broken border must never produce a coordinate, even with exact OCR text.
        pixels[428*width+377:428*width+477]=bytes([100])*100
        self.assertNotIn((377,428,100,20),menu.active_dialog_buttons(bytes(pixels),width,height))

    def test_scale_two_buttons_are_discovered_without_fixed_coordinates(self):
        width, height = 854, 480
        pixels = bytearray([32]) * (width * height)

        def button(x, y, w, fill):
            for row in range(y, y + 40):
                pixels[row*width+x:row*width+x+w] = (bytes(w) if row < y+2 or row >= y+38
                    else bytes(2)+bytes([fill])*(w-4)+bytes(2))

        # Actual 1.4.5 evidence has a 200x40 Direct Connect control.
        # Move it away from that screenshot's coordinates: geometry must
        # be discovered and the disabled neighbour must never be clicked.
        button(61, 305, 200, 43)
        button(289, 305, 200, 105)
        button(517, 305, 200, 105)
        self.assertEqual(menu.active_dialog_buttons(bytes(pixels), width, height),
                         [(289,305,200,40), (517,305,200,40)])
        labels = iter([b'Direct Connect\n', b'Add server\n'])
        def recognize(args, **kwargs):
            if args[-1] == 'gray:-':
                return SimpleNamespace(stdout=bytes(pixels))
            if args[0] == 'convert':
                self.assertIn('400%', args)
                self.assertIn(args[args.index('-crop')+1], ('160x32+309+309', '160x32+537+309'))
                return SimpleNamespace(stdout=b'prepared')
            return SimpleNamespace(stdout=next(labels))
        with patch.object(menu.subprocess, 'run', side_effect=recognize):
            self.assertEqual(menu.dialog_button_fallback(b'png', ('Direct Connect','Join Server'), width, height),
                             {'Direct Connect': (389,325)})
        # Break the second pixel of the scale-2 side border.
        pixels[320*width+290] = 105
        self.assertNotIn((289,305,200,40), menu.active_dialog_buttons(bytes(pixels), width, height))

    def test_address_field_uses_observed_scale_and_position(self):
        width,height = 854,480
        for scale,x,y in ((1,277,178),(2,224,230),(2,120,165)):
            gray = bytearray([29]) * (width*height)
            w,h = 202*scale,22*scale
            for r in range(y,y+h):
                gray[r*width+x:r*width+x+w] = (bytes([160])*w if r<y+scale or r>=y+h-scale
                    else bytes([160])*scale + bytes(w-2*scale) + bytes([160])*scale)
            label=(x+75,y-23)
            self.assertEqual(menu.address_field(bytes(gray),width,height,label),(x+w//2,y+h//2))
            self.assertEqual(menu.observed_controls({'Server Address':label},bytes(gray),width,height),
                             {'Server Address':(x+w//2,y+h//2)})
            gray[(y+h//2)*width+x]=29
            self.assertIsNone(menu.address_field(bytes(gray),width,height,label))

    def test_ocr_cannot_activate_disabled_join_or_multiplayer(self):
        width,height=854,480
        gray=bytearray([29])*(width*height)
        for x,y,w,h,scale,fill in ((226,336,400,40,2,43),(226,384,400,40,2,105),
                                    (327,192,200,20,1,43)):
            for r in range(y,y+h):
                gray[r*width+x:r*width+x+w] = (bytes(w) if r<y+scale or r>=y+h-scale
                    else bytes(scale)+bytes([fill])*(w-2*scale)+bytes(scale))
        self.assertEqual(menu.observed_controls({'Join Server':(425,355),'Proceed':(425,403),
                                                'Multiplayer':(427,202)},bytes(gray),width,height),
                         {'Proceed':(426,404)})

    def test_menu_driver_targets_only_observed_labels(self):
        for version in ('1.16.4','1.16.5','1.17','1.4.2'):
            labels=[('Multiplayer',(421,202)),('NeverLauncher CI',(215,45)),('Join Server',(180,445))]
            with patch.object(menu,'xdotool',return_value='WIDTH=854\nHEIGHT=480') as cmd, patch.object(menu,'wait_label',side_effect=labels) as seen, patch.object(menu,'held_click') as click, patch.object(menu,'resources_ready',return_value=True), patch.object(menu,'proxy_connected',return_value=True):
                menu.navigate('12345',version,12345,Path('proxy.json'))
            self.assertEqual(cmd.call_args_list[1].args,('windowfocus','--sync','12345'))
            self.assertEqual([x.args for x in click.call_args_list],[('12345',p) for _,p in labels])
            self.assertEqual(seen.call_args_list[0].args[1],('Multiplayer',))
            self.assertNotIn('type',[x.args[0] for x in cmd.call_args_list])

    def test_historical_versions_use_real_menu_and_no_resource_proxy(self):
        for version in ('1.0', '1.1', '1.2.1', '1.2.2', '1.2.3', '1.2.4'):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.assertIn(version, menu.APPLET_VERSIONS)
                menu.prepare_options(root, version)
                self.assertIn('lang:en_US', (root/'options.txt').read_text())
                labels=[('Multiplayer',(421,202)),('Direct Connect',(421,438)),
                        ('Server Address',(427,252)),('Join Server',(425,420))]
                with patch.object(menu,'xdotool',return_value='WIDTH=854\nHEIGHT=480') as cmd, patch.object(menu,'wait_label',side_effect=labels), patch.object(menu,'held_click') as click, patch.object(menu,'resources_ready') as ready:
                    menu.navigate('12345',version,12345)
                ready.assert_not_called()
                self.assertEqual([x.args for x in click.call_args_list], [('12345',p) for _,p in labels])
                self.assertIn(('type','--clearmodifiers','127.0.0.1:12345'),[x.args for x in cmd.call_args_list])

    def test_menu_version_routing_matches_runtime_and_both_workflows(self):
        root = Path(__file__).resolve().parents[2]
        shell = (root/'e2e/scripts/run-vanilla-certification-case.sh').read_text()
        rust = (root/'runtime/runtime/src/lib.rs').read_text()
        allow = re.search(r'matches!\(version, (.*?)\)\s*&& host', rust).group(1)
        self.assertEqual(set(re.findall(r'"([^"\s]+)"', allow)), set(menu.VERSIONS))
        # Execute bash's real regex predicate. Both normal matrix shards and
        # the diagnostic workflow must install the same tools for each target.
        paths = ['.github/workflows/compatibility.yml', '.github/workflows/compatibility-canary.yml']
        expressions = re.findall(r'if \[\[ "\$TARGET_OS" == linux && "\$MINECRAFT_VERSION" =~ (\S+) \]\]; then', shell)
        self.assertEqual(len(expressions), 2)
        budget, menu_expr = expressions
        for path, count in zip(paths, (2,1)):
            predicates = re.findall(r'if \[\[ "\$MINECRAFT_LOADER" == vanilla && "\$MINECRAFT_VERSION" =~ (\S+) \]\]; then', (root/path).read_text())
            self.assertEqual(predicates, [menu_expr]*count)
        def matches(regex, version):
            return subprocess.run(['bash','-c',f'[[ "$1" =~ {regex} ]]','bash',version]).returncode == 0
        for version in menu.VERSIONS:
            self.assertTrue(matches(menu_expr,version),version)
            self.assertTrue(matches(budget,version),version)
        for version in ('1.2.0','1.6.4','1.17.1','1.20.1','26.3'):
            self.assertFalse(matches(menu_expr,version),version)

    def test_missing_screen_never_clicks_unobserved_coordinates(self):
        with patch.object(menu,'xdotool',return_value='WIDTH=854\nHEIGHT=480'), patch.object(menu,'wait_label',side_effect=RuntimeError('missing label')), patch.object(menu,'held_click') as click, patch.object(menu,'resources_ready',return_value=True):
            with self.assertRaises(RuntimeError):
                menu.navigate('12345','1.16.4',12345,Path('proxy.json'))
        click.assert_not_called()

    def test_actual_direct_connect_fallback_types_only_loopback(self):
        labels=[('Multiplayer',(421,202)),('Proceed',(422,410)),('Direct Connect',(421,438)),('Server Address',(427,252)),('Join Server',(425,420))]
        with patch.object(menu,'xdotool',return_value='WIDTH=854\nHEIGHT=480') as cmd, patch.object(menu,'wait_label',side_effect=labels), patch.object(menu,'held_click') as click, patch.object(menu,'resources_ready',return_value=True), patch.object(menu,'proxy_connected',return_value=True):
            menu.navigate('12345','1.16.4',12345,Path('proxy.json'))
        self.assertIn(('type','--clearmodifiers','127.0.0.1:12345'),[x.args for x in cmd.call_args_list])
        self.assertEqual([x.args for x in click.call_args_list],[('12345',p) for _,p in labels[:3]]+[('12345',(427,252)),('12345',(425,420))])

    def test_historical_options_locale_preserves_other_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);p=root/'options.txt'
            p.write_text('lang:en_us\nguiScale:3\nlang:pl_pl\nrenderDistance:2\n')
            menu.prepare_options(root,'1.4.2')
            lines=p.read_text().splitlines();self.assertEqual(lines.count('lang:en_US'),1)
            self.assertNotIn('lang:en_us',lines);self.assertNotIn('guiScale:3',lines)
            self.assertIn('renderDistance:2',lines);self.assertIn('guiScale:1',lines)
            menu.prepare_options(root,'1.16.4');lines=p.read_text().splitlines()
            self.assertEqual(lines.count('lang:en_us'),1);self.assertNotIn('lang:en_US',lines)

    def test_legacy_applet_window_scope(self):
        with patch.object(menu, 'xdotool', return_value='12345') as cmd:
            self.assertEqual(menu.find_window('1.4.2'), '12345')
            cmd.assert_called_once_with('search', '--onlyvisible', '--name', '^Minecraft( 1[.]4[.]2)?$')

    def test_missing_proxy_connection_cannot_be_a_success(self):
        labels=[('Multiplayer',(421,202)),('NeverLauncher CI',(215,45)),('Join Server',(180,445))]
        with patch.object(menu,'xdotool',return_value='WIDTH=854\nHEIGHT=480'), patch.object(menu,'wait_label',side_effect=labels), patch.object(menu,'held_click'), patch.object(menu,'resources_ready',return_value=True), patch.object(menu,'proxy_connected',return_value=False), patch.object(menu.time,'monotonic',side_effect=[0,0,0,0,0,36]):
            with self.assertRaisesRegex(RuntimeError,'No real connection'):
                menu.navigate('12345','1.16.4',12345,Path('proxy.json'))

    def test_direct_connect_rejects_non_port_values_before_gui_input(self):
        with patch.object(menu, 'xdotool') as cmd:
            for port in (0, 65536, True, 'example.org'):
                with self.assertRaises(ValueError):
                    menu.navigate('12345', '1.16.4', port)
            cmd.assert_not_called()

    def test_held_click_releases_button_when_interrupted(self):
        with patch.object(menu, 'xdotool') as cmd, patch.object(menu.time, 'sleep', side_effect=[None, KeyboardInterrupt]):
            with self.assertRaises(KeyboardInterrupt):
                menu.held_click('12345', (427, 284))
        self.assertEqual(cmd.call_args_list[-1].args, ('mouseup', '1'))

    def test_runtime_json_is_written_to_separate_descriptor(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(menu.os.environ, {'DISPLAY': ':99'}):
            root = Path(tmp); output = root / 'cert.json'
            args = SimpleNamespace(root=root, port=12345, version='1.17', seconds=30,
                                   command=['runtime'], proxy=root/'missing.json', output=output)
            proc = Mock(); proc.poll.return_value = None; proc.wait.return_value = 0
            # The child writes JSON to the inherited file, while diagnostics
            # use the surrounding xvfb-run stream (never the report file).
            def spawn(*unused, **kwargs):
                kwargs['stdout'].write(b'{"status":"inconclusive"}\n')
                kwargs['stdout'].flush()
                return proc
            with patch.object(menu.subprocess, 'Popen', side_effect=spawn), patch.object(menu, 'resources_ready', return_value=True), patch.object(menu, 'find_window', return_value='12345'), patch.object(menu, 'navigate'), patch.object(menu.time, 'sleep'):
                self.assertEqual(menu.run(args), 0)
            self.assertEqual(json.loads(output.read_text()), {'status': 'inconclusive'})

    def test_resource_gate_is_not_forged_and_port_version_must_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'proxy.json'
            data = dict(minecraftVersion='1.17', listenHost='127.0.0.1', listenPort=12345, atlasReady=False, backendConnected=False, status='failed')
            path.write_text(json.dumps(data))
            self.assertFalse(menu.resources_ready(path, '1.17', 12345))
            data['atlasReady'] = True
            path.write_text(json.dumps(data)); before = path.read_bytes()
            self.assertTrue(menu.resources_ready(path, '1.17', 12345))
            self.assertFalse(menu.resources_ready(path, '1.17', 54321))
            self.assertFalse(menu.resources_ready(path, '1.16.5', 12345))
            self.assertEqual(path.read_bytes(), before)

    def test_no_window_is_not_a_success(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(menu.os.environ, {'DISPLAY': ':99'}):
            root = Path(tmp)
            proc = Mock(); proc.poll.return_value = 0; proc.wait.return_value = 0
            args = SimpleNamespace(root=root, port=12345, version='1.17', seconds=30, command=['runtime'], proxy=root/'missing.json', output=root/'cert.json')
            with patch.object(menu.subprocess, 'Popen', return_value=proc), patch.object(menu, 'navigate') as navigate:
                self.assertEqual(menu.run(args), 3)
                navigate.assert_not_called()


if __name__ == '__main__':
    unittest.main()
