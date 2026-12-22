#!/usr/bin/env python3
import json
from pathlib import Path
import struct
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

    def test_real_menu_click_positions_and_window_scope(self):
        self.assertEqual(menu.click_positions(854, 480), ((427, 284), (427, 100)))
        with self.assertRaises(ValueError):
            menu.click_positions(20, 20)
        with patch.object(menu, 'xdotool', return_value='12345') as cmd:
            self.assertEqual(menu.find_window('1.17'), '12345')
            cmd.assert_called_once_with('search', '--onlyvisible', '--name', '^Minecraft[*]? 1[.]17[*]?$')
        with patch.object(menu, 'xdotool', return_value='12\n34'):
            self.assertIsNone(menu.find_window('1.17'))

    def test_menu_driver_targets_only_the_selected_window(self):
        with patch.object(menu, 'xdotool', side_effect=['WIDTH=854\nHEIGHT=480', '', '', '']) as cmd, patch.object(menu.time, 'sleep'):
            menu.navigate('12345', '1.17', 12345)
        self.assertEqual(cmd.call_args_list[1].args, ('windowfocus', '--sync', '12345'))
        self.assertEqual(cmd.call_args_list[2].args, ('mousemove', '--window', '12345', '427', '284', 'click', '1'))
        self.assertEqual(cmd.call_args_list[3].args, ('mousemove', '--window', '12345', '427', '100', 'click', '--repeat', '2', '--delay', '100', '1'))

    def test_legacy_116_uses_direct_connect_loopback(self):
        with patch.object(menu, 'xdotool', return_value='WIDTH=854\nHEIGHT=480') as cmd, patch.object(menu.time, 'sleep'):
            menu.navigate('12345', '1.16.5', 12345)
        calls = [call.args for call in cmd.call_args_list]
        self.assertIn(('mousemove', '--window', '12345', '427', '284'), calls)
        self.assertIn(('mousemove', '--window', '12345', '427', '396'), calls)
        self.assertIn(('mousemove', '--window', '12345', '427', '252'), calls)
        self.assertIn(('key', '--clearmodifiers', 'ctrl+a'), calls)
        self.assertIn(('type', '--clearmodifiers', '--delay', '80', '127.0.0.1:12345'), calls)
        self.assertEqual(calls[-1], ('key', '--clearmodifiers', 'Return'))
        self.assertEqual(calls.count(('mouseup', '1')), 3)
        self.assertEqual(calls.count(('mousedown', '1')), 3)
        for i, call in enumerate(calls):
            if call[0] == 'mousemove':
                self.assertEqual(calls[i+1:i+3], [('mousedown', '1'), ('mouseup', '1')])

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
