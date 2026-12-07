#!/usr/bin/env python3
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from observe_loader_native import container_rcon, observe, online, online_tick, verify
from live_join import run_binding
from staged_matching import file_sha256


class LoaderNativeWitnessTests(unittest.TestCase):
    def test_container_rcon_uses_private_exact_network_and_local_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'fixture.env'
            password = 'a' * 48
            path.write_text('LAUNCHER_E2E_RCON_PASSWORD=' + password + '\n')
            inspect = Mock(return_value=Mock(stdout=json.dumps({'e2e_default': {'IPAddress': '172.18.0.2'}})))
            rcon = container_rcon('b' * 64, path, inspect)
            self.assertEqual((rcon.host, rcon.port, rcon.password), ('172.18.0.2', 25575, password))
            self.assertNotIn(password, repr(inspect.call_args))
            for network in ({}, {'a': {'IPAddress': '8.8.8.8'}}, {'a': {'IPAddress': '127.0.0.1'}},
                            {'a': {'IPAddress': '172.18.0.2'}, 'b': {'IPAddress': '172.19.0.2'}}):
                inspect.return_value.stdout = json.dumps(network)
                with self.assertRaises(ValueError):
                    container_rcon('b' * 64, path, inspect)
            path.write_text('LAUNCHER_E2E_RCON_PASSWORD=weak\n')
            with self.assertRaises(ValueError):
                container_rcon('b' * 64, path, inspect)

    def test_online_and_advancing_ticks(self):
        proc = Mock(); proc.poll.return_value = None
        query = Mock(side_effect=['The time is 100', 'The time is 124'])
        self.assertEqual(observe(proc, query, lambda _: None)['tickAfter'], 124)

    def test_decorated_list_requires_exact_selector_and_advancing_ticks(self):
        proc = Mock(); proc.poll.return_value = None
        query = Mock(side_effect=['Unknown command', 'There are 1 of a max of 20 players online: [Team] NL_Cert_Client',
                                  'Test passed, count: 1', 'The time is 100',
                                  'Unknown command', 'There are 1 of a max of 20 players online: [Team] NL_Cert_Client',
                                  'Test passed, count: 1', 'The time is 125'])
        self.assertEqual(observe(proc, query, lambda _: None)['tickAfter'], 125)
        self.assertEqual(query.call_args_list[2].args[0],
                         'execute if entity @a[name=NL_Cert_Client,limit=1]')
        for response in ('Test failed', 'Test passed, count: 0', 'Test passed, count: 2',
                         'unknown command: Test passed, count: 1', 'Test passed, count: 1 fake'):
            self.assertFalse(online(Mock(side_effect=['There are 1 of 20 players online: Other', response])))

    def test_other_player_and_stalled_world_are_rejected(self):
        proc = Mock(); proc.poll.return_value = None
        self.assertIsNone(observe(proc, lambda _: 'There are 1 of a max of 20 players online: Other', lambda _: None))
        query = Mock(side_effect=['The time is 100', 'The time is 100'])
        self.assertIsNone(observe(proc, query, lambda _: None))

    def test_client_exits_during_observation(self):
        proc = Mock(); proc.poll.side_effect = [None, 1]
        query = Mock(return_value='The time is 100')
        self.assertIsNone(observe(proc, query, lambda _: None))

    def test_conditional_tick_requires_exact_selector_and_full_response(self):
        query = Mock(return_value='The time is 1337')
        self.assertEqual(online_tick(query), 1337)
        query.assert_called_once_with('execute if entity @a[name=NL_Cert_Client,limit=1] run time query gametime')
        for reply in ('Test failed', 'error: The time is 1337', 'The time is 1337 fake', 'The time is -1'):
            diagnostic = {}
            q = Mock(side_effect=[reply, 'There are 0 of a max of 20 players online:', 'Test failed'])
            self.assertIsNone(online_tick(q, diagnostic))
            self.assertEqual(diagnostic, {'conditional_tick_unrecognized': 1, 'no_online_confirmation': 1})

    def test_conditional_observation_rejects_disconnect_and_stale_ticks(self):
        proc = Mock(); proc.poll.return_value = None
        q = Mock(side_effect=['The time is 1337', 'Test failed', 'There are 0 of a max of 20 players online:', 'Test failed'])
        self.assertIsNone(observe(proc, q, lambda _: None))
        q = Mock(side_effect=['The time is 1337', 'The time is 1337'])
        self.assertIsNone(observe(proc, q, lambda _: None))

    def test_inconclusive_requires_bound_witness_and_no_crash(self):
        with tempfile.TemporaryDirectory() as root:
            client = Path(root) / 'client.json'
            witness = Path(root) / 'witness.json'
            payload = dict(status='inconclusive', minecraftVersion='fabric-profile', requiredJavaMajor=21,
                           detectedJavaMajor=21, matchingServer='127.0.0.1', matchingServerPort=25580,
                           classpathEntries=57, runtimeSeconds=150, timedOut=True, success=False, exitCode=None)
            client.write_text(json.dumps(payload))
            record = dict(schema='launcher.loader-native-witness/1', **run_binding(), profileId='fabric-profile',
                          containerId='a' * 64, username='NL_Cert_Client', playerOnlineViaRcon=True, tickBefore=100, tickAfter=124,
                          clientEvidenceSha256=file_sha256(client))
            with self.assertRaises(OSError):
                verify(client, witness, 'fabric-profile', 21, 25580)
            witness.write_text(json.dumps(record))
            self.assertEqual(verify(client, witness, 'fabric-profile', 21, 25580), record)
            with self.assertRaises(ValueError):
                verify(client, witness, 'fabric-profile', 21, 25581)
            record['tickAfter'] = 100
            witness.write_text(json.dumps(record))
            with self.assertRaises(ValueError):
                verify(client, witness, 'fabric-profile', 21, 25580)
            record['tickAfter'] = 124
            payload.update(status='failed', timedOut=False, exitCode=255)
            client.write_text(json.dumps(payload))
            witness.write_text(json.dumps(record))
            with self.assertRaises(ValueError):
                verify(client, witness, 'fabric-profile', 21, 25580)
            record['clientEvidenceSha256'] = file_sha256(client)
            witness.write_text(json.dumps(record))
            with self.assertRaises(ValueError):
                verify(client, witness, 'fabric-profile', 21, 25580)


if __name__ == '__main__':
    unittest.main()
