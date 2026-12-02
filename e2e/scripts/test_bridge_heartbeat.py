import subprocess
import sys
import unittest
from pathlib import Path

from bridge_heartbeat import has_heartbeat


class HeartbeatTests(unittest.TestCase):
    def test_actual_paper_log(self):
        line = 'paper-1  | [21:10:39 INFO]: [LauncherPaperBridge] Launcher Paper Bridge: связь установлена; heartbeat=true serverId=paper-e2e-p3'
        self.assertTrue(has_heartbeat([line], 'paper', 'paper-e2e-p3'))

    def test_proxy_and_modloader_formats(self):
        for service, label in [('velocity', 'Velocity Bridge'), ('fabric', 'Fabric ServerBridge'), ('neoforge', 'NeoForge ServerBridge')]:
            with self.subTest(service=service):
                self.assertTrue(has_heartbeat([f'Мост Launcher {label}: связь установлена; heartbeat=true serverId={service}-e2e-p3'], service, f'{service}-e2e-p3'))

    def test_rejects_wrong_node_platform_and_failed_heartbeat(self):
        for message in ['Launcher Paper Bridge: heartbeat=false serverId=paper-e2e-p3',
                        'Launcher Paper Bridge: heartbeat=true serverId=paper-e2e-p30',
                        'Launcher Paper Bridge: heartbeat=true serverId=PAPER-e2e-p3',
                        'Launcher Forge ServerBridge: heartbeat=true serverId=paper-e2e-p3',
                        'Launcher Paper Bridge: heartbeat=true',
                        'Launcher Paper Bridge: heartbeat=trueish serverId=paper-e2e-p3']:
            with self.subTest(message=message):
                self.assertFalse(has_heartbeat([message], 'paper', 'paper-e2e-p3'))

    def test_consumes_entire_log(self):
        script = Path(__file__).with_name('bridge_heartbeat.py')
        body = 'Launcher Paper Bridge: связь установлена; heartbeat=true serverId=paper-e2e-p3\n' + 'unrelated log line\n' * 100000
        proc = subprocess.run([sys.executable, str(script), '--service', 'paper', '--node', 'paper-e2e-p3'], input=body, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0)
        proc = subprocess.run([sys.executable, str(script), '--service', 'paper', '--node', 'paper-e2e-p3'], input='no heartbeat\n', text=True, timeout=10)
        self.assertEqual(proc.returncode, 1)


if __name__ == '__main__':
    unittest.main()
