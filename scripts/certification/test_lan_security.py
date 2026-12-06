import os
from pathlib import Path
import unittest
from unittest.mock import patch
import subprocess
from run_lan_security import run, checked, LIVE_NAMES, LIVE_PATTERN

class LANRunnerTests(unittest.TestCase):
    def test_required_names_reference_actual_go_tests(self):
        package = Path(__file__).resolve().parents[2] / 'cli/internal/lanmdns'
        for name, filename in zip(LIVE_NAMES, ('lan_live_test.go', 'listen_darwin_test.go')):
            with self.subTest(name=name):
                self.assertIn(f'func {name}(t *testing.T)', (package / filename).read_text(encoding='utf8'))

    def test_hosted_live_requires_both_pass_markers(self):
        only_first = f'--- PASS: {LIVE_NAMES[0]} (1.00s)\nPASS\n'.encode()
        both = f'--- PASS: {LIVE_NAMES[0]} (1.00s)\n--- PASS: {LIVE_NAMES[1]} (1.00s)\nPASS\n'.encode()
        for output, expected in ((only_first, 1), (both, 0)):
            with patch('run_lan_security.subprocess.run', return_value=subprocess.CompletedProcess([], 0, stdout=output)):
                self.assertEqual(checked(['go'], LIVE_NAMES), expected)

    def test_requires_live_fixture(self):
        with patch.dict(os.environ, {}, clear=True), patch('run_lan_security.checked') as check:
            self.assertEqual(run(), 2)
            check.assert_not_called()

    def test_hosted_darwin_elevates_only_fixed_live_binary(self):
        with patch.dict(os.environ, {'LAUNCHER_LAN_E2E':'1','GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted'}, clear=True), patch('run_lan_security.platform.system', return_value='Darwin'), patch('run_lan_security.checked', return_value=0) as check:
            self.assertEqual(run(), 0)
            build, normal, live = [c.args for c in check.call_args_list]
            self.assertEqual(build[0][:3], ['go','test','-c'])
            self.assertIn('-race', build[0])
            self.assertIn('-test.skip='+LIVE_PATTERN, normal[0])
            self.assertEqual(live[0][:4], ['/usr/bin/sudo','-n','/usr/bin/env','LAUNCHER_LAN_E2E=1'])
            self.assertEqual(live[0][4], normal[0][0])
            self.assertIn('-test.run='+LIVE_PATTERN, live[0])
            self.assertEqual(live[1], LIVE_NAMES)
            check.reset_mock()
            check.side_effect=[0,0,9]
            self.assertEqual(run(),9)

    def test_self_hosted_never_elevates(self):
        with patch.dict(os.environ, {'LAUNCHER_LAN_E2E':'1','GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'self-hosted'}, clear=True), patch('run_lan_security.platform.system', return_value='Darwin'), patch('run_lan_security.checked', return_value=0) as check:
            self.assertEqual(run(),0)
            self.assertEqual(check.call_count,1)
            self.assertEqual(check.call_args.args[0][:2],['go','test'])
            self.assertEqual(check.call_args.args[1], LIVE_NAMES)

    def test_success_without_live_witness_is_failure(self):
        for output, expected in [(b'PASS\n',1), (b'--- SKIP: TestLiveLANPublishDiscoverAndPinnedTLS0429 (0.00s)\nPASS\n',1), (b'--- PASS: TestLiveLANPublishDiscoverAndPinnedTLS0429 (1.00s)\nPASS\n',0)]:
            with patch('run_lan_security.subprocess.run',return_value=subprocess.CompletedProcess([],0,stdout=output)):
                self.assertEqual(checked(['go'],LIVE_NAMES[:1]),expected)

if __name__ == '__main__': unittest.main()
