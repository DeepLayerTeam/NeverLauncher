import json
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from run_integration import CASES, run_cases, lan_failure_diagnostics
from review_integration import REQUIRED, review

SHA = 'a'*40

class IntegrationCertificationTests(unittest.TestCase):
    def test_lan_diagnostics_only_allowlisted_metadata(self):
        output = (b"    lan_live_test.go:35: LAN_STAGE=route-ready\n"
                  b"    lan_live_test.go:55: LAN_STAGE=tls-pin-verified\n"
                  b"    lan_live_test.go:65: LAN_STAGE=SECRET_DO_NOT_LOG\n"
                  b"--- FAIL: TestLiveLANPublishDiscoverAndPinnedTLS0429 (3.00s)\n"
                  b"--- FAIL: TestSECRET (0.00s)\npassword=secret\n")
        self.assertEqual(lan_failure_diagnostics(output), {
            "lastStage": "tls-pin-verified",
            "failedTests": ["TestLiveLANPublishDiscoverAndPinnedTLS0429"],
        })
        self.assertEqual(lan_failure_diagnostics(b""), {"lastStage": "not-reached", "failedTests": []})
        for stage in (b"publisher-stopped", b"announcement-timeout"):
            self.assertEqual(lan_failure_diagnostics(b"    lan_live_test.go:65: LAN_STAGE=" + stage + b"\n")["lastStage"], stage.decode("ascii"))

    def test_publisher_failure_is_allowlisted(self):
        diagnostic = b"    lan_live_test.go:65: LAN_FAILURE=announce:network-unreachable\n"
        self.assertEqual(lan_failure_diagnostics(diagnostic)["publisherFailure"], "announce:network-unreachable")
        self.assertNotIn("publisherFailure", lan_failure_diagnostics(diagnostic.replace(b"network-unreachable", b"SECRET")))

    def test_real_subprocess_and_report(self):
        with tempfile.TemporaryDirectory() as td:
            # Runner действительно запускает дочерний процесс; успех не определяется только путём.
            with patch.dict(CASES, {'check': (("python3", "-c", "print('pass')"),)}):
                report = run_cases(['check'], Path(td)/'report.json', timeout=5, cli='', commit=SHA)
            self.assertTrue(report['passed'])
            self.assertFalse(report['fullyCertified'])
            self.assertEqual(len(report['results'][0]['steps'][0]['outputSha256']),64)

    def test_rejected_failures_timeouts_and_skipped_tests(self):
        with tempfile.TemporaryDirectory() as td:
            for cmd in [
                ("python3", "-c", "raise SystemExit(2)"),
                ("python3", "-c", "import time;time.sleep(3)"),
            ]:
                with patch.dict(CASES, {'failure': (cmd,)}):
                    r = run_cases(['failure'], Path(td)/'report.json', timeout=.4, cli='', commit=SHA)
                    self.assertFalse(r['passed'])
                    self.assertEqual(r['results'][0]['status'],'failed')
            # Имитируйте набор Go-тестов с кодом выхода 0, который молча пропустил E2E.
            # Его никогда нельзя считать успешной сертификацией.
            with patch.dict(CASES, {'skip': (("go", "test", "-v", "./internal/lanmdns"),)}):
                with patch("run_integration.subprocess.Popen") as spawn, patch("run_integration.subprocess.run") as run:
                    child = spawn.return_value
                    child.communicate.return_value = (b"=== RUN   TestReal\n--- SKIP: TestReal (0.00s)\nPASS\n", b"")
                    child.returncode = 0
                    run.return_value = subprocess.CompletedProcess(["go"], 0, stdout=child.communicate.return_value[0], stderr=b"")
                    r = run_cases(['skip'], Path(td)/'skip.json', timeout=3, cli='', commit=SHA)
                self.assertFalse(r['passed'])
                self.assertEqual(r['results'][0]['steps'][0]['status'], 'skipped')

    def test_rejected_invalid_case_selection(self):
        with tempfile.TemporaryDirectory() as td:
            for cases in [['none'], ['java-sdk','java-sdk'], []]:
                with self.assertRaises(ValueError):
                    run_cases(cases, Path(td)/'no.json', timeout=10, cli='', commit=SHA)

    def test_review_rejects_missing_os_skips_and_spoofed_revision(self):
        with tempfile.TemporaryDirectory() as td:
            files=[]
            for osname, cases in REQUIRED.items():
                obj={'schemaVersion':'1.0', 'release':'0.30.12', 'platform':osname,
                     'revision':SHA,'passed':True,'fullyCertified':False,
                     'results':[{'case':name,'status':'passed','steps':[
                         {'status':'passed','exitCode':0,'outputSha256':'a'*64}]} for name in sorted(cases)]}
                path=Path(td)/osname/'integration-03012.json'
                path.parent.mkdir(parents=True)
                path.write_text(json.dumps(obj))
                files.append(path)
            self.assertTrue(review(files,SHA)['crossPlatformIntegrationGatesPassed'])
            with self.assertRaisesRegex(ValueError,'Отсутствуют обязательные операционные системы'):
                review(files[:-1],SHA)
            with self.assertRaisesRegex(ValueError,'Некорректная схема, релиз или рабочая копия'):
                review(files,'b'*40)
            obj=json.loads(files[0].read_text())
            obj['results'][0]['status']='skipped'
            files[0].write_text(json.dumps(obj))
            with self.assertRaisesRegex(ValueError,'завершился ошибкой или был пропущен'):
                review(files,SHA)

if __name__=='__main__':unittest.main()
