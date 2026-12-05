import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name('retry-gradle.sh')


class GradleRetryTests(unittest.TestCase):
    def run_fixture(self, message, fail_count):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gradle = root / 'gradle'
            gradle.write_text('''#!/bin/bash
set -eu
[[ "$*" == '--no-daemon :plugins:velocity-bridge:jar' ]] || exit 99
n=0
[[ ! -e "$COUNT" ]] || n=$(cat "$COUNT")
n=$((n+1))
printf '%s' "$n" > "$COUNT"
if (( n <= FAIL_COUNT )); then printf '%s\\n' "$MESSAGE" >&2; exit 7; fi
''')
            sleep = root / 'sleep'
            sleep.write_text('#!/bin/bash\nexit 0\n')
            for path in (gradle, sleep):
                path.chmod(0o700)
            count = root / 'count'
            result = subprocess.run(['bash', str(SCRIPT), '--no-daemon', ':plugins:velocity-bridge:jar'], env={**os.environ, 'PATH': str(root) + os.pathsep + os.environ['PATH'], 'COUNT': str(count), 'FAIL_COUNT': str(fail_count), 'MESSAGE': message}, capture_output=True, timeout=10)
            return result.returncode, int(count.read_text())

    def test_transient_http_error_retried(self):
        self.assertEqual(self.run_fixture('Received status code 429 from server: Too Many Requests', 1), (0, 2))

    def test_persistent_error_fails(self):
        self.assertEqual(self.run_fixture('Received status code 503 from server: Unavailable', 9), (7, 3))

    def test_compile_error_not_retried(self):
        self.assertEqual(self.run_fixture('Compilation failed', 1), (7, 1))

    def test_missing_dependency_not_retried(self):
        self.assertEqual(self.run_fixture('Received status code 404 from server: Not Found', 1), (7, 1))

    def test_success_not_retried(self):
        self.assertEqual(self.run_fixture('', 0), (0, 1))


if __name__ == '__main__':
    unittest.main()
