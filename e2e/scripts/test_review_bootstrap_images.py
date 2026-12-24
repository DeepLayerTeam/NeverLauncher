#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from review_bootstrap_images import import_map, verify_run, WORKFLOW

REPO = 'owner/repo'
COMMIT = 'a' * 40
RUN = '1234'
RAW = b'{"8":{"image":"example@sha256:abc"}}\n'
DIGEST = hashlib.sha256(RAW).hexdigest()


def metadata(**changes):
    result = dict(id=int(RUN), status='completed', head_repository={'full_name': REPO},
                  head_sha=COMMIT, head_branch='main', path=WORKFLOW)
    result.update(changes)
    return result


class ReviewedMapTests(unittest.TestCase):
    def test_exact_run_and_bytes_imported(self):
        def gh(args, **kwargs):
            if args[1] == 'api':
                return SimpleNamespace(stdout=json.dumps(metadata()).encode())
            self.assertEqual(args[2], 'download')
            (Path(args[-1]) / 'proposed-images.json').write_bytes(RAW)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'images.json'
            import_map(REPO, RUN, COMMIT, DIGEST, path, gh)
            self.assertEqual(path.read_bytes(), RAW)
            with self.assertRaises(FileExistsError):
                import_map(REPO, RUN, COMMIT, DIGEST, path, gh)

    def test_wrong_repo_sha_run_or_workflow_rejected(self):
        for change in (dict(id=1235), dict(status='in_progress'), dict(head_sha='b'*40),
                       dict(head_repository={'full_name': 'other/repo'}), dict(head_branch='other'),
                       dict(path='.github/workflows/compatibility.yml')):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                verify_run(metadata(**change), REPO, COMMIT, RUN)

    def test_bad_review_digest_never_writes_output(self):
        def gh(args, **kwargs):
            if args[1] == 'api':
                return SimpleNamespace(stdout=json.dumps(metadata()).encode())
            (Path(args[-1]) / 'proposed-images.json').write_bytes(b'{"changed":true}')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'images.json'
            with self.assertRaisesRegex(RuntimeError, 'SHA-256 mismatch'):
                import_map(REPO, RUN, COMMIT, DIGEST, path, gh)
            self.assertFalse(path.exists())

    def test_missing_approval_not_even_downloaded(self):
        run = Mock()
        with self.assertRaises(RuntimeError):
            import_map(REPO, RUN, COMMIT, '', Path('unused'), run)
        run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
