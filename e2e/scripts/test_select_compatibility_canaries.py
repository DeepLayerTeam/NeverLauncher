#!/usr/bin/env python3
import copy
from pathlib import Path
import sys
import unittest

from select_compatibility_canaries import select

ROOT = Path(__file__).resolve().parents[2]


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.row = dict(id='vanilla-1.4.5-linux-x64', scope='client', os='linux',
                        arch='x86_64', runner='ubuntu-24.04', javaMajor=8,
                        serverCandidateRun='123', serverPinsSha256='a'*64)
        self.matrix = {'include': [self.row, {**self.row, 'id': 'quilt-1.18-linux-x64'}]}

    def test_selected_rows_keep_exact_source_and_java(self):
        before = copy.deepcopy(self.matrix)
        ids = ['quilt-1.18-linux-x64', self.row['id']]
        self.assertEqual(select(self.matrix, ids)['include'], list(reversed(before['include'])))
        self.assertEqual(self.matrix, before)

    def test_reject_empty_unknown_duplicate_or_wrong_types(self):
        for value in ([], ['unknown-target'], [self.row['id']]*2, [self.row['id']]*9,
                      'vanilla-1.4.5-linux-x64', [1], [True], None, {'id': self.row['id']}):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                select(self.matrix, value)

    def test_reject_other_platform_scope_or_runner(self):
        for key, value in (('scope','integration'), ('os','macos'), ('arch','aarch64'), ('runner','self-hosted')):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                select({'include': [{**self.row, key:value}]}, [self.row['id']])

    def test_duplicate_canonical_rows_rejected(self):
        with self.assertRaises(RuntimeError):
            select({'include': [self.row, self.row]}, [self.row['id']])

    def test_native_job_matches_canonical_and_no_publication(self):
        sys.path.insert(0, str(ROOT/'scripts/ci'))
        from audit_workflows import load
        main = load(ROOT/'.github/workflows/compatibility.yml')
        canary = load(ROOT/'.github/workflows/compatibility-canary.yml')
        self.assertEqual(set(canary['on']), {'workflow_dispatch'})
        self.assertEqual(set(canary['jobs']), {'matrix-plan', 'diagnostic-client'})
        self.assertEqual(canary['permissions'], {'contents':'read','actions':'read'})
        expected = copy.deepcopy(main['jobs']['compatibility-e2e'])
        expected['name'] = 'Диагностика · ' + expected['name']
        expected['steps'][0]['env']['COLLECT_EVIDENCE'] = 'false'
        for step in expected['steps']:
            if step.get('uses') == 'actions/upload-artifact@v4':
                step['with']['name'] = 'diagnostic-compatibility-${{ matrix.id }}'
        self.assertEqual(canary['jobs']['diagnostic-client'], expected)
        self.assertIn('select_compatibility_canaries.py', canary['jobs']['matrix-plan']['steps'][1]['run'])
        self.assertNotIn('select_compatibility_canaries.py', main['jobs']['matrix-plan']['steps'][1]['run'])


if __name__ == '__main__':
    unittest.main()
