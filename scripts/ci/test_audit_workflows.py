import json
from pathlib import Path
import tempfile
import unittest
from audit_workflows import audit, load, validate_graph


class WorkflowAuditTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        self.workflows=self.root/'.github/workflows';self.workflows.mkdir(parents=True)
        (self.root/'services/api').mkdir(parents=True);(self.root/'services/api/go.mod').write_text('module example.test\n\ngo 1.27.3\n')
    def write(self,body):
        p=self.workflows/'test.yml';p.write_text('name: test\non: push\njobs:\n'+body);return p
    def test_graph_cycle_missing_and_valid(self):
        with self.assertRaises(ValueError):validate_graph({'a':{'needs':'b'},'b':{'needs':'a'}})
        with self.assertRaises(ValueError):validate_graph({'a':{'needs':'b'}})
        validate_graph({'a':{},'b':{'needs':['a']}})
    def test_duplicate_yaml_rejected(self):
        with self.assertRaises(ValueError):load(self.write('  a:\n    runs-on: ubuntu\n    runs-on: windows\n'))
    def test_old_go_and_missing_cache_fail(self):
        self.write('  a:\n    runs-on: ubuntu\n    defaults:\n      run:\n        working-directory: services/api\n    steps:\n      - uses: actions/setup-go@v5\n        with:\n          go-version: 1.23.x\n          cache-dependency-path: cli/go.sum\n')
        result=audit(self.root);self.assertEqual(result['status'],'blocked');self.assertEqual(len(result['errors']),2)
    def test_version_file_and_existing_cache(self):
        self.write('  a:\n    runs-on: ubuntu\n    defaults:\n      run:\n        working-directory: services/api\n    steps:\n      - uses: actions/setup-go@v5\n        with:\n          go-version-file: services/api/go.mod\n          cache-dependency-path: services/api/go.mod\n')
        result=audit(self.root);self.assertEqual(result['status'],'validated');self.assertEqual(result['counts']['jobs'],1)
    def test_missing_local_action_rejected(self):
        self.write('  a:\n    runs-on: ubuntu\n    steps:\n      - uses: ./.github/actions/missing\n')
        self.assertIn('missing local action',audit(self.root)['errors'][0])

if __name__=='__main__':unittest.main()
