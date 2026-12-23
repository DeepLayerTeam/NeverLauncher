import unittest
from dispatch_server_candidates import batch_inputs, filter_configured_batches


def row(loader,version):
    return dict(id=f'{loader}-{version}-linux-x64',loader=loader,minecraft=version,required=True,scope='client',os='linux',arch='x86_64',loaderVersion='' if loader=='vanilla' else 'latest-stable')


def report(rows):
    return dict(kind='dependency-readiness-not-certification',targetCount=len(rows),blockedCount=len(rows),blockers=[dict(target=r['id'],loader=r['loader'],minecraft=r['minecraft'],reason='missing-approved-bundle' if r['loader']!='vanilla' else 'missing-official-server-metadata') for r in rows])


class DispatchTests(unittest.TestCase):
    def test_exact_batch_size_and_family(self):
        import json
        rows=[row('fabric',f'1.{i}') for i in range(65)]+[row('vanilla','1.0')]
        batches,missing=batch_inputs({'targets':rows},report(rows),{}, {'compatibility-'+r['id'] for r in rows},source_run='42')
        self.assertEqual(missing,[])
        self.assertEqual([len(json.loads(b['target_ids_json'])) for b in batches],[1,32,32,1])
        self.assertEqual({t for b in batches for t in json.loads(b['target_ids_json'])},{r['id'] for r in rows})

    def test_missing_evidence_and_reviewed_override(self):
        rows=[row('vanilla','1.0'),row('fabric','1.21')]
        override={rows[0]['id']:{'releaseTag':'old-reviewed','jarAsset':'server.jar','jarSha256':'a'*64}}
        batches,missing=batch_inputs({'targets':rows},report(rows),override,set(),source_run='42')
        self.assertEqual(missing,[rows[1]['id']])
        self.assertEqual(len(batches),1)

    def test_reject_duplicate_and_stale_target_count(self):
        r=row('fabric','1.21');doc=report([r]);doc['blockers']*=2;doc['blockedCount']=2
        with self.assertRaises(RuntimeError):batch_inputs({'targets':[r]},doc,{},set(),source_run='42')
        doc=report([r]);doc['targetCount']=2
        with self.assertRaises(RuntimeError):batch_inputs({'targets':[r]},doc,{},set(),source_run='42')

    def test_cannot_dispatch_corrupt_approved_source(self):
        r=row('fabric','1.21');doc=report([r]);doc['blockers'][0]['reason']='approved-asset-missing'
        self.assertEqual(batch_inputs({'targets':[r]},doc,{}, {'compatibility-'+r['id']},source_run='42'),([],[]))


    def test_family_acquisition_not_blocked_by_legacy_vanilla(self):
        import json
        rows = [row('fabric','1.21'), row('vanilla','1.0')]
        batches, missing = batch_inputs({'targets':rows},report(rows),{},
            {'compatibility-'+rows[0]['id']},source_run='42',loader_family='fabric')
        self.assertEqual(missing, [])
        self.assertEqual(json.loads(batches[0]['target_ids_json']), [rows[0]['id']])
        self.assertEqual(batches[0]['loader_family'], 'fabric')

    def test_partial_dispatch_preserves_overrides_and_omits_only_blocked_targets(self):
        import json
        rows = [row('fabric','1.21'), row('fabric','1.20'), row('vanilla','1.0')]
        override = {rows[2]['id']:{'releaseTag':'old-reviewed','jarAsset':'server.jar','jarSha256':'a'*64}}
        batches, missing = batch_inputs({'targets':rows},report(rows),override,
            {'compatibility-'+r['id'] for r in rows},source_run='42')
        self.assertEqual(missing, [])
        filtered = filter_configured_batches(batches, [rows[1]['id']])
        self.assertEqual([json.loads(b['target_ids_json']) for b in filtered], [[rows[2]['id']], [rows[0]['id']]])
        self.assertEqual(json.loads(filtered[0]['spec_json']), override)
        self.assertEqual(filter_configured_batches(batches, [r['id'] for r in rows]), [])

    def test_family_still_validates_full_readiness_report(self):
        rows = [row('fabric','1.21'), row('vanilla','1.0')]
        doc = report(rows)
        doc['blockers'][1]['minecraft'] = '1.1'
        with self.assertRaises(RuntimeError):
            batch_inputs({'targets':rows},doc,{},set(),source_run='42',loader_family='fabric')

if __name__=='__main__': unittest.main()
