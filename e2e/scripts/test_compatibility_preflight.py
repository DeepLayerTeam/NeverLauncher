import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import Mock

from compatibility_preflight import MANIFEST, inspect_vanilla, readiness, report, vanilla_status, valid_url


def row(loader, version, **kw):
    return dict(id=f'{loader}-{version}-linux-x64', loader=loader, minecraft=version,
                scope='client', required=True, **kw)


class PreflightTests(unittest.TestCase):
    def test_all_targets_retained_and_integration_unchanged(self):
        rows = [row('fabric','1.21'),row('vanilla','1.0'),row('vanilla','1.21'),
                {**row('forge','1.21'), 'scope':'integration'}]
        res = readiness({'include':rows}, 'a/b', inspect=lambda v:{'1.0':'missing-official-server-metadata','1.21':'ready-official-metadata'})
        self.assertEqual([x['id'] for x in res['include']], [x['id'] for x in rows])
        self.assertEqual(report(res)['blockedCount'], 2)
        self.assertEqual(report(res)['status'], 'blocked')
        self.assertEqual({b['loader_family'] for b in report(res)['acquisitionBatches']},{'vanilla','fabric'})
        self.assertNotIn('serverPreflight',rows[0])

    def test_approved_routes_are_checked_once_per_source(self):
        rows=[row('fabric','1.20',serverCandidateRun='123'),row('forge','1.20',serverCandidateRun='123'),row('vanilla','1.0',serverReleaseTag='old')]
        assets=Mock(side_effect=lambda repo,kind,value: {'unapproved-server-fabric-1.20-linux-x64'} if kind=='run' else {'vanilla-1.0-linux-x64.zip'})
        res=readiness({'include':rows},'a/b',inspect=Mock(return_value={}),assets=assets)
        self.assertEqual([r['serverPreflight'] for r in res['include']],['ready-approved-source','approved-asset-missing','ready-approved-source'])
        self.assertEqual(assets.call_count,2)
        self.assertEqual(report(res)['acquisitionBatches'],[])

    def test_asset_inventory_failure_never_falls_back(self):
        res=readiness({'include':[row('vanilla','1.0',serverReleaseTag='old')]},'a/b',inspect=Mock(return_value={}),assets=Mock(side_effect=OSError('unavailable')))
        self.assertEqual(res['include'][0]['serverPreflight'],'approved-source-unavailable')

    def test_missing_metadata_vs_corrupt_or_unavailable_metadata(self):
        def fixture(doc):
            raw=json.dumps(doc).encode(); return {'1.0':{'sha1':hashlib.sha1(raw).hexdigest(),'url':'https://piston-meta.mojang.com/a'}},raw
        versions,raw=fixture({'id':'1.0','downloads':{}})
        self.assertEqual(vanilla_status(versions,'1.0',lambda _:raw),'missing-official-server-metadata')
        self.assertEqual(vanilla_status(versions,'1.0',lambda _:raw+b' '),'official-metadata-unverified')
        self.assertEqual(vanilla_status(versions,'1.0',Mock(side_effect=OSError())),'official-metadata-unverified')
        versions,raw=fixture({'id':'1.0','downloads':{'server':{'sha1':'a'*40,'size':42,'url':'https://piston-data.mojang.com/server.jar'}}})
        self.assertEqual(vanilla_status(versions,'1.0',lambda _:raw),'ready-official-metadata')

    def test_manifest_offline_fails_closed(self):
        self.assertEqual(inspect_vanilla(['1.0','1.1'],Mock(side_effect=OSError())),{'1.0':'official-metadata-unverified','1.1':'official-metadata-unverified'})

    def test_url_credentials_and_redirect_hosts_rejected(self):
        for url in ['http://piston-meta.mojang.com/a','https://piston-meta.mojang.com@evil.example/a','https://piston-meta.mojang.com:99/a','https://evil.example/a']:
            self.assertFalse(valid_url(url,{'piston-meta.mojang.com'}))

    def test_batches_preserve_exact_ids_and_limits(self):
        rows=[row('fabric',f'1.{i}') for i in range(65)]
        r=report(readiness({'include':rows},'a/b',inspect=lambda _:{},assets=Mock()))
        self.assertEqual([len(x['target_ids_json']) for x in r['acquisitionBatches']],[32,32,1])
        self.assertEqual(set(x for b in r['acquisitionBatches'] for x in b['target_ids_json']),{x['id'] for x in rows})

    def test_duplicate_target_rejected(self):
        r=row('fabric','1.20')
        with self.assertRaises(RuntimeError): readiness({'include':[r,r]},'a/b',inspect=lambda _:{})

    def test_repository_has_all_280_required_jobs(self):
        root=Path(__file__).resolve().parents[2]
        rows=[r for r in json.loads((root/'compatibility/targets.json').read_text())['targets'] if r['required']]
        r=readiness({'include':rows},'a/b',inspect=lambda versions:dict.fromkeys(versions,'ready-official-metadata'))
        self.assertEqual(len(r['include']),len(rows))
        self.assertEqual(report(r)['blockedCount'],167)
        self.assertEqual({x['id'] for x in rows},{x['id'] for x in r['include']})


if __name__=='__main__': unittest.main()
