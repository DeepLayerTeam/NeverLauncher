#!/usr/bin/env python3
import json
from pathlib import Path
import unittest
from unittest.mock import Mock
from bootstrap_server_candidates import plan, dispatch, HOSTS

ROOT=Path(__file__).resolve().parents[2]
ROWS=json.loads((ROOT/'compatibility/targets.json').read_text())['targets']

class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.rows=[r for r in ROWS if r['loader']=='fabric' and r['scope']=='client' and not r.get('matchingServer')]
        self.images={str(j):dict(image='itzg/minecraft-server@sha256:'+'a'*64,serverEntries={'fabric':{s:'auto' for s in ('linux','macos','windows')}}) for j in (8,16,17,21,25)}
    def resolve(self,key):
        loader,mc,selector=key
        j=next(r['javaMajor'] for r in self.rows if r['minecraft']==mc)
        return dict(kind='server-candidate-resolution-not-certification',loader=loader,minecraft=mc,selector=selector,loaderVersion='0.18.0',sourceURL='https://'+HOSTS[loader]+'/versions',sourceSha256='b'*64,javaMajor=j)
    def test_complete_plan_and_batch_dispatch(self):
        resolver=Mock(side_effect=self.resolve)
        report=plan(self.rows,self.images,'fabric',resolver)
        self.assertEqual(report['readyCount'],len(self.rows)); self.assertFalse(report['missing'])
        self.assertEqual(resolver.call_count,len({r['minecraft'] for r in self.rows}))
        self.assertTrue(all(1<=len(b['spec'])<=8 for b in report['batches']))
        run=Mock(); dispatch(report,'owner/repo',False,False,False,run); run.assert_not_called()
        with self.assertRaises((ValueError,RuntimeError)): dispatch(report,'owner/repo',True,False,False,run)
        run.assert_not_called(); dispatch(report,'owner/repo',True,True,False,run)
        self.assertEqual(run.call_count,len(report['batches']))
    def test_child_dispatch_binds_exact_source_commit(self):
        report=plan(self.rows,self.images,'fabric',self.resolve)
        run=Mock(); dispatch(report,'owner/repo',True,True,False,run,source_commit='a'*40)
        for call in run.call_args_list:
            self.assertIn('expected_source_sha='+'a'*40,call.args[0])
        with self.assertRaises(RuntimeError):
            dispatch(report,'owner/repo',True,True,False,Mock(),source_commit='main')

    def test_missing_image_preserves_resolution_but_never_dispatches(self):
        report=plan(self.rows,{},'fabric',self.resolve)
        self.assertEqual(report['readyCount'],0); self.assertEqual(len(report['missing']),len(self.rows)); self.assertEqual(len(report['resolution']),len(self.rows))
    def test_partial_platform_map_does_not_dispatch_wrong_architecture(self):
        # A reviewed manifest with only x64 must not acquire ARM64 using a
        # guessed image, but x64 remains independently dispatchable.
        original=self.rows[0]
        native=dict(original,id='fabric-native-arm64',arch='aarch64')
        images={k:dict(v,architectures=['x86_64']) for k,v in self.images.items()}
        report=plan([original,native],images,'fabric',self.resolve)
        self.assertEqual(report['readyCount'],1)
        self.assertIn('aarch64',report['missing'][native['id']])
        run=Mock()
        with self.assertRaises(RuntimeError): dispatch(report,'owner/repo',True,True,False,run)
        run.assert_not_called()
        dispatch(report,'owner/repo',True,True,True,run)
        self.assertEqual(run.call_count,1)

    def test_wrong_source_and_java_rejected(self):
        for change in ({'sourceURL':'https://evil.invalid/versions'},{'javaMajor':0},{'sourceSha256':'bad'}):
            report=plan(self.rows,self.images,'fabric',lambda key:dict(self.resolve(key),**change))
            self.assertEqual(report['readyCount'],0)

if __name__=='__main__': unittest.main()
