import json
import unittest
from discover_server_images import (discover, inspect, sha, REGISTRY, INDEX_TYPES,
                                    MANIFEST_TYPES, AUTH, token)


def encode(doc):
    raw=json.dumps(doc,separators=(',',':')).encode()
    return raw, {'Docker-Content-Digest':sha(raw)}


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.child = encode({'schemaVersion':2,'mediaType':sorted(MANIFEST_TYPES)[0]})
        self.index = encode({'schemaVersion':2,'mediaType':sorted(INDEX_TYPES)[0],
                             'manifests':[{'digest':self.child[1]['Docker-Content-Digest'],
                                           'platform':{'os':'linux','architecture':'amd64'}}]})
        self.calls=[]
    def fetch(self,url,headers):
        self.calls.append(url)
        if url==AUTH:
            return b'{"token":"public"}',{}
        self.assertEqual(headers['Authorization'],'Bearer public')
        if url in (REGISTRY+'/manifests/java21', REGISTRY+'/manifests/'+self.index[1]['Docker-Content-Digest']):
            return self.index
        if url==REGISTRY+'/manifests/'+self.child[1]['Docker-Content-Digest']:
            return self.child
        raise AssertionError(url)
    def row(self,arch='x86_64',os='linux'):
        return dict(required=True,scope='client',matchingServer=False,loader='fabric',javaMajor=21,arch=arch,os=os)
    def test_digest_resolution_and_immutable_platform(self):
        b=token(self.fetch); result=inspect('java21',b,self.fetch)
        self.assertEqual(result['digest'],self.index[1]['Docker-Content-Digest'])
        self.assertEqual(set(result['platforms']),{'amd64'})
        self.assertEqual(len(self.calls),4)
        report=discover([self.row(),self.row(os='windows')],'all',lambda tag:result)
        self.assertEqual(report['images']['21']['image'],'itzg/minecraft-server@'+result['digest'])
        self.assertEqual(report['images']['21']['serverEntries']['fabric'],{'linux':'auto','windows':'auto'})
        self.assertEqual(report['kind'],'unapproved-installer-image-proposal')
    def test_legacy_quilt_uses_java17_installer_proposal(self):
        rows = [dict(self.row(), loader='quilt', javaMajor=j) for j in (8,16,17)]
        rows.append(dict(self.row(), javaMajor=8))
        seen=[]
        def inspector(tag):
            seen.append(tag)
            return {'tag':tag,'digest':'sha256:'+'a'*64,'platforms':{'amd64':'sha256:'+'b'*64}}
        report=discover(rows,'all',inspector)
        self.assertEqual(seen,['java8','java17'])
        self.assertEqual(report['images']['8']['serverEntries'],{'fabric':{'linux':'auto'}})
        self.assertEqual(report['images']['17']['serverEntries'],{'quilt':{'linux':'auto'}})
        self.assertFalse(report['missing'])
    def test_missing_arm64_does_not_propose_wrong_arch(self):
        report=discover([self.row(),self.row('aarch64')],'all',lambda tag:inspect(tag,'public',self.fetch))
        self.assertEqual(report['images']['21']['architectures'],['x86_64'])
        self.assertIn('arm64',report['missing']['21'])
        self.assertIn('21',report['evidence'])
    def test_tampered_index_digest_rejected(self):
        def fetch(url,headers):
            raw,meta=self.fetch(url,headers)
            return raw+b' ',meta
        with self.assertRaisesRegex(RuntimeError,'digest mismatch'):
            inspect('java21','public',fetch)
    def test_mutable_tag_or_bad_child_is_not_proposed(self):
        def fetch(url,headers):
            raw,meta=self.fetch(url,headers)
            if url.endswith(self.child[1]['Docker-Content-Digest']):
                return encode({'schemaVersion':2,'mediaType':sorted(MANIFEST_TYPES)[0],'changed':True})
            return raw,meta
        with self.assertRaisesRegex(RuntimeError,'Invalid child'):
            inspect('java21','public',fetch)
        with self.assertRaisesRegex(RuntimeError,'Unsupported installer tag'):
            inspect('latest','public',self.fetch)
    def test_ambiguous_platform_rejected(self):
        doc=json.loads(self.index[0]);doc['manifests']*=2;self.index=encode(doc)
        with self.assertRaisesRegex(RuntimeError,'Ambiguous'):
            inspect('java21','public',self.fetch)

if __name__=='__main__': unittest.main()
