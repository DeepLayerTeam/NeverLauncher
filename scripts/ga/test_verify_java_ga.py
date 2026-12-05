"""Проверяет настоящее операторское подтверждение релиза Ed25519 и строгие пути отказа."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key, SECP256R1
from verify_java_ga import verify
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'certification'))
from review_integration_variant2 import REQUIRED, review
from run_integration_variant2 import case_commands

SHA='d'*40

class ReleaseApprovalTests(unittest.TestCase):
    def test_signed_complete_review_and_reject_tamper(self):
        with tempfile.TemporaryDirectory(prefix='nl-approval-fixture-') as td:
            base=Path(td); evidence=base/'evidence';evidence.mkdir()
            for platform,cases in REQUIRED.items():
                record={'schemaVersion':'1.0','release':'0.31.0','platform':platform,
                        'revision':SHA,'passed':True,'fullyCertified':False,'results':[]}
                for name in sorted(cases):
                    steps=[]
                    for cmd in case_commands(name, platform):
                        parts=[str(base/'binary') if a in ('{root}','{cli}','{parity}','{maven}') else a for a in cmd]
                        steps.append({'command':parts,'exitCode':0,'status':'passed','outputSha256':'f'*64})
                    record['results'].append({'case':name,'status':'passed','steps':steps})
                destination=evidence/platform/'integration-0310.json'
                destination.parent.mkdir()
                destination.write_text(json.dumps(record))
            pub,sig,receipt=[base/x for x in ('operator.pub','approval.sig','approval.json')]
            key=Ed25519PrivateKey.generate()
            pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            summary=review(sorted(evidence.rglob('integration-0310.json')),SHA)
            receipt.write_bytes((json.dumps(summary,indent=2)+'\n').encode("utf-8"))
            sig.write_bytes(key.sign(receipt.read_bytes()))
            # Историческое одобрение оператора 0.31.0 проверяйте по изолированному VERSION
            # 0.31.0, не по текущему проекту. Никогда не меняйте настоящий VERSION и не
            # ослабляйте производственный verify().
            historical=base/'historical-root';historical.mkdir()
            (historical/'VERSION').write_text('0.31.0\n')
            with patch('verify_java_ga.ROOT',historical):
                self.assertTrue(verify(evidence,SHA,pub,sig)['crossPlatformIntegrationGatesPassed'])
                original_pub=pub.read_bytes()
                for wrong in (Ed25519PrivateKey.generate().public_key(), generate_private_key(SECP256R1()).public_key()):
                    pub.write_bytes(wrong.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
                    with self.assertRaises(ValueError):verify(evidence,SHA,pub,sig)
                pub.write_bytes(original_pub)
                # Другой коммит, изменённый результат сценария или подпись не могут разрешать GA.
                with self.assertRaises(ValueError):verify(evidence,'e'*40,pub,sig)
                p=evidence/'linux'/'integration-0310.json';original=p.read_text()
                parsed=json.loads(original);parsed['results'][0]['steps'][0]['outputSha256']='0'*64
                p.write_text(json.dumps(parsed))
                with self.assertRaises(ValueError):verify(evidence,SHA,pub,sig)
                p.write_text(original)
                sig.write_bytes(b'\x00'*64)
                with self.assertRaises(ValueError):verify(evidence,SHA,pub,sig)
                (evidence/'windows'/'integration-0310.json').unlink()
                with self.assertRaises(ValueError):verify(evidence,SHA,pub,sig)

if __name__=='__main__':unittest.main()
