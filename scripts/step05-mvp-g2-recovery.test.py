import json,runpy,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock

api=runpy.run_path(str(Path(__file__).with_name('step05-mvp-g2-once.py')))
r=api['recovery']


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out=Path(tmp.name)

    def test_classification(self):
        reason=r['reason']
        self.assertEqual(reason(b'{"errors":[{"message":"This API requires billing to be enabled."}]}'),'BILLING_REQUIRED')
        self.assertEqual(reason(b'{"errors":[{"message":"Permission artifactregistry.repositories.downloadArtifacts denied"}]}'),'DOWNLOAD_PERMISSION_DENIED_OR_RESOURCE_ABSENT')
        self.assertEqual(reason(b'<html>403</html>'),'UNKNOWN')
        self.assertEqual(reason(b'{"error":{"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED"}]}}'),'SERVICE_DISABLED')

    def test_once_after_separate_consent(self):
        fetch=Mock(side_effect=[PermissionError('BILLING_DISABLED'),b'ok'])
        batch=r['Batch'](dict(api,fetch=fetch),self.out,None,None)
        batch.sessions=(1,2)
        batch.relink=Mock()
        self.assertEqual(batch.fetch('sha256:abc',{}),b'ok')
        batch.relink.assert_called_once()
        self.assertEqual(fetch.call_count,2)

    def test_unknown_no_retry(self):
        fetch=Mock(side_effect=PermissionError('UNKNOWN'))
        batch=r['Batch'](dict(api,fetch=fetch),self.out,None,None)
        batch.sessions=(1,2)
        batch.relink=Mock()
        with self.assertRaisesRegex(ValueError,'REGISTRY_DENIED'):
            batch.fetch('sha256:abc',{})
        batch.relink.assert_not_called()
        fetch.assert_called_once()

    def test_claim(self):
        old=self.out/'runtime-g2-abcdefgh'
        cache=old/'blobs'
        cache.mkdir(parents=True)
        save=api['save']
        raw=b'config'
        k='sha256:'+api['sha'](raw)
        ops={k:dict(size=6),'sha256:b':dict(size=115898),'sha256:c':dict(size=1),'sha256:d':dict(size=1)}
        save(old/'configs.json',ops)
        save(old/'completed-reads.json',{k:ops[k]})
        save(cache/k[7:],raw)
        for key in [k,'sha256:b']:
            save(cache/(key[7:]+'.intent'),ops[key])
        save(old/'plan.json',dict(report=api['REPORT'],operator='owner',subjects={},allowed=ops,
             db=r['DB'],classification=save(old/'classification.json',{})))
        pin='b3e5a3dfc9fbc11a'
        approval=save(old/'approval.json',dict(plan=pin,phrase='READ G2 '+pin))
        marker=self.out/'claim'
        save(marker,dict(directory=old.name,approval=approval))
        blobs={k:None}
        args=dict(api,digest=lambda p:pin if p.name=='plan.json' else api['digest'](p)),marker,blobs,{},'owner'
        self.assertEqual(r['reconcile'](*args),(ops,'sha256:b'))
        self.assertEqual(blobs[k],raw)
        (cache/k[7:]).write_bytes(b'tamper')
        with self.assertRaisesRegex(ValueError,'COMPLETED_BLOB'):
            r['reconcile'](*args)


unittest.main()
