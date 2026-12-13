import datetime as dt
import hashlib
from pathlib import Path
import runpy
import unittest

m=runpy.run_path(str(Path(__file__).with_name('step05-mvp-packet.py')))
sha=hashlib.sha256(b'archive').hexdigest()
images=[m['REGISTRY']+'/'+r+':run' for r in ('mediator','gateway','backend','reader')]
release=dict(archiveSha256=sha,base=m['REGISTRY']+'/oldx-step05-v2-custom-base@sha256:'+m['BASE'],
    build=dict(serviceAccount=m['PROJECT']+'/serviceAccounts/'+m['SA'],steps=[{}]*4,
        options=dict(requestedVerifyOption='VERIFIED'),images=images,
        source=dict(storageSource=dict(bucket=m['BUCKET'],object='step05/build/'+sha+'.tgz',
                                       generation='VERIFIED_GENERATION_REQUIRED'))),
    services={i:dict(spec=dict(template=dict(spec=dict(containers=[dict(image=tag.split(':')[0]+'@pending')]))))
              for i,tag in enumerate(images)})
proposal=dict(originalRecoveryExpiry='2026-12-18T13:13:02+00:00',missingOnlyApis=[],actor='example',
              priorPolicy='a',anticipatedPairs={},release='b',archive=sha,recoveryRequestHash='c',budget={})


class Packet(unittest.TestCase):
    def test_bindings(self):
        r=m['packet'](proposal,release,dt.datetime.fromisoformat(m['WINDOW'][0]))
        self.assertFalse(r['executionAllowed'])
        self.assertEqual(len(r['grants']),3)
        self.assertIn(sha,r['grants'][0]['addOnly']['condition']['expression'])
        before=dict(etag='a',version=3,bindings=[])
        for g in r['grants']:
            change=m['policy_change']
            desired=change(before,g['addOnly'])
            after=dict(desired,etag='b')
            self.assertEqual(change(before,g['addOnly'],after),dict(before,etag='b'))
            with self.assertRaises(ValueError):
                change(before,g['addOnly'],dict(after,bindings=[]))
            with self.assertRaises(ValueError):
                change(before,g['addOnly'],desired)

    def test_expiry(self):
        with self.assertRaises(ValueError):
            m['packet'](proposal,release,dt.datetime.fromisoformat(m['WINDOW'][1]))

    def test_source(self):
        build=m['build_request']
        self.assertEqual(build(release,'14',b'archive')['source']['storageSource']['generation'],'14')
        for gen,data in [('0',b'archive'),('14',b'drift')]:
            with self.assertRaises(ValueError):
                build(release,gen,data)

    def test_subjects(self):
        subjects={name:'sha256:'+str(i+1)*64 for i,name in enumerate(images)}
        self.assertEqual(len(m['attachments'](release,subjects)),4)
        subjects[images[0]]=subjects[images[1]]
        with self.assertRaises(ValueError):
            m['attachments'](release,subjects)


unittest.main()
