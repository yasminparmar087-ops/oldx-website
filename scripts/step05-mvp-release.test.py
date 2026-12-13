"""Synthetic receipt binding only. No SDK, owner files or remote calls."""
import datetime as dt
from pathlib import Path
import runpy
import tempfile
import unittest

m = runpy.run_path(str(Path(__file__).with_name('step05-mvp-release.py')))
b, save, sha, digest = [m[k] for k in ('b','save','sha','digest')]


class TestRelease(unittest.TestCase):
    def test_expiry(self):
        now = dt.datetime(2026,12,13,tzinfo=dt.timezone.utc)
        self.assertIsNone(m['proposal']('2026-12-13T07:00:00+00:00',now))
        self.assertEqual(m['proposal']('2026-12-14T00:00:00+00:00',now)[-1],'2026-12-13T07:01:00+00:00')

    def test_retained(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'owner.json'
            save(path,dict(operator='example'))
            b['PIN'] = sha(path)
            prior = path.parent/'setup/continue-7668508242'
            folder = prior/'phase3-7669645204'
            folder.mkdir(parents=True)
            ids = {n:str(10**20+i) for i,n in enumerate(b['PRESERVE']+b['REMAIN'])}
            old = dict(project=m['P'],number=m['N'],actor='example',requests=[{}],
                       retained=dict(accounts={n:ids[n] for n in b['PRESERVE']}))
            for n in b['REMAIN']:
                email = n+'@'+m['P']+'.iam.gserviceaccount.com'
                obj = dict(email=email,projectId=m['P'],uniqueId=ids[n],
                           name='projects/'+m['P']+'/serviceAccounts/'+email)
                old['requests'].append(dict(name=n,url=b['IAM'],read=b['IAM']+'/'+email,body={}))
                for ext in ('.verified','.response'):
                    save(prior/(n+ext),obj)
            save(prior/'version.json',dict(name=m['VERSION'],algorithm='RSA_SIGN_PKCS1_2048_SHA256',
                                          state='ENABLED',protectionLevel='SOFTWARE'))
            save(prior/'consent.json',old)
            save(folder/'verified.json',{})
            review = dict(prior=digest(old),directPairs=9,failures=[],resolution=digest({}))
            save(folder/'review.json',review)
            save(folder/'acceptance.json',dict(observation=digest(review)))
            m['retained'].__globals__['ACCEPTED'] = sha(folder/'acceptance.json')
            self.assertEqual(m['retained'](path)[1]['reader'],ids['oldx-c2-kms-reader'])
            (prior/'consent.json').write_text('{}')
            with self.assertRaises(ValueError):
                m['retained'](path)


unittest.main()
