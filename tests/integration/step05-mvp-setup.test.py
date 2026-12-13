import contextlib
import io
import runpy
import tempfile
import unittest
from unittest.mock import patch
from decimal import Decimal
from pathlib import Path

x=runpy.run_path(str(Path(__file__).resolve().parents[2]/'scripts/step05-mvp-setup.py'))
m=x['m']
t=x['now']()
r=m['prepare'](t,t+x['dt'].timedelta(days=5),'ABCDEF-123456-ABCDEF','example',True,
    dict(decision=dict(open=False,link=False,unlink=False,budget=False,base=False)),None)
p=x['plan'](r,t,Decimal('80'))
rows=p['requests']


class Setup(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.runbook=x['Run'](None,Path(tmp.name),p)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def test_scopes(self):
        self.assertEqual([sum(i['phase']==n for i in rows) for n in [1,2,3]],[1,7,11])
        self.assertEqual(p['grossINR'],['480.00','960.00','1200.00'])
        self.assertNotIn('oldx-staging',str(p))
        self.assertIn('/admin/v2/projects/',rows[-1]['read'])
        self.assertGreater(p['recoveryExpiry'],p['utc'][-1])
        self.assertEqual(len(set(i['name'] for i in rows)),19)
        self.assertEqual(p['unlink']['body'],dict(billingAccountName=''))
        with self.assertRaises(ValueError):
            x['window'](m['TRIAL_STOP'])

    def test_subnet_readback(self):
        row=next(r for r in rows if r['name']=='subnet')
        body=row['body']
        url=body['network']
        alt=url.replace('compute.googleapis.com','www.googleapis.com')
        for valid in (url,alt):
            x['verify'](row,dict(body,network=valid))
        for invalid in (None,alt+'/',alt+'?x',alt+'#fragment',alt+'-other',
                        alt.replace(x['P'],'oldx-staging'),url.replace('/global/','/regions/asia-south1/'),
                        alt.replace('www.', 'evil.'),alt.replace('https:', 'http:'),
                        url.replace('/v1/', '/beta/'),alt.replace('googleapis.com','googleapis.com.evil')):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                x['verify'](row,dict(body,network=invalid))
        for field in ('name','ipCidrRange','privateIpGoogleAccess'):
            with self.subTest(field=field),self.assertRaises(ValueError):
                x['verify'](row,{**body,'network':alt,field:None})

    def test_success(self):
        calls=[]
        def mock(url,method='GET',body=None,absent=False):
            if absent:
                return
            if method=='POST' and url.endswith(':getIamPolicy'):
                return dict(bindings=[dict(role='roles/owner',members=['user:example'])])
            if method!='GET':
                calls.append(url)
                return dict(name='operation',done=True)
            if not calls:
                return {}
            if url.startswith(x['SU']):
                return dict(state='ENABLED',name=url)
            if url.endswith('/global/networks'):
                return dict(items=[dict(name='oldx-c2-staging-private-vpc')])
            if url.endswith('Versions/1'):
                return dict(state='ENABLED',algorithm='RSA_SIGN_PKCS1_2048_SHA256')
            row=next(i for i in rows if i['read']==url)
            obj=dict(row['body'])
            obj.update(billingEnabled=True,uniqueId='123',email=url.split('/')[-1],projectNumber=x['N'])
            obj.setdefault('name',url)
            return obj
        self.runbook.call=mock
        with patch('builtins.input',side_effect=['ALERT VERIFIED','VERIFIED','MONITORED']):
            self.runbook.execute()
        self.assertEqual(calls,[i['url'] for i in rows])
        self.assertTrue((self.runbook.folder/'completed').exists())

    def test_recovery_and_drift(self):
        (self.runbook.folder/'link.intent').touch()
        linked=dict(rows[0]['body'],billingEnabled=True)
        writes=[]
        def mock(url,method='GET',body=None):
            if method=='PUT':
                writes.append(body)
            return {} if writes else linked
        self.runbook.call=mock
        with patch('builtins.input',return_value='UNLINK'):
            with patch.dict(linked,billingAccountName='other'),self.assertRaises(ValueError):
                self.runbook.recover()
            self.assertEqual(writes,[])
            self.runbook.recover()
        self.assertEqual(writes,[{'billingAccountName':''}])

    def test_unexpected_agent_and_expiry(self):
        self.runbook.call=lambda *a:dict(bindings=[dict(role='roles/editor',members=['user:other'])])
        with self.assertRaises(ValueError):
            self.runbook.agents('bad')
        self.runbook.deadlines[1]=t
        with self.assertRaises(ValueError):
            self.runbook.execute()


if __name__=='__main__':
    unittest.main()
