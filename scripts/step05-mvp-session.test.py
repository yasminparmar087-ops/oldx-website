import json,runpy,tempfile,unittest
from datetime import datetime,timezone
from pathlib import Path
from unittest.mock import patch,MagicMock

x=runpy.run_path(str(Path(__file__).with_name('step05-mvp-session.py')))
a,b=x['a'],x['b']
S=x['Session']
account='billingAccounts/AAAAAA-BBBBBB-CCCCCC'


class SessionTest(unittest.TestCase):
    def test_cost_stop(self):
        self.assertEqual(x['reconcile']('277.52','10','95','28302.04',['2','3','4','5'])['grossUpperINR'],'301.52')
        with self.assertRaisesRegex(ValueError,'COST_LIMIT'):
            x['reconcile']('277.52','10','95','28302.04',['900','3','4','5'])

    def test_simplified_cost_and_stale_preflight(self):
        row=x['reconcile']('277.52','10','95','28302.04',['14'])
        self.assertEqual(row['grossUpperINR'],'301.52')
        with self.assertRaisesRegex(ValueError,'COST_LIMIT'):
            x['reconcile']('277.52','100','95','28302.04',['900'])
        with tempfile.TemporaryDirectory() as temp:
            out=Path(temp)
            stale=dict(prior='old',dns='DISABLED',until='2026-12-16T18:59:00+00:00')
            fresh=dict(prior='old',dns='DISABLED',until='2026-12-16T19:15:00+00:00')
            x['save'](out/'preflight.json',stale)
            with patch.dict(x['fresh_preflight'].__globals__,now=lambda:datetime(2026,12,16,19,tzinfo=timezone.utc)):
                self.assertIsNone(x['fresh_preflight'](out,'old'))
                pin=x['sha'](x['encode'](fresh))
                x['save'](out/('preflight-'+pin+'.json'),fresh)
                self.assertEqual(x['fresh_preflight'](out,'old'),fresh)
                self.assertEqual(json.loads((out/'preflight.json').read_bytes()),stale)
                with self.assertRaisesRegex(ValueError,'PREFLIGHT_DRIFT'):
                    x['fresh_preflight'](out,'different')

    def test_execution(self):
        for fail in (False,True):
            with self.subTest(fail=fail),tempfile.TemporaryDirectory() as temp:
                self.exercise(Path(temp),fail)

    def exercise(self,root,fail):
        job=root/'job'
        billing=job/'billing'
        billing.mkdir(parents=True)
        link=dict(body=dict(billingAccountName=account))
        for f,row in [('authority.json',dict(scope=dict(link=link,alert='retained'))),('link.intent',link),
                      ('link.verified',link['body']),('alert.json',dict(name='retained'))]:
            x['save'](billing/f,row)
        manifest=json.loads((a['HERE'].parent/'deployment/four-role/manifest.json').read_text().replace('oldx-staging',a['P']))
        off={k:v['cloudRunServiceTemplate'] for k,v in manifest['services'].items()}
        uids={k:k for k in [*off,'client','publisher']}
        key=a['PROJECT']+'/locations/'+a['REG']+'/keyRings/oldx-c2-h2-signing/cryptoKeys/oldx-c2-attestation-rs256'
        rights=[[r,'cloudkms.cryptoKeyVersions.useToSign',key] for r in off for _ in range(3)]
        plan=dict(privateOff=off,target=dict(uids=uids),rights=rights)
        s=S(root,job,'test',plan)
        s.connect=MagicMock()
        s.sessions=[MagicMock()]
        s.quota=MagicMock()
        s.listing=lambda:[s.collection+'/1']
        s.recipients=MagicMock()
        states=dict(link='',dns='DISABLED')
        writes=[]
        def call(url,method='GET',body=None):
            if method!='GET':
                writes.append(url)
            if url==b['LINK']:
                if body:
                    states['link']=body['billingAccountName']
                return dict(projectId=a['P'],billingEnabled=bool(states['link']),billingAccountName=states['link'])
            if url==b['BILL']+account:
                return dict(name=account,open=True,currencyCode='INR')
            if url==b['TARGET']:
                return dict(name=b['PROJECT']+'/services/'+b['API'],state='ENABLED')
            if url==x['DNS']:
                return dict(name=b['PROJECT']+'/services/dns.googleapis.com',state=states['dns'])
            if url in (x['DNS']+':enable',x['DNS']+':disable'):
                states['dns']='ENABLED' if url.endswith(':enable') else 'DISABLED'
                return dict(name='operations/test',done=True)
            if url==b['BUDGET']+s.collection+'/1':
                return dict(b['budget_spec']('retained'),name=s.collection+'/1')
            if url.endswith('policytroubleshooter.googleapis.com'):
                return dict(state='ENABLED')
            raise AssertionError(url)
        s.call=call
        def observed(session,spec,reason):
            if fail:
                raise ValueError('SIMULATED_STOP')
            return dict(status=200,value=dict(etag='test',name=a['SUB'] if 'subnetworks' in spec['url'] else a['VPC'],
                privateIpGoogleAccess=True,network=a['COMPUTE']+'/global/networks/'+a['VPC'],autoCreateSubnetworks=False))
        s.quota.post.return_value.__enter__.return_value.status_code=200
        s.quota.post.return_value.__enter__.return_value.json.return_value={'overallAccessState':'DENIED'}
        req=dict(queries=s.queries,billingInverse=x['sha'](x['encode'](dict(method='PUT',url=b['LINK'],body=dict(billingAccountName='')))))
        args=(s,req,{'dnsService':dict(value=dict(state='DISABLED'))},'old')
        with patch.dict(a,observe=observed),patch('signal.alarm'),patch('builtins.print'),patch.dict(
             x['execute'].__globals__,now=lambda:datetime(2026,12,16,19,tzinfo=timezone.utc),costs=lambda:{}),patch(
             'builtins.input',side_effect=lambda prompt:prompt.split('type ')[1].split(' or')[0]):
            if fail:
                with self.assertRaisesRegex(ValueError,'SIMULATED_STOP'):
                    x['execute'](*args)
            else:
                x['execute'](*args)
                self.assertEqual(s.quota.post.call_count,12)
            x['execute'](*args)
        self.assertEqual(writes,[b['LINK'],x['DNS']+':enable',x['DNS']+':disable',b['LINK']])
        self.assertEqual(states,dict(link='',dns='DISABLED'))
        self.assertTrue((root/'unlinked.json').exists())


unittest.main()
