"""New audit transport and retained event cases. No provider or owner I/O."""
from copy import deepcopy
from pathlib import Path
import runpy
import tempfile
import unittest

a=runpy.run_path(str(Path(__file__).with_name('step05-mvp-audit-only.py')))
a['dispatch'].__globals__['now']=lambda:a['m']['START']
pairs=[('roles/owner','user:owner'),*list(a['b']['PAIRS'].items())[:8]]
before=dict(etag='old',version=3,bindings=[dict(role=r,members=[v]) for r,v in pairs])
change=a['prior']['change'](before)


class Fake:
    def __init__(self):
        self.state=deepcopy(before)
        self.writes=0

    def post(self,url,json,timeout,allow_redirects):
        assert not allow_redirects
        if url==a['SET']:
            assert json['updateMask']=='auditConfigs,etag' and json['policy']['etag']==self.state['etag']
            self.writes+=1
            self.state=dict(deepcopy(json['policy']),etag='new'+str(self.writes))
            self.state['auditConfigs'].reverse()
            for row in self.state['auditConfigs']:
                row['auditLogConfigs'].reverse()
        else:
            assert url==a['READ'] and json=={'options':{'requestedPolicyVersion':3}}
        return type('Response',(),dict(status_code=200,json=lambda response:deepcopy(self.state)))()


class Audit(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)
        self.session=Fake()

    def test_exact_once_and_restore(self):
        a['dispatch'](self.session,self.path,before,change,{},False)
        after=a['reconcile'](self.session,self.path,before,change)
        self.assertEqual(after['bindings'],before['bindings'])
        self.assertEqual(after['auditConfigs'],[dict(service='iam.googleapis.com',
              auditLogConfigs=[dict(logType='DATA_READ'),dict(logType='ADMIN_READ')])])
        inverse=a['reverse'](before,after)
        out=self.path/'reverse'
        out.mkdir()
        a['dispatch'](self.session,out,after,inverse,{},True)
        restored=a['reconcile'](self.session,out,after,inverse)
        self.assertEqual(restored['auditConfigs'],[])
        self.assertEqual(self.session.writes,2)

    def test_stale_or_mutated(self):
        self.session.state['etag']='drift'
        with self.assertRaisesRegex(ValueError,'FRESH_ETAG'):
            a['dispatch'](self.session,self.path,before,change,{},False)
        altered=deepcopy(change)
        altered['policy']['bindings']=[]
        with self.assertRaisesRegex(ValueError,'WRITE_SCOPE'):
            a['dispatch'](self.session,self.path,before,altered,{},False)
        self.assertEqual(self.session.writes,0)

    def test_lost_response_never_replayed(self):
        a['save'](self.path/'intent.json',dict(request=change))
        with self.assertRaisesRegex(ValueError,'AMBIGUOUS'):
            a['reconcile'](self.session,self.path,before,change)
        with self.assertRaises(FileExistsError):
            a['dispatch'](self.session,self.path,before,change,{},False)
        self.assertEqual(self.session.writes,0)

    def test_provider_does_not_imply_trust(self):
        r,v=pairs[1]
        row=dict(caller=a['MANAGER'],service='cloudresourcemanager.googleapis.com',method='SetIamPolicy',
                 target='projects/'+a['N'],delta=[dict(role=r,member=v,action='ADD')],entryHash='sample',
                 code=0,delegation=False)
        rows=[row,dict(row,delta=[],code=10),dict(row,caller='other@system.gserviceaccount.com'),
              dict(row,target='projects/different'),dict(row,delegation=True),dict(row,code=7)]
        result=a['classify'](rows,before,'owner')
        self.assertEqual([e['outcome'] for e in result['rows'][:2]],['agentGrant','failedNoDelta'])
        self.assertEqual(result['unmatched'],[2,3,4,5])
        self.assertFalse(result['credentialClosureVerified'])


class Boundary(unittest.TestCase):
    def test_no_old_recipient(self):
        checks={'closed'+str(i):True for i in range(8)}
        checks.update(sourcePrivate=True,policyUnchanged=True)
        doc=dict(checks=checks,requests=dict(sourceBucket=dict(hash=a['digest']({}))))
        member=a['m']['packet']['MEMBER']
        grants=[dict(addOnly=dict(members=[member])) for _ in range(3)]
        packet=dict(priorPolicy=a['digest'](before),grants=grants,oneBuild=dict(body=dict(
            serviceAccount='projects/'+a['P']+'/serviceAccounts/'+member.split(':')[1])))
        result=a['build_boundary'](doc,before,{},packet)
        self.assertEqual(result['priorAccounts'],8)
        self.assertFalse(result['effectiveIsolationVerified'])
        grants[0]['addOnly']['members']=[a['TEMP']['issuer'][1]]
        with self.assertRaisesRegex(ValueError,'BUILDER_SCOPE'):
            a['build_boundary'](doc,before,{},packet)


unittest.main()
