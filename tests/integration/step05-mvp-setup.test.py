import contextlib
import io
import json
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

    def evidence(self):
        old=dict(p,script=x['ORIGINAL'])
        root=self.runbook.folder
        def put(name,value):
            (root/name).write_text(json.dumps(value))
        put('consent.json',old)
        h=x['digest'](old)
        put('approval.json',dict(phrase='APPROVE 1-3 AND RECOVERY '+h[:16],sha256=h))
        put('link.intent',rows[0])
        put('link.verified',dict(rows[0]['body'],billingEnabled=True))
        put('alert.json',dict(name=p['alert']))
        put('enable.intent',rows[1])
        put('enable.response',dict(name='ops/123'))
        put('enable.verified',dict(name='ops/123',done=True))
        for api in rows[1]['body']['serviceIds']:
            put(api+'.state',dict(state='ENABLED',name='projects/'+x['N']+'/services/'+api))
        agents=[dict(role=k,members=[x['PAIRS'][k]]) for k in x['BASE_ROLES']]
        agents.append(dict(role='roles/editor',members=[x['EDITOR'][1]]))
        put('api-agents.json',dict(etag='old',bindings=[dict(role='roles/owner',members=['user:example'])]+agents))
        put('unlink.intent',old['unlink'])
        put('unlinked',dict(projectId=x['P'],billingEnabled=False))
        scope=x['checkpoint'].__globals__
        with patch.dict(scope,POLICY_PIN=x['sha'](root/'api-agents.json')):
            return dict(x['checkpoint'](root,r),correction='mock')

    def test_recovery_bound(self):
        self.evidence()
        root=self.runbook.folder
        self.enterContext(patch.dict(x['checkpoint'].__globals__,POLICY_PIN=x['sha'](root/'api-agents.json')))
        for f in ['unlinked','enable.verified','compute.googleapis.com.state','approval.json']:
            with self.subTest(f=f):
                prev=(root/f).read_bytes()
                (root/f).unlink()
                with self.assertRaises(ValueError):
                    x['checkpoint'](root,r)
                (root/f).write_bytes(prev)
        (root/'unlinked').write_text(json.dumps(dict(projectId=x['P'],billingEnabled=True)))
        with self.assertRaises(ValueError):
            x['checkpoint'](root,r)
        self.evidence()
        (root/(rows[2]['name']+'.intent')).touch()
        with self.assertRaises(ValueError):
            x['checkpoint'](root,r)

    def test_reject_wrong_pairs_and_drift(self):
        evidence=self.resumed()
        root=self.runbook.folder
        policy=json.loads((root/'api-agents.json').read_bytes())
        for bad in [dict(role='roles/editor',members=[x['GOOGLE']]),
                    dict(role=x['IGM'],members=[x['GOOGLE'].replace(x['N'],'123')]),
                    dict(role=x['IGM'],members=[x['GOOGLE']],condition={}),
                    dict(role='roles/compute.serviceAgent',members=[x['GOOGLE']])]:
            with self.assertRaises(ValueError):
                x['classify'](dict(bindings=[policy['bindings'][0],bad]),'example')
        self.runbook.packet=x['remainder'](r,t,Decimal('80'),evidence)
        policy['bindings'].pop()
        policy['bindings'].pop()
        with patch.object(self.runbook,'call',return_value=policy) as call,self.assertRaises(ValueError):
            self.runbook.execute()
        self.assertEqual(call.call_count,1)
        self.assertFalse((root/'before.json').exists())

    def test_one_editor_write(self):
        evidence=self.evidence()
        root=self.runbook.folder
        before=json.loads((root/'api-agents.json').read_bytes())
        before['etag']='fresh'
        before['auditConfigs']=evidence['audit']
        after=dict(before,bindings=before['bindings'][:-1],etag='after')
        writes=[]
        def mock(url,method='GET',body=None):
            if url.endswith(':setIamPolicy'):
                writes.append(body)
                return after
            if url.endswith('entries:list'):
                return dict(entries=[dict(timestamp='now',protoPayload=dict(
                    methodName='ServiceUsage.BatchEnableServices',serviceName='serviceusage.googleapis.com'))])
            if url.startswith(m['CRM']):
                return after if writes else before
            return {}
        self.runbook.call=mock
        def approve(prompt):
            return 'CHECK' if 'Type CHECK' in prompt else prompt.split('type ')[1].split(' :')[0]
        with patch('builtins.input',side_effect=approve):
            self.runbook.correct(evidence)
        self.runbook.correct(evidence)
        self.assertEqual(writes,[dict(policy=dict(after,etag='fresh'),updateMask='bindings,etag')])
        self.assertEqual(len(before['bindings']),7)
        self.assertTrue((root/'editor.verified').exists())

    def test_dependency_or_missing_history_stops(self):
        for response in [dict(bindings=[1]),dict(keys=[1]),{},dict(entries=[
                dict(timestamp='now',protoPayload=dict(methodName='instances.insert',serviceName='compute.googleapis.com'))])]:
            with patch.object(self.runbook,'call',return_value=response),self.assertRaises(ValueError):
                self.runbook.dependencies()

    def test_exact_delta(self):
        self.evidence()
        before=json.loads((self.runbook.folder/'api-agents.json').read_bytes())
        for change in [dict(condition={}),dict(members=[x['GOOGLE']]),dict(members=[x['EDITOR'][1],x['GOOGLE']])]:
            with patch.dict(before['bindings'][-1],change),self.assertRaises(ValueError):
                x['removal'](before,'example')
        with patch.dict(before,etag=''),self.assertRaises(ValueError):
            x['removal'](before,'example')
        clean=x['removal'](before,'example')['policy']
        for role,member in x['RELEASE'].items():
            with self.assertRaises(ValueError):
                x['compare_clean'](dict(clean,bindings=clean['bindings']+[dict(role=role,members=[member])]),clean,'example')
        with self.assertRaises(ValueError):
            x['compare_clean'](before,clean,'example')

    def resumed(self):
        root=self.runbook.folder
        original=self.evidence()
        original.pop('correction')
        self.enterContext(patch.dict(x['checkpoint'].__globals__,POLICY_PIN=x['sha'](root/'api-agents.json')))
        clean=json.loads((root/'api-agents.json').read_bytes())
        clean['bindings'].pop()
        change=dict(prior=original,script=x['PREVIOUS'],removeOnly=x['EDITOR'],request=dict(policy=clean))
        x['save'](root/'editor.intent',change)
        x['save'](root/'editor.approval',dict(sha256=x['digest'](change)))
        x['save'](root/'editor.verified',clean)
        ev=dict(original,readback=x['digest'](clean),correction=x['sha'](root/'editor.intent'))
        old=dict(x['continuation'](r,t,Decimal('80'),ev),script=x['PREVIOUS'])
        folder=root/'continue-7668045174'
        folder.mkdir()
        def put(name,v):
            x['save'](folder/name,v)
        put('consent.json',old)
        h=x['digest'](old)
        put('approval.json',dict(phrase='APPROVE REMAINDER 7668045174 AND RECOVERY '+h[:16],sha256=h))
        for tag in ('before-relink','after-relink'):
            put(tag+'.json',clean)
        put('link.intent',rows[0])
        put('link.verified',dict(rows[0]['body'],billingEnabled=True))
        put('alert.json',dict(name=old['alert']))
        for row,uid in zip(rows[2:5],('123','345',x['BACKEND_UID'])):
            email=row['read'].split('/')[-1]
            account=dict(projectId=x['P'],uniqueId=uid,email=email,name='projects/'+x['P']+'/serviceAccounts/'+email)
            put(row['name']+'.intent',row)
            put(row['name']+'.response',account)
            if uid!=x['BACKEND_UID']:
                put(row['name']+'.verified',account)
        put('unlink.intent',old['unlink'])
        put('unlinked',dict(projectId=x['P'],billingEnabled=False))
        return x['resume_checkpoint'](root,r)

    def test_backend_binding(self):
        self.assertEqual(self.resumed()['accounts'][x['PRESERVE'][-1]],x['BACKEND_UID'])
        root=self.runbook.folder
        folder=root/'continue-7668045174'
        path=folder/(x['PRESERVE'][-1]+'.response')
        data=json.loads(path.read_bytes())
        for field in ('email','name','uniqueId','projectId'):
            path.write_text(json.dumps({**data,field:'123456'}))
            with self.subTest(field=field),self.assertRaises(ValueError):
                x['resume_checkpoint'](root,r)
        path.write_text(json.dumps(data))
        (folder/'unlinked').unlink()
        with self.assertRaises(ValueError):
            x['resume_checkpoint'](root,r)

    def test_get_backoff(self):
        row=rows[5]
        error=x['ReadStatus']
        with patch('time.sleep') as sleep,patch('random.random',return_value=.25),patch.object(
                self.runbook,'call',side_effect=[error(404),error(503),{'ok':True}]) as call:
            self.assertTrue(self.runbook.observe(row,row['read'])['ok'])
            self.assertEqual([c.args[0] for c in sleep.call_args_list],[1.25,2.25])
            self.assertTrue(all(c.args==(row['read'],) for c in call.call_args_list))
        with patch.object(self.runbook,'call',side_effect=error(403)) as call,self.assertRaises(error):
            self.runbook.observe(row,row['read'])
        self.assertEqual(call.call_count,1)
        with patch('time.sleep') as sleep,patch.object(self.runbook,'call',side_effect=error(404)),self.assertRaises(TimeoutError):
            self.runbook.observe(row,row['read'],seconds=.5)
        sleep.assert_not_called()

    def test_acks_and_write_failure(self):
        from unittest.mock import Mock
        session=Mock()
        self.runbook.session=session
        session.request.return_value=Mock(status_code=204,content=b'')
        self.assertEqual(self.runbook.call(rows[-1]['url'],'POST',{}),{})
        session.request.return_value=Mock(status_code=503)
        with self.assertRaises(ValueError):
            self.runbook.call(x['IAM'],'POST',rows[5]['body'])
        self.assertEqual(session.request.call_count,2)

    def test_operation_scopes_and_pending_key(self):
        db=next(row for row in rows if row['name']=='database')
        for row,op,part in ((rows[8],'one','/global/operations/one'),
                            (rows[9],'two','/regions/asia-south1/operations/two'),
                            (db,'projects/'+x['P']+'/databases/(default)/operations/three','/operations/three')):
            start=dict(name=op,status='RUNNING')
            end=dict(name=op,status='DONE',done=True)
            with patch.object(self.runbook,'call',side_effect=[start,end]) as read,patch('time.sleep'):
                self.assertEqual(self.runbook.wait(row,start),end)
                self.assertTrue(all(c.args[0].endswith(part) for c in read.call_args_list))
        key=rows[-2]
        with patch.object(self.runbook,'call',side_effect=[{'state':'PENDING_GENERATION'},{'state':'ENABLED'}]),patch('time.sleep'):
            status=self.runbook.observe(key,key['read']+'/cryptoKeyVersions/1',lambda k:k['state']=='PENDING_GENERATION')
            self.assertEqual(status['state'],'ENABLED')

    def test_failed_operation_and_wrong_uid(self):
        network=rows[8]
        with self.assertRaises(ValueError):
            self.runbook.wait(network,dict(name='operation',status='DONE',error={'code':409}))
        row=rows[5]
        email=row['read'].split('/')[-1]
        account=dict(projectId=x['P'],uniqueId='123',email=email,name='projects/'+x['P']+'/serviceAccounts/'+email)
        self.runbook.uids=set()
        with patch.object(self.runbook,'call',return_value=dict(account,uniqueId='456')) as read,self.assertRaises(ValueError):
            self.runbook.confirm(row,account)
        self.assertEqual(read.call_count,1)

    def test_success(self):
        self.runbook.packet=x['remainder'](r,t,Decimal('80'),self.resumed())
        self.runbook.folder=self.runbook.folder/'continuation'
        self.runbook.folder.mkdir()
        calls=[]
        created={}
        def mock(url,method='GET',body=None,absent=False,timeout=25):
            if absent:
                return
            if method=='POST' and url.endswith(':getIamPolicy'):
                policy=json.loads((self.runbook.folder.parent/'editor.verified').read_bytes())
                if calls:
                    policy['bindings'] += [dict(role=k,members=[v]) for k,v in x['LAZY'].items()]
                return policy
            if method!='GET':
                row=self.runbook.packet['requests'][len(calls)]
                self.assertEqual((url,body),(row['url'],row['body']))
                calls.append(url)
                obj=dict(body)
                email=row['read'].split('/')[-1]
                obj.update(billingEnabled=True,uniqueId=str(len(calls)),email=email,projectNumber=x['N'],
                           projectId=x['P'],createTime='time',timeCreated='time',id='456')
                obj.setdefault('name','projects/'+row['read'].split('/projects/')[-1])
                created[row['read']]=obj
                if row['name'] in ('network','subnet'):
                    return dict(name='operation',status='DONE',targetId='456')
                if row['name']=='database':
                    return dict(name=obj['name']+'/operations/1',done=True)
                return {} if row['name']=='auth' else obj
            if not calls:
                return {}
            if url.endswith('/global/networks'):
                return dict(items=[dict(name='oldx-c2-staging-private-vpc')])
            if url.endswith('Versions/1'):
                return dict(state='ENABLED',algorithm='RSA_SIGN_PKCS1_2048_SHA256',
                            protectionLevel='SOFTWARE',name='projects/'+url.split('/projects/')[-1])
            return created[url]
        self.runbook.call=mock
        with patch('builtins.input',side_effect=['ALERT VERIFIED','VERIFIED','MONITORED']):
            self.runbook.execute()
        self.assertEqual(calls,[i['url'] for i in [rows[0]]+rows[5:]])
        self.assertEqual(len(calls),15)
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
        self.runbook.packet=x['remainder'](r,t,Decimal('80'),self.resumed())
        self.runbook.deadlines[1]=t
        with self.assertRaises(ValueError):
            self.runbook.execute()


if __name__=='__main__':
    unittest.main()
