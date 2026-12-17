import copy,runpy,unittest
from datetime import timedelta
from pathlib import Path
m=runpy.run_path(str(Path(__file__).with_name('step05-mvp-candidate-iam.py')))
P,N=m['P'],m['N']
PROJECT='projects/'+P

class CandidateIamTest(unittest.TestCase):
    def fixture(self):
        uids={k:str(100000000000000000000+i) for i,k in enumerate(m['ACTORS'])}
        target=dict(project=P,number=N,uids=uids,run='r'+'a'*24,
                    activation='step05/activation/'+'b'*32+'.json',
                    fixture='step05/v2/synthetic/'+'c'*32+'.webp')
        act='projects/_/buckets/'+P+'-step05-v2-'+N+'/objects/'+target['activation']
        pic='projects/_/buckets/'+P+'-step05-fixtures-'+N+'/objects/'+target['fixture']
        key=PROJECT+'/locations/asia-south1/keyRings/oldx-c2-h2-signing/cryptoKeys/oldx-c2-attestation-rs256'
        rights=[]
        def add(role,perm,res):rights.append([uids[role],perm,res])
        for obj in (act,pic):add('publisher','storage.objects.create',obj)
        add('backend','storage.objects.get',pic)
        for r in m['SERVICES']:
            add(r,'storage.objects.get',act)
            for secret in ['config','trust']+(['cursor'] if r=='backend' else []):
                add(r,'secretmanager.versions.access',PROJECT+'/secrets/oldx-step05-v2-'+secret)
        for f,t in [('client','mediator'),('mediator','gateway'),('gateway','backend'),
                    ('gateway','reader'),('backend','reader'),('mediator','backend'),('reader','backend')]:
            add(f,'run.routes.invoke',PROJECT+'/locations/asia-south1/services/'+m['SERVICES'][t])
        add('gateway','cloudkms.cryptoKeyVersions.useToSign',key)
        for p in ('get','viewPublicKey'):add('reader','cloudkms.cryptoKeyVersions.'+p,key)
        plan=dict(target=target,rights=rights)
        policies={g['policy']:dict(etag='original',version=1) for g in m['required'](plan)}
        policies[PROJECT]['bindings']=[dict(role='roles/owner',members=['user:owner@example.invalid'])]
        definitions={k:dict(name=v['suggestedRole'],stage='GA',includedPermissions=v['permissions'])
                     for k,v in m['role_requirements']().items()}
        start=m['now']().replace(microsecond=0)
        return plan,policies,definitions,start,start+timedelta(hours=1)

    def test_exact_deltas_inverse(self):
        plan,policies,defs,start,end=self.fixture()
        changes=m['compile_changes'](plan,policies,defs,start,end)
        self.assertEqual(len(changes),11)
        self.assertEqual(sum(len(m['ROLES'][g['kind']]) for g in m['required'](plan)),34)
        for res,row in changes.items():
            post=copy.deepcopy(row['after'])
            post['etag']='after'
            inverse=m['inverse'](row,post,post)
            restored=inverse if row['api']['writeMethod']=='PUT' else inverse['policy']
            self.assertEqual(restored['etag'],'after')
            self.assertEqual(restored['bindings'],row['before'].get('bindings',[]))
            for b in row['added']:
                self.assertIn('request.time < timestamp',b['condition']['expression'])
                if res.startswith('projects/_/buckets/'):
                    self.assertIn('/objects/',b['condition']['expression'])
            drift=copy.deepcopy(post);drift['etag']='other'
            with self.assertRaisesRegex(ValueError,'IAM_CONCURRENT_CHANGE'):
                m['inverse'](row,post,drift)

    def test_reject_broad_and_expired(self):
        plan,policies,defs,start,end=self.fixture()
        altered=copy.deepcopy(defs)
        altered['ObjectGet']['includedPermissions'].append('storage.objects.list')
        with self.assertRaisesRegex(ValueError,'IAM_ROLE_DRIFT'):
            m['compile_changes'](plan,policies,altered,start,end)
        with self.assertRaisesRegex(ValueError,'IAM_WINDOW'):
            m['compile_changes'](plan,policies,defs,start-timedelta(hours=2),start-timedelta(hours=1))
        altered=copy.deepcopy(plan);altered['rights'].pop()
        with self.assertRaisesRegex(ValueError,'IAM_CONTRACT'):
            m['compile_changes'](altered,policies,defs,start,end)
        policies[PROJECT]['bindings'].append(dict(role='roles/editor',members=[m['member']('client')]))
        with self.assertRaisesRegex(ValueError,'IAM_EXISTING_ACTOR_REVIEW'):
            m['compile_changes'](plan,policies,defs,start,end)

class CandidateIamRunnerTest(CandidateIamTest):
    def test_apply_and_recover(self):
        import tempfile
        plan,policies,defs,start,end=self.fixture()
        changes=m['compile_changes'](plan,policies,defs,start,end)
        pin=m['h']['sha'](m['h']['encode'](changes))
        self.assertEqual(changes,m['approved_changes'](plan,policies,defs,start,end,pin))
        with tempfile.TemporaryDirectory() as tmp:
            class Fake:
                out=Path(tmp)
                state={row['api']['read']:copy.deepcopy(row['before']) for row in changes.values()}
                writes=0
                def call(self,url,method,body):
                    return copy.deepcopy(self.state[url])
                def write(self,label,url,method,body):
                    m['h']['save'](self.out/(label+'.intent'),dict(url=url,method=method,body=body))
                    row=next(v for v in changes.values() if v['api']['write']==url)
                    result=copy.deepcopy(body if method=='PUT' else body['policy'])
                    self.writes+=1
                    result['etag']='etag-'+str(self.writes)
                    self.state[row['api']['read']]=result
                    m['h']['save'](self.out/(label+'.response'),result)
                    return copy.deepcopy(result)
            session=Fake()
            with self.assertRaisesRegex(ValueError,'IAM_APPROVAL_DRIFT'):
                m['apply_policies'](session,changes,'0'*64,end)
            self.assertEqual(session.writes,0)
            m['apply_policies'](session,changes,pin,end)
            self.assertEqual(session.writes,11)
            with self.assertRaisesRegex(ValueError,'IAM_NO_REPLAY'):
                m['apply_policies'](session,changes,pin,end)
            self.assertEqual(m['restore_policies'](session,changes,pin,end),[])
            self.assertEqual(session.writes,22)
            self.assertEqual(m['restore_policies'](session,changes,pin,end),[])
            self.assertEqual(session.writes,22)
            for row in changes.values():
                self.assertTrue(m['restored_policy'](row['before'],session.state[row['api']['read']]))

    def test_ambiguous_write_no_replay(self):
        import tempfile
        plan,policies,defs,start,end=self.fixture()
        changes=m['compile_changes'](plan,policies,defs,start,end)
        pin=m['h']['sha'](m['h']['encode'](changes))
        resource,row=sorted(changes.items())[0]
        with tempfile.TemporaryDirectory() as tmp:
            class Fake:
                out=Path(tmp)
                def call(self,url,method,body):
                    result=copy.deepcopy(row['after'])
                    result['etag']='unknown'
                    return result
                def write(self,*args):
                    raise AssertionError('must not replay or undo uncertain effect')
            session=Fake()
            api=row['api']
            m['h']['save'](session.out/'candidate-iam-00.intent',dict(
                url=api['write'],method=api['writeMethod'],body=row['writeBody']))
            self.assertEqual(m['restore_policies'](session,changes,pin,end),
                [dict(resource=resource,reason='IAM_WRITE_UNRESOLVED')])

class ProbePreparationTest(CandidateIamTest):
    def test_role_and_job_requests(self):
        plan,_,defs,start,end=self.fixture()
        rows=m['role_requirements']()
        existing={v['suggestedRole']:None for v in rows.values()}
        existing[rows['Invoke']['suggestedRole']]=defs['Invoke']
        support={p:'SUPPORTED' for v in rows.values() for p in v['permissions']}
        requests=m['role_create_requests'](support,existing)
        self.assertEqual(len(requests),7)
        self.assertNotIn('Invoke',requests)
        support['storage.objects.get']='NOT_SUPPORTED'
        with self.assertRaisesRegex(ValueError,'CUSTOM_ROLE_SUPPORT'):
            m['role_create_requests'](support,existing)
        manifest=__import__('json').loads((Path(__file__).resolve().parents[1]/'deployment/four-role/manifest.json').read_bytes())
        spec=copy.deepcopy(manifest['services']['reader']['cloudRunServiceTemplate'])
        spec['spec']['template']['spec']['containers'][0]['image']='asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/oldx-c2-kms-reader@sha256:'+'a'*64
        plan['privateOff']={'reader':spec}
        job=m['probe_job'](plan,'client','off-health',m['now']()+timedelta(minutes=5))
        task=job['body']['template']['template']
        self.assertEqual(task['serviceAccount'],m['member']('client').split(':')[1])
        self.assertEqual(task['maxRetries'],0)
        self.assertEqual(task['vpcAccess']['egress'],'ALL_TRAFFIC')
        self.assertFalse(job['executionAllowed'])
        self.assertEqual(len(task['containers']),1)
        denied=m['probe_job'](plan,'client','denied-create',m['now']()+timedelta(minutes=5))
        self.assertEqual(denied['mode'],'denied-create')
        self.assertFalse(denied['executionAllowed'])
        import base64
        raw=(Path(__file__).resolve().parents[1]/'tests/integration/fixtures/step05-synthetic-32x24.webp').read_bytes()
        publication=dict(base64=base64.b64encode(raw).decode(),sha256=m['h']['sha'](raw))
        fixture=m['probe_job'](plan,'publisher','fixture-create',m['now']()+timedelta(minutes=5),publication=publication)
        self.assertEqual(fixture['actor'],'publisher')
        with self.assertRaisesRegex(ValueError,'PROBE_ACTOR'):
            m['probe_job'](plan,'client','fixture-create',m['now']()+timedelta(minutes=5),publication=publication)

        with self.assertRaisesRegex(ValueError,'PROBE_ACTOR'):
            m['probe_job'](plan,'client','storage-read',m['now']()+timedelta(minutes=5))
        with self.assertRaisesRegex(ValueError,'PROBE_WINDOW'):
            m['probe_job'](plan,'client','off-health',m['now']()-timedelta(seconds=1))

class ProbeLifecycleTest(CandidateIamTest):
    def test_owned_job_run_reuse_retire(self):
        import tempfile,json
        plan,_,_,start,end=self.fixture()
        manifest=json.loads((Path(__file__).resolve().parents[1]/'deployment/four-role/manifest.json').read_bytes())
        spec=copy.deepcopy(manifest['services']['reader']['cloudRunServiceTemplate'])
        spec['spec']['template']['spec']['containers'][0]['image']='asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/oldx-c2-kms-reader@sha256:'+'a'*64
        plan['privateOff']={'reader':spec}
        deadline=m['now']()+timedelta(minutes=5)
        first=m['probe_job'](plan,'client','off-health',deadline)
        second=m['probe_job'](plan,'backend','off-health',deadline)
        pin=lambda req:m['h']['sha'](m['h']['encode'](req))
        name=first['name']
        url=m['RUN_V2']+name
        with tempfile.TemporaryDirectory() as tmp:
            class Fake:
                out=Path(tmp)
                live=None
                executions={}
                writes=[]
                def call(self,u,method='GET',body=None):
                    if u==url:
                        if self.live is None:raise ValueError('CONTROL_HTTP_404')
                        return copy.deepcopy(self.live)
                    return copy.deepcopy(self.executions[u])
                def write(self,label,u,method,body):
                    m['h']['save'](self.out/(label+'.intent'),dict(url=u,method=method,body=body))
                    self.writes.append(method)
                    if method in ('POST','PATCH') and not u.endswith(':run'):
                        old=self.live or {}
                        self.live=dict(copy.deepcopy(body),name=name,uid='owned-job',
                            etag='job-'+str(len(self.writes)),generation='1',observedGeneration='1',
                            terminalCondition=dict(state='CONDITION_SUCCEEDED'),
                            latestCreatedExecution=old.get('latestCreatedExecution'),
                            executionCount=old.get('executionCount',0))
                        result=copy.deepcopy(self.live)
                    elif method=='POST':
                        ename=name+'/executions/'+name.rsplit('/',1)[1]+'-e'+str(len(self.writes))
                        result=dict(name=ename,uid='execution-'+str(len(self.writes)),job=name,
                            taskCount=1,parallelism=1,completionTime='settled',succeededCount=1,
                            template=copy.deepcopy(self.live['template']['template']))
                        self.executions[m['RUN_V2']+ename]=copy.deepcopy(result)
                        self.live['latestCreatedExecution']=dict(name=ename,completionTime='settled')
                        self.live['executionCount']+=1
                    else:
                        result=dict(uid=self.live['uid'],deleteTime='deleted')
                        self.live=None
                    op=dict(name=PROJECT+'/locations/asia-south1/operations/mock',done=True,response=result)
                    m['h']['save'](self.out/(label+'.response'),op)
                    return op
            session=Fake()
            with self.assertRaisesRegex(ValueError,'JOB_APPROVAL_DRIFT'):
                m['run_probe_job'](session,first,'0'*64,0,end)
            self.assertEqual(session.writes,[])
            one=m['run_probe_job'](session,first,pin(first),0,end)
            self.assertFalse(one['probeResultsVerified'])
            two=m['run_probe_job'](session,second,pin(second),1,end,one)
            self.assertEqual(two['job']['uid'],one['job']['uid'])
            self.assertEqual(session.writes,['POST','POST','PATCH','POST'])
            ename=one['execution']['name'].rsplit('/',1)[1]
            payload=json.loads(first['body']['template']['template']['containers'][0]['args'][-1])
            output=dict(actor='client',subject=payload['target']['uids']['client'],mode='off-health',
                        rows=[dict(role='mediator',http=200,sha256='a'*64,state='OFF',productReady=False)],
                        writeProbesRun=False,journeyRun=False,independentObservationRequired=True)
            entry=dict(resource=dict(type='cloud_run_job',labels=dict(project_id=P,location='asia-south1',
                          job_name=name.rsplit('/',1)[1])),labels=dict(execution_name=ename,task_index='0',task_attempt='0'),
                       logName='projects/'+P+'/logs/run.googleapis.com%2Fstdout',insertId='mock-log',jsonPayload=output)
            logs=dict(entries=[entry])
            receipt=m['verify_probe_log'](one,logs)
            self.assertTrue(receipt['probeResultsVerified'])
            self.assertFalse(receipt['independentStateVerified'])
            self.assertFalse(receipt['hostedJourneyVerified'])
            bad=copy.deepcopy(logs)
            bad['entries'][0]['labels']['execution_name']='wrong-execution'
            with self.assertRaisesRegex(ValueError,'PROBE_LOG_IDENTITY'):
                m['verify_probe_log'](one,bad)
            bad=copy.deepcopy(logs)
            bad['entries'][0]['jsonPayload']['rows'][0]['role']='backend'
            with self.assertRaisesRegex(ValueError,'PROBE_UNEXPECTED_RESULT'):
                m['verify_probe_log'](one,bad)
            with self.assertRaisesRegex(ValueError,'PROBE_LOG_COVERAGE'):
                m['verify_probe_log'](one,dict(entries=[]))
            with self.assertRaisesRegex(ValueError,'PROBE_LOG_COVERAGE'):
                m['verify_probe_log'](one,dict(entries=[entry,entry]))
            self.assertIn('labels.execution_name="'+ename+'"',m['probe_log_request'](one)['filter'])

            with self.assertRaisesRegex(ValueError,'JOB_COLLISION'):
                m['run_probe_job'](session,first,pin(first),2,end)
            with self.assertRaisesRegex(ValueError,'JOB_TASK|JOB_RETIRE_DRIFT'):
                m['retire_probe_job'](session,one,2,end)
            m['retire_probe_job'](session,two,2,end)
            self.assertIsNone(session.live)
            self.assertEqual(session.writes[-1],'DELETE')

if __name__=='__main__':
    unittest.main()
