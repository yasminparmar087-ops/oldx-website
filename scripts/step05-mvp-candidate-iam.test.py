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
                    if label in ('candidate-iam-00','candidate-iam-00-undo'):
                        raise TimeoutError('response lost after commit')
                    m['h']['save'](self.out/(label+'.response'),result)
                    return copy.deepcopy(result)
            session=Fake()
            with self.assertRaisesRegex(ValueError,'IAM_APPROVAL_DRIFT'):
                m['apply_policies'](session,changes,'0'*64,end)
            self.assertEqual(session.writes,0)
            m['apply_policies'](session,changes,pin,end)
            self.assertEqual(session.writes,11)
            self.assertTrue((session.out/'candidate-iam-00.reconciled').is_file())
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
    def test_pre_run_drift_and_independent_failures(self):
        import tempfile,json
        from types import SimpleNamespace
        from unittest.mock import patch,Mock
        name=m['JOB_ROOT']+'step05-probe-r'+'a'*24
        ready=dict(name=name,uid='owned',etag='ready',executionCount=0)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            session=SimpleNamespace(out=root,call=Mock(),write=Mock())
            m['h']['save'](root/'probe-00-ready',ready)
            m['h']['save'](root/'probe-00-create.intent',{})
            fn=m['settle_probes']
            with patch.dict(fn.__globals__,job_readback=lambda request,row,*args:row):
                for change in (dict(etag='different'),dict(executionCount=1),
                               dict(latestCreatedExecution=dict(name='foreign'))):
                    session.call.return_value=dict(ready,**change)
                    with self.assertRaisesRegex(ValueError,'JOB_RECOVERY_DRIFT'):
                        fn(session,[],dict(name=name),m['now']()+timedelta(minutes=2))
                    session.write.assert_not_called()
            for phase,reason in [('execution','JOB_NAME'),('candidate-recovery','JOB_RECOVERY_DRIFT')]:
                m['record_failure'](session,phase,ValueError(reason))
            for phase,reason in [('execution','JOB_NAME'),('candidate-recovery','JOB_RECOVERY_DRIFT')]:
                self.assertEqual(json.loads((root/(phase+'-failure.json')).read_bytes())['reason'],reason)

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
                        result=dict(name=ename,uid='execution-'+str(len(self.writes)),job=name.rsplit('/',1)[1],
                            taskCount=1,parallelism=1,completionTime='settled',succeededCount=1,
                            template=copy.deepcopy(self.live['template']['template']))
                        result['template'].pop('vpcAccess')
                        self.executions[m['RUN_V2']+ename]=copy.deepcopy(result)
                        self.live['latestCreatedExecution']=dict(name=ename.rsplit('/',1)[1],completionTime='settled')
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
                          job_name=name.rsplit('/',1)[1])),labels={'run.googleapis.com/execution_name':ename,
                          'run.googleapis.com/task_index':'0','run.googleapis.com/task_attempt':'0'},
                       logName='projects/'+P+'/logs/run.googleapis.com%2Fstdout',insertId='mock-log',jsonPayload=output)
            logs=dict(entries=[entry])
            receipt=m['verify_probe_log'](one,logs)
            self.assertTrue(receipt['probeResultsVerified'])
            from unittest.mock import Mock
            from types import SimpleNamespace
            pages=Mock(side_effect=[dict(entries=[entry],nextPageToken='a'),
                                    dict(nextPageToken='b'),{}])
            reader=SimpleNamespace(out=Path(tmp),call=pages)
            self.assertEqual(m['collect_probe_log'](reader,one,0,deadline),receipt)
            original=pages.call_args_list[0].args[2]
            for call,token in zip(pages.call_args_list[1:],('a','b')):
                self.assertEqual(call.args[2],dict(original,pageToken=token))
            reader.call=Mock(side_effect=[dict(entries=[entry],nextPageToken='a'),logs])
            with self.assertRaisesRegex(ValueError,'PROBE_LOG_COVERAGE'):
                m['collect_probe_log'](reader,one,1,deadline)
            self.assertFalse((Path(tmp)/'probe-01-log.verified').exists())
            reader.call=Mock(return_value=dict(nextPageToken='cycle'))
            with self.assertRaisesRegex(ValueError,'PROBE_LOG_PAGINATION'):
                m['collect_probe_log'](reader,one,2,deadline)
            from unittest.mock import patch
            with patch('time.sleep') as wait:
                reader.call=Mock(side_effect=[dict(nextPageToken='a'),{},logs])
                self.assertEqual(m['collect_probe_log'](reader,one,3,deadline),receipt)
                self.assertEqual(reader.call.call_args.args[2],original)
                wait.assert_called_once_with(10)
                reader.call=Mock(return_value={})
                with self.assertRaisesRegex(ValueError,'PROBE_LOG_COVERAGE'):
                    m['collect_probe_log'](reader,one,4,deadline,recovery=True)
                self.assertEqual(reader.call.call_count,3)
                self.assertFalse((Path(tmp)/'probe-04-log.verified').exists())
            self.assertFalse(receipt['independentStateVerified'])
            self.assertFalse(receipt['hostedJourneyVerified'])
            bad=copy.deepcopy(logs)
            bad['entries'][0]['labels']['run.googleapis.com/execution_name']='wrong-execution'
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
            self.assertIn('labels."run.googleapis.com/execution_name"="'+ename+'"',m['probe_log_request'](one)['filter'])
            bad=copy.deepcopy(one)
            bad['job']['latestCreatedExecution']['name']='projects/foreign/locations/x/jobs/j/executions/'+ename
            with self.assertRaisesRegex(ValueError,'JOB_NETWORK_PARENT'):m['verify_probe_log'](bad,logs)
            bad=copy.deepcopy(one)
            bad['job']['template']['template']['vpcAccess']['egress']='PRIVATE_RANGES_ONLY'
            with self.assertRaisesRegex(ValueError,'JOB_VPC'):m['verify_probe_log'](bad,logs)

            with self.assertRaisesRegex(ValueError,'JOB_COLLISION'):
                m['run_probe_job'](session,first,pin(first),2,end)
            with self.assertRaisesRegex(ValueError,'JOB_TASK|JOB_RETIRE_DRIFT'):
                m['retire_probe_job'](session,one,2,end)
            # Missing result logs after successful execution leave a receipt,
            # even though the batch has not appended the second Job yet.
            m['settle_probes'](session,[one],second,end)
            self.assertIsNone(session.live)
            self.assertEqual(session.writes[-1],'DELETE')

    def test_pending_recovery(self):
        import tempfile,json
        from types import SimpleNamespace
        plan,_,_,_,end=self.fixture()
        spec=json.loads((Path(__file__).resolve().parents[1]/'deployment/four-role/manifest.json').read_bytes())['services']['reader']['cloudRunServiceTemplate']
        spec['spec']['template']['spec']['containers'][0]['image']='asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/oldx-c2-kms-reader@sha256:'+'a'*64
        plan['privateOff']={'reader':spec}
        req=m['probe_job'](plan,'client','off-health',m['now']()+timedelta(minutes=5))
        name=req['name']
        ename=name+'/executions/owned'
        url=m['RUN_V2']+name
        op=PROJECT+'/locations/asia-south1/operations/known'
        ready=dict(req['body'],name=name,uid='job',generation='1',observedGeneration='1',
                   etag='ready',terminalCondition=dict(state='CONDITION_SUCCEEDED'))
        live=dict(ready,executionCount=1,latestCreatedExecution=dict(name='owned'),etag='after')
        ex=dict(name=ename,uid='ex',etag='pending',job=name,taskCount=1,parallelism=1,
                template=ready['template']['template'])
        operation=dict(name=op,metadata=dict(name=ename,uid='ex'))
        writes=[]
        def call(u):
            if u==url and live.get('deleteTime'):raise ValueError('CONTROL_HTTP_404')
            return {url:live,m['RUN_V2']+ename:ex,m['RUN_V2']+op:operation}[u]
        def write(label,u,method,body):
            writes.append(method)
            if method=='POST':
                self.assertEqual((u,body),(m['RUN_V2']+ename+':cancel',dict(etag='pending')))
                ex.update(cancelledCount=1,completionTime='done')
                live['latestCreatedExecution']['completionTime']='done'
            else:
                self.assertEqual(u,url+'?etag=after')
                live['deleteTime']='deleted'
            return dict(name=op,done=True,response=ex if method=='POST' else live)
        with tempfile.TemporaryDirectory() as tmp:
            session=SimpleNamespace(out=Path(tmp),call=call,write=write)
            for key,value in [('ready',ready),('run.intent',dict(url=url+':run',method='POST',body=dict(etag='ready'))),('run.response',operation)]:
                m['h']['save'](session.out/('probe-00-'+key),value)
            for key,value in [('executionCount',2),('latestCreatedExecution',dict(name='foreign'))]:
                original=live[key]
                live[key]=value
                with self.assertRaisesRegex(ValueError,'JOB_RECOVERY_DRIFT'):
                    m['recover_probe_job'](session,req,0,end)
                live[key]=original
                self.assertFalse(writes)
            ex['uid']='foreign'
            with self.assertRaisesRegex(ValueError,'JOB_EXECUTION_REPLACED'):
                m['recover_probe_job'](session,req,0,end)
            self.assertFalse(writes)
            ex['uid']='ex'
            m['settle_probes'](session,[],req,end)
            self.assertEqual(writes,['POST','DELETE'])
            self.assertFalse(json.loads((session.out/'probe-00-recovery').read_bytes())['acceptance'])


class IntegratedCandidateTest(CandidateIamTest):
    def repair_fixture(self,plan):
        revision='a'*40
        names=['mediator','gateway']
        tags=[plan['privateOff'][r]['spec']['template']['spec']['containers'][0]['image'].split('@')[0]+
              ':'+plan['target']['run']+'-route-'+revision[:12] for r in names]
        build=dict(images=tags,steps=[dict(id='v2-build-'+r) for r in names],
                   options=dict(requestedVerifyOption='VERIFIED'),
                   serviceAccount=PROJECT+'/serviceAccounts/bajuto-step05-build@'+P+'.iam.gserviceaccount.com',
                   source=dict(storageSource=dict(bucket=P+'-step05-v2-'+N,object='step05/build/'+'c'*64+'.tgz',
                       generation='VERIFIED_GENERATION_REQUIRED')))
        release=dict(build=build,revision=revision,routeBaseRevision='b'*40,pinned=plan['target'],archiveSha256='c'*64,
                     executionAllowed=False,services=dict.fromkeys(names),proofs=dict.fromkeys(names),base='retained',
                     targetSha256=m['digest'](plan['target']))
        return release,{tag:dict(manifest=m['digest'](tag),provenance=m['digest']('proof'+tag)) for tag in tags}

    def test_repair_evidence(self):
        import base64,json,tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        sha=m['h']['sha']
        base=b'base'
        job='12345678-1234-1234-1234-123456789abc'
        tags=['asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/'+m['SERVICES'][r]+':tag' for r in m['REPAIR_ROLES']]
        release=dict(base='base@sha256:'+sha(base),build=dict(images=tags))
        blobs={}
        rows=[]
        for tag in tags:
            raw=json.dumps(dict(schemaVersion=2,mediaType='application/vnd.oci.image.manifest.v1+json',
                                layers=[tag],config={'size':1})).encode()
            key='sha256:'+sha(raw)
            blobs[key]=raw
            rows.append(dict(name=tag,digest=key))
        build=dict(id=job,results=dict(images=rows))
        class Registry:
            status_code=200
            def get(self,url,**kw):
                self.content=blobs[url.split('/')[-1]]
                return self
            def __enter__(self):return self
            def __exit__(self,*args):pass
        claim=dict(predicate=dict(runDetails=dict(metadata=dict(invocationId=
            'https://cloudbuild.googleapis.com/v1/projects/'+P+'/locations/asia-south1/builds/'+job))))
        entry=dict(envelope=dict(payload=base64.b64encode(json.dumps(claim).encode()).decode()))
        result=SimpleNamespace(stdout=json.dumps(dict(provenance_summary=dict(provenance=[entry]))).encode())
        api=runpy.run_path(str(Path(__file__).with_name('step05-mvp-provenance.py')))
        verify=runpy.run_path(str(Path(__file__).with_name('step05-mvp-build.py')))['verify_host']
        with tempfile.TemporaryDirectory() as tmp, patch('subprocess.run',return_value=result) as run:
            session=SimpleNamespace(out=Path(tmp),operator='owner',sessions=[Registry()])
            with patch.dict(api['BASE_PINS'],{'manifest.json':sha(base)}),patch('runpy.run_path',return_value=api):
                with self.assertRaisesRegex(ValueError,'BUILD_SUBJECTS'):
                    m['collect_repair_evidence'](session,release,dict(build,results=dict(images=rows[:1])),base,lambda:None)
                m['collect_repair_evidence'](session,release,build,base,lambda:None)
            self.assertEqual(run.call_count,2)
            for k in ('packet.json','source.tgz','intent.json','release.json','accepted.json','build.json'):
                m['h']['save'](session.out/k,build)
            def isolated(cmd,cwd,**kwargs):
                self.assertEqual(cmd[-3:],['route-repair','input','a'*64])
                self.assertEqual(len(list((cwd/'input').glob('*/manifest.json'))),2)
                self.assertTrue((cwd/'input/release.json').exists())
                return SimpleNamespace(returncode=0,stdout=b'{}')
            run.side_effect=isolated
            make=tempfile.TemporaryDirectory
            with patch('tempfile.TemporaryDirectory',side_effect=lambda **kw:make(dir=tmp)):
                verify(session.out,repair_pin='a'*64)

    def test_live_missing_owner(self):
        from types import SimpleNamespace
        with self.assertRaisesRegex(ValueError,'OWNER_INTEGRATION'):
            m['live_batch'](object(),SimpleNamespace(call=lambda:None),object(),None,'a'*64)

    def test_live_submission(self):
        import tempfile
        from types import SimpleNamespace
        plan=self.fixture()[0]
        plan['privateOff']={}
        for role,name in m['SERVICES'].items():
            image='asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/'+name+'@sha256:'+m['digest'](role)
            plan['privateOff'][role]=dict(spec=dict(template=dict(spec=dict(containers=[dict(image=image)]))))
        release,_=self.repair_fixture(plan)
        raw=b'archive'
        archive=m['h']['sha'](raw)
        release['archiveSha256']=archive
        recipe=release['build']
        recipe.update(timeout='900s',queueTtl='60s')
        src=recipe['source']['storageSource']
        src['object']='step05/build/'+archive+'.tgz'
        packet=dict(project=P,region='asia-south1',number=N,operator='owner',account='acct',product=False,
            production=False,archive=archive,release=m['digest'](release),build=recipe,revision=release['revision'],
            routeBaseRevision=release['routeBaseRevision'],correctedRoles=['mediator','gateway'],
            retainedRoles=['reader','backend'],run=plan['target']['run'])
        pin=m['digest'](packet)
        cost=dict(settledGrossINR=1,standbyAndLagINR=1,forecastINR=1,INRperUSD=80,trialRemainingINR=500,
                  settled=True,sameTrial=True,alertsVerified=True,unlinkAuthority=True)
        start=m['now']()
        expiry=start+timedelta(minutes=10)
        job='12345678-1234-1234-1234-123456789abc'
        calls=[]
        class Transport:
            status_code=200
            content=raw
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def json(self):return dict(bucket=src['bucket'],name=src['object'],generation='42')
            def request(self,method,url,**kw):
                calls.append(method)
                selftest.assertIn('ifGenerationMatch=0' if method=='POST' else 'generation=42',url)
                return self
        selftest=self
        def submit(label,url,method,body):
            calls.append(label)
            self.assertEqual(body['source']['storageSource']['generation'],'42')
            self.assertEqual(len(body['images']),2)
            if lost:raise TimeoutError
            session.call=lambda url:dict(body,id=job,projectId=P,status='SUCCESS')
            return dict(metadata=dict(build=dict(id=job)),name='operation')
        for lost in (True,False):
            calls.clear()
            with tempfile.TemporaryDirectory() as tmp:
                folder=Path(tmp).resolve()
                (folder/'source.tgz').write_bytes(raw)
                m['h']['save'](folder/('approval-'+pin+'.json'),packet)
                session=SimpleNamespace(operator='owner',account='acct',out=folder/'out',stop=expiry,
                    sessions=[Transport()],write=submit)
                session.out.mkdir()
                def run():return m['submit_repair'](session,folder,pin,release,start,expiry,lambda:cost)
                with self.assertRaisesRegex(ValueError,'BUILD_WINDOW'):
                    m['submit_repair'](session,folder,pin,release,start,start,lambda:cost)
                if lost:
                    with self.assertRaises(TimeoutError):run()
                else:
                    self.assertEqual(run()['id'],job)
                with self.assertRaises(FileExistsError):run()
                self.assertEqual(calls,['POST','GET','submit'])

    def test_route_packet_and_pair_only(self):
        plan,*_=self.fixture()
        plan.update(privateOff={},additionalChecks=[],dnsAlternative={},journeyChecks=[],negativeChecks=[],recovery={})
        for role in m['SERVICES']:
            name='oldx-c2-kms-reader' if role=='reader' else m['SERVICES'][role]
            image='asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/'+name+'@sha256:'+m['digest'](role)
            plan['privateOff'][role]=dict(spec=dict(template=dict(spec=dict(containers=[dict(image=image)]))))
        release,subjects=self.repair_fixture(plan)
        prior=dict(release,revision=release['routeBaseRevision'])
        off=dict(receipt=m['h']['COMPLETED_OFF_PIN'],billingOffAtCompletion=True,
                 services={r:dict(service=s,uid=r,revision=r+'-off',policy={}) for r,s in plan['privateOff'].items()})
        packet=m['repair_packet'](plan,off,prior,release,'test','test')
        self.assertFalse(packet['executionAllowed'])
        self.assertEqual(len(packet['policyResources']),11)
        self.assertEqual(len(packet['permissions']),26)
        verify=runpy.run_path(str(Path(__file__).with_name('step05-mvp-provenance.py')))['repair_request']
        req=verify(packet,release,'42')
        self.assertEqual(req['source']['storageSource']['generation'],'42')
        images=m['repair_images'](plan,release,subjects)
        for role in ('reader','backend'):
            self.assertEqual(images[role],packet['baseline'][role]['image'])
        for role in ('mediator','gateway'):
            self.assertNotEqual(images[role],packet['baseline'][role]['image'])
        with self.assertRaises(ValueError):
            verify(packet,release,'0')
        with self.assertRaises(ValueError):
            m['repair_images'](plan,release,dict(subjects,reader={}))
        bad=copy.deepcopy(release)
        bad['build']['steps'].append(dict(id='v2-build-reader'))
        with self.assertRaises(ValueError):
            verify(dict(packet,build=bad['build'],release=m['digest'](bad)),bad,'42')

    def test_reconcile_then_recover_on_unknown_access(self):
        import tempfile,json
        from types import SimpleNamespace
        plan,policies,defs,start,end=self.fixture()
        t=plan['target']
        t['kmsSpki']='f'*64
        manifest=json.loads((Path(__file__).resolve().parents[1]/'deployment/four-role/manifest.json').read_bytes())
        plan['privateOff']={}
        for role in m['SERVICES']:
            spec=copy.deepcopy(manifest['services'][role]['cloudRunServiceTemplate'])
            spec['spec']['template']['spec']['serviceAccountName']=m['member'](role).split(':')[1]
            plan['privateOff'][role]=spec
        digest=m['digest']
        changes=m['compile_changes'](plan,policies,defs,start,end)
        cost=dict(settledGrossINR=1,standbyAndLagINR=1,forecastINR=1,INRperUSD=80,trialRemainingINR=500,
                  settled=True,sameTrial=True,alertsVerified=True,unlinkAuthority=True)
        scope=dict(packet=digest(plan),project=P,run=t['run'],start=start,dispatch=end-timedelta(minutes=20),
                   end=end,recoverBy=end+timedelta(hours=1),cost=cost,baselines=dict.fromkeys(m['SERVICES']),
                   definitions=defs,policies=policies,iamHash=digest(changes),requests={})
        account_id='billingAccounts/AAAAAA-BBBBBB-CCCCCC'
        scope.update(account=account_id,link=dict(billingAccountName=account_id),unlink=dict(billingAccountName=''),
                     temporaryDNS=False,roleSupport={},roleChangesHash=digest({}))
        for role,spec in plan['privateOff'].items():
            spec['spec']['template']['spec']['containers'][0]['image']='asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/'+m['SERVICES'][role]+'@sha256:'+digest(role)
        release,subjects=self.repair_fixture(plan)
        scope.update(packet=digest(plan),repairRelease=release,verifiedSubjects=subjects,
            signing=dict(sourceRevision=release['routeBaseRevision'],repairRevision=release['revision']),
            images=m['repair_images'](plan,release,subjects))
        domains='ancestry iam roleContents aliases credentials selectors serviceAgents data custody administration resourceContexts noDrift'
        def effective(phase):
            snapshot=dict(targetSha256=digest(t),phase=phase,rights=plan['rights'],controls=[],
                          unknown=[] if phase=='projected' else ['unresolved'],
                          evidence={k:digest(k) for k in domains.split()})
            return dict(snapshot=snapshot,hash=digest(snapshot))
        steps=[]
        owner=SimpleNamespace(admit=lambda plan:scope,effective=effective,
            settle=lambda *_:steps.append('settle'),retire_candidates_and_data=lambda *_:steps.append('retire'))
        with tempfile.TemporaryDirectory() as tmp:
            class Fake:
                out=Path(tmp)
                account='billingAccounts/AAAAAA-BBBBBB-CCCCCC'
                state={v['api']['read']:copy.deepcopy(v['before']) for v in changes.values()}
                state.update({m['ROLE_API']+d['name']:d for d in defs.values()})
                state[m['h']['b']['BILL']+account_id]=dict(name=account_id,open=True,currencyCode='INR')
                state[m['h']['b']['LINK']]=dict(projectId=P,billingEnabled=False)
                def precheck_recipients(self):steps.append('recipients')
                def wait_link(self,enabled):return self.state[m['h']['b']['LINK']]
                def budget_read(self):steps.append('alert')
                def recover(self,scope):steps.append('unlink')
                writes=[]
                def call(self,url,method='GET',body=None):
                    return copy.deepcopy(self.state[url])
                def write(self,label,url,method,body):
                    m['h']['save'](self.out/(label+'.intent'),dict(url=url,method=method,body=body))
                    if label=='link':
                        steps.append('link')
                        self.state[url]=dict(projectId=P,billingEnabled=True,billingAccountName=account_id)
                        return self.state[url]
                    self.writes.append(label)
                    row=next(v for v in changes.values() if v['api']['write']==url)
                    after=copy.deepcopy(body if method=='PUT' else body['policy'])
                    after['etag']=label
                    self.state[row['api']['read']]=after
                    m['h']['save'](self.out/(label+'.response'),after)
                    return after
            session=Fake()
            session.role_attempt=None
            session.plan=plan
            session.stop=end
            q={k:v['url'] for k,v in m['a']['scope'](plan,session.account).items()}
            session.state.update({q['dnsService']:dict(state='ENABLED'),
                q['vpc']:dict(name=m['a']['VPC'],autoCreateSubnetworks=False),
                q['subnet']:dict(name=m['a']['SUB'],privateIpGoogleAccess=True,
                                network='https://example.invalid/'+PROJECT+'/global/networks/'+m['a']['VPC']),
                q['managedZones']:{},q['responsePolicies']:{},q['policies']:{'nextPageToken':'more'}})
            with self.assertRaisesRegex(ValueError,'DNS_DRIFT'):
                m['candidate_dns'](session)
            session.state[q['policies']]={}
            observer=SimpleNamespace(stop=end)
            with self.assertRaisesRegex(ValueError,'ACCESS_OR_STORAGE_MISMATCH'):
                m['candidate_batch'](session,observer,owner)
            self.assertEqual(len(session.writes),22)
            self.assertEqual(steps,['recipients','link','alert','settle','retire','unlink'])
            for row in changes.values():
                self.assertTrue(m['restored_policy'](row['before'],session.state[row['api']['read']]))
            with self.assertRaises(FileExistsError):
                m['candidate_batch'](session,observer,owner)
            self.assertEqual(len(session.writes),22)

    def test_packaged_routes(self):
        import tempfile,tarfile,io,json
        root=Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'mock.tgz'
            for original in (True,False):
                with tarfile.open(path,'w:gz') as out:
                    for role in ('mediator','gateway'):
                        files={}
                        def add(name,raw):
                            info=tarfile.TarInfo(role+'/'+name)
                            info.size=len(raw)
                            out.addfile(info,io.BytesIO(raw))
                        for filename in ('server','bindings','bootstrap'):
                            name='functions/staging-marketplace/four-role/'+filename+'.mjs'
                            raw=(root/name).read_bytes()
                            if original and filename=='bindings':
                                raw=raw.replace(('routeOrigin:facts.'+role+'.routeOrigin,').encode(),b'')
                            files[name]=m['h']['sha'](raw)
                            add(name,raw)
                        add('deployment/four-role/source-provenance.json',json.dumps(dict(role=role,files=files)).encode())
                pin=m['h']['sha'](path.read_bytes())
                self.assertEqual(m['retained_routes'](path,pin),['mediator','gateway'] if original else [])
            with self.assertRaisesRegex(ValueError,'ARCHIVE_DRIFT'):
                m['retained_routes'](path,'a'*64)

    def test_private_attach_observe_and_untag(self):
        import tempfile,json
        plan,*_=self.fixture()
        manifest=json.loads((Path(__file__).resolve().parents[1]/'deployment/four-role/manifest.json').read_bytes())
        h=m['h']
        plan['privateOff']={}
        base,requests,services,images={},{},{},{}
        versions=dict(config='1',trust='1',cursor='1')
        for role,name in m['SERVICES'].items():
            spec=copy.deepcopy(manifest['services'][role]['cloudRunServiceTemplate'])
            plan['privateOff'][role]=spec
            cfg=spec['spec']['template']['spec']
            cfg['serviceAccountName']=m['member'](role).split(':')[1]
            cfg.pop('volumes',None)
            c=cfg['containers'][0]
            c.pop('volumeMounts',None)
            c['startupProbe']['httpGet']['path']='/health'
            c['image']='asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/'+name+'@sha256:'+m['digest'](role)
            live=copy.deepcopy(spec)
            rev=name+'-off'
            live['metadata'].update(uid=role,resourceVersion='1',generation=1)
            live['spec']['traffic']=[dict(revisionName=rev,percent=100)]
            live['status']=dict(conditions=[dict(type='Ready',status='True')],observedGeneration=1,
                 latestReadyRevisionName=rev,latestCreatedRevisionName=rev,traffic=copy.deepcopy(live['spec']['traffic']))
            base[role]=dict(uid=role,revision=rev)
            services[h['ROOT']+'/'+name]=live
            images[role]=c['image'].split('@')[0]+'@sha256:'+m['digest']('candidate-'+role)
            req=h['candidate_request'](plan,role,base[role],live,versions if role=='backend' else dict(config='1',trust='1'),image=images[role])
            self.assertEqual(req['spec']['template']['spec']['containers'][0]['image'],images[role])
            self.assertNotEqual(c['image'],images[role])
            requests[role]=m['digest'](req)
        with tempfile.TemporaryDirectory() as tmp:
            class Fake:
                out=Path(tmp)
                account='billingAccounts/AAAAAA-BBBBBB-CCCCCC'
                stop=m['now']()+timedelta(minutes=20)
                def call(self,url,method='GET',body=None):
                    return copy.deepcopy(services[url])
                def wait_ready(self,url,uid,exclude_revision):
                    return self.call(url)
                def write(self,label,url,method,body):
                    h['save'](self.out/(label+'.intent'),dict(url=url,method=method,body=body))
                    live=copy.deepcopy(body)
                    old=services[url]
                    generation=old['metadata']['generation']+1
                    live['metadata'].update(uid=old['metadata']['uid'],generation=generation,resourceVersion=str(generation))
                    rev=live['spec']['template']['metadata']['name']
                    live['status']=dict(conditions=[dict(type='Ready',status='True')],observedGeneration=generation,
                        latestReadyRevisionName=rev,latestCreatedRevisionName=rev,traffic=copy.deepcopy(live['spec']['traffic']))
                    services[url]=live
                    return live
            session=Fake()
            session.plan=plan
            q={k:v['url'] for k,v in m['a']['scope'](plan,session.account).items()}
            services.update({q['dnsService']:dict(state='ENABLED'),
                q['vpc']:dict(name=m['a']['VPC'],autoCreateSubnetworks=False),
                q['subnet']:dict(name=m['a']['SUB'],privateIpGoogleAccess=True,
                                network='https://example.invalid/'+PROJECT+'/global/networks/'+m['a']['VPC']),
                q['managedZones']:{},q['responsePolicies']:{},q['policies']:{}})
            with self.assertRaisesRegex(ValueError,'CANDIDATE_REQUEST_DRIFT'):
                m['attach_candidates'](session,base,versions,dict(requests,mediator='x'),Fake(),images)
            self.assertFalse(list(session.out.glob('*.intent')))
            results=m['attach_candidates'](session,base,versions,requests,Fake(),images)
            self.assertEqual(len(results),4)
            self.assertTrue(all(row['oldPercent']==100 and row['candidatePercent']==0 for row in results.values()))
            self.assertEqual(m['restore_tags'](session,base,requests,session.stop),[])
            self.assertEqual(m['restore_tags'](session,base,requests,session.stop),[])
            self.assertEqual(len(list(session.out.glob('untag-*.intent'))),4)

    def test_independent_storage_metadata(self):
        from types import SimpleNamespace
        resource='projects/_/buckets/'+P+'-step05-fixtures-'+m['N']
        def absent(url):
            raise ValueError('CONTROL_HTTP_404')
        def denied(url):
            raise ValueError('CONTROL_HTTP_403')
        obj=resource+'/objects/step05/v2/synthetic/abc.webp'
        self.assertTrue(m['storage_state'](SimpleNamespace(call=absent),obj)['absent'])
        with self.assertRaisesRegex(ValueError,'OBSERVATION_UNKNOWN'):
            m['storage_state'](SimpleNamespace(call=denied),obj)
        with self.assertRaisesRegex(ValueError,'OBSERVATION_INCOMPLETE'):
            m['storage_state'](SimpleNamespace(call=lambda url:dict(nextPageToken='next')),resource)

class SigningBatchTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from types import SimpleNamespace
        self.folder=tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.plan=CandidateIamTest().fixture()[0]
        self.target=self.plan['target']
        self.stop=m['now']()+timedelta(minutes=12)
        self.live={}
        self.values={}
        self.calls=[]
        self.pre={}
        self.mounts={}
        for k in m['MOUNTS']:
            name=m['secret_parent'](k)
            self.pre[name]=dict(name=name,etag='initial',replication=dict(userManaged=dict(
                replicas=[dict(location='asia-south1')])))
            self.mounts[k]=m['digest'](self.pre[name])
        self.session=SimpleNamespace(out=Path(self.folder.name),call=self.call,write=self.write,
                                     stop=self.stop,plan=self.plan)

    def call(self,url,method='GET',body=None):
        import base64
        self.assertTrue(url.startswith(m['SECRET_API']))
        path=url[len(m['SECRET_API']):]
        if path in self.pre:
            return self.pre[path]
        if path.endswith(('/versions?pageSize=1','/versions?pageSize=2')):
            return dict(versions=[v for k,v in self.live.items() if k.startswith(path.split('?')[0]+'/')])
        if path.endswith(':addVersion'):
            self.assertEqual(method,'POST')
            parent=path.split(':')[0]
            name=parent+'/versions/'+('2' if parent+'/versions/1' in self.live else '1')
            self.assertNotIn(name,self.live)
            self.calls.append(name)
            payload=body['payload']
            raw=base64.b64decode(payload['data'],validate=True)
            self.assertEqual(payload['dataCrc32c'],m['payload_checksum'](raw))
            self.values[name]=raw
            self.live[name]=dict(name=name,etag='own',state='ENABLED',clientSpecifiedPayloadChecksum=True)
            return copy.deepcopy(self.live[name])
        return self.live[path]

    def write(self,label,url,method,body):
        self.assertTrue(url.endswith(':disable'))
        self.assertEqual(body,dict(etag='own'))
        m['h']['save'](self.session.out/(label+'.intent'),dict(url=url,method=method,body=body))
        obj=self.live[url[len(m['SECRET_API']):-len(':disable')]]
        obj.update(state='DISABLED',etag='retired')
        self.calls.append(url)
        return obj

    def test_sign_attach_publish_and_retire(self):
        self.sign_attach_publish_and_retire('1')

    def test_replacement_signed_mounts(self):
        self.session.mount_history={k:dict(name=m['secret_parent'](k)+'/versions/1',state='DISABLED',etag='prior')
                                    for k in self.mounts}
        self.live.update({v['name']:copy.deepcopy(v) for v in self.session.mount_history.values()})
        self.sign_attach_publish_and_retire('2')

    def sign_attach_publish_and_retire(self,version):
        import json,base64
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import rsa,padding
        self.assertEqual(m['payload_checksum'](b'123456789'),'3808858755')
        keys={k:rsa.generate_private_key(public_exponent=65537,key_size=2048)
              for k in ('controller','observation','lifecycle','kms')}
        def public(k,enc):
            return keys[k].public_key().public_bytes(enc,serialization.PublicFormat.SubjectPublicKeyInfo)
        pem={k:public(k,serialization.Encoding.PEM).decode() for k in keys}
        pins={k:m['h']['sha'](public(k,serialization.Encoding.DER)) for k in keys}
        t=self.target
        t['kmsSpki']=pins.pop('kms')
        dispatch=m['now']()+timedelta(minutes=2)
        phases='seller-save seller-publish buyer-list buyer-detail seller-edit seller-withdraw'.split()
        run=t['run']
        proposal=dict(v=1,purpose='oldx.c2.synthetic.lifecycle-run-grant.v1',projectId=P,databaseId='(default)',
            runId=run,gatewayEmail=m['member']('gateway').split(':')[1],gatewayUid=t['uids']['gateway'],
            keyVersion=PROJECT+'/locations/asia-south1/keyRings/oldx-c2-h2-signing/cryptoKeys/oldx-c2-attestation-rs256/cryptoKeyVersions/1',
            keyPublicSpkiSha256=t['kmsSpki'],mode='one-server-held-kms-grant',signAttempts=1,
            startsAtMs=int(dispatch.timestamp()*1000),expiresAtMs=int(self.stop.timestamp()*1000),
            actors={k:'synthetic-c2-'+run+'-'+k for k in ('seller','buyer')},approvalSha256=m['digest']('approval'),
            runNonceSha256=m['digest']('nonce'),phaseNonceSha256={p:m['digest'](p) for p in phases},
            phases=phases,limits=dict(maxRequests=20,maxActors=2,maxProducts=1,maxPhotos=1),
            grantServerOnly=True,legacyOneSignTombstoneImmutable=True,durableStageLedgerRequired=True)
        images={r:'asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/'+
                (m['ACTORS'][r] if r=='reader' else name)+'@sha256:'+m['digest'](r)
                for r,name in m['SERVICES'].items()}
        baselines={r:dict(uid='00000000-0000-0000-0000-%012d'%i) for i,r in enumerate(images,1)}
        scope=dict(dispatch=dispatch,end=self.stop,images=images,baselines=baselines,mounts=self.mounts,
            signing=dict(publicKeys=pem,signerPins=pins,proposal=proposal,sourceRevision='a'*40,
                managedPhotoId='b'*20,evidence={k:m['digest'](k) for k in 'identity iam media cleanup security rollback'.split()}))
        fixture=dict(bucket=P+'-step05-fixtures-'+m['N'],object=t['fixture'],generation='33',
            sha256='22c3689729df208a89f4f7a2a845a8529578b3aba4f4ebda1bc3c9b95088e67c')
        order=[]
        def sign(role,raw):
            order.append(role)
            return keys[role].sign(raw,padding.PKCS1v15(),hashes.SHA256())
        def attach(versions):
            order.append('attach')
            self.assertEqual(versions,dict.fromkeys(self.mounts,version))
            return {r:dict(serviceUid=baselines[r]['uid'],revision=name+'-p-'+run[1:],
                readbackSha256=m['digest'](name),ingress='internal',invokerIamDisabled=False,
                oldPercent=100,candidatePercent=0,oldRevision=name+'-off') for r,name in m['SERVICES'].items()}
        def publish(pub):
            order.append('publish')
            self.assertEqual(m['h']['sha'](base64.b64decode(pub['base64'])),pub['sha256'])
            return dict(bucket=P+'-step05-v2-'+m['N'],object=t['activation'],generation='34',sha256=pub['sha256'])
        signed=m['signed_batch'](self.session,scope,fixture,sign,attach,publish)
        self.assertEqual(order,['controller','attach','observation','publish','lifecycle','lifecycle'])
        self.assertEqual(signed['lifecycle']['activation']['generation'],'34')
        cursor=self.values[m['secret_parent']('cursor')+'/versions/'+version]
        self.assertEqual(len(cursor),32)
        cfg=json.loads(self.values[m['secret_parent']('config')+'/versions/'+version])
        self.assertEqual(cfg['configuration'],signed['configuration'])
        for role in signed['configuration']['roles'].values():
            self.assertTrue(all(v.endswith('/versions/'+version) for v in role['attachments'].values()))
        journal=b''.join(f.read_bytes() for f in self.session.out.iterdir())
        self.assertNotIn(base64.b64encode(cursor),journal)
        self.assertNotIn(b'PUBLIC KEY',journal)
        self.assertNotIn(b'PRIVATE KEY',journal)
        with self.assertRaisesRegex(ValueError,'SECRET_OCCUPIED'):
            m['publish_mounts'](self.session,self.mounts,b'{}',pins['controller'])
        self.assertEqual(m['disable_mounts'](self.session,self.mounts,self.stop),[])
        self.assertEqual(m['disable_mounts'](self.session,self.mounts,self.stop),[])
        self.assertEqual(len(self.calls),6)

    def test_replacement_only_publishes_and_disables_new_versions(self):
        from unittest.mock import patch
        prior={k:dict(name=m['secret_parent'](k)+'/versions/1',state='DISABLED',etag='prior') for k in self.mounts}
        self.session.mount_history=prior
        self.live.update({v['name']:copy.deepcopy(v) for v in prior.values()})
        for field,value in [('state','ENABLED'),('etag','drift')]:
            with patch.dict(self.live[prior['trust']['name']],{field:value}):
                with self.assertRaisesRegex(ValueError,'SECRET_OCCUPIED'):
                    m['publish_mounts'](self.session,self.mounts,b'{}','a'*64)
        self.assertFalse(self.calls)
        self.assertEqual(m['publish_mounts'](self.session,self.mounts,b'{}','a'*64),dict.fromkeys(prior,'2'))
        self.assertEqual(m['disable_mounts'](self.session,self.mounts,self.stop),[])
        for key,item in prior.items():
            self.assertEqual(self.live[item['name']],item)
            self.assertEqual(self.live[m['secret_parent'](key)+'/versions/2']['state'],'DISABLED')

    def test_uncertain_secret_has_no_retry_or_retirement(self):
        def fail(*args):
            result=self.call(*args)
            if len(args)>1:
                raise TimeoutError()
            return result
        self.session.call=fail
        with self.assertRaises(TimeoutError):
            m['publish_mounts'](self.session,self.mounts,b'{}','a'*64)
        self.assertEqual(m['disable_mounts'](self.session,self.mounts,self.stop),['cursor'])
        with self.assertRaisesRegex(ValueError,'SECRET_OCCUPIED'):
            m['publish_mounts'](self.session,self.mounts,b'{}','a'*64)
        self.assertEqual(len(self.calls),1)


    def test_role_creation_and_inverse_preserve_existing(self):
        self.session.role_attempt=None
        _,_,defs,start,end=CandidateIamTest().fixture()
        api=m['ROLE_API']
        missing='SecretRead'
        name=defs[missing]['name']
        state={v['name']:v for k,v in defs.items() if k!=missing}
        support={'secretmanager.versions.access':'SUPPORTED'}
        approved=m['role_create_requests'](support,{**state,name:None})
        scope=dict(dispatch=end,definitions=defs,roleSupport=support,roleChangesHash=m['digest'](approved))
        writes=[]
        def call(url):
            if url[len(api):] not in state:
                raise ValueError('CONTROL_HTTP_404')
            return copy.deepcopy(state[url[len(api):]])
        def write(label,url,method,body):
            writes.append(method)
            m['h']['save'](self.session.out/(label+'.intent'),dict(url=url,method=method,body=body))
            if method=='POST':
                self.assertEqual(body,approved[missing]['body'])
                state[name]=dict(body['role'],name=name,etag='owned')
            else:
                self.assertEqual(url,api+name+'?etag=owned')
                state[name]['deleted']=True
            m['h']['save'](self.session.out/(label+'.response'),state[name])
            return copy.deepcopy(state[name])
        self.session.call=call
        self.session.write=write
        with self.assertRaisesRegex(ValueError,'ROLE_APPROVAL_DRIFT'):
            m['reconcile_roles'](self.session,dict(scope,roleChangesHash=m['digest']({})))
        self.assertFalse(writes)
        m['reconcile_roles'](self.session,scope)
        state[name]['etag']='changed'
        self.assertEqual(m['retire_roles'](self.session,end),[missing])
        self.assertEqual(writes,['POST'])
        state[name]['etag']='owned'
        self.assertEqual(m['retire_roles'](self.session,end),[])
        self.assertEqual(m['retire_roles'](self.session,end),[])
        self.assertEqual(writes,['POST','DELETE'])

    def test_successive_scoped_role_lifecycles(self):
        from types import SimpleNamespace
        base=m['role_requirements'](original_packet=True)
        support={p:'SUPPORTED' for row in base.values() for p in row['permissions']}
        api=m['ROLE_API']
        invoker=base['Invoke']['suggestedRole']
        state={invoker:dict(name=invoker,stage='GA',includedPermissions=base['Invoke']['permissions'])}
        def call(url):
            if url[len(api):] not in state:raise ValueError('CONTROL_HTTP_404')
            return copy.deepcopy(state[url[len(api):]])
        def write(label,url,method,body):
            m['h']['save'](session.out/(label+'.intent'),dict(url=url,method=method,body=body))
            if method=='POST':
                name=m['PROJECT']+'/roles/'+body['roleId']
                self.assertNotIn(name,state)
                state[name]=dict(body['role'],name=name,etag='owned')
            else:
                name=url[len(api):].split('?')[0]
                self.assertEqual(url,api+name+'?etag=owned')
                self.assertIn(name,names)
                state[name]['deleted']=True
            m['h']['save'](session.out/(label+'.response'),state[name])
            return copy.deepcopy(state[name])
        for attempt in ('a'*32,'b'*32):
            session=SimpleNamespace(role_attempt=attempt,out=self.session.out/attempt,call=call,write=write)
            session.out.mkdir()
            rows=m['role_requirements'](attempt=attempt)
            self.assertEqual(rows['Invoke'],base['Invoke'])
            names={v['suggestedRole'] for k,v in rows.items() if k!='Invoke'}
            self.assertEqual(len(names),7)
            self.assertFalse(names.intersection(state))
            inventory={n:None for n in names}
            inventory[invoker]=state[invoker]
            requests=m['role_create_requests'](support,inventory,attempt=attempt)
            defs={k:dict(name=v['suggestedRole'],stage='GA',includedPermissions=base[k]['permissions'])
                  for k,v in rows.items()}
            for k,request in requests.items():
                self.assertEqual(request['body']['role']['includedPermissions'],base[k]['permissions'])
            scope=dict(dispatch=self.stop,definitions=defs,roleSupport=support,roleChangesHash=m['digest'](requests))
            m['reconcile_roles'](session,scope)
            with self.assertRaisesRegex(ValueError,'ROLE_ID_OCCUPIED'):
                m['reconcile_roles'](session,scope)
            self.assertEqual(m['retire_roles'](session,self.stop),[])
            self.assertTrue(all(state[n]['deleted'] for n in names))
            with self.assertRaisesRegex(ValueError,'ROLE_ID_OCCUPIED'):
                m['reconcile_roles'](session,scope)
        self.assertEqual(len(state),15)

    def test_last_poll_and_deadline(self):
        from unittest.mock import Mock,patch
        op=dict(name=PROJECT+'/locations/asia-south1/operations/job-1')
        poll=m['job_operation']
        reader=Mock(out=Path(self.folder.name))
        start=m['now']()
        clock=[start]
        def advance(seconds):
            self.assertLessEqual(seconds,15)
            clock[0]+=timedelta(seconds=seconds)
        terminal=dict(op,done=True,response={'ok':True})
        with patch('time.sleep',advance),patch.dict(poll.__globals__,now=lambda:clock[0]):
            reader.call.side_effect=[op]*60+[terminal]
            self.assertTrue(poll(reader,op,start+timedelta(minutes=20))['ok'])
            self.assertEqual(reader.call.call_count,61)
            reader.call.side_effect=[op,TimeoutError()]
            with self.assertRaises(TimeoutError):
                poll(reader,op,clock[0]+timedelta(seconds=60))
            import json
            saved=json.loads(max(reader.out.glob('job-poll-*')).read_bytes())
            self.assertEqual(saved,op)
            reader.call.side_effect=[terminal]
            self.assertTrue(poll(reader,saved,clock[0]+timedelta(seconds=24))['ok'])
            reader.call.assert_called_with(m['RUN_V2']+op['name'])
            reader.write.assert_not_called()
            reader.call.side_effect=[op]
            with self.assertRaisesRegex(ValueError,'JOB_OPERATION_PENDING'):
                poll(reader,op,clock[0]+timedelta(seconds=24))
            self.assertEqual(reader.call.call_count,65)

    def test_cancelled_publisher_requires_absence_after_retirement(self):
        from unittest.mock import Mock
        (_,resource,_),=m['probe_cases'](self.target,'publisher','fixture-create')
        for key,value in [('run.intent',{}),('before',{resource:dict(resource=resource,absent=True)}),
                          ('recovery',dict(acceptance=False,job=dict(uid='job'),
                             execution=dict(uid='ex',completionTime='end',cancelledCount=1))),
                          ('retired',dict(uid='job',deleted=True))]:
            m['h']['save'](self.session.out/('probe-00-'+key),value)
        self.session.write=Mock()
        observer=Mock()
        observer.call.side_effect=[ValueError('CONTROL_HTTP_403'),
            dict(bucket=resource.split('/')[3],name=self.target['fixture'],etag='x',generation='1'),
            ValueError('CONTROL_HTTP_404')]
        for expected in (['fixture'],['fixture'],[]):
            self.assertEqual(m['retire_objects'](self.session,observer,{},self.stop),expected)
            self.assertEqual((self.session.out/'retire-fixture.verified').exists(),not expected)
        self.session.write.assert_not_called()

    def test_unregistered_create_requires_verified_execution_log(self):
        import json
        from unittest.mock import Mock,patch
        fixture=m['fixture_payload']()
        (_,resource,_),=m['probe_cases'](self.target,'publisher','fixture-create')
        payload=dict(target=self.target,publication=fixture)
        req=dict(actor='publisher',mode='fixture-create',body=dict(template=dict(
            template=dict(containers=[dict(args=[json.dumps(payload)])]))))
        settled=dict(executionSucceeded=True,request=req)
        created=dict(generation='82',etag='owned')
        for key,value in [('run.intent',{}),('settled',settled),
                          ('before',{resource:dict(resource=resource,absent=True)}),
                          ('after',{resource:created}),('log.json',dict(entries=[]))]:
            m['h']['save'](self.session.out/('probe-00-'+key),value)
        fn=m['retire_objects']
        observer=Mock()
        self.session.sessions=[Mock()]
        row=dict(permission='storage.objects.create',outcome='OK',resource=resource,
                 contentSha256=fixture['sha256'],generation='82')
        verified=dict(actor='publisher',mode='fixture-create',executionUid='exec',
                      probeResultsVerified=True,result=dict(subject=self.target['uids']['publisher'],rows=[row]))
        verifier=Mock(side_effect=[ValueError('PROBE_LOG_COVERAGE'),verified])
        with patch.dict(fn.__globals__,verify_probe_log=verifier,storage_state=Mock(
                side_effect=[created,dict(resource=resource,absent=True)])):
            self.assertEqual(fn(self.session,observer,{},self.stop),['fixture'])
            self.session.sessions[0].request.assert_not_called()
            observer.call.side_effect=ValueError('CONTROL_HTTP_404')
            self.session.sessions[0].request.side_effect=TimeoutError()
            self.assertEqual(fn(self.session,observer,{},self.stop),[])
            self.session.sessions[0].request.assert_called_once()

    def test_storage_delete_is_generation_bound_and_never_replayed(self):
        from types import SimpleNamespace
        fixture=m['fixture_payload']()
        (_,resource,_),=m['probe_cases'](self.target,'publisher','fixture-create')
        bucket=resource.split('/')[3]
        state=dict(name=self.target['fixture'],bucket=bucket,generation='82',etag='v1')
        log=dict(actor='publisher',mode='fixture-create',probeResultsVerified=True,executionUid='e1',
                 result=dict(subject=self.target['uids']['publisher'],rows=[dict(resource=resource,
                     outcome='OK',permission='storage.objects.create',generation='82',contentSha256=fixture['sha256'])]))
        for name,value in [('before',{resource:dict(resource=resource,absent=True)}),
                           ('after',{resource:state}),('log.verified',log)]:
            m['h']['save'](self.session.out/('probe-00-'+name),value)
        def observe(url):
            if not state:
                raise ValueError('CONTROL_HTTP_404')
            return state.copy()
        observer=SimpleNamespace(call=observe)
        requests=[]
        def remove(method,url,**kwargs):
            requests.append(url)
            self.assertEqual(method,'DELETE')
            self.assertTrue(url.endswith('?generation=82&ifGenerationMatch=82'))
            state.clear()
            raise TimeoutError()
        self.session.sessions=[SimpleNamespace(request=remove)]
        objects=dict(fixture=dict(generation='82',sha256=fixture['sha256']))
        def retire():
            return m['retire_objects'](self.session,observer,objects,self.stop)
        state['generation']='83'
        self.assertEqual(retire(),['fixture'])
        self.assertFalse(requests)
        state['generation']='82'
        # Both absence reads succeed immediately after the lost DELETE
        # response. A second reconciliation must never send another DELETE.
        self.assertEqual(retire(),[])
        self.assertTrue((self.session.out/'retire-fixture.verified').exists())
        self.assertEqual(retire(),[])
        self.assertEqual(len(requests),1)
        self.assertTrue((self.session.out/'retire-fixture.verified').is_file())

    def test_timeout_continuation_requires_both_generation_and_current(self):
        from unittest.mock import MagicMock,Mock,patch
        state=dict(generation='82',etag='owned')
        url='https://example.invalid/o/test'
        request=dict(url=url+'?generation=82&ifGenerationMatch=82',method='DELETE',etag='owned')
        for case in ('retained','replaced','expired','lost'):
            with self.subTest(case=case):
                observer=Mock()
                transport=MagicMock()
                self.session.sessions=[transport]
                done=MagicMock(status_code=204)
                done.__enter__.return_value=done
                transport.request.side_effect=[TimeoutError(),done]
                missing=ValueError('CONTROL_HTTP_404')
                observer.call.side_effect=[state,missing] if case=='lost' else [state,state,dict(state,etag='other') if case=='replaced' else state,missing]
                deadline=m['now']()+timedelta(seconds=70) if case=='expired' else self.stop
                args=(self.session,observer,case,request,url,state,'resource',deadline)
                with patch.dict(m['delete_generation'].__globals__,storage_state=lambda obs,r:obs.call(r)):
                    if case in ('expired','replaced'):
                        with self.assertRaisesRegex(ValueError,'OBJECT_WINDOW|OBJECT_DRIFT'):
                            m['delete_generation'](*args)
                    else:m['delete_generation'](*args)
                self.assertEqual(transport.request.call_count,dict(expired=0,replaced=1,lost=1,retained=2)[case])
                for call in transport.request.call_args_list:
                    self.assertEqual(call.args,('DELETE',request['url']))

    def test_lost_delete_response_reconciles_without_replay(self):
        from unittest.mock import Mock
        fixture=m['fixture_payload']()
        (_,resource,_),=m['probe_cases'](self.target,'publisher','fixture-create')
        created=dict(bucket=resource.split('/')[3],name=self.target['fixture'],generation='82',etag='owned')
        row=dict(permission='storage.objects.create',outcome='OK',resource=resource,
                 contentSha256=fixture['sha256'],generation='82')
        log=dict(actor='publisher',mode='fixture-create',executionUid='exec',probeResultsVerified=True,
                 result=dict(subject=self.target['uids']['publisher'],rows=[row]))
        for name,value in [('before',{resource:dict(resource=resource,absent=True)}),
                           ('after',{resource:created}),('log.verified',log)]:
            m['h']['save'](self.session.out/('probe-00-'+name),value)
        observer=Mock()
        observer.call.side_effect=[created,created,ValueError('CONTROL_HTTP_404'),ValueError('CONTROL_HTTP_404')]
        transport=Mock()
        transport.request.side_effect=ConnectionError()
        self.session.sessions=[transport]
        args=(self.session,observer,dict(fixture=dict(generation='82',sha256=fixture['sha256'])),self.stop)
        self.assertEqual(m['retire_objects'](*args),['fixture'])
        self.assertIn('GENERATION_RETAINED',(self.session.out/'retire-fixture.failure').read_text())
        self.assertFalse((self.session.out/'retire-fixture.verified').exists())
        self.assertEqual(m['retire_objects'](*args),[])
        transport.request.assert_called_once()

        # Explicit HTTP rejection must retain status and fail closed.
        from unittest.mock import MagicMock
        rejected=self.session.out/'rejected'
        rejected.mkdir()
        for path in self.session.out.glob('probe-00-*'):
            (rejected/path.name).write_bytes(path.read_bytes())
        self.session.out=rejected
        observer.call.side_effect=[created]
        transport.request.side_effect=None
        response=MagicMock(status_code=403)
        response.__enter__.return_value=response
        transport.request.return_value=response
        self.assertEqual(m['retire_objects'](*args),['fixture'])
        self.assertIn('403',(rejected/'retire-fixture.response').read_text())
        self.assertFalse((rejected/'retire-fixture.verified').exists())

if __name__=='__main__':
    unittest.main()
