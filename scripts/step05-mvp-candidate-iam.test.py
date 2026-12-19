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
        live=dict(ready,executionCount=1,latestCreatedExecution=dict(name=ename),etag='after')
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
            ex['uid']='foreign'
            with self.assertRaisesRegex(ValueError,'JOB_EXECUTION_REPLACED'):
                m['recover_probe_job'](session,req,0,end)
            self.assertFalse(writes)
            ex['uid']='ex'
            m['recover_probe_job'](session,req,0,end)
            self.assertEqual(writes,['POST','DELETE'])
            self.assertFalse(json.loads((session.out/'probe-00-recovery').read_bytes())['acceptance'])


class IntegratedCandidateTest(CandidateIamTest):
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
        scope['images']={role:spec['spec']['template']['spec']['containers'][0]['image'].split('@')[0]+'@sha256:'+digest(role)
                         for role,spec in plan['privateOff'].items()}
        domains='ancestry iam roleContents aliases credentials selectors serviceAgents data custody administration resourceContexts noDrift'
        def effective(phase):
            snapshot=dict(targetSha256=digest(t),phase=phase,rights=plan['rights'],controls=[],
                          unknown=[] if phase=='projected' else ['unresolved'],
                          evidence={k:digest(k) for k in domains.split()})
            return dict(snapshot=snapshot,hash=digest(snapshot))
        steps=[]
        owner=SimpleNamespace(admit=lambda plan:scope,effective=effective,prepare=lambda *_:steps.append('prepare'),
            settle=lambda *_:steps.append('settle'),retire_owned_resources=lambda *_:steps.append('retire'),
            restore_and_unlink=lambda *_:steps.append('unlink'))
        with tempfile.TemporaryDirectory() as tmp:
            class Fake:
                out=Path(tmp)
                account='billingAccounts/AAAAAA-BBBBBB-CCCCCC'
                state={v['api']['read']:copy.deepcopy(v['before']) for v in changes.values()}
                writes=[]
                def call(self,url,method='GET',body=None):
                    return copy.deepcopy(self.state[url])
                def write(self,label,url,method,body):
                    m['h']['save'](self.out/(label+'.intent'),dict(url=url,method=method,body=body))
                    self.writes.append(label)
                    row=next(v for v in changes.values() if v['api']['write']==url)
                    after=copy.deepcopy(body if method=='PUT' else body['policy'])
                    after['etag']=label
                    self.state[row['api']['read']]=after
                    m['h']['save'](self.out/(label+'.response'),after)
                    return after
            session=Fake()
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
            with self.assertRaisesRegex(ValueError,'ACCESS_OR_STORAGE_MISMATCH'):
                m['candidate_batch'](session,None,owner)
            self.assertEqual(len(session.writes),22)
            self.assertEqual(steps,['prepare','settle','retire','unlink'])
            for row in changes.values():
                self.assertTrue(m['restored_policy'](row['before'],session.state[row['api']['read']]))
            with self.assertRaises(FileExistsError):
                m['candidate_batch'](session,None,owner)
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

if __name__=='__main__':
    unittest.main()
