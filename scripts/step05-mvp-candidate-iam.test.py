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

if __name__=='__main__':
    unittest.main()
