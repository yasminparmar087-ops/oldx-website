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

if __name__=='__main__':
    unittest.main()
