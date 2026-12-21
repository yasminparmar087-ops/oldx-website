"""Only the live adapter's new boundaries. No SDK or network."""
import copy,runpy,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

o=runpy.run_path(str(Path(__file__).with_name('step05-mvp-owner.py')))
m=o['m']
fixture=runpy.run_path(str(Path(__file__).with_name('step05-mvp-candidate-iam.test.py')))['CandidateIamTest']().fixture
class TestOwner(unittest.TestCase):
    def test_expansion_and_drift(self):
        plan,before,defs,start,end=fixture()
        changes=m['compile_changes'](plan,before,defs,start,end)
        actual={k:dict(copy.deepcopy(v['after']),etag='new') for k,v in changes.items()}
        self.assertEqual(o['projected_edges'](plan,defs,changes,actual,'readback'),sorted(plan['rights']))
        actual[m['PROJECT']]['bindings'].append(dict(role='roles/editor',members=[m['member']('client')]))
        with self.assertRaisesRegex(ValueError,'IAM_POSTIMAGE_DRIFT'):
            o['projected_edges'](plan,defs,changes,actual,'readback')

    def test_effective_provider_result_required(self):
        plan,*_=fixture()
        from unittest.mock import MagicMock
        quota=MagicMock()
        state='CAN_ACCESS'
        def post(url,json,**options):
            response=MagicMock()
            response.__enter__.return_value=response
            response.status_code=200
            response.json.return_value=dict(accessTuple=json['accessTuple'],overallAccessState=state)
            return response
        quota.post.side_effect=post
        with tempfile.TemporaryDirectory() as tmp:
            args=(Path(tmp),o['now']()+o['dt'].timedelta(minutes=3))
            self.assertEqual(len(o['effective_checks'](SimpleNamespace(quota=quota),plan,'readback',*args)),19)
            with self.assertRaisesRegex(ValueError,'EFFECTIVE_REVOKED_HOLD'):
                o['effective_checks'](SimpleNamespace(quota=quota),plan,'revoked',*args)

    def test_worker_separation(self):
        from cryptography.hazmat.primitives import serialization,hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        signers=o['Signers']()
        self.addCleanup(signers.close)
        signers.start(SimpleNamespace(cmd=[]))
        for role in list(signers.order):
            pub=serialization.load_pem_public_key(signers.keys[role].encode())
            pub.verify(signers.sign(role,b'local'),b'local',padding.PKCS1v15(),hashes.SHA256())
        self.assertTrue(all(p.poll()==0 for p in signers.workers.values()))
        with self.assertRaisesRegex(ValueError,'SIGN_SCOPE'):signers.sign('controller',b'again')

    def test_stop_and_relay_ceiling(self):
        costs=dict(settledGrossINR=300,standbyAndLagINR=80,forecastINR=100,INRperUSD=80,
             trialRemainingINR=2000,relayGrossAndRemainingUSD='.10',settled=True,sameTrial=True,
             alertsVerified=True,unlinkAuthority=True)
        o['validated_cost'](costs)
        for row in (dict(costs,relayGrossAndRemainingUSD='.11'),dict(costs,forecastINR=580)):
            with self.assertRaises(ValueError):o['validated_cost'](row)

    def test_cleanup_scope(self):
        plan,*_=fixture()
        docs=o['Documents'](SimpleNamespace(out=None),None,dict(target=plan['target'],
            signing=dict(managedPhotoId='a'*32),moderator='synthetic-review'))
        self.assertTrue(all(docs.prefix in n for n in docs.records))
        self.assertNotIn(docs.ledger,docs.records)
        self.assertTrue(all(name.split('/')[-2] in {'marketplace'+k+'_v1' for k in docs.collections}
                            for name in docs.records))

    def test_partial_build_and_recovery_guard(self):
        from unittest.mock import Mock
        session=SimpleNamespace(forward_guard=lambda:1)
        owner=object.__new__(o['Owner'])
        owner.session,owner.packet,owner.scope=session,{},{}
        owner.lease=Mock()
        owner.lease.start.side_effect=ValueError('PARTIAL')
        def inverse():self.assertIsNone(session.forward_guard)
        owner.lease.close.side_effect=inverse
        with self.assertRaisesRegex(ValueError,'PARTIAL'):
            with owner.builder_lease(session,{},owner.scope):self.fail()
        owner.lease.close.assert_called_once()

    def test_review_binding_rejects_unresolved_control(self):
        plan,before,defs,start,end=fixture()
        review=dict(operator='uid',targetSha256=o['digest'](plan['target']),validThrough=end.isoformat(),
            asOf=start.isoformat(),unknown=[],otherRights=[],controls=[['other',plan['target']['uids']['client']]],
            policies={k:o['digest'](m['normalized'](v)) for k,v in before.items()},evidence=dict.fromkeys(o['DOMAINS']))
        with patch.dict(o['reviewed'].__globals__,receipt=lambda ref:o['encode'](review)):
            with self.assertRaisesRegex(ValueError,'INDIRECT_CONTROL'):
                o['reviewed'](dict(review={}),plan,'uid',end)

    def test_retire_independent_after_data_error(self):
        from unittest.mock import Mock
        owner=object.__new__(o['Owner'])
        owner.scope=dict(baselines=dict.fromkeys(o['ROLES']),recoverBy=o['now']())
        owner.reader=Mock()
        owner.documents=Mock()
        owner.documents.cleanup.side_effect=ValueError('SEED_OWNERSHIP')
        calls=[]
        def restore(session,reader,role,base,until):
            calls.append(role)
            if role=='reader':raise ValueError('REVISION_REPLACED')
        with tempfile.TemporaryDirectory() as tmp, patch.dict(owner.retire_candidates_and_data.__globals__,restore_revision=restore):
            owner.out=Path(tmp)
            with self.assertRaisesRegex(ValueError,'RETIREMENT_INCOMPLETE'):owner.retire_candidates_and_data(None)
            self.assertEqual(calls,list(o['ROLES']))
            self.assertEqual(o['read'](owner.out/'retirement-hold')['unresolved'],['documents','reader'])
            self.assertFalse((owner.out/'traffic-final').exists())

    def test_delayed_settlement(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            save=o['save']
            plan=dict(target=dict(project=o['P']))
            pin=save(out/'repair-scope.json',dict(packet='pin'))
            save(out/'approval.json',dict(scope=pin,phrase='STEP05 '+pin[:16]))
            save(out/'unlinked.json',dict(projectId=o['P'],billingEnabled=False))
            save(out/'hosted-acceptance',dict(decision=pin))
            files={key:{name:(o['sha']((out/name).read_bytes()) if (out/name).exists()
                               else save(out/name,dict(field=key))) for name in names}
                   for key,names in o['G8_FILES'].items()}
            journal=save(out/'awaiting-charges.json',dict(files=files,decision=pin,packet='pin',operator='operator',
                account='account',utc='2020-01-01T00:00:00Z',cost=dict(settledGrossINR='300',INRperUSD='80')))
            original=(out/'awaiting-charges.json').read_bytes()
            incomplete=o['read'](out/'awaiting-charges.json')
            del incomplete['files']['ledger']['probe-09-retired']
            (out/'awaiting-charges.json').write_bytes(o['encode'](incomplete))
            with self.assertRaisesRegex(ValueError,'G8_COVERAGE'):o['finish'](out,plan)
            (out/'awaiting-charges.json').write_bytes(original)
            with self.assertRaisesRegex(ValueError,'DELAYED_GROSS_PENDING'):o['finish'](out,plan)
            report=save(out/'report',dict(gross='400'))
            save(out/'charges.json',dict(journal=journal,operator='operator',project=o['P'],account='account',settled=True,
                pending=0,through='2020-01-02T00:00:00Z',grossINR='400',relayGrossUSD='.05',
                report=dict(path=str(out/'report'),sha256=report)))
            with patch.dict(o['finish'].__globals__,private=Path.read_bytes):
                self.assertEqual(o['finish'](out,plan)['finalGrossUSD'],'5')

if __name__=='__main__':unittest.main()
