"""New dispatch and recovery behavior only. No SDK or network."""
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

r=runpy.run_path(str(Path(__file__).with_name('step05-mvp-build.py')))
p=r['p']
save=r['save']
minute=r['MIN']
start=r['instant']('2026-12-13T18:10:00Z')


class Dispatch(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.out=Path(folder.name)
        self.doc=dict(expiry='2026-12-18T13:13:02Z',risk=p['RISK'],grants=[
            dict(addOnly=dict(members=[p['MEMBER']],role='role'+str(i),
                              condition=dict(expression='old'+(' && resource.name == "exact"' if not i else ''))))
            for i in range(3)])
        self.runner=r['Runner'](None,None,self.out,{},self.doc,
            dict(build=dict(source=dict(storageSource=dict(object='a'))),base='base'),self.out)

    def test_relative_after_old_end(self):
        end,recovery=r['deadlines'](start,self.doc)
        self.assertEqual((end,recovery),(start+180*minute,start+300*minute))
        doc,anchor,expiry=r['grant_plan'](self.doc,start,end)
        self.assertEqual(expiry,anchor+110*minute)
        expressions=[g['addOnly']['condition']['expression'] for g in doc['grants']]
        self.assertTrue(all('18:10:00Z' in e and '20:00:00Z' in e for e in expressions))
        self.assertTrue(expressions[0].endswith(' && resource.name == "exact"'))
        self.assertNotIn('resource.name',expressions[1])
        self.assertTrue(self.doc['grants'][0]['addOnly']['condition']['expression'].startswith('old'))

    def test_no_rollover(self):
        with self.assertRaisesRegex(ValueError,'HANDOFF'):
            r['deadlines'](r['m']['RECOVER'],self.doc)
        with self.assertRaisesRegex(ValueError,'EXPIRES'):
            r['deadlines'](start,dict(self.doc,expiry=(start+300*minute).isoformat()))
        with self.assertRaisesRegex(ValueError,'LIFETIME'):
            r['grant_plan'](self.doc,start,start+99*minute)

    def test_dispatch_lost_response_no_second_post(self):
        x=self.runner
        x.control=x.builder=x.verify_roles=x.project=x.inventory=Mock()
        x.policy=Mock(return_value={})
        for i in range(3):
            save(self.out/('grant'+str(i)+'.verified'),{})
        save(self.out/'consent.json',{})
        save(self.out/'approval.json',dict(scope=dict(request={},generation='123',
             ownerConsent=r['sha'](self.out/'consent.json'))))
        x.start=r['now']()
        x.expiry=x.start+110*minute
        x.recover_by=x.start+300*minute
        x.api=Mock(side_effect=TimeoutError())
        with self.assertRaises(TimeoutError):
            x.submit({},'123',{})
        with self.assertRaises(FileExistsError):
            x.submit({},'123',{})
        x.api.assert_called_once_with(r['BUILD'],{},method='POST')
        with self.assertRaisesRegex(ValueError,'RECOVERY_PENDING'):
            x.recover()
        self.assertEqual(x.pending,{'build','output-set'})
        self.assertFalse((self.out/'closed.json').exists())

    def test_stop_does_not_block_revoke(self):
        x=self.runner
        (self.out/'STOP').touch()
        with self.assertRaisesRegex(ValueError,'MANUAL_STOP'):
            x.check()
        x.forward=False
        x.recover_by=r['now']()+10*minute
        x.undo=Mock(side_effect=[ValueError(),None,None])
        x.revoke()
        self.assertEqual([c.args[0] for c in x.undo.call_args_list],[2,1,0])
        self.assertEqual(x.pending,{'revoke2'})

    def test_undo_only_acknowledged_postimage(self):
        x=self.runner
        original=dict(etag='a',bindings=[])
        save(self.out/'before0',original)
        save(self.out/'grant0.intent',{})
        save(self.out/'approval.json',dict(scope=self.doc))
        post=dict(p['policy_change'](original,self.doc['grants'][0]['addOnly']),etag='b')
        save(self.out/'grant0.response',post)
        x.policy=Mock(return_value=dict(post,etag='c'))
        x.set_policy=Mock()
        with self.assertRaisesRegex(ValueError,'ETAG_DRIFT'):
            x.undo(0)
        x.set_policy.assert_not_called()
        x.policy.return_value=post
        x.undo(0)
        x.set_policy.assert_called_once_with(0,dict(original,etag='b',version=3),True)

    def test_new_delegation_before_enable(self):
        x=self.runner
        x.old=dict(requests=[dict(name='link',body=dict(billingAccountName='bill'))])
        x.api=Mock(side_effect=[dict(projectNumber=r['N'],projectId=r['P'],lifecycleState='ACTIVE'),
            dict(billingEnabled=True,billingAccountName='bill'),*([{}]*7),dict(bindings=[{}])])
        with self.assertRaisesRegex(ValueError,'NEW_DELEGATION'):
            x.control(False)
        self.assertEqual(x.api.call_count,10)


if __name__=='__main__':
    unittest.main()
