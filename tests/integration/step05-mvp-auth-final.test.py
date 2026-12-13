"""Offline checks limited to final read-only reconciliation."""
import contextlib
import io
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock,patch

x=runpy.run_path(str(Path(__file__).resolve().parents[2]/'scripts/step05-mvp-auth-final.py'))
a,b=x['a'],x['b']
t=x['now']()
save,digest=x['save'],x['digest']


def ok(obj):
    res=Mock(status_code=200)
    res.json.return_value=obj
    return res


class Final(unittest.TestCase):
    def setUp(self):
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.prior=Path(self.enterContext(tempfile.TemporaryDirectory()))
        held=self.prior/'auth-7668866311'
        held.mkdir()
        self.folder=self.prior/'auth-7669111159'
        self.folder.mkdir()
        self.config=dict(name='projects/'+x['P']+'/config',signIn={'email':{'enabled':False}})
        row=dict(name='auth',url=a['INIT'],method='POST',body={},phase=3,read=x['CONFIG'])
        billing=dict(name='link',url=x['BILL'],body=dict(billingAccountName='billingAccounts/mock'))
        self.old=dict(actor='owner',utc=b['window'](t),requests=[billing,row],recoveryExpiry=b['window'](t)[-1],unlink={},
                      alert='original',budget={},grossINR=[],retained=dict(correction='ok',audit=[]))
        self.record=dict(operator='owner')
        self.enterContext(patch.dict(a,retained=lambda *_:(self.old,False,b['baseline']('owner'),'ref')))
        self.state=dict(billingEnabled=True,**billing['body'])
        pairs=b['baseline']('owner')+[a['RULES'],['roles/firestore.serviceAgent',b['PAIRS']['roles/firestore.serviceAgent']]]
        policy=dict(bindings=[dict(role=k,members=[v]) for k,v in pairs])
        for folder in (held,self.folder):
            save(folder/'billing.verified',self.state)
            save(folder/'before-auth.json',policy)
        scope=dict(script=a['PREVIOUS'],relink=False,header=a['HEADER'],initializeOnce=a['INIT'])
        save(held/'approval.json',dict(scope=scope,phrase='RETAIN AND AUTH '+digest(scope)[:16]))
        scope.update(script=x['PIN'],actor='owner',project=x['P'],number=x['N'],prior=digest(self.old),
                     recovery={},recoveryExpiry=self.old['recoveryExpiry'],receipts='ref',alert='original',
                     billing='retain existing',checkpoint=7669111159,heldReceipt=a['held_attempt'](self.prior),
                     users=0,rulesAgent=a['RULES'],identityPlatformAgent=a['IDENTITY'],budget={},grossINR=[],
                     verify=[x['CONFIG'],*a['PROVIDERS'],'direct IAM'])
        save(self.folder/'approval.json',dict(scope=scope,phrase='RETAIN AND AUTH '+digest(scope)[:16]))
        save(self.folder/'auth.intent',dict(row,headers=a['HEADER']))
        save(self.folder/'auth.response',{})
        save(self.folder/'auth.verified',dict(configDigest=digest(self.config),localAndFederatedClosed=True))
        policy['bindings'].append(dict(role=x['MANAGEMENT'][0],members=[x['MANAGEMENT'][1]]))
        save(self.folder/'final-agents.json',policy)
        self.policy=policy

    def test_only_reads(self):
        old,pin,config_hash,pairs=x['receipts'](self.prior,self.record)
        self.assertEqual(len(pairs),9)
        session,auth=Mock(),Mock()
        session.get.return_value=ok(self.state)
        self.policy['bindings'].append(dict(role=a['IDENTITY'][0],members=[a['IDENTITY'][1]]))
        session.post.return_value=ok(self.policy)
        auth.get.side_effect=[ok(self.config),ok({}),ok({}),ok({})]
        result=x['live'](session,auth,old,config_hash,pairs)
        self.assertEqual(result['directPairs'],10)
        self.assertEqual([c[0] for c in session.method_calls],['get','post'])
        self.assertEqual(session.post.call_args.args,(x['IAM_READ'],))
        self.assertEqual([c[0] for c in auth.method_calls],['get']*4)
        self.assertTrue(all(c.kwargs['headers']==a['HEADER'] for c in auth.method_calls))

    def test_bad_journal(self):
        for name in ('auth.intent','auth.response','auth.verified','approval.json','final-agents.json'):
            f=self.folder/name
            original=f.read_bytes()
            f.write_text('{"invalid":true}')
            with self.subTest(name=name),self.assertRaises((ValueError,KeyError)):
                x['receipts'](self.prior,self.record)
            f.write_bytes(original)

    def test_strict_policy(self):
        *_,pairs=x['receipts'](self.prior,self.record)
        bindings=self.policy['bindings']
        for change in (dict(condition={}),dict(members=['allUsers']),
                       dict(members=[x['MANAGEMENT'][1].replace(x['N'],'111')]),dict(role='roles/editor')):
            with patch.dict(bindings[-1],change),self.assertRaises(ValueError):
                x['policy_pairs'](self.policy,self.old,pairs)
        for policy in (dict(bindings=bindings[1:]),dict(bindings=bindings,auditConfigs=[{}]),
                       dict(bindings=bindings+[bindings[-1]])):
            with self.assertRaises(ValueError):
                x['policy_pairs'](policy,self.old,pairs)

    def test_provider_open(self):
        session,auth=Mock(),Mock()
        session.get.return_value=ok(self.state)
        auth.get.side_effect=[ok(self.config),ok({'providers':[{'enabled':True}]})]
        with self.assertRaises(ValueError):
            x['live'](session,auth,self.old,digest(self.config),[])
        session.post.assert_not_called()

    def test_handoff(self):
        path=self.prior/'lock'
        path.touch()
        with path.open() as first,path.open() as second:
            x['fcntl'].flock(first,x['fcntl'].LOCK_EX)
            def answer(prompt):
                if 'EXITED' in prompt:
                    first.close()
                    return 'EXITED'
                return 'RETAIN AND HANDOFF'
            with patch('builtins.input',side_effect=answer):
                self.assertEqual(x['transfer'](second,self.old),'explicit handoff')
            with path.open() as third,self.assertRaises(BlockingIOError):
                x['fcntl'].flock(third,x['fcntl'].LOCK_EX|x['fcntl'].LOCK_NB)


if __name__=='__main__':
    unittest.main()
