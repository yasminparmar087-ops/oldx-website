"""Only the Auth delta. No owner credentials or remote calls."""
import contextlib
import io
import runpy
import tempfile
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

a=runpy.run_path(str(Path(__file__).resolve().parents[2]/'scripts/step05-mvp-auth.py'))
b=a['base']
t=a['now']()
row=dict(name='auth',phase=3,url=a['INIT'],read=a['ADMIN']+'/config',body={},method='POST')


def reply(status,data):
    res=Mock(status_code=status,content=bool(data))
    res.json.return_value=data
    return res


class Auth(unittest.TestCase):
    def setUp(self):
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.folder=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.runbook=a['AuthRun'](Mock(),self.folder,dict(utc=b['window'](t),recoveryExpiry=b['window'](t)[-1]))
        self.runbook.auth_session=Mock()
        self.request=self.runbook.auth_session.request
        self.absent=reply(404,dict(error=dict(status='NOT_FOUND',message='CONFIGURATION_NOT_FOUND')))
        self.config=dict(name='projects/'+a['P']+'/config',signIn={'email':{'enabled':False}})

    def test_one_post_and_final_iam(self):
        self.request.side_effect=[self.absent,reply(200,{}),reply(200,self.config)]+[reply(200,{})]*3
        with patch.object(self.runbook,'agents') as agents,patch('builtins.input',return_value='MONITORED'):
            self.runbook.initialize(row)
        agents.assert_called_once_with('final-agents')
        self.assertTrue((self.folder/'completed').exists())
        self.assertEqual([c.args[0] for c in self.request.call_args_list],['GET','POST','GET','GET','GET','GET'])
        for call in self.request.call_args_list:
            self.assertEqual(call.kwargs['headers'],{'x-goog-user-project':'bajuto-step05-synth'})
            self.assertNotIn('json',call.kwargs)
        self.assertEqual(self.request.call_args_list[1].args[1],a['INIT'])

    def test_precondition(self):
        for res in (reply(403,{}),reply(200,self.config),reply(404,dict(error={'message':'unknown'}))):
            self.request.return_value=res
            with self.assertRaises(ValueError):
                self.runbook.initialize(row)
        self.assertFalse((self.folder/'auth.intent').exists())

    def test_ambiguous_post_not_replayed(self):
        self.request.side_effect=[self.absent,reply(503,{}),self.absent]
        with self.assertRaises(ValueError):
            self.runbook.initialize(row)
        with self.assertRaises(FileExistsError):
            self.runbook.initialize(row)
        self.assertEqual(sum(c.args[0]=='POST' for c in self.request.call_args_list),1)

    def resume_fixture(self):
        scope=a['main'].__globals__
        self.enterContext(patch.object(Path,'home',return_value=self.folder))
        self.enterContext(patch.object(sys,'argv',['auth.py','sdk']))
        for stream in (sys.stdin,sys.stdout):
            self.enterContext(patch.object(stream,'isatty',return_value=True))
        root=self.folder/'step05-review-test'
        root.mkdir()
        prior=root/'setup'/'continue-7668508242'
        prior.mkdir(parents=True)
        a['save'](root/'owner.json',dict(operator='owner'))
        session=Mock()
        self.enterContext(patch.dict(b,PIN=a['sha'](root/'owner.json')))
        self.enterContext(patch.dict(b['m'],sdk=lambda sdk:('owner',session)))
        old=dict(actor='owner',utc=b['window'](t),recoveryExpiry=b['window'](t)[-1],alert='original',budget={},grossINR=[],
                 unlink={},requests=[dict(name='link',url=b['BILL'],body=dict(billingAccountName='billingAccounts/mock')),row])
        self.enterContext(patch.dict(scope,retained=lambda *args:(old,False,[],'receipts')))
        self.enterContext(patch.dict(sys.modules,{'google.auth.transport.requests':Mock()}))
        session.request.return_value=reply(200,dict(billingAccountName='billingAccounts/mock',billingEnabled=True))
        return root,prior,session,old

    def test_exited_and_recovery_only(self):
        root,prior,session,old=self.resume_fixture()
        def answer(prompt):
            self.assertNotIn('paused',prompt)
            with (root/'owner.json').open('rb') as probe,self.assertRaises(BlockingIOError):
                a['fcntl'].flock(probe,a['fcntl'].LOCK_EX|a['fcntl'].LOCK_NB)
            if 'Type RETAIN' in prompt:
                return 'RETAIN'
            return prompt.split('typing ')[1].split(' :')[0]
        with patch('builtins.input',side_effect=answer),patch.object(a['AuthRun'],'agents'),patch.object(a['AuthRun'],'initialize') as auth:
            a['main']()
        auth.assert_called_once_with(row)
        self.assertEqual([c.args for c in session.request.call_args_list],[('GET',b['BILL'])])
        self.assertFalse((prior/'unlink.intent').exists())

        with patch('builtins.input',return_value='RECOVER'),patch.object(a['Run'],'recover',autospec=True) as recover,patch.object(a['AuthRun'],'initialize') as init:
            a['main']()
            init.assert_not_called()
            self.assertEqual(recover.call_args.args[0].folder,prior)
        folder=prior/'auth-7668866311'
        saved=a['read'](folder/'approval.json')
        scope=saved['scope']
        scope['script']='00ed465d190d1ba9692f16312ded5677a7bddd77a2a056f46ed0def6aadc79ed'
        scope['handoff']='RETAIN AND HANDOFF'
        for relink in (False,True):
            scope.update(relink=relink,alert='Step05-7668866311' if relink else old['alert'],
                         billing=old['requests'][0] if relink else 'retain existing')
            phrase=('RELINK AND AUTH ' if relink else 'RETAIN AND AUTH ')+a['digest'](scope)[:16]
            (folder/'approval.json').write_text(a['json'].dumps(dict(scope,phrase=phrase)))
            target=a['recovery_target'](session,prior,folder,old,'receipts')
            self.assertEqual(target.folder,folder if relink else prior)
            self.assertEqual(target.packet['recoveryExpiry'],old['recoveryExpiry'])
        with self.assertRaises(ValueError):
            a['recovery_target'](session,prior,folder,old,'changed')

    def test_busy_lock_before_consent(self):
        root,prior,session,old=self.resume_fixture()
        with (root/'owner.json').open('rb') as other,patch('builtins.input') as prompt:
            a['fcntl'].flock(other,a['fcntl'].LOCK_EX)
            with self.assertRaises(BlockingIOError):
                a['main']()
            prompt.assert_not_called()
            session.request.assert_not_called()

    def test_unsafe_retention_original_recovery(self):
        root,prior,session,old=self.resume_fixture()
        with patch('builtins.input',return_value='RECOVER'),patch.object(a['Run'],'recover',autospec=True) as recover:
            a['main']()
            self.assertEqual(recover.call_args.args[0].folder,prior)
            session.request.assert_not_called()
            self.assertFalse((prior/'auth-7668866311').exists())

    def test_open_provider(self):
        self.request.side_effect=[self.absent,reply(200,{}),reply(200,self.config),
                                  reply(200,dict(defaultSupportedIdpConfigs=[{'enabled':True}]))]
        with self.assertRaises(ValueError):
            self.runbook.initialize(row)
        self.assertFalse((self.folder/'completed').exists())


if __name__=='__main__':
    unittest.main()
