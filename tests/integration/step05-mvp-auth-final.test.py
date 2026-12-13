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
        self.config.update(authorizedDomains=[x['P']+'.firebaseapp.com',x['P']+'.web.app'],
            blockingFunctions={},client={},defaultHostingSite=x['P'],emailPrivacyConfig={'enableImprovedEmailPrivacy':True},
            mfa={'state':'DISABLED'},mobileLinksConfig={},monitoring={},multiTenant={},notification={},
            quota={},smsRegionConfig={},subtype='IDENTITY_PLATFORM')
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
        self.config['client']['apiKey']='synthetic-output-only'
        auth.get.side_effect=[ok(self.config),ok({}),ok({}),ok({}),ok({})]
        result=x['live'](session,auth,old,config_hash,pairs)
        self.assertEqual(result['directPairs'],10)
        self.assertEqual(result['failures'],[])
        self.assertFalse(result['currentMatchesOriginal'])
        self.assertEqual(result['originalConfigDigest'],config_hash)
        self.assertEqual(result['currentConfigDigest'],digest(self.config))
        self.assertNotIn('synthetic-output-only',str(result))
        self.assertEqual([c[0] for c in session.method_calls],['get','post'])
        self.assertEqual(session.post.call_args.args,(x['IAM_READ'],))
        self.assertEqual([c[0] for c in auth.method_calls],['get']*5)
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

    def result(self,**kwargs):
        session,auth=Mock(),Mock()
        session.get.return_value=ok(self.state)
        session.post.return_value=ok(self.policy)
        auth.get.side_effect=[ok(self.config),ok(kwargs.get('providers',{})),ok({}),ok({}),ok(kwargs.get('users',{}))]
        result=x['live'](session,auth,self.old,'1'*64,x['receipts'](self.prior,self.record)[-1])
        session.post.assert_called_once()
        return result

    def test_security_drift(self):
        changes=[('signIn',{k:{'enabled':True}}) for k in ('email','phoneNumber','anonymous','future')]
        changes += [('signIn',{'phoneNumber':{'testPhoneNumbers':{'one':'two'}}}),
                    ('signIn',{'email':{'enabled':0}}),('multiTenant',{'allowTenants':True}),
                    ('mfa',{'state':'ENABLED'}),('mfa',{'enabledProviders':['PHONE_SMS']}),
                    ('blockingFunctions',{'triggers':{'beforeSignIn':{}}}),
                    ('blockingFunctions',{'forwardInboundCredentials':{'idToken':True}}),
                    ('authorizedDomains',['localhost']),('defaultHostingSite','other'),
                    ('client',{'firebaseSubdomain':'other'}),('client',{'permissions':{'bad':True}}),
                    ('notification',{'sendEmail':{'method':'CUSTOM_SMTP'}}),
                    ('notification',{'sendEmail':{'callbackUri':'https://other'}}),
                    ('notification',{'sendEmail':{'verifyEmailTemplate':{'customized':True}}}),
                    ('quota',{'signUpQuotaConfig':{'quota':'123'}}),('emailPrivacyConfig',{}),
                    ('newSetting',{}),('name','projects/other/config')]
        for key,value in changes:
            with self.subTest(key=key,value=value):
                self.assertTrue(x['assess']({**self.config,key:value})[0])

    def test_independent_iam_and_empty_lists(self):
        for changes in [dict(providers={'defaultSupportedIdpConfigs':[{'enabled':True}]}),
                        dict(providers={'nextPageToken':'x'}),dict(users={'users':[{}]}),
                        dict(users={'nextPageToken':'x'})]:
            result=self.result(**changes)
            self.assertTrue(result['failures'])
            self.assertTrue(result['directIamVerified'])
        self.config['multiTenant']={'allowTenants':True}
        result=self.result()
        self.assertTrue(result['failures'])
        self.assertTrue(result['directIamVerified'])

    def test_approval_gate(self):
        path=self.prior/'accepted'
        expiry=t+x['dt'].timedelta(hours=1)
        result=self.result()
        with patch('builtins.input',return_value=''):
            x['accept'](result,path,expiry)
        self.assertFalse(path.exists())
        with patch('builtins.input',side_effect=['review-123','incorrect']),self.assertRaises(ValueError):
            x['accept'](result,path,expiry)
        self.assertFalse(path.exists())
        reviewer='REVIEWER ACCEPT CURRENT ONLY '+digest(result)[:16]
        with patch('builtins.input',side_effect=['review-123',reviewer,'incorrect']),self.assertRaises(ValueError):
            x['accept'](result,path,expiry)
        self.assertFalse(path.exists())
        with patch('builtins.input',side_effect=['review-123',reviewer,'ACCEPT CURRENT ONLY '+digest(result)[:16]]):
            x['accept'](result,path,expiry)
        self.assertEqual(x['read'](path)['observation'],digest(result))

    def test_pending_review_does_not_repeat_cloud_reads(self):
        import sys
        root=self.prior/'step05-review-test'
        root.mkdir()
        prior=root/'setup'/'continue-7668508242'
        prior.mkdir(parents=True)
        save(root/'owner.json',self.record)
        save(prior/'consent.json',self.old)
        save(prior/'alert.json',dict(name='original'))
        self.enterContext(patch.object(Path,'home',return_value=self.prior))
        self.enterContext(patch.object(sys,'argv',['verify','sdk']))
        for stream in (sys.stdin,sys.stdout):
            self.enterContext(patch.object(stream,'isatty',return_value=True))
        self.enterContext(patch.dict(b,PIN=x['sha'](root/'owner.json')))
        scope=x['main'].__globals__
        result=self.result()
        self.enterContext(patch.dict(scope,receipts=lambda *_:(self.old,'pin','1'*64,[]),journal=lambda *_:'pin'))
        self.enterContext(patch.dict(sys.modules,{'google.auth.transport.requests':Mock()}))
        sdk=Mock(return_value=('owner',Mock()))
        self.enterContext(patch.dict(b['m'],sdk=sdk))
        with patch.dict(scope,live=lambda *args:result),patch('builtins.input',side_effect=['VERIFY ONLY','','']):
            x['main']()
            x['main']()
        sdk.assert_called_once()
        saved=next(prior.glob('observed-*.json'))
        self.assertEqual(x['read'](saved)['originalConfigDigest'],'1'*64)
        saved.write_text('{}')
        with self.assertRaises(ValueError):
            x['main']()
        sdk.assert_called_once()

    def test_no_accept_on_unknown_or_denial(self):
        path=self.prior/'not-approved'
        self.policy['bindings'].pop()
        result=self.result()
        self.assertFalse(result['directIamVerified'])
        with patch('builtins.input') as prompt:
            x['accept'](result,path,t)
            prompt.assert_not_called()
        self.assertFalse(path.exists())


if __name__=='__main__':
    unittest.main()
