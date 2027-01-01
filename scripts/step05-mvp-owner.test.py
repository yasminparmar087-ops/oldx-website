"""Only the live adapter's new boundaries. No SDK or network."""
import copy,runpy,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

o=runpy.run_path(str(Path(__file__).with_name('step05-mvp-owner.py')))
m=o['m']
fixture=runpy.run_path(str(Path(__file__).with_name('step05-mvp-candidate-iam.test.py')))['CandidateIamTest']().fixture
class TestOwner(unittest.TestCase):
    def test_cleanup_reserves_unlink_even_on_service_failure(self):
        s=object.__new__(o['LiveSession'])
        now=o['now']()
        end=now+o['dt'].timedelta(minutes=100)
        with tempfile.TemporaryDirectory() as tmp,patch.object(o['signal'],'alarm') as alarm, \
             patch.dict(s.recover.__globals__,now=lambda:now), \
             patch.object(o['h']['Hosted'],'recover') as unlink:
            s.out=Path(tmp)
            (s.out/'troubleshooter').mkdir()
            (s.out/'troubleshooter/enable.intent').touch()
            s.arm_cleanup_deadline(end)
            alarm.assert_called_with(80*60)
            def restore(session,out,until):
                self.assertEqual((end-until).total_seconds(),15*60+150)
                unlink.assert_not_called()
                raise TimeoutError()
            with patch.dict(o['h']['f'],restore=restore),self.assertRaises(TimeoutError):
                s.recover(dict(recoverBy=end))
            unlink.assert_called_once_with(dict(recoverBy=end))
            alarm.assert_called_with(0)

    def test_quota_refresh_deadline(self):
        from unittest.mock import Mock
        s=object.__new__(o['LiveSession'])
        owner=Mock(token='synthetic',expiry=o['now']())
        scoped=owner.with_quota_project.return_value
        scoped.expiry=None
        auth,plain=Mock(credentials=owner),Mock()
        s.operator='owner@example.invalid'
        s.api=dict(sdk=lambda operator:(auth,plain))
        transport=Mock()
        transport.AuthorizedSession.return_value.credentials=scoped
        with patch.dict('sys.modules',{'google.auth.transport.requests':transport}):
            s.connect()
        owner.with_quota_project.assert_called_once_with(o['P'])
        self.assertEqual(scoped.expiry,owner.expiry)
        transport.AuthorizedSession.assert_called_once_with(scoped,max_refresh_attempts=0)
        self.assertEqual(s.sessions,(auth,plain,s.quota))
        self.assertFalse(s.quota.trust_env)

    def test_no_build_read_timeouts(self):
        import json
        from unittest.mock import MagicMock
        s=object.__new__(o['LiveSession'])
        s.api={'decode':json.loads}
        sdk=s.quota=MagicMock()
        auth=MagicMock()
        s.sessions=(auth,)
        s.stop=o['now']()+o['dt'].timedelta(minutes=5)
        def response(status=200):
            obj=MagicMock(status_code=status,content=b'{}')
            obj.__enter__.return_value=obj
            return obj
        plan,*_=fixture()
        resource=next(k for p,k,v in m['probe_cases'](plan['target'],'publisher','fixture-create'))
        with tempfile.TemporaryDirectory() as tmp,patch.object(o['time'],'sleep'):
            s.out=Path(tmp)
            auth.request.side_effect=[TimeoutError(),response(404)]
            self.assertTrue(m['storage_state'](s,resource)['absent'])
            self.assertEqual(auth.request.call_count,2)
            self.assertIn('/o/',o['read'](next(s.out.glob('provider-read-timeout-*')))['endpoint'])
            sdk.request.side_effect=[TimeoutError(),response()]
            s.call(o['x']['a']['DNS']+'policies')
            self.assertEqual(sdk.request.call_count,2)
            sdk.request.side_effect=[TimeoutError(),response()]
            o['h']['f']['call'](s,s.out,'test-service',o['h']['f']['SERVICE'],deadline=s.stop)
            self.assertEqual(sdk.request.call_count,4)
            auth.request.reset_mock()
            auth.request.side_effect=[TimeoutError(),response()]
            with self.assertRaisesRegex(ValueError,'READ_DEADLINE'):
                s.probe_read(o['now']()+o['dt'].timedelta(seconds=23),
                             m['RUN_V2']+'projects/test/locations/asia-south1/operations/mock')
            auth.request.assert_called_once()
            auth.request.side_effect=TimeoutError()
            auth.reset_mock()
            with self.assertRaises(TimeoutError):s.call('https://example.invalid/commit','POST',{})
            auth.request.assert_called_once()

    def test_policy_connection_loss_shares_read_budget_only(self):
        import json
        from unittest.mock import MagicMock,Mock
        # The owner loads Requests from the Cloud SDK only after confirmation.
        lost=type('ConnectionError',(Exception,),{'__module__':'requests.exceptions'})
        tls=type('SSLError',(lost,),{'__module__':'requests.exceptions'})
        s=object.__new__(o['LiveSession'])
        s.api={'decode':json.loads}
        s.stop=o['now']()+o['dt'].timedelta(minutes=5)
        api=m['endpoint'](m['secret_parent']('trust'))
        reply=MagicMock(status_code=200,content=b'{"etag":"current"}')
        reply.__enter__.return_value=reply
        with tempfile.TemporaryDirectory() as tmp,patch.object(o['time'],'sleep') as sleep:
            s.out=Path(tmp)
            for recovering in (False,True):
                s.recovering=recovering
                auth=Mock()
                s.sessions=(auth,)
                auth.request.side_effect=[TimeoutError(),lost(),reply]
                self.assertEqual(m['policy_read'](s,dict(api=api)),{'etag':'current'})
                self.assertEqual(auth.request.call_count,3)
                self.assertEqual([c.args[0] for c in sleep.call_args_list],[5,15])
                sleep.reset_mock()
            record=o['read'](next(s.out.glob('provider-read-connection-*')))
            self.assertEqual(record['endpoint'],'GET '+api['read'].split('?')[0])
            self.assertEqual(record['attempt'],2)
            for error,url,method,count in [(lost,api['read'],'GET',3),(tls,api['read'],'GET',1),
                                           (lost,api['write'],'POST',1)]:
                auth.request.reset_mock()
                auth.request.side_effect=error()
                with self.assertRaises(error):s.call(url,method)
                self.assertEqual(auth.request.call_count,count)
            s.stop=o['now']()+o['dt'].timedelta(seconds=21)
            auth.request.reset_mock()
            with self.assertRaisesRegex(ValueError,'READ_DEADLINE'):s.call(api['read'])
            auth.request.assert_called_once()

    def test_cleanup_iam_deadline(self):
        import json
        from unittest.mock import MagicMock,Mock
        session=object.__new__(o['LiveSession'])
        observer=object.__new__(o['LiveSession'])
        session.stop=observer.stop=o['now']()-o['dt'].timedelta(seconds=1)
        end=o['now']()+o['dt'].timedelta(minutes=3)
        relay=Mock()
        def close():
            for client in (session,observer):
                self.assertEqual(client.stop,end)
                client.call(o['IAM']+'roles/test')
            raise ValueError('checked')
        relay.close.side_effect=close
        with tempfile.TemporaryDirectory() as tmp,patch.object(o['time'],'sleep'):
            for client in (session,observer):
                client.out=Path(tmp)
                client.api={'decode':json.loads}
                client.sessions=(MagicMock(),)
                reply=MagicMock(status_code=200,content=b'{}')
                reply.__enter__.return_value=reply
                client.sessions[0].request.side_effect=[TimeoutError(),reply]
            fn=m['recover_candidates']
            with patch.dict(fn.__globals__,settle_probes=Mock(side_effect=ValueError('END_TEST'))):
                with self.assertRaisesRegex(ValueError,'END_TEST'):
                    fn(session,observer,None,dict(recoverBy=end),True,relay,[],None,None,{}, {},{})
            for client in (session,observer):self.assertEqual(client.sessions[0].request.call_count,2)

    def test_service_disable_timeout(self):
        from unittest.mock import MagicMock
        import json
        s=object.__new__(o['LiveSession'])
        s.quota=MagicMock()
        api=o['h']['f']
        def state(name):
            reply=MagicMock(status_code=200)
            reply.__enter__.return_value=reply
            reply.content=json.dumps(dict(name=api['NAME'],state=name)).encode()
            return reply
        with tempfile.TemporaryDirectory() as tmp,patch.object(o['time'],'sleep'):
            s.out=Path(tmp)
            for k,v in [('enable.intent',{}),('enable.json',dict(status=200)),('enable.verified',{})]:
                o['save'](s.out/k,v)
            s.quota.request.side_effect=[TimeoutError(),state('ENABLED'),TimeoutError(),state('DISABLED')]
            api['restore'](s,s.out,o['now']()+o['dt'].timedelta(minutes=4))
            self.assertEqual([v.args[0] for v in s.quota.request.call_args_list],['GET','GET','POST','GET'])
            self.assertTrue(o['read'](s.out/'disable.verified')['reconciled'])

    def test_dns_disable_timeout(self):
        from unittest.mock import MagicMock
        s=object.__new__(o['LiveSession'])
        with tempfile.TemporaryDirectory() as tmp:
            s.out=Path(tmp)
            def write(label,*args):
                o['save'](s.out/(label+'.intent'),{})
                raise TimeoutError()
            s.write=MagicMock(side_effect=write)
            s.state=MagicMock(return_value='DISABLED')
            s.change_dns(False)
            s.write.assert_called_once()
            s.state.assert_called_once()
            self.assertTrue(o['read'](s.out/'dns-disable.verified')['reconciled'])

    def test_recovery_billing_read_backoff(self):
        import json
        from unittest.mock import MagicMock,call
        session=object.__new__(o['LiveSession'])
        session.recovering=True
        session.api={'decode':json.loads}
        transport=MagicMock()
        session.sessions=()
        session.quota=transport
        transport.credentials.quota_project_id=o['P']
        link=o['h']['b']['LINK']
        def response(status,body,headers=None):
            context=MagicMock()
            context.__enter__.return_value=SimpleNamespace(status_code=status,
                content=json.dumps(body).encode(),headers=headers or {})
            return context
        limited=response(429,{'error':{'details':[{'@type':'type.googleapis.com/google.rpc.ErrorInfo',
            'metadata':{'quota_limit':'read-limit','consumer':'private'}}]}},{'Retry-After':'80'})
        with tempfile.TemporaryDirectory() as tmp,patch.object(o['time'],'sleep') as sleep:
            session.out=Path(tmp)
            session.recover_by=o['now']()+o['dt'].timedelta(minutes=10)
            transport.get.side_effect=[limited,limited,response(200,dict(billingEnabled=False))]
            self.assertFalse(session.call(link)['billingEnabled'])
            self.assertEqual(sleep.call_args_list,[call(80),call(130)])
            self.assertEqual(o['read'](next(session.out.glob('billing-read-429-*')))['quota'],
                             dict(quota_limit='read-limit'))
            transport.get.side_effect=[limited]*3
            with self.assertRaisesRegex(ValueError,'CONTROL_HTTP_429'):session.call(link)
            transport.get.side_effect=[limited]
            session.recover_by=o['now']()+o['dt'].timedelta(seconds=75)
            with self.assertRaisesRegex(ValueError,'RECOVERY_EXPIRED'):session.call(link)
            with patch.object(o['h']['Hosted'],'call',side_effect=ValueError('CONTROL_HTTP_429')) as parent:
                session.account='billingAccounts/test'
                with self.assertRaisesRegex(ValueError,'BILLING_SCOPE'):session.call(link,'PUT',{})
                session.recovering=False
                session.billing_dispatch=o['now']()+o['dt'].timedelta(minutes=10)
                transport.get.side_effect=[limited]*3
                with self.assertRaisesRegex(ValueError,'CONTROL_HTTP_429'):session.call(link)
                parent.assert_not_called()
            self.assertEqual(sleep.call_count,6)
            session.forward_guard=MagicMock()
            transport.get.side_effect=[response(429,{'error':{'details':[{
                '@type':'type.googleapis.com/google.rpc.ErrorInfo','metadata':{
                    'consumer':'projects/123456','quota_limit':'StandardQuotaPerMinutePerProject'}}]}}),
                response(200,dict(open=True))]
            self.assertTrue(session.call(o['h']['b']['BILL']+session.account)['open'])
            self.assertEqual(session.forward_guard.call_count,2)
            row,=[o['read'](p) for p in session.out.glob('billing-read-429-*')
                  if o['read'](p)['method']=='GetBillingAccount']
            self.assertEqual(row['quota']['consumer'],'projects/123456')
            self.assertFalse(row['recovery'])
            transport.reset_mock()
            transport.credentials.quota_project_id=None
            with self.assertRaisesRegex(ValueError,'BILLING_QUOTA_PROJECT'):
                session.call(link)
            transport.get.assert_not_called()

    def test_billing_put_quota_reconciliation(self):
        import json
        from unittest.mock import MagicMock
        s=object.__new__(o['LiveSession'])
        s.api={'decode':json.loads}
        t=MagicMock()
        s.sessions=()
        s.quota=t
        t.credentials.quota_project_id=o['P']
        s.account='billingAccounts/test'
        link=o['h']['b']['LINK']
        off=dict(projectId=o['P'],billingEnabled=False,billingAccountName='')
        on=dict(off,billingEnabled=True,billingAccountName=s.account)
        def reply(code,data):
            obj=MagicMock()
            obj.__enter__.return_value=SimpleNamespace(status_code=code,content=json.dumps(data).encode(),headers={})
            return obj
        for inverse,state,count in [(False,off,2),(False,on,1),(True,on,2),(True,off,1)]:
            with tempfile.TemporaryDirectory() as tmp,patch.object(o['time'],'sleep') as sleep:
                s.out=Path(tmp)
                s.recovering=inverse
                s.billing_dispatch=s.recover_by=o['now']()+o['dt'].timedelta(minutes=5)
                t.reset_mock()
                t.put.side_effect=[reply(429,{}),reply(200,off if inverse else on)]
                t.get.return_value=reply(200,state)
                body=dict(billingAccountName='' if inverse else s.account)
                if not inverse and state==on:
                    with self.assertRaisesRegex(ValueError,'ACCOUNT_DRIFT'):s.call(link,'PUT',body)
                else:self.assertEqual(s.call(link,'PUT',body),off if inverse else on)
                self.assertEqual(t.put.call_count,count)
                sleep.assert_called_once_with(65)
        with tempfile.TemporaryDirectory() as tmp:
            s.out=Path(tmp)
            (s.out/'link.intent').touch()
            t.reset_mock()
            t.get.return_value=reply(200,off)
            s.recover(dict(recoverBy=s.recover_by))
            self.assertEqual(o['read'](s.out/'unlinked.json'),off)
            self.assertEqual(t.get.call_count,2)
            t.put.assert_not_called()
        with tempfile.TemporaryDirectory() as tmp,patch.object(o['time'],'sleep'):
            s.out=Path(tmp)
            t.put.side_effect=[reply(429,{}),reply(429,{})]
            t.get.side_effect=[reply(200,on),reply(200,on),reply(200,off)]
            self.assertEqual(s.call(link,'PUT',dict(billingAccountName='')),off)
            self.assertEqual(t.put.call_count,2)
        with tempfile.TemporaryDirectory() as tmp:
            s.out=Path(tmp)
            t.reset_mock()
            t.put.side_effect=TimeoutError()
            t.get.side_effect=[reply(200,on)]
            with self.assertRaises(TimeoutError):s.call(link,'PUT',dict(billingAccountName=''))
            t.put.assert_called_once()
            t.get.assert_called_once()
        with tempfile.TemporaryDirectory() as tmp:
            s.out=Path(tmp)
            t.reset_mock()
            t.get.side_effect=[TimeoutError(),reply(200,off)]
            with patch.object(o['time'],'sleep') as sleep:
                self.assertEqual(s.call(link,'PUT',dict(billingAccountName='')),off)
                sleep.assert_called_once_with(5)
                t.put.assert_called_once()

    def test_storage_role_visibility(self):
        import json
        from unittest.mock import MagicMock
        s=object.__new__(o['LiveSession'])
        s.api={'decode':json.loads}
        transport=MagicMock()
        s.sessions=(transport,)
        s.forward_guard=MagicMock()
        s.billing_dispatch=o['now']()+o['dt'].timedelta(minutes=8)
        attempt='a'*32
        rows=m['role_requirements'](attempt=attempt)
        decision=dict(integration=dict(roleAttempt=attempt,roles=rows))
        pin=o['digest'](decision)
        with self.assertRaisesRegex(ValueError,'ROLE_APPROVAL_DRIFT'):
            s.bind_roles(dict(integration=dict(roleAttempt='b'*32,roles=rows)),pin)
        s.bind_roles(decision,pin)
        role=rows['ObjectCreate']['suggestedRole']
        live=dict(name=role,etag='created')
        body=dict(etag='initial',bindings=[dict(role=role)])
        def response(code,data):
            obj=MagicMock()
            obj.status_code=code
            obj.headers={}
            obj.content=json.dumps(data).encode()
            obj.json.return_value=data
            return obj
        rejected=response(400,dict(error=dict(message="Role ("+role+") does not exist in the resource's hierarchy.")))
        for tag in ('initial','changed'):
            with tempfile.TemporaryDirectory() as tmp,patch.object(o['time'],'sleep') as sleep:
                s.out=Path(tmp)
                o['save'](s.out/'role-ObjectCreate.verified',live)
                transport.reset_mock()
                transport.put.side_effect=[rejected,response(200,dict(etag='new'))]
                s.call=MagicMock(side_effect=[live,dict(etag=tag)])
                if tag=='initial':
                    self.assertEqual(s.storage_policy('bucket',body)['etag'],'new')
                    self.assertEqual(transport.put.call_count,2)
                else:
                    with self.assertRaisesRegex(ValueError,'IAM_PREIMAGE_DRIFT'):s.storage_policy('bucket',body)
                    transport.put.assert_called_once()
                sleep.assert_called_once_with(65)

    def test_hosted_retained_receipts_no_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            prior=root/'live-old'
            current=root/'live-new'
            private=root/'offline-8187806931'
            coverage=private/'coverage-8188982896'
            for path in (prior,current,coverage,private/'remaining-188'):
                path.mkdir(parents=True)
            files={}
            def put(name,data):
                files[name]=o['save'](root/name,data)
                (root/name).chmod(0o600)
            put('owner.json',dict(builderUid='u',operator='owner',packet='packet'))
            for name in ('build.claim','replacement.claim'):
                put(name,dict(journal=str(prior),packet='packet'))
            put('live-old/builder-recovered',dict(disabled='u'))
            put('live-old/builder-settled',dict(id='job'))
            for name in ('source.response','source.absent'):
                put('live-old/'+name,dict(generation='1'))
            put('offline-8187806931/remaining-188/unlinked.json',dict(projectId=o['P'],billingEnabled=False))
            put('offline-8187806931/proof.json',dict(job='job',subjects={},executionAllowed=False))
            images={role:role for role in o['ROLES']}
            gate=o['hosted_inputs']
            def bind(until):
                return o['save'](coverage/'hosted-g2.json',dict(files=files,images=images,job='job',
                    owner='owner',packet='packet',decision='ACCEPT',executionAllowed=False,
                    until=until.isoformat(),security='security'))
            until=o['now']()+o['dt'].timedelta(hours=4)
            g2=bind(until)
            failed=root/'live-stopped'
            failed.mkdir()
            put('hosted.claim',dict(prior=g2,journal=str(failed)))
            put('live-stopped/unlinked.json',dict(projectId=o['P'],billingEnabled=False))
            put('live-stopped/dns-restored.json',dict(state='DISABLED'))
            recovered=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                                  for f in [root/'hosted.claim',*failed.iterdir()]})
            latest=root/'live-effective'
            (latest/'troubleshooter').mkdir(parents=True)
            put('final-hosted.claim',dict(prior=recovered,journal=str(latest)))
            put('live-effective/unlinked.json',dict(projectId=o['P'],billingEnabled=False))
            put('live-effective/dns-restored.json',dict(state='DISABLED'))
            put('live-effective/troubleshooter/restored.json',dict(body=dict(state='DISABLED')))
            last=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                             for f in [root/'final-hosted.claim',*latest.rglob('*')] if f.is_file()})
            renewal=private/'renew-8216197491'
            renewal.mkdir()
            review=o['save'](renewal/'review.json',{})
            (renewal/'review.json').chmod(0o600)
            renewed=o['save'](renewal/'approval.json',dict(prior=g2,images=images,owner='owner',
                decision='ACCEPT',maxRehearsals=1,executionAllowed=False,until=until.isoformat(),
                review={},files={'review.json':review}))
            quota=root/'live-quota'
            quota.mkdir()
            put(o['QUOTA_CLAIM'],dict(prior=last,journal=str(quota)))
            put('live-quota/unlinked.json',dict(projectId=o['P'],billingEnabled=False))
            stopped=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                                 for f in [root/o['QUOTA_CLAIM'],*quota.iterdir()]})
            prelink=root/'live-prelink'
            prelink.mkdir()
            put(o['PRELINK_CLAIM'],dict(prior=stopped,journal=str(prelink)))
            put('live-prelink/billing-reconciled.json',dict(state=dict(projectId=o['P'],billingEnabled=False)))
            recovered_prelink=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                                 for f in [root/o['PRELINK_CLAIM'],*prelink.iterdir()]})
            storage=root/'live-storage'
            (storage/'revocation-recovery').mkdir(parents=True)
            put(o['STORAGE_CLAIM'],dict(prior=recovered_prelink,journal=str(storage)))
            put('live-storage/unlinked.json',dict(projectId=o['P'],billingEnabled=False))
            put('live-storage/effective-revocation',dict(checks=list(range(19))))
            put('live-storage/revocation-recovery/restored.json',dict(body=dict(state='DISABLED')))
            recovered_storage=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                for f in [root/o['STORAGE_CLAIM'],*storage.rglob('*')] if f.is_file()})
            timeout=root/'live-timeout'
            (timeout/'troubleshooter').mkdir(parents=True)
            put(o['TIMEOUT_CLAIM'],dict(prior=recovered_storage,journal=str(timeout)))
            put('live-timeout/unlinked.json',dict(projectId=o['P'],billingEnabled=False))
            put('live-timeout/effective-revocation',dict(checks=list(range(19))))
            put('live-timeout/troubleshooter/restored.json',dict(body=dict(state='DISABLED')))
            recovered_timeout=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                for f in [root/o['TIMEOUT_CLAIM'],*timeout.rglob('*')] if f.is_file()})
            job=root/'live-job'
            (job/'recovery-only/troubleshooter').mkdir(parents=True)
            put(o['JOB_CLAIM'],dict(prior=recovered_timeout,journal=str(job)))
            for name in ('unlinked.json','recovery-only/unlinked.json'):
                put('live-job/'+name,dict(projectId=o['P'],billingEnabled=False))
            put('live-job/effective-revocation',dict(checks=list(range(19))))
            put('live-job/recovery-only/troubleshooter/restored.json',dict(body=dict(state='DISABLED')))
            put('live-job/probe-00-retired',dict(deleted=True))
            put('live-job/retire-fixture.verified',dict(absent=True))
            recovered_job=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                for f in [root/o['JOB_CLAIM'],*job.rglob('*')] if f.is_file()})
            refresh=root/'live-refresh'
            (refresh/'troubleshooter/recovery-401').mkdir(parents=True)
            put(o['REFRESH_CLAIM'],dict(prior=recovered_job,journal=str(refresh)))
            for name in ('unlinked.json','unlinked-401-confirm.json'):
                put('live-refresh/'+name,dict(projectId=o['P'],billingEnabled=False))
            put('live-refresh/effective-revocation',dict(checks=list(range(19))))
            put('live-refresh/dns-restored.json',dict(state='DISABLED'))
            put('live-refresh/troubleshooter/recovery-401/restored.json',dict(body=dict(state='DISABLED')))
            recovered_refresh=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                for f in [root/o['REFRESH_CLAIM'],*refresh.rglob('*')] if f.is_file()})
            log=root/'live-log'
            import shutil
            shutil.copytree(job,log)
            put(o['LOG_CLAIM'],dict(prior=recovered_refresh,journal=str(log)))
            put('live-log/recovery-only/off-confirmed.json',dict(projectId=o['P'],billingEnabled=False))
            put('live-log/dns-restored.json',dict(state='DISABLED'))
            recovered_log=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                for f in [root/o['LOG_CLAIM'],*log.rglob('*')] if f.is_file()})
            billing=root/'live-billing'
            billing.mkdir()
            put(o['BILLING_CLAIM'],dict(prior=recovered_log,journal=str(billing)))
            for name in ('unlinked.json','unlink.response'):
                put('live-billing/'+name,dict(projectId=o['P'],billingEnabled=False))
            put('live-billing/signers-retired',dict(pins=['pin']))
            put('live-billing/repair-scope.json',dict(integration=dict(signerPins=['pin'])))
            recovered_billing=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                for f in [root/o['BILLING_CLAIM'],*billing.rglob('*')] if f.is_file()})
            role=root/'live-role'
            shutil.copytree(billing,role)
            put(o['ROLE_CLAIM'],dict(prior=recovered_billing,journal=str(role)))
            put('live-role/controls-postlink',{})
            recovered_role=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                for f in [root/o['ROLE_CLAIM'],*role.rglob('*')] if f.is_file()})
            fixture_journal=root/'live-fixture'
            shutil.copytree(log,fixture_journal)
            (fixture_journal/'troubleshooter').mkdir(exist_ok=True)
            put(o['FIXTURE_CLAIM'],dict(prior=recovered_role,journal=str(fixture_journal)))
            put('live-fixture/troubleshooter/restored.json',dict(body=dict(state='DISABLED')))
            put('live-fixture/recovery-only/delete.response',dict(status=204))
            put('live-fixture/recovery-only/retire-fixture.verified',dict(absent=True))
            recovered_fixture=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                for f in [root/o['FIXTURE_CLAIM'],*fixture_journal.rglob('*')] if f.is_file()})
            activation=root/'live-activation'
            shutil.copytree(fixture_journal,activation)
            (activation/'revision-recovery').mkdir()
            put(o['ACTIVATION_CLAIM'],dict(prior=recovered_fixture,journal=str(activation)))
            put('live-activation/revision-recovery/after.json',dict(projectId=o['P'],billingEnabled=False))
            put('live-activation/revision-recovery/activation-receipt-correction.json',dict(corrected=dict(absent=True)))
            put('live-activation/probe-02-retired',dict(deleted=True))
            recovered_activation=o['digest']({str(f.relative_to(root)):o['sha'](f.read_bytes())
                for f in [root/o['ACTIVATION_CLAIM'],*activation.rglob('*')] if f.is_file()})
            with patch.dict(gate.__globals__,HOSTED_G2_PIN=g2,RECOVERED_HOSTED=recovered,
                            RECOVERED_ACTIVATION=recovered_activation,
                            RECOVERED_FIXTURE=recovered_fixture,
                            RECOVERED_ROLE=recovered_role,
                            RECOVERED_BILLING=recovered_billing,
                            RECOVERED_LOG=recovered_log,
                            RECOVERED_REFRESH=recovered_refresh,
                            RECOVERED_TIMEOUT=recovered_timeout,RECOVERED_JOB=recovered_job,
                            RECOVERED_PRELINK=recovered_prelink,RECOVERED_STORAGE=recovered_storage,
                            RECOVERED_EFFECTIVE=last,RENEWAL_PIN=renewed,RECOVERED_QUOTA=stopped):
                owner=object.__new__(o['Owner'])
                owner.folder,owner.out=root,current
                owner.inputs=o['execution_inputs'](root)
                self.assertEqual(owner.inputs['retainedBuild']['recoveredAttempt'],recovered_activation)
                owner.scope=dict(recoverBy=until-o['dt'].timedelta(minutes=1))
                proof=owner.retained_proof(owner.inputs['retainedBuild'])
                self.assertTrue(owner.accept_changed_images(proof,images))
                self.assertEqual(owner.security,renewed)
                self.assertFalse((current/'submit.intent').exists())
                with self.assertRaisesRegex(ValueError,'G2_IMAGES'):
                    owner.accept_changed_images(proof,dict(images,reader='other'))
                with patch.dict(gate.__globals__,now=lambda:until-o['dt'].timedelta(minutes=195)):
                    with self.assertRaisesRegex(ValueError,'G2_HOLD'):gate(root)
                (prior/'source.absent').write_bytes(b'{}')
                with self.assertRaisesRegex(ValueError,'HOSTED_EVIDENCE_DRIFT'):gate(root)
                put('live-stopped/candidate.claim',{})
                with self.assertRaisesRegex(ValueError,'HOSTED_RECOVERY_DRIFT'):gate(root)
                put(o['NEXT_CLAIM'],{})
                with self.assertRaisesRegex(ValueError,'HOSTED_HOLD'):gate(root)

    def test_replacement_one_use_and_cost(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            journal=folder/'live-prior'
            journal.mkdir()
            def put(path,data):
                path.write_text(json.dumps(data))
                path.chmod(0o600)
            inputs=dict(account='test',packet='p',cost=self.carry_cost())
            put(folder/'owner.json',inputs)
            claim=folder/'owner.claim'
            put(claim,dict(journal=str(journal)))
            put(journal/'repair-scope.json',dict(integration=dict(inputs=o['digest'](inputs),cost=inputs['cost'])))
            put(journal/'unlinked.json',dict(billingEnabled=False))
            pin=o['digest']({str(f.relative_to(folder)):o['sha'](f.read_bytes()) for f in [claim,*journal.iterdir()]})
            fn=o['replacement_inputs']
            with patch.dict(fn.__globals__,PRIOR_ATTEMPT=pin),patch.dict(
                    o['c']['cost'].__globals__,CARRY_SCOPE=o['digest'](['a'*64,'p'])):
                result=fn(folder)
                self.assertEqual(result['cost'],inputs['cost'])
                self.assertTrue(result['replacement']['settlementPending'])
                put(folder/'owner.json',dict(inputs,cost=dict(inputs['cost'],standbyAndLagINR='0')))
                with self.assertRaisesRegex(ValueError,'INPUT_DRIFT'):fn(folder)
                put(folder/'owner.json',inputs)
                put(journal/'new.intent',{})
                with self.assertRaisesRegex(ValueError,'PRIOR_ATTEMPT_DRIFT'):fn(folder)
                put(folder/'replacement.claim',{})
                with self.assertRaisesRegex(ValueError,'CONSUMED_NO_REPLAY'):fn(folder)

    def test_builder_proposal_uses_fresh_paired_ids_only(self):
        names=['Step05SourceGet','Step05ImageIO','Step05BuildLog']
        original=dict(setup=[None]*3+[dict(body=dict(roleId=n,role=dict(title=n))) for n in names])
        rows=[dict(addOnly=dict(role='projects/'+o['P']+'/roles/'+n,condition=dict(title=n))) for n in names]
        packet=dict(build=dict(source=dict(storageSource=dict(bucket='b',object='o')),images=[],serviceAccount='sa'))
        start=o['now']().replace(microsecond=0)
        scope=dict(start=start,buildExpiry=start+o['dt'].timedelta(minutes=105))
        with patch.dict(o['builder_spec'].__globals__,module=lambda name:dict(lease_rows=lambda doc:copy.deepcopy(rows))):
            spec=o['builder_spec'](scope,packet,original)
            other=o['builder_spec'](scope,packet,original)
        for i,name in enumerate(names):
            role=spec['roles'][i]
            self.assertRegex(role['roleId'],'^'+name+'_[a-f0-9]{20}$')
            self.assertNotEqual(role['roleId'],other['roles'][i]['roleId'])
            self.assertEqual(spec['bindings'][i]['role'],'projects/'+o['P']+'/roles/'+role['roleId'])
            self.assertEqual(original['setup'][i+3]['body'],dict(roleId=name,role=role['role']))

    def test_builder_refuses_occupied_or_deleted_id(self):
        from unittest.mock import Mock
        lease=object.__new__(o['BuilderLease'])
        lease.s=Mock()
        for deleted in (True,False):
            lease.s.call.return_value=dict(deleted=deleted)
            with self.assertRaisesRegex(ValueError,'BUILDER_ROLE_PREIMAGE'):
                lease.role(dict(roleId='Step05SourceGet_test'))
        lease.s.write.assert_not_called()

    def test_rejected_builder_create_requires_confirmed_absence(self):
        from unittest.mock import Mock
        for status,after,clear in [(400,ValueError('CONTROL_HTTP_404'),True),
                                   (400,{'etag':'other'},False),(503,None,False),
                                   (400,ValueError('CONTROL_HTTP_403'),False)]:
            with self.subTest(status=status,after=after),tempfile.TemporaryDirectory() as tmp:
                lease=object.__new__(o['BuilderLease'])
                lease.out=Path(tmp)
                lease.uid='test-builder'
                lease.pending=set()
                lease.undo=[]
                lease.until=o['now']()+o['dt'].timedelta(minutes=5)
                lease.o=SimpleNamespace(guard=Mock(),scope={'buildExpiry':lease.until})
                lease.identity=Mock()
                lease.s=Mock()
                lease.s.call.side_effect=[ValueError('CONTROL_HTTP_404'),after]
                lease.s.write.side_effect=ValueError('CONTROL_HTTP_'+str(status))
                with self.assertRaisesRegex(ValueError,'CONTROL_HTTP_'+('403' if '403' in str(after) else str(status))):
                    lease.role(dict(roleId='Step05SourceGet'))
                lease.s.write.assert_called_once()
                self.assertEqual((lease.out/'builder-Step05SourceGet.rejected').exists(),clear)
                if clear:
                    lease.close()
                    lease.identity.assert_called_once_with(True)
                else:
                    with self.assertRaisesRegex(ValueError,'BUILDER_RECOVERY'):
                        lease.close()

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
            item=json['accessTuple']
            context=item['conditionContext']
            self.assertIn('receiveTime',context['request'])
            if item['permission']=='secretmanager.versions.access':
                self.assertIn('/v3beta/',url)
                name=context['resource']['name']
                self.assertTrue(name.startswith('projects/'+o['N']+'/secrets/'))
                self.assertEqual(item['fullResourceName'],'//secretmanager.googleapis.com/'+name)
                self.assertEqual(context['resource']['type'],'secretmanager.googleapis.com/Secret')
            else:
                self.assertEqual(url,o['TROUBLE'])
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

    def test_effective_error_receipt(self):
        from unittest.mock import MagicMock
        plan,*_=fixture()
        reader=MagicMock()
        response=reader.quota.post.return_value.__enter__.return_value
        response.status_code=400
        response.headers={'Retry-After':'12'}
        response.json.return_value=dict(error=dict(status='INVALID_ARGUMENT',message='omit me',
            details=[{'@type':'type.googleapis.com/google.rpc.ErrorInfo','reason':'INVALID_RESOURCE'}]))
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError,'EFFECTIVE_HTTP_400'):
                o['effective_checks'](reader,plan,'projected',Path(tmp),o['now']()+o['dt'].timedelta(minutes=2))
            reader.quota.post.assert_called_once()
            path,=Path(tmp).glob('*-error.json')
            row=o['read'](path)
            self.assertEqual((row['status'],row['error'],row['reason'],row['retryAfter']),
                (400,'INVALID_ARGUMENT','INVALID_RESOURCE','12'))
            self.assertNotIn('omit me',path.read_text())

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

    def test_off_preimage_pinned_empty_policy(self):
        from unittest.mock import Mock
        owner=object.__new__(o['Owner'])
        owner.folder=Path('/offline')
        owner.reader=Mock()
        owner.plan={}
        original={o['ROOT']+'services/'+v:dict(etag='old-'+k) for k,v in o['ROLES'].items()}
        restored={o['ROOT']+'services/'+v:dict(etag='new-'+k,version=1) for k,v in o['ROLES'].items()}
        services={k:dict(uid=k) for k in o['ROLES']}
        owner.scope=dict(retainedBuild=dict(recoveredAttempt=o['RECOVERED_LOG']),
            baselines={k:dict(service=copy.deepcopy(v),policy=dict(etag='old-'+k)) for k,v in services.items()})
        current=copy.deepcopy(restored)
        owner.reader.policy.side_effect=lambda k:current[o['ROOT']+'services/'+o['ROLES'][k]]
        owner.rollback=dict(original=original,latest=restored,pin=o['RECOVERED_LOG'])
        key=next(iter(current))
        with patch.dict(owner.verify_off.__globals__,verify_traffic=lambda *_:services):
            self.assertEqual(owner.verify_off(),services)
            self.assertEqual(current,restored)
            for change in (dict(etag='unseen'),dict(version=True),dict(version=3),dict(bindings=[dict(role='roles/run.invoker',
                    members=['allUsers'])]),dict(auditConfigs=[{}])):
                with patch.dict(current[key],change),self.assertRaisesRegex(ValueError,'OFF_PREIMAGE'):
                    owner.verify_off()
            with patch.dict(services['reader'],uid='different'),self.assertRaisesRegex(ValueError,'OFF_PREIMAGE'):
                owner.verify_off()

    def test_successive_authenticated_rollbacks(self):
        owner=object.__new__(o['Owner'])
        owner.rollback={}
        key=o['ROOT']+'services/'+o['ROLES']['reader']
        original=before=dict(etag='initial')
        journal=Path('/offline/live-test')
        collect=o['rollback_policies']
        for tag in ('first','second','third'):
            after=dict(etag=tag,version=1)
            files={'controls-admit':dict(policies={key:before}),
                   'candidate-iam-00.intent':{},
                   'candidate-iam-00-undo.intent':dict(url=m['endpoint'](key)['write']),
                   'candidate-iam-00-undo.response':after,'candidate-iam-00.restored':after}
            if tag=='first':files['controls-revoked']=dict(policies={key:after})
            raw={k:o['encode'](v) for k,v in files.items()}
            pins={journal.name+'/'+k:o['sha'](v) for k,v in raw.items()}
            with patch.dict(collect.__globals__,private=lambda p:raw[p.name]):
                collect(journal,pins,owner.rollback)
                raw['controls-admit']=b'{}'
                with self.assertRaisesRegex(ValueError,'ROLLBACK_RECEIPT_DRIFT'):
                    collect(journal,pins,owner.rollback)
            owner.rollback['pin']=o['digest'](pins)
            owner.scope=dict(retainedBuild=dict(recoveredAttempt=owner.rollback['pin']))
            self.assertEqual(owner.reviewed_preimage(key,after),original)
            self.assertEqual(after['etag'],tag)
            for stale in (original,before):
                with self.assertRaisesRegex(ValueError,'OFF_PREIMAGE'):
                    owner.reviewed_preimage(key,stale)
            before=after

        plan,live,defs,start,end=fixture()
        live[key]=after
        owner.rollback['original']={**live,key:original}
        owner.rollback['latest']=live
        owner.scope['recoverBy']=end
        owner.inputs,owner.plan,owner.session,owner.reader={},plan,SimpleNamespace(operator='owner'),None
        pins={k:o['digest'](m['normalized'](v)) for k,v in owner.rollback['original'].items()}
        with tempfile.TemporaryDirectory() as tmp,patch.dict(owner.controls.__globals__,
                reviewed=lambda *_:dict(policies=pins),verify_principals=lambda *_:{},policies=lambda *_:live):
            owner.out=Path(tmp)
            current=owner.controls('admit')
            self.assertEqual(o['read'](owner.out/'controls-admit')['policies'][key],after)
            change=m['compile_changes'](plan,current,defs,start,end)[key]
            self.assertEqual(change['writeBody']['policy']['etag'],'third')

    def test_publisher_subnet_capacity_before_roles(self):
        from unittest.mock import Mock
        subnet=dict(id='123',selfLink=o['vm']['SUB'],network=o['vm']['NET'],ipCidrRange='10.46.0.0/26')
        owner=object.__new__(o['Owner'])
        owner.scope=dict(retainedBuild={},probeSubnet=subnet,subnetCIDR=subnet['ipCidrRange'],
                         buildExpiry=o['now'](),roleSupport={})
        owner.guard=Mock()
        owner.controls=Mock()
        owner.reader=Mock()
        for free,code in [('0','IP_CAPACITY'),('16','IP_CAPACITY'),('17',None),
                          (None,'UTILIZATION_UNKNOWN'),('drift','SUBNET_DRIFT')]:
            with self.subTest(free=free),tempfile.TemporaryDirectory() as tmp:
                owner.out=Path(tmp)
                rows=[dict(rangeName='secondary',totalFreeIp='1024')]
                if free is not None:rows.append(dict(totalFreeIp=free))
                live=dict(subnet,privateIpGoogleAccess=True,utilizationDetails=dict(ipv4Utilizations=rows))
                if free=='drift':live['id']='456'
                owner.reader.call=Mock(return_value=live)
                if code:
                    with patch.dict(owner.verify_linked_policies.__globals__,roles=Mock()) as env:
                        with self.assertRaisesRegex(ValueError,code):owner.verify_linked_policies()
                        env['roles'].assert_not_called()
                else:owner.verify_probe_capacity()
                owner.reader.call.assert_called_once_with(o['vm']['SUB']+'?views=WITH_UTILIZATION')
                self.assertEqual(o['read'](owner.out/'probe-subnet-readback.json'),live)

    def test_staged_policy_coverage_and_drift(self):
        from unittest.mock import Mock
        plan,before,defs,start,end=fixture()
        owner=object.__new__(o['Owner'])
        owner.scope=dict(start=start,end=end,buildExpiry=end,recoverBy=end,roleSupport={})
        owner.plan,owner.inputs,owner.session,owner.reader=plan,{},Mock(),Mock()
        owner.guard=Mock()
        pins={k:o['digest'](m['normalized'](v)) for k,v in before.items()}
        urls={m['endpoint'](k)['read']:k for k in before}
        seen=[]
        def fetch(url,*args):
            seen.append(urls[url])
            return before[urls[url]]
        owner.reader.call.side_effect=fetch
        with tempfile.TemporaryDirectory() as tmp, patch.dict(owner.controls.__globals__,
                reviewed=lambda *_:dict(policies=pins),verify_principals=lambda *_:{},
                roles=lambda *_:(defs,None)):
            owner.out=Path(tmp)
            owner.controls('prelink')
            self.assertEqual(len(seen),7)
            self.assertTrue(all('/secrets/' not in k and '/cryptoKeys/' not in k for k in seen))
            deferred=set(before)-set(seen)
            self.assertEqual(len(deferred),4)
            seen.clear()
            owner.verify_linked_policies()
            self.assertEqual(set(seen),set(before))
            for key in deferred|{m['PROJECT']}:
                with self.subTest(key=key),patch.dict(before[key],version=3):
                    with self.assertRaisesRegex(ValueError,'POLICY_DRIFT'):
                        if key in deferred:owner.verify_linked_policies()
                        else:owner.controls('prelink')

    def test_deferred_policy_billing_propagation(self):
        import json
        from unittest.mock import MagicMock
        plan,before,*_=fixture()
        key=next(k for k in before if '/secrets/' in k)
        url=m['endpoint'](key)['read']
        error=dict(error=dict(code=400,status='FAILED_PRECONDITION',details=[
            {'@type':'type.googleapis.com/google.rpc.PreconditionFailure',
             'violations':[dict(type='BILLING_DISABLED',subject=o['N'])]}]))
        def reply(code,value):
            r=MagicMock(status_code=code,content=o['encode'](value))
            r.__enter__.return_value=r
            return r
        for case,reason,count in [('ready',None,2),('wrong-project','CONTROL_HTTP_400',1),
                ('403-ready',None,2),('403-other','CONTROL_HTTP_403',1),
                ('403-service','CONTROL_HTTP_403',1),('403-iam','CONTROL_HTTP_403',1),
                ('403-mixed','CONTROL_HTTP_403',1),('403-persistent','POLICY_BILLING_UNAVAILABLE',3),
                ('unrelated','CONTROL_HTTP_400',1),('outside','CONTROL_HTTP_400',1),
                ('drift','ACCOUNT_DRIFT',1),('expired','READ_DEADLINE',1),
                ('persistent','POLICY_BILLING_UNAVAILABLE',3)]:
            with self.subTest(case=case),tempfile.TemporaryDirectory() as tmp,patch.object(o['time'],'sleep') as sleep:
                reader,owner=[object.__new__(o['LiveSession']) for _ in range(2)]
                reader.out=owner.out=Path(tmp)
                owner.account='billingAccounts/test'
                state=dict(projectId=o['P'],billingAccountName=owner.account,billingEnabled=True)
                o['save'](owner.out/'link.verified',state)
                o['save'](owner.out/'alert.verified',{})
                owner.forward_guard=MagicMock()
                owner.billing_request=MagicMock(return_value={} if case=='drift' else state)
                reader.api=dict(decode=json.loads)
                reader.stop=o['now']()+o['dt'].timedelta(seconds=50 if case=='expired' else 600)
                reader.billing_window=({url},owner,reader.stop,iter((65,130))) if case!='outside' else None
                payload=copy.deepcopy(error)
                if case=='wrong-project':payload['error']['details'][0]['violations'][0]['subject']='other'
                if case=='unrelated':payload['error']['status']='INVALID_ARGUMENT'
                auth=MagicMock()
                reader.sessions=(auth,)
                if case.startswith('403-'):
                    info={'@type':'type.googleapis.com/google.rpc.ErrorInfo','domain':'googleapis.com',
                          'reason':'IAM_PERMISSION_DENIED' if case=='403-iam' else 'BILLING_DISABLED',
                          'metadata':dict(consumer='projects/'+('other' if case=='403-other' else o['P']),
                              containerInfo=o['P'],service='other' if case=='403-service' else 'secretmanager.googleapis.com')}
                    details=[info,{'@type':'type.googleapis.com/google.rpc.Help'}]
                    if case=='403-mixed':details.append(dict(info,reason='IAM_PERMISSION_DENIED'))
                    payload=dict(error=dict(code=403,status='PERMISSION_DENIED',details=details))
                auth.request.side_effect=[reply(payload['error']['code'],payload)
                    for _ in range(3 if case.endswith('persistent') else 1)]+[reply(200,before[key])]
                if reason:
                    with self.assertRaisesRegex(ValueError,reason):reader.call(url)
                else:
                    self.assertEqual(reader.call(url),before[key])
                    self.assertEqual(owner.billing_request.call_count,2)
                self.assertEqual(auth.request.call_count,count)
                self.assertEqual(sleep.call_count,count-1)
                meta=o['read'](next(reader.out.glob('provider-error-*.json')))
                self.assertEqual(meta['endpoint'],url.split('?')[0])
                self.assertEqual(meta['response'],o['sha'](o['encode'](payload)))

    def test_linked_check_precedes_dns_and_rolls_back(self):
        from unittest.mock import Mock
        for failure in (None,'POLICY_DRIFT','READ_DENIED','CONTROL_HTTP_429','POLICY_BILLING_UNAVAILABLE'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as tmp:
                calls=[]
                session,owner=Mock(),Mock()
                session.out,session.account=Path(tmp),'billingAccounts/test'
                scope=dict(account=session.account,link=dict(billingAccountName=session.account),
                    unlink=dict(billingAccountName=''),dispatch=fixture()[-1],recoverBy=fixture()[-1],temporaryDNS=True)
                session.call.side_effect=[dict(name=session.account,open=True,currencyCode='INR')]+[
                    dict(projectId=m['P'],billingEnabled=False)]*2
                owner.claim_after_billing_reads.side_effect=lambda:calls.append('claim')
                if failure=='CONTROL_HTTP_429':
                    session.call.side_effect=[dict(name=session.account,open=True,currencyCode='INR'),
                        dict(projectId=m['P'],billingEnabled=False),ValueError(failure)]
                    with self.assertRaisesRegex(ValueError,failure):
                        m['prepare_repair_billing'](session,scope,owner)
                    owner.settle.assert_called_once_with(session,[])
                    session.recover.assert_called_once_with(scope)
                    owner.claim_after_billing_reads.assert_not_called()
                    session.write.assert_not_called()
                    continue
                session.write.side_effect=lambda *args:calls.append('link')
                session.wait_link.return_value=dict(billingEnabled=True,billingAccountName=session.account)
                session.budget_read.side_effect=lambda:calls.append('budget')
                session.state.return_value='DISABLED'
                session.change_dns.side_effect=lambda *_:calls.append('dns')
                def check():
                    calls.append('policies')
                    if failure:raise ValueError(failure)
                owner.verify_linked_policies.side_effect=check
                owner.settle.side_effect=lambda *_:calls.append('settle')
                session.recover.side_effect=lambda *_:calls.append('recover')
                if failure:
                    with self.assertRaisesRegex(ValueError,failure):
                        m['prepare_repair_billing'](session,scope,owner)
                    self.assertEqual(calls,['claim','link','budget','policies','settle','recover'])
                else:
                    m['prepare_repair_billing'](session,scope,owner)
                    self.assertEqual(calls,['claim','link','budget','policies','dns'])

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

    def test_inactive_restore_requires_exact_ready_revision_and_original_traffic(self):
        check=o['verified_off_restore']
        template=dict(metadata=dict(name='off'),spec=dict(serviceAccountName='sa',containers=[dict(image='digest')]))
        spec=dict(spec=dict(template=template))
        routes=[dict(revisionName='original',percent=100)]
        live=dict(metadata=dict(uid='uid',name='service',generation=3),
                  spec=dict(template=template,traffic=routes),
                  status=dict(observedGeneration=3,traffic=copy.deepcopy(routes),
                              latestCreatedRevisionName='off',latestReadyRevisionName='candidate',
                              conditions=[dict(type='Ready',status='True'),
                                          dict(type='ConfigurationsReady',status='True',reason='Retired')]))
        restored=dict(name=o['ROOT']+'services/service/revisions/off',uid='off-uid',
                      serviceAccount='sa',containers=[dict(image='digest')],
                      conditions=[dict(type='Ready',state='CONDITION_SUCCEEDED')])
        base=dict(uid='uid',revision='original')
        with patch.dict(o['h'],validate=lambda *args,**kwargs:None):
            check(spec,live,base,'candidate',restored)
            for obj,change in [(restored,dict(deleteTime='pending')),(restored,dict(conditions=[])),
                               (restored,dict(name='other')),(live['status'],dict(latestReadyRevisionName='other')),
                               (live['status']['traffic'][0],dict(percent=99)),
                               (live['status']['conditions'][1],dict(reason='unknown'))]:
                with patch.dict(obj,change),self.assertRaises(ValueError):
                    check(spec,live,base,'candidate',restored)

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

    def carry_cost(self):
        return dict(reportedGrossINR='279.97',standbyAndLagINR='279.97',forecastINR='289.22',
            INRperUSD='80',trialRemainingINR='2000',relayGrossAndRemainingUSD='0.10',
            settled=False,sameTrial=True,alertsVerified=True,unlinkAuthority=True,
            carryForward=dict(admission='a'*64,limitINR='279.97'))

    def test_amended_no_build_limits(self):
        c=o['c']
        pin=c['SPENDING_PACKET']
        row=dict(self.carry_cost(),reportedGrossINR='300',standbyAndLagINR='600',
                 forecastINR='699.99',trialRemainingINR='1699.99',spendingApproval=c['SPENDING_PIN'])
        with patch.dict(c['cost'].__globals__,CARRY_SCOPE=o['digest'](['a'*64,pin])):
            o['validated_cost'](row,pin)
            for change in (dict(forecastINR='700'),dict(trialRemainingINR='1699.98'),
                           dict(spendingApproval='0'*64)):
                with self.assertRaises(ValueError):o['validated_cost'](dict(row,**change),pin)
            with self.assertRaises(ValueError):o['validated_cost'](row,'other')
        event=dict(project='p',billingEnabled=False,billingAccountName='',pending=0,
                   settled=True,finalGrossUSD='25')
        event.update({k:o['digest'](k) for k in [*o['G8_FILES'],'laggedCharges']})
        plan=dict(target=dict(project='p'))
        c['verify_close'](plan,event,spending=c['SPENDING_PIN'])
        with self.assertRaises(ValueError):c['verify_close'](plan,event)
        with self.assertRaises(ValueError):
            c['verify_close'](plan,dict(event,finalGrossUSD='25.01'),spending=c['SPENDING_PIN'])

    def test_carry_scope_and_limits(self):
        row=self.carry_cost()
        scope=o['digest'](['a'*64,'pin'])
        with patch.dict(o['c']['cost'].__globals__,CARRY_SCOPE=scope):
            o['validated_cost'](row,'pin')
            for packet in (None,'other'):
                with self.assertRaises(ValueError):o['validated_cost'](row,packet)
            for change in (dict(settled=True),dict(settledGrossINR=300),dict(standbyAndLagINR='279.96'),
                           dict(forecastINR='400.06'),dict(trialRemainingINR='809.18'),
                           dict(carryForward=dict(row['carryForward'],limitINR='279.98')),
                           dict(carryForward=dict(row['carryForward'],admission='b'*64)),
                           dict(unlinkAuthority=False),dict(sameTrial=False),dict(alertsVerified=False)):
                with self.subTest(change=change),self.assertRaises(ValueError):
                    o['validated_cost'](dict(row,**change),'pin')

    def test_delayed_settlement(self):
        self.check_settlement(dict(settledGrossINR='300',INRperUSD='80'))

    def test_carry_final_settlement(self):
        with patch.dict(o['c']['cost'].__globals__,CARRY_SCOPE=o['digest'](['a'*64,'pin'])):
            self.check_settlement(self.carry_cost())

    def check_settlement(self,cost):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            save=o['save']
            plan=dict(target=dict(project=o['P']))
            pin=save(out/'repair-scope.json',dict(packet='pin',integration=dict(cost=cost)))
            save(out/'approval.json',dict(scope=pin,phrase='STEP05 '+pin[:16]))
            save(out/'unlinked.json',dict(projectId=o['P'],billingEnabled=False))
            save(out/'hosted-acceptance',dict(decision=pin))
            files={key:{name:(o['sha']((out/name).read_bytes()) if (out/name).exists()
                               else save(out/name,dict(field=key))) for name in names}
                   for key,names in o['G8_FILES'].items()}
            journal=save(out/'awaiting-charges.json',dict(files=files,decision=pin,packet='pin',operator='operator',
                account='account',utc='2020-01-01T00:00:00Z',cost=cost))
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
                if 'carryForward' in cost:
                    p=out/'charges.json'
                    row=o['read'](p)
                    for update in ({},dict(priorDelayedINR='279.98',grossINR='600'),
                                   dict(priorDelayedINR='121'),dict(priorDelayedINR='0',pending=1),
                                   dict(priorDelayedINR='0',settled=False),dict(priorDelayedINR='0',grossINR='1201')):
                        p.write_bytes(o['encode'](dict(row,**update)))
                        with self.subTest(update=update),self.assertRaises(ValueError):o['finish'](out,plan)
                        self.assertFalse((out/'settlement.json').exists())
                    p.write_bytes(o['encode'](dict(row,priorDelayedINR='120.03')))
                self.assertEqual(o['finish'](out,plan)['finalGrossUSD'],'5')

if __name__=='__main__':unittest.main()
