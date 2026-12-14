"""New dispatch and recovery behavior only. No SDK or network."""
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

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

    def test_operation_endpoints(self):
        x=self.runner
        op=r['OPERATION']
        self.assertEqual(op,'operations/acf.p2-888378486197-f93e35dd-3962-4521-8376-18ce46aca550')
        self.assertEqual(r['operation_url'](r['b']['SU'],op),r['b']['SU']+op)
        for loc in r['LOCATIONS']:
            for leaf in ('f93e35dd-3962-4521-8376-18ce46aca550','operation-173.45_a','op:1+2'):
                name=loc+'/operations/'+leaf
                x.api=Mock(return_value=dict(name=name,done=True))
                x.wait_op(dict(name=name),r['AR_ROOT'])
                x.api.assert_called_once_with(r['AR_ROOT']+loc+'/operations/'+leaf.replace(':','%3A').replace('+','%2B'))
        for path in ('operations/..','operations/.','operations/a%2Fb','operations/a?key',
                     'operations/a/b','https://example.com/operations/id','operations/a#b'):
            with self.assertRaises(ValueError):
                r['operation_url'](r['b']['SU'],path)
        for path in (op,'projects/other/locations/asia-south1/operations/a',
                     'projects/'+p['P']+'/locations/us/operations/a'):
            with self.assertRaises(ValueError):
                r['operation_url'](r['AR_ROOT'],path)
        x.api=Mock(return_value=dict(name='operations/other',done=True))
        with self.assertRaisesRegex(ValueError,'OP_IDENTITY'):
            x.wait_op(dict(name=op),r['b']['SU'])

    def test_default_resource_names(self):
        name=p['LOCATION']+'/defaultServiceAccount'
        for email in (r['b']['DEFAULT'],p['N']+'@cloudbuild.gserviceaccount.com'):
            for prefix in ('','projects/'+p['P']+'/serviceAccounts/','projects/'+p['N']+'/serviceAccounts/'):
                self.assertEqual(r['default_builder'](dict(name=name,serviceAccountEmail=prefix+email)),email)
        self.assertEqual(r['default_builder'](dict(name=name)),'')
        with self.assertRaisesRegex(ValueError,'DEFAULT_ACCOUNT'):
            r['default_builder'](dict(name=name,serviceAccountEmail='projects/foreign/serviceAccounts/'+r['b']['DEFAULT']))

    def original_api(self):
        x=self.runner
        now=r['RECOVERY_LIMIT']-300*minute
        clock=patch.dict(x.check.__globals__,now=lambda:now+10*minute)
        clock.start()
        self.addCleanup(clock.stop)
        x.clock=(now+10*minute,x.clock[1])
        (self.out/'packet.json').write_bytes(b'packet')
        (self.out/'source.tgz').write_bytes(b'archive')
        pin=patch.dict(r['proof'],PACKET=r['sha'](self.out/'packet.json'))
        pin.start()
        self.addCleanup(pin.stop)
        x.doc.update(operator='test',setup=[dict(url=r['b']['SU']+'projects/'+p['N']+'/services:batchEnable',
            body=dict(serviceIds=[r['SERVICE']]))],source=r['sha'](self.out/'source.tgz'),inverseBilling='pin',
            copy=[],upload={},oneBuild=dict(body=dict(serviceAccount=p['PROJECT']+'/serviceAccounts/'+p['SA'])))
        save(self.out/'access-initial.json',dict(step='initial',consent=None,audit=r['m']['AUDIT_RECEIPT'],
             excluded=list(range(8)),graph=list(range(9)),releaseProjection=dict(graph=list(range(11))),
             controls=dict(selectors={}),ids={},roles={}))
        x.doc['setup'].extend(x.doc.get('extra',[]))
        scope=x.exact_scope([r['SERVICE']],['85','1','20','255'],now)
        scope['script']=r['PRIOR_SCRIPT']
        save(self.out/'scope.json',scope)
        save(self.out/'consent.json',dict(scope=scope,utc=now.isoformat(),
             phrase='BUILD AND RECOVER '+r['digest'](scope)[:20]))
        save(self.out/'apis.intent',dict(scope['enable'],method='POST',utc=now.isoformat()))
        save(self.out/'apis.response',dict(name=r['OPERATION']))
        x.api=Mock(side_effect=[dict(name=r['OPERATION'],done=True),
            dict(name='projects/'+p['N']+'/services/'+r['SERVICE'],state='ENABLED')])
        return x,x.original()

    def test_consumed_api_receipt_and_handoff(self):
        x,saved=self.original_api()
        x.reconcile_api(saved)
        self.assertEqual([c.args for c in x.api.call_args_list],[(r['b']['SU']+r['OPERATION'],),
            (r['b']['SU']+'projects/'+p['N']+'/services/'+r['SERVICE']+'?fields=name,state',)])
        x.reconcile_api(saved)
        self.assertEqual(x.api.call_count,2)
        x.forward=True
        x.project=Mock(return_value={'etag':'next'})
        save(self.out/'release-delta.json',dict(policy=r['digest'](x.project())))
        x.access=r['sha'](self.out/'release-delta.json')
        scope=x.continuation(['85','1','20','255'])
        with patch('builtins.input',side_effect=['85 1 20 255','CONTINUE AND RECOVER '+r['digest'](scope)[:20]]):
            self.assertTrue(x.continue_once())
        self.assertEqual(x.recover_by,r['RECOVERY_LIMIT'])
        self.assertEqual(x.scope['apis'],[])
        self.assertIsNone(x.scope['enable'])
        self.assertEqual(r['read'](self.out/'consent.json'),saved)
        x.doc['setup'].append(dict(url='repo-url',body={'format':'DOCKER'}))
        x.once=Mock(side_effect=TimeoutError)
        with self.assertRaises(TimeoutError):
            x.setup()
        x.once.assert_called_once_with('repo','repo-url',{'format':'DOCKER'})
        x.recover=Mock()
        with patch('builtins.input',return_value='RECOVER'):
            x.recovery_only()
        x.recover.assert_called_once()
        with self.assertRaisesRegex(ValueError,'RECOVERY_ONLY'):
            x.start_build()

    def test_new_provider_delta_only(self):
        x,saved=self.original_api()
        x.reconcile_api(saved)
        x.forward=True
        # Isolate the toolchain outside the private journal.
        sdk=tempfile.TemporaryDirectory()
        self.addCleanup(sdk.cleanup)
        x.root=Path(sdk.name)
        (x.root/'bin').mkdir()
        for exe in ('gcloud','docker-credential-gcloud'):
            (x.root/'bin'/exe).touch()
        tool=x.root/'gcrane'
        tool.write_bytes(b'copy')
        x.old=dict(requests=[dict(name='link',body=dict(billingAccountName='bill'))])
        baseline=dict(etag='old',bindings=[],auditConfigs=[dict(service='iam.googleapis.com',
            auditLogConfigs=[dict(logType='ADMIN_READ'),dict(logType='DATA_READ')])])
        role='roles/cloudbuild.serviceAgent'
        live=dict(baseline,etag='new',bindings=[dict(role=role,members=[r['b']['RELEASE'][role]])])
        x.doc.update(buildPolicy=baseline,buildReceipt=r['m']['AUDIT_RECEIPT'],
                     priorPolicy=r['digest'](baseline),anticipatedOnly=r['b']['RELEASE'])
        x.roles={role:['iam.serviceAccounts.getAccessToken']}
        x.doc['setup']+= [{},{}]+[dict(body=dict(roleId='Test'+str(i))) for i in range(3)]
        def api(url,body=None,absent=False):
            if absent: return None
            if url==r['b']['BILL']: return dict(billingEnabled=True,billingAccountName='bill')
            if url==r['CRM']+':getIamPolicy': return live
            if url.endswith('/'+role): return dict(name=role,includedPermissions=x.roles[role])
            if url.endswith('/defaultServiceAccount'):
                return dict(name=p['LOCATION']+'/defaultServiceAccount',serviceAccountEmail=r['b']['DEFAULT'])
            self.assertTrue(url.endswith(('/builds','/triggers')),url)
            return {}
        x.api=api
        with patch.dict(x.delta.__globals__,TOOLS=tool),patch.dict(r['b'],TOOL=r['sha'](tool)):
            x.delta()
        self.assertEqual(r['read'](self.out/'release-delta.json')['agents'],[role])
        live['bindings'].append(dict(role='roles/cloudbuild.builds.builder',
                                     members=['serviceAccount:'+p['N']+'@cloudbuild.gserviceaccount.com']))
        with self.assertRaisesRegex(ValueError,'DEFAULT_BUILDER_GRANT'):
            x.project()

    def test_api_ambiguity(self):
        x,saved=self.original_api()
        for op in [dict(name='operations/other',done=True),dict(name=r['OPERATION'],done=False),
                   dict(name=r['OPERATION'],done=True,error={}),dict(name=r['OPERATION'],done=True,response=dict(failures=[{}]))]:
            x.api=Mock(side_effect=[op,dict(state='ENABLED')])
            with self.assertRaisesRegex(ValueError,'API_OPERATION'):
                x.reconcile_api(saved)
        x.api=Mock(side_effect=TimeoutError)
        with self.assertRaises(TimeoutError):
            x.reconcile_api(saved)
        self.assertFalse((self.out/'apis.verified').exists())
        self.assertFalse((self.out/'handoff.json').exists())

    def test_original_recovery_without_forward(self):
        x,saved=self.original_api()
        x.reconcile_api(saved)
        x.recover=Mock()
        with patch('builtins.input',return_value='RECOVER'):
            x.recovery_only()
        self.assertFalse(x.forward)
        self.assertFalse((self.out/'handoff.json').exists())
        x.recover.assert_called_once()

    def paused_case(self):
        x,saved=self.original_api()
        x.reconcile_api(saved)
        save(self.out/'cleanup.json',dict(utc=saved['utc'],quarantine=['repository','images','apis','disabled builder'],
             audit='retained under explicit handoff',deployment=False))
        baseline=dict(etag='old',bindings=[dict(role='roles/test'+str(i),members=['user:test']) for i in range(9)],
                      auditConfigs=[dict(service='iam.googleapis.com',
                          auditLogConfigs=[dict(logType='ADMIN_READ'),dict(logType='DATA_READ')])])
        role='roles/cloudbuild.serviceAgent'
        live=dict(baseline,etag='new',bindings=baseline['bindings']+[
            dict(role=role,members=[r['b']['RELEASE'][role]]),r['LEGACY_ROW']])
        x.doc.update(buildPolicy=baseline,buildReceipt=r['m']['AUDIT_RECEIPT'],
                     priorPolicy=r['digest'](baseline),anticipatedOnly=r['b']['RELEASE'])
        x.legacy_check=Mock(return_value={})
        x.admit=Mock()
        return x,live

    def test_legacy_exact(self):
        x,live=self.paused_case()
        body=r['legacy_change'](x.doc,live)
        self.assertEqual(body,dict(policy=dict(live,bindings=live['bindings'][:-1]),updateMask='bindings,etag'))
        for bad in (dict(live,auditConfigs=[]),dict(live,etag=''),dict(live,bindings=live['bindings'][:-1]+[
                     dict(r['LEGACY_ROW'],condition={})]),dict(live,bindings=live['bindings'][:-2]+[
                     dict(role='roles/editor',members=['user:test']),r['LEGACY_ROW']])):
            with self.assertRaises(ValueError):
                r['legacy_change'](x.doc,bad)

    def approve_legacy(self,prompt):
        return prompt.split('type ')[1].split(' to transfer')[0].split(' or Enter')[0]

    def test_legacy_retain_and_verify(self):
        x,live=self.paused_case()
        prior=x.paused()
        post=dict(r['legacy_change'](x.doc,live)['policy'],etag='post')
        x.api=Mock(side_effect=[live,live,post,post,post,post,post])
        with patch('builtins.input',self.approve_legacy),patch('time.sleep') as wait:
            x.correct_legacy()
        wait.assert_called_once_with(120)
        self.assertTrue((self.out/'legacy.verified').exists())
        self.assertEqual(prior['cleanup.json'],r['sha'](self.out/'cleanup.json'))
        self.assertEqual(sum(c.args[0].endswith(':setIamPolicy') for c in x.api.call_args_list),1)
        with self.assertRaisesRegex(ValueError,'NOT_PAUSED'):
            x.correct_legacy()

    def test_legacy_regrant(self):
        x,live=self.paused_case()
        post=dict(r['legacy_change'](x.doc,live)['policy'],etag='post')
        x.api=Mock(side_effect=[live,live,post,post,live])
        with patch('builtins.input',self.approve_legacy),patch('time.sleep'),self.assertRaisesRegex(ValueError,'DEFAULT_BUILDER_GRANT'):
            x.correct_legacy()
        self.assertFalse((self.out/'legacy.verified').exists())

    def test_legacy_stale_and_unlink(self):
        x,live=self.paused_case()
        x.api=Mock(side_effect=[live,dict(live,etag='changed')])
        with patch('builtins.input',self.approve_legacy),self.assertRaisesRegex(ValueError,'CORRECTION_DRIFT'):
            x.correct_legacy()
        self.assertFalse((self.out/'legacy.intent').exists())
        setup=self.out/'setup/continue-7668508242'
        setup.mkdir(parents=True)
        (setup/'unlink.intent').touch()
        with self.assertRaisesRegex(ValueError,'NOT_PAUSED'):
            x.paused()

    def test_legacy_lost_response(self):
        x,live=self.paused_case()
        x.api=Mock(side_effect=[live,live,TimeoutError()])
        with patch('builtins.input',self.approve_legacy),self.assertRaises(TimeoutError):
            x.correct_legacy()
        with self.assertRaisesRegex(ValueError,'NOT_PAUSED'):
            x.correct_legacy()
        self.assertFalse((self.out/'legacy.verified').exists())

        x.recover=Mock()
        with patch('builtins.input',return_value='RECOVER'),self.assertRaisesRegex(ValueError,'IAM_PENDING'):
            x.recovery_only()
        x.recover.assert_not_called()
        with patch('builtins.input',side_effect=['IAM SETTLED','RECOVER']):
            x.recovery_only()
        x.recover.assert_called_once()

    def test_legacy_transfer_is_not_consent(self):
        x,live=self.paused_case()
        x.api=Mock(return_value=live)
        with patch('builtins.input',lambda q:self.approve_legacy(q) if 'transfer' in q else ''),self.assertRaisesRegex(ValueError,'NO_IAM_CONSENT'):
            x.correct_legacy()
        self.assertFalse((self.out/'legacy.intent').exists())
        self.assertFalse((self.out/'handoff.json').exists())

    def test_legacy_bucket_escape(self):
        evaluate=self.closure()
        self.policies['source']['bindings'][0]['members']=[r['LEGACY']]
        with self.assertRaisesRegex(ValueError,'INDIRECT_AUTHORITY'):
            evaluate()

    def settled(self):
        x,live=self.paused_case()
        x.__class__=r['SettledRunner']
        x.old=dict(requests=[dict(name='link',method='PUT',url=r['b']['BILL'],body=dict(billingAccountName='bill'))],
                   unlink=dict(body=dict(billingAccountName='')),alert='alert',grossINR=['510','1020'])
        setup=self.out/'setup/continue-7668508242'
        setup.mkdir(parents=True)
        save(setup/'link.verified',dict(billingEnabled=True,billingAccountName='bill'))
        save(setup/'unlink.intent',x.old['unlink'])
        save(setup/'unlinked',dict(projectId=p['P']))
        save(x.out/'closed.json',dict(utc=x.prior['start'],unlink=r['sha'](setup/'unlinked'),
             buildVerified=False,executionAllowed=False))
        fresh=r['RECOVERY_LIMIT']+minute
        clock=patch.dict(x.check.__globals__,now=lambda:fresh)
        clock.start()
        self.addCleanup(clock.stop)
        x.clock=(fresh,x.clock[1])
        x.original(archived=True)
        gate=patch.dict(r['m'],project_gate=Mock())
        gate.start()
        self.addCleanup(gate.stop)
        x.api=Mock()
        return x

    def ready_prompt(self,prompt):
        if 'rate' in prompt: return '85 1 20 255'
        if 'ALERT VERIFIED' in prompt: return 'ALERT VERIFIED'
        if 'RELINK AND RECOVER' in prompt: return prompt.split('Type ')[1][:-2]
        raise AssertionError(prompt)

    def test_settled_missing_only(self):
        x=self.settled()
        before=x.history()
        off=dict(projectId=p['P'])
        on=dict(off,billingEnabled=True,billingAccountName='bill')
        x.api.side_effect=[off,{},off,{},on,on,r['read'](self.out/'apis.verified')['service'],dict(bindings=[])]
        x.project=Mock(return_value={})
        x.delta=Mock()
        x.continue_once=Mock(return_value=False)
        x.start_build=Mock()
        x.recover=Mock()
        with patch('builtins.input',self.ready_prompt):
            x.restart()
        self.assertEqual(x.history_hashes,before)
        self.assertEqual(x.end,r['RECOVERY_LIMIT']+181*minute)
        self.assertEqual([c.args[0] for c in x.api.call_args_list if c.kwargs.get('method')=='PUT'],[r['b']['BILL']])
        x.delta.assert_called_once()
        x.start_build.assert_not_called()
        x.recover.assert_called_once()
        self.assertEqual(r['sha'](x.out/'source.tgz'),r['sha'](self.out/'source.tgz'))
        self.assertFalse((x.out/'apis.intent').exists())

    def test_recovery_access_is_exclusion_only(self):
        x=self.runner
        x.forward=False
        x.controllers=dict(locals={})
        x.api=Mock(side_effect=ValueError('ROSTER_READ'))
        with self.assertRaisesRegex(ValueError,'ROSTER_READ'):
            x.admit('legacy',{})
        for label,created,granted in [('legacy',None,True),('legacy',{},False),('dispatch',None,False)]:
            with self.assertRaisesRegex(ValueError,'ACCESS_STAGE'):
                x.admit(label,{},created,granted)
        x.api.assert_called_once()

    def test_settled_prelink_drift(self):
        x=self.settled()
        off=dict(projectId=p['P'])
        x.api.side_effect=[off,dict(etag='first'),off,dict(etag='second')]
        with patch('builtins.input',self.ready_prompt),self.assertRaisesRegex(ValueError,'PRELINK_POLICY_DRIFT'):
            x.restart()
        self.assertFalse((x.billing/'link.intent').exists())

    def test_settled_linked_stop(self):
        x=self.settled()
        x.api.return_value=dict(projectId=p['P'],billingEnabled=True)
        with self.assertRaisesRegex(ValueError,'BILLING_CHANGED'):
            x.restart()
        self.assertFalse(x.out.exists())

    def test_settled_lost_link_only_recovery(self):
        x=self.settled()
        off=dict(projectId=p['P'])
        x.api.side_effect=[off,{},off,{},TimeoutError()]
        x.recover=Mock()
        with patch('builtins.input',self.ready_prompt),self.assertRaises(TimeoutError):
            x.restart()
        x.out=self.out
        x.original(archived=True)
        with patch('builtins.input',return_value='RECOVER'):
            x.restart()
        self.assertEqual(x.api.call_count,5)
        self.assertEqual(x.recover.call_count,2)

    def test_settled_reject_consumed_or_expired(self):
        x=self.settled()
        with self.assertRaisesRegex(ValueError,'RISK_OR_RECOVERY_LIMIT'):
            x.authority(r['instant'](p['RISK']['exclusiveEnd'])-200*minute,['85','1','20','255'])
        (x.out/'repo.intent').touch()
        with self.assertRaisesRegex(ValueError,'NOT_MISSING_ONLY'):
            x.restart()
        x.api.assert_not_called()

    def test_redirect_origin_and_limit(self):
        url='https://asia-south1-docker.pkg.dev/v2/repo/blobs/sha256:a'
        self.assertEqual(r['redirect'](url,'?token=b'),(url+'?token=b',True))
        self.assertEqual(r['redirect'](url,'/signed')[0],'https://asia-south1-docker.pkg.dev/signed')
        storage='https://storage.googleapis.com/signed'
        self.assertEqual(r['redirect'](url,storage),(storage,False))
        for bad in ('//other.example/path','http://storage.googleapis.com/x','https://evil@storage.googleapis.com/x',
                    'https://storage.googleapis.com:444/x','/bad\\path','//storage.googleapis.com.evil/a'):
            with self.assertRaises(ValueError):
                r['redirect'](url,bad)
        with self.assertRaises(ValueError):
            r['redirect'](storage,url)

    def test_copy_primary_error_preserved(self):
        cleanup=Mock(side_effect=ValueError('RECOVERY_PENDING'))
        with self.assertRaisesRegex(ValueError,'BASE_BLOB'):
            r['guarded'](Mock(side_effect=ValueError('BASE_BLOB')),cleanup)
        cleanup.assert_called_once()
        with self.assertRaisesRegex(ValueError,'RECOVERY_PENDING'):
            r['guarded'](Mock(),cleanup)

    def test_observation_must_match_in_order(self):
        import json
        items=[dict(digest='sha256:'+str(i)*64,size=100+i) for i in range(3)]
        raw=json.dumps(dict(config=items[0],layers=items[1:])).encode()
        sha=r['proof']['sha']
        with patch.dict(p,BASE=sha(raw)):
            for rows in (items,items[::-1],items[:2],[items[0],items[1],dict(items[2],size=99)]):
                obs=json.dumps(rows).encode()
                with patch.dict(r['descriptors'].__globals__,OBSERVATION=sha(obs)):
                    if rows==items:
                        self.assertEqual(r['descriptors'](raw,obs),items)
                        with self.assertRaisesRegex(ValueError,'COPY_PIN'):
                            r['descriptors'](raw,obs+b'x')
                    else:
                        with self.assertRaisesRegex(ValueError,'OBSERVATION_DESCRIPTOR'):
                            r['descriptors'](raw,obs)

    def test_restore_exact_existing_only(self):
        x=self.runner
        x.__class__=r['CopyRunner']
        x.billing=self.out
        x.uid='1'*21
        x.created=dict(uniqueId=x.uid)
        x.destination=Mock()
        x.pre_restore=Mock()
        x.finish_build=Mock()
        x.scope=dict(enableBuilder='enable',restore=[])
        x.doc['setup']=[{}, {}, {}]
        roles=[]
        for i in range(3):
            name='role'+str(i)
            step=dict(roleId=name,role=dict(stage='GA',includedPermissions=['p'+str(i)]))
            x.doc['setup'].append(dict(body=step))
            role=dict(step['role'],name=p['PROJECT']+'/roles/'+name,etag='active')
            roles.append(role)
            x.scope['restore'].append(dict(url='https://iam.googleapis.com/v1/'+role['name']+':undelete',
                                           body=dict(etag='retired')))
        x.api=Mock(side_effect=[roles[0],roles[0],roles[1],roles[1],roles[2],roles[2],*roles,{},x.created])
        x.restore_build()
        self.assertEqual([c.args[0] for c in x.api.call_args_list if c.kwargs.get('method')=='POST'],
                         [item['url'] for item in x.scope['restore']]+['enable'])
        x.finish_build.assert_called_once_with(x.created)
        self.assertFalse((self.out/'copy.intent').exists())
        self.assertFalse((self.out/'repo.intent').exists())
        with self.assertRaises(FileExistsError):
            x.restore_build()

    def test_copy_receipt_separate(self):
        import json
        x=self.runner
        x.__class__=r['CopyRunner']
        x.archive=x.out
        x.doc.update(operator='owner',copy=['gcrane','cp','old','new'])
        x.uid='1'*21
        x.saved_roles=[{}, {}, {}]
        x.destination=Mock()
        x.retired=Mock()
        for k in ('handoff.json','copy.intent','repo.verified','builder.response','disable.response',
                  'access-copy.json','legacy.verified'):
            save(x.out/k,{})
        items=[dict(digest='sha256:'+str(i)*64,size=100+i) for i in range(3)]
        raw=json.dumps(dict(config=items[0],layers=items[1:])).encode()
        obs=json.dumps(items).encode()
        (x.out/'base-manifest.json').write_bytes(raw)
        (x.out/'private-observation').write_bytes(obs)
        sha=r['proof']['sha']
        with patch.dict(p,BASE=sha(raw)),patch.dict(x.reconcile_copy.__globals__,OBSERVATION=sha(obs)),patch(
                'builtins.input',return_value='OWNER OBSERVATION VERIFIED') as confirm:
            x.reconcile_copy()
            x.reconcile_copy()
        confirm.assert_called_once()
        self.assertFalse((x.out/'copy.verified').exists())
        self.assertTrue((x.out/'copy.reconciled.json').is_file())

    def test_copy_authenticates_historical_script_and_blocks_submit(self):
        x=self.runner
        for i in range(5):
            x.doc.setdefault('extra',[]).append(dict(url='target'+str(i),body=dict(roleId='r'+str(i),
                role=dict(includedPermissions=['test']))))
        x=self.settled()
        x.__class__=r['CopyRunner']
        start=r['COPY_LIMIT']-300*minute
        utc=start.isoformat()
        cost=['85','1','20','255']
        x.history_hashes=x.history()
        x.out=x.private/(r['NAME']+'-7677479676')
        x.billing=x.out/'billing'
        x.billing.mkdir(parents=True)
        for name in ('packet.json','source.tgz','consent.json','apis.verified'):
            (x.out/name).write_bytes((self.out/name).read_bytes())
        auth=dict(x.authority(start,cost),script=r['SETTLED_SCRIPT'])
        save(x.billing/'authority.json',dict(scope=auth,phrase='RELINK AND RECOVER '+r['digest'](auth)[:20]))
        save(x.billing/'link.intent',auth['link'])
        save(x.billing/'link.verified',dict(billingAccountName='bill',billingEnabled=True))
        save(x.billing/'alert.json',dict(name=auth['alert']))
        x.bind_restart(auth)
        save(x.out/'release-delta.json',{})
        scope=dict(x.continuation(cost),script=r['SETTLED_SCRIPT'])
        save(x.out/'handoff.json',dict(scope=scope,utc=utc,phrase='CONTINUE AND RECOVER '+r['digest'](scope)[:20]))
        uid='1'*21
        save(x.out/'access-copy.json',dict(ids={p['SA']:uid}))
        save(x.out/'builder.response',dict(email=p['SA'],uniqueId=uid,projectId=p['P']))
        save(x.out/'copy.intent',dict(argv=x.doc['copy'],utc=utc))
        save(x.out/'legacy.intent',{})
        def intent(key,url,body,method='POST'):
            save(x.out/(key+'.intent'),dict(url=url,body=body,method=method,utc=utc))
        for key,step in zip(['repo','builder','role0','role1','role2'],x.doc['setup'][1:]):
            intent(key,step['url'],step['body'])
            if key.startswith('role'):
                role=dict(step['body']['role'],name=p['PROJECT']+'/roles/'+step['body']['roleId'],etag='e',stage='GA')
                save(x.out/(key+'.response'),role)
                intent(key+'-delete','https://iam.googleapis.com/v1/'+role['name']+'?etag=e',None,'DELETE')
                save(x.out/(key+'-delete.response'),dict(role,deleted=True,etag='post'))
        intent('disable',r['b']['IAM']+'/'+uid+':disable',{})
        save(x.out/'disable.response',{})
        x.out=self.out
        x.prior=r['read'](self.out/'scope.json')
        x.authenticate_copy()
        self.assertEqual(x.recover_by,r['COPY_LIMIT'])
        (x.out/'submit.intent').touch()
        x.out=self.out
        x.prior=r['read'](self.out/'scope.json')
        with self.assertRaisesRegex(ValueError,'ATTEMPT_CHANGED'):
            x.authenticate_copy()

    def grant_case(self):
        x=self.runner
        x.__class__=r['GrantRecovery']
        x.forward=False
        x.recover_by=r['COPY_LIMIT']
        x.uid='1'*21
        x.doc['operator']='owner@example.org'
        x.before={'etag':'original'}
        x.failed=dict(utc=(x.recover_by-240*minute).isoformat())
        save(self.out/'undo0.intent',x.failed)
        x.grants[1].update(read=r['AR']+':getIamPolicy',write=r['AR']+':setIamPolicy',method='POST')
        x.grants[1]['addOnly'].update(role=p['PROJECT']+'/roles/Step05ImageIO',
                                      condition=dict(title='Step05ImageIO',expression='old'))
        x.grants=r['grant_plan'](x.doc,r['instant'](x.failed['utc']),x.recover_by)[0]['grants']
        return x

    def test_repository_writes_forbidden(self):
        x=self.grant_case()
        x.once=Mock()
        x.s=Mock()
        with self.assertRaisesRegex(ValueError,'REPOSITORY_WRITE_FORBIDDEN'):
            x.set_policy(1,dict(etag='old'))
        with self.assertRaisesRegex(ValueError,'REPOSITORY_WRITE_FORBIDDEN'):
            x.api(r['AR']+':setIamPolicy',{})
        x.s.request.assert_not_called()
        x.once.assert_not_called()

    def lease(self):
        x=self.runner
        x.__class__=r['ProjectLease']
        x.doc.update(operator='test',setup=[{}, {}, {}])
        for i,(name,rights) in enumerate([('Step05SourceGet',['storage.objects.get']),
                ('Step05ImageIO',r['IMAGE_PERMS'].copy()),('Step05BuildLog',['logging.logEntries.create'])]):
            x.doc['setup'].append(dict(body=dict(role=dict(includedPermissions=rights))))
            target=[r['STORAGE'],r['AR'],r['CRM']][i]
            row=x.grants[i]
            row.update(read=target+':getIamPolicy',write=target+':setIamPolicy',method='POST')
            row['addOnly']['role']=p['PROJECT']+'/roles/'+name
            row['addOnly']['condition']['title']=name
        templates=r['lease_rows'](x.doc)
        x.doc=dict(x.doc,grants=templates)
        x.end=start+180*minute
        x.doc,x.start,x.expiry=r['grant_plan'](x.doc,start,x.end)
        x.grants=x.doc['grants']
        x.before=dict(etag='base',bindings=[])
        return x

    def test_project_lease_scope(self):
        x=self.lease()
        before=dict(etag='old',bindings=[dict(role='roles/owner',members=['user:test'])])
        after=r['paired_policy'](before,x.grants)
        self.assertEqual(len(before['bindings']),1)
        self.assertEqual(len(after['bindings']),3)
        self.assertEqual(x.expiry-x.start,110*minute)
        self.assertIn('resource.name',x.grants[0]['addOnly']['condition']['expression'])
        self.assertNotIn('resource.name',x.grants[1]['addOnly']['condition']['expression'])
        x.grants[1]['addOnly']['condition']['expression']='true'
        with self.assertRaisesRegex(ValueError,'LEASE_MISMATCH'):
            r['paired_policy'](before,x.grants)
        x.doc['setup'][4]['body']['role']['includedPermissions'].append('artifactregistry.repositories.create')
        with self.assertRaisesRegex(ValueError,'ROLE_BOUNDARY'):
            r['lease_rows'](x.doc)

    def test_paired_project_write_and_inverse(self):
        x=self.lease()
        x.check=Mock()
        x.actors=[]
        x.isolation=Mock()
        baseline=dict(etag='historical',bindings=[dict(role='roles/owner',members=['user:test'])],
             auditConfigs=[dict(service='iam.googleapis.com',auditLogConfigs=[dict(logType='ADMIN_READ'),dict(logType='DATA_READ')])])
        x.doc.update(buildPolicy=baseline,priorPolicy=r['digest'](baseline),buildReceipt=r['m']['AUDIT_RECEIPT'],
                     anticipatedOnly=r['b']['RELEASE'])
        save(self.out/'project.preimage',baseline)
        save(self.out/'approval.json',dict(scope=dict(grants=x.grants)))
        post=dict(r['paired_policy'](baseline,x.grants),etag='post')
        undo=dict(baseline,etag='undo',version=1)
        x.api=Mock(side_effect=[baseline,post,post,post,undo,undo])
        x.grant(2)
        x.undo(2)
        writes=[c for c in x.api.call_args_list if c.args[0].endswith(':setIamPolicy')]
        self.assertEqual(len(writes),2)
        self.assertEqual(writes[0].args,(r['CRM']+':setIamPolicy',
            dict(policy=dict(post,etag='historical'),updateMask='bindings,etag')))
        self.assertEqual(writes[1].args[1]['policy'],dict(baseline,version=3,etag='post'))
        self.assertFalse((self.out/'grant1.intent').exists())
        self.assertTrue((self.out/'undo2.verified').exists())
        self.assertFalse((self.out/'undo1.intent').exists())

    def test_paired_inverse_etag_drift(self):
        x=self.lease()
        before=dict(etag='old',bindings=[])
        post=dict(r['paired_policy'](before,x.grants),etag='post')
        for name,item in [('before2',before),('grant2.intent',{}),('grant2.response',post),
                          ('approval.json',dict(scope=dict(grants=x.grants)))]:
            save(self.out/name,item)
        x.policy=Mock(return_value=dict(post,etag='changed'))
        x.set_policy=Mock()
        with self.assertRaisesRegex(ValueError,'UNDO_ETAG_DRIFT'):
            x.undo(2)
        x.set_policy.assert_not_called()

    def test_creator_and_pair_exclusion(self):
        x=self.lease()
        self.closure()
        self.roles[self.ag].append('artifactregistry.repositories.create')
        with self.assertRaisesRegex(ValueError,'OTHER_REPOSITORY_CREATOR'):
            r['creator_gate'](self.policies['project'],self.roles,'test')
        self.roles[self.ag].pop()
        pair=[row['addOnly'] for row in x.grants[1:]]
        self.policies['project']['bindings'].extend(pair)
        for i,binding in enumerate(pair):
            self.roles[binding['role']]=x.doc['setup'][4+i]['body']['role']['includedPermissions']
        result=r['exclusion']('test',self.old,self.policies,self.roles,dict(project=pair))
        self.assertEqual(len(result['excluded']),9)
        self.assertEqual(set(result['graph'][p['MEMBER']]['scopes']['project']),
                         {*r['IMAGE_PERMS'],'logging.logEntries.create'})
        self.policies['repository']['bindings']=[pair[0]]
        with self.assertRaisesRegex(ValueError,'BUILDER_ESCAPE'):
            r['exclusion']('test',self.old,self.policies,self.roles,dict(project=pair))

    def test_all_region_isolation(self):
        x=self.lease()
        x.archive=self.out
        save(self.out/'repo.verified',dict(createTime='one'))
        repo=dict(name=r['AR_NAMES'][0],createTime='one',format='DOCKER',dockerConfig=dict(immutableTags=True))
        first=dict(locations=[dict(locationId='asia-south1'),dict(locationId='europe')],nextPageToken='a')
        second=dict(locations=[dict(locationId='us'),dict(locationId='asia')])
        for last,expected in [({},True),(dict(nextPageToken='more'),False),(dict(unreachable=['zone']),False),
                              (dict(repositories=[repo]),False)]:
            x.api=Mock(side_effect=[first,second,{},dict(repositories=[repo]),{},last])
            if expected:
                self.assertEqual(x.all_repositories()['only'],[repo['name'],'one'])
            else:
                with self.assertRaises(ValueError):
                    x.all_repositories()
        x.api=Mock(return_value=dict(locations=[dict(locationId=k) for k in ('asia-south1','asia','us','eu')]))
        with self.assertRaisesRegex(ValueError,'LOCATION_COVERAGE'):
            x.all_repositories()

    def test_lease_requires_settlement_and_rebinds_bucket_etag(self):
        x=self.lease()
        x.authenticate_grant=Mock()
        x.prior=dict(start=start.isoformat())
        x.billing=x.out/'billing'
        x.billing.mkdir()
        with self.assertRaisesRegex(ValueError,'FINISH_GUARDED_UNLINK_FIRST'):
            x.settled_inputs()
        x.archive=x.out/'archive'
        x.archive.mkdir()
        save(x.archive/'repo.verified',{})
        x.uid='1'*21
        x.old=dict(unlink=dict(url='billing'))
        x.consent=x.out/'handoff.json'
        x.scope=dict(decisions=[])
        x.history_hashes={}
        x.recover_by=r['COPY_LIMIT']
        utc=(r['COPY_LIMIT']-200*minute).isoformat()
        save(x.consent,dict(utc=utc))
        save(x.billing/'unlink.intent',x.old['unlink'])
        save(x.billing/'unlinked',dict(projectId=p['P']))
        save(x.out/'closed.json',dict(utc=utc,unlink=r['sha'](x.billing/'unlinked'),
             buildVerified=False,executionAllowed=False))
        save(x.out/'grant1.intent',{})
        save(x.out/'grant1.audit.json',dict(status=dict(code=3,message="Can't set conditional policy on this resource")))
        save(x.out/'grant1.unchanged.json',dict(utc=utc,audit=r['sha'](x.out/'grant1.audit.json'),
             record=dict(intent=r['sha'](x.out/'grant1.intent'),policy=r['digest'](x.before))))
        receipt=r['sha'](x.out/'grant1.unchanged.json')
        save(x.out/'cleanup.json',dict(reconciliation=receipt))
        save(x.out/'before0',dict(etag='old',bindings=[]))
        x.doc['sourcePolicyPin']=r['digest'](r['read'](x.out/'before0'))
        for suffix in ('verified','response'):
            save(x.out/('undo0.'+suffix),dict(etag='fresh',bindings=[]))
        x.restored=[]
        for i,grant in enumerate(x.grants):
            name=grant['addOnly']['role']
            x.doc['setup'][3+i]['body']['roleId']=name.split('/')[-1]
            role=dict(x.doc['setup'][3+i]['body']['role'],name=name,stage='GA',etag='active')
            x.restored.append(role)
            key='restore'+str(i)+'-delete'
            save(x.out/(key+'.intent'),dict(url='https://iam.googleapis.com/v1/'+name+'?etag=active',
                utc=utc,body=None,method='DELETE'))
            save(x.out/(key+'.response'),dict(role,deleted=True,etag='retired'))
        with patch.dict(x.settled_inputs.__globals__,UNCHANGED_RECEIPT=receipt,now=lambda:r['COPY_LIMIT']+minute):
            x.settled_inputs()
        self.assertEqual(x.doc['sourcePolicyPin'],r['digest'](r['read'](x.out/'undo0.verified')))
        self.assertEqual(x.grants[1]['write'],x.grants[2]['write'])
        self.assertTrue(all(role['etag']=='retired' for role in x.saved_roles))

    def lease_ready(self):
        x=self.lease()
        x.check=Mock()
        x.archive=x.out/'old'
        x.previous=x.archive/'previous'
        x.previous.mkdir(parents=True)
        x.uid='1'*21
        x.created=dict(uniqueId=x.uid)
        x.doc['operator']='owner'
        x.scope={}
        x.prior=dict(start=start.isoformat(),grants=x.grants,apis=[],enable=None,copy=None)
        x.saved_roles=[dict(name=row['addOnly']['role'],etag='retired') for row in x.grants]
        x.history_hashes=dict(test='inputs')
        x.recover_by=x.end+120*minute
        for name in ('base-manifest.json','before1','copy.reconciled.json','handoff.json'):
            save(x.archive/name,{})
        save(x.archive/'builder.response',x.created)
        for name in ('undo0.verified','handoff.json'):
            save(x.previous/name,{})
        x.verify_linked=Mock()
        save(x.out/'linked-admission.json',{})
        save(x.out/'project.preimage',{})
        save(x.out/'access-enabled.json',dict(policyHashes=dict(project=r['digest']({}))))
        save(x.out/'isolation-review.json',dict(inventory={}))
        x.project=Mock(return_value={})
        x.destination=Mock()
        x.pre_restore=Mock()
        x.isolation=Mock()
        x.restore_build=Mock()
        save(x.out/'provider.json',{})
        return x

    def test_owner_can_decline_project_lease(self):
        x=self.lease_ready()
        with patch('builtins.input',side_effect=['85 1 20 255','CONTINUE AND RECOVER']):
            x.remaining_build()
        x.restore_build.assert_not_called()
        self.assertFalse((x.out/'handoff.json').exists())
        scope=r['read'](x.out/'review.json')
        self.assertTrue(scope['projectWide'])
        self.assertEqual(scope['projectPermissions'],r['IMAGE_PERMS'])
        self.assertEqual(scope['setup'],[])
        self.assertIsNone(scope['copy'])

    def test_fresh_lease_consent_and_recovery_only(self):
        x=self.lease_ready()
        def approve(prompt):
            if 'INR rate' in prompt: return '85 1 20 255'
            return 'APPROVE PROJECT IMAGEIO AND RECOVER '+r['digest'](r['read'](x.out/'review.json'))[:20]
        with patch.dict(x.remaining_build.__globals__,now=lambda:start+minute),patch('builtins.input',approve):
            x.remaining_build()
        x.restore_build.assert_called_once()
        x.recover=Mock()
        with patch('builtins.input',return_value='RECOVER'):
            x.recovery_only()
        x.recover.assert_called_once()
        x.restore_build.assert_called_once()
        self.assertFalse(x.forward)
        (x.out/'project.preimage').write_text('{"etag":"other"}')
        with self.assertRaisesRegex(ValueError,'LEASE_RECOVERY_SCOPE'):
            x.recovery_only()

    def test_paired_revoke_failure_blocks_both_role_retirements(self):
        x=self.lease()
        x.check=Mock()
        x.undo=Mock(side_effect=lambda i: (_ for _ in ()).throw(ValueError('DRIFT')) if i==2 else None)
        x.retire_role=Mock()
        x.close_billing=Mock()
        with self.assertRaisesRegex(ValueError,'RECOVERY_PENDING'):
            x.recover()
        self.assertEqual([c.args for c in x.undo.call_args_list],[(2,),(0,)])
        x.retire_role.assert_called_once_with(0)
        x.close_billing.assert_not_called()

    def test_creator_activity_halts(self):
        x=self.lease()
        x.failed=dict(utc=start.isoformat())
        x.all_repositories=Mock(return_value=dict(only=['repo','time']))
        x.policy=Mock(return_value=x.before)
        x.api=Mock(return_value={'entries':[{}]})
        with self.assertRaisesRegex(ValueError,'REPOSITORY_ACTIVITY'):
            x.isolation('review')
        self.assertFalse((self.out/'isolation-review.json').exists())

    def test_grant_audit_redaction_and_conflict(self):
        x=self.grant_case()
        status=dict(code=3,message='Invalid policy for owner@example.org token=private',
                    details=[dict(fieldViolations=[dict(field='policy.bindings',description='invalid')])])
        entry=dict(timestamp=x.failed['utc'],protoPayload=dict(status=status,methodName=r['AR_METHODS'][0],
            serviceName='artifactregistry.googleapis.com',resourceName=r['AR_NAMES'][0],
            authenticationInfo=dict(principalEmail=x.doc['operator'])))
        x.api=Mock(return_value=dict(entries=[entry]))
        x.audit()
        text=(self.out/'grant1.audit.json').read_text()
        self.assertIn('policy.bindings',text)
        self.assertNotIn('private',text)
        self.assertNotIn('@',text)
        status['code']=0
        with self.assertRaisesRegex(ValueError,'AUDIT_CONFLICT'):
            x.audit()
        x.api.return_value=dict(entries=[entry,entry])
        with self.assertRaisesRegex(ValueError,'AMBIGUOUS'):
            x.audit()

    def grant_recovery(self):
        x=self.grant_case()
        x.billing=self.out/'billing'
        for name in ('grant1.intent','approval.json','consent.json'):
            save(self.out/name,{})
        x.authenticate_grant=Mock()
        x.source_settled=Mock()
        x.audit=Mock(return_value='audit')
        x.policy=Mock(return_value=x.before)
        x.selectors=Mock()
        x.project=Mock()
        x.close_billing=Mock()
        x.restored=[]
        x.doc['setup']=[{}, {}, {}]
        by_url={}
        for i in range(3):
            name='role'+str(i)
            role=dict(name=p['PROJECT']+'/roles/'+name,stage='GA',etag='active',includedPermissions=['perm'])
            x.doc['setup'].append(dict(body=dict(roleId=name,role=role)))
            x.restored.append(role)
            save(self.out/("restore"+str(i)+".intent"),{})
            save(self.out/("restore"+str(i)+".response"),role)
            url='https://iam.googleapis.com/v1/'+role['name']
            by_url[url]=role if i==1 else dict(role,deleted=True,etag='retired')
            if i!=1:
                save(self.out/('restore'+str(i)+'-delete.intent'),dict(url=url+'?etag=active',method='DELETE',body=None,utc=x.failed['utc']))
                save(self.out/('restore'+str(i)+'-delete.response'),by_url[url])
        (self.out/'handoff.json').write_text('{"utc":"2026-12-13T18:14:59+00:00"}')
        x.consent=self.out/'handoff.json'
        def api(url,body=None,method=None):
            if method:
                self.assertEqual((method,url),('DELETE','https://iam.googleapis.com/v1/'+x.restored[1]['name']+'?etag=active'))
                url=url.split('?')[0]
                by_url[url]=dict(by_url[url],deleted=True,etag='retired')
            return by_url[url]
        x.api=Mock(side_effect=api)
        return x

    def test_grant_recovery_missing_only(self):
        x=self.grant_recovery()
        with patch.dict(x.check.__globals__,now=lambda:r['instant'](x.failed['utc'])),patch(
                'builtins.input',side_effect=['VERIFY','RETIRE IMAGE ROLE','VERIFY']):
            x.reconcile_grant()
            x.reconcile_grant()
        self.assertEqual(sum(bool(c.kwargs.get('method')) for c in x.api.call_args_list),1)
        self.assertTrue((self.out/'grant1.unchanged.json').exists())
        for name in ('grant1.response','undo1.verified','grant2.intent','submit.intent'):
            self.assertFalse((self.out/name).exists())

    def test_grant_recovery_fails_on_last_etag_drift(self):
        x=self.grant_recovery()
        x.policy.side_effect=[x.before,x.before,dict(etag='other')]
        with patch('builtins.input',side_effect=['VERIFY','RETIRE IMAGE ROLE']),self.assertRaisesRegex(
                ValueError,'REPOSITORY_POLICY_DRIFT'):
            x.reconcile_grant()
        self.assertFalse((self.out/'restore1-delete.intent').exists())
        x.close_billing.assert_not_called()

    def test_grant_evidence_chain(self):
        x=self.grant_case()
        x.archive=self.out/'retained'
        x.archive.mkdir()
        x.next=self.out
        x.authenticate_copy=Mock()
        x.end=r['COPY_LIMIT']-120*minute
        x.uid='1'*21
        x.prior=dict(start=(x.end-180*minute).isoformat(),grants=x.grants,upload=dict(url='upload'))
        x.saved_roles=[]
        x.doc['setup']=[{}, {}, {}]
        utc=x.failed['utc']
        def intent(name,url,body=None,method='POST'):
            save(x.out/(name+'.intent'),dict(url=url,body=body,method=method,utc=utc))
        for i in range(3):
            name='role'+str(i)
            role=dict(name=p['PROJECT']+'/roles/'+name,stage='GA',etag='active',includedPermissions=['perm'])
            x.doc['setup'].append(dict(body=dict(roleId=name,role=role)))
            x.saved_roles.append(dict(role,deleted=True,etag='deleted'))
        save(x.archive/'copy.reconciled.json',{})
        save(x.archive/'handoff.json',{})
        save(x.out/'before1',x.before)
        for name in ('before0','builder.response','packet.json','source.tgz','base-manifest.json'):
            save(x.out/name,{})
        for name in ('before0','before1','builder.response','packet.json','source.tgz','base-manifest.json'):
            (x.archive/name).write_bytes((x.out/name).read_bytes())
        sha=r['sha']
        x.doc['source']=sha(x.out/'source.tgz')
        x.release['archiveSha256']=x.doc['source']
        x.src.update(bucket=p['BUCKET'],object='step05/build/'+x.doc['source']+'.tgz',generation='VERIFIED_GENERATION_REQUIRED')
        x.object='object'
        scope=dict(x.remaining_scope(['85','1','20','255']),script=r['COPY_SCRIPT'])
        save(x.out/'handoff.json',dict(scope=scope,utc=scope.get('start',utc),phrase='CONTINUE AND RECOVER '+r['digest'](scope)[:20]))
        for i,step in enumerate(scope['restore']):
            key='restore'+str(i)
            intent(key,step['url'],step['body'])
            save(x.out/(key+'.response'),dict(x.saved_roles[i],deleted=False,etag='active'))
            if i!=1: intent(key+'-delete','unused')
        intent('enable-builder',scope['enableBuilder'],{})
        intent('disable',r['b']['IAM']+'/'+x.uid+':disable',{})
        save(x.out/'disable.response',{})
        save(x.out/'enable-builder.response',{})
        intent('source','upload',dict(sha256=x.doc['source']))
        save(x.out/'source.response',dict(x.src,name=x.src['object'],generation='1'))
        intent('delete-source','object?generation=1&ifGenerationMatch=1',None,'DELETE')
        save(x.out/'delete-source.response',{})
        intent('grant0','unused')
        intent('grant1',r['AR']+':setIamPolicy',dict(policy=p['policy_change'](x.before,x.grants[1]['addOnly'])))
        consent=sha(x.out/'handoff.json')
        save(x.out/'access-grant.json',dict(consent=consent,step='grant',ids={p['SA']:x.uid},
             policyHashes=dict(repository=r['digest'](x.before))))
        leased,begin,end=r['grant_plan'](scope,r['instant'](utc),x.end)
        save(x.out/'approval.json',dict(scope=dict(packet=r['proof']['PACKET'],generation='1',
             request=p['build_request'](x.release,'1',(x.out/'source.tgz').read_bytes()),uid=x.uid,
             access=sha(x.out/'access-grant.json'),ownerConsent=consent,grants=leased['grants'],
             grantStart=begin.isoformat(),grantExpiry=end.isoformat())))
        with patch.dict(x.authenticate_grant.__globals__,COPY_RECEIPT=sha(x.archive/'copy.reconciled.json')):
            x.authenticate_grant()
            (x.out/'grant1.response').touch()
            with self.assertRaisesRegex(ValueError,'ATTEMPT_CHANGED'):
                x.authenticate_grant()

    def closure(self):
        self.ag='roles/cloudbuild.serviceAgent'
        self.old=['old'+str(i) for i in range(8)]
        self.policies=dict(project=dict(bindings=[
            dict(role='roles/owner',members=['user:test']),
            dict(role=self.ag,members=[r['b']['RELEASE'][self.ag]])]),
            repository={},source=dict(bindings=[dict(role='roles/storage.legacyBucketOwner',
                                              members=['projectOwner:'+p['P']])]))
        self.roles={'roles/owner':['iam.serviceAccounts.actAs','cloudbuild.builds.create'],
                    self.ag:['iam.serviceAccounts.getAccessToken'],
                    'roles/storage.legacyBucketOwner':['storage.objects.create']}
        return lambda:r['exclusion']('test',self.old,self.policies,self.roles,{})

    def test_exclusion_and_indirect_selector(self):
        evaluate=self.closure()
        evidence=evaluate()
        self.assertEqual(len(evidence['excluded']),9)
        self.assertIn(p['MEMBER'],evidence['graph'][r['b']['RELEASE'][self.ag]]['targets'])
        self.policies['project']['bindings'].append(dict(role=self.ag,members=['serviceAccount:old6'],
                                                        condition=dict(expression='false')))
        with self.assertRaisesRegex(ValueError,'INDIRECT_AUTHORITY'):
            evaluate()

    def test_unknown_or_missing_controller(self):
        evaluate=self.closure()
        self.roles[self.ag]=['iam.serviceAccounts.actAs']
        with self.assertRaisesRegex(ValueError,'BUILD_AGENT_TOKEN_PATH'):
            evaluate()
        self.roles[self.ag].append('resourcemanager.projects.setIamPolicy')
        with self.assertRaisesRegex(ValueError,'OTHER_SUBMITTER'):
            evaluate()
        self.roles[self.ag].pop()
        self.policies['project']['bindings'][1]['members']=['group:opaque']
        with self.assertRaisesRegex(ValueError,'UNKNOWN_CONTROLLER'):
            evaluate()

    def test_unknown_intermediary(self):
        x=self.runner
        x.controllers=dict(locals={})
        x.api=Mock(return_value=dict(accounts=[],nextPageToken='incomplete'))
        with self.assertRaisesRegex(ValueError,'UNKNOWN_INTERMEDIARY'):
            x.admit('initial',{})

    def test_builder_listing_lag_and_uid_change(self):
        self.closure()
        x=self.runner
        x.doc.update(operator='test')
        names=(*r['b']['PRESERVE'],*r['b']['REMAIN'])
        emails=[n+'@'+p['P']+'.iam.gserviceaccount.com' for n in names]+[r['m']['AGENT'],r['b']['DEFAULT']]
        ids={a:str(10**20+i) for i,a in enumerate(emails+[p['SA']])}
        x.controllers=dict(locals=dict.fromkeys(emails,'hash'),builder='hash',selectors=dict.fromkeys(range(4)))
        x.release['pinned']=dict(uids=dict(zip(('mediator','gateway','backend','reader','client','publisher'),ids.values())))
        def api(url):
            if 'pageSize' in url:
                return dict(accounts=[dict(email=a,uniqueId=i,projectId=p['P']) for a,i in ids.items()])
            if 'iamConfiguration' in url:
                return dict(iamConfiguration=dict(uniformBucketLevelAccess=dict(enabled=True),
                                                  publicAccessPrevention='enforced'))
            role=url.split('/v1/')[1]
            return dict(name=role,includedPermissions=self.roles[role])
        x.identities={a:ids[a] for a in emails}
        first=api('pageSize')
        first['accounts'].pop()
        x.api=Mock(side_effect=lambda url:first if x.api.call_count==1 else api(url))
        obj='step05/build/abc.tgz'
        x.doc.update(source='abc',oneBuild=dict(body=dict(source=dict(storageSource=dict(
            bucket=p['BUCKET'],object=obj)))))
        for i,n in enumerate(('Step05SourceGet','Step05ImageIO','Step05BuildLog')):
            x.grants[i]['addOnly']['role']='projects/x/roles/'+n
        x.grants[0]['addOnly']['condition']['expression']='x && resource.name == "projects/_/buckets/'+p['BUCKET']+'/objects/'+obj+'"'
        x.policy=lambda i:self.policies[('source','repository')[i]]
        for i in (0,1):
            x.policy(i)['etag']='etag'
            save(self.out/('before'+str(i)),x.policy(i))
        x.doc['sourcePolicyPin']=r['digest'](x.policy(0))
        save(self.out/'consent.json',{})
        with patch('time.sleep') as wait:
            h=x.admit('copy',self.policies['project'],dict(uniqueId=ids[p['SA']]))
        wait.assert_called_once_with(1)
        self.assertEqual(h,r['sha'](self.out/'access-copy.json'))
        ids[emails[-1]]=str(10**20+99)
        with self.assertRaisesRegex(ValueError,'SUBJECT_REPLACED'):
            x.admit('upload',self.policies['project'],dict(uniqueId=ids[p['SA']]))

    def expanded_preflight(self,change=None):
        # Point STEP05_ROLE_RECEIPT at the private initial receipt or the offline
        # equivalent assembled from Google's role-permissions tables and roles.get.
        import os
        if not os.environ.get('STEP05_ROLE_RECEIPT'):
            self.skipTest('Full expanded role receipt required')
        roles=r['read'](Path(os.environ['STEP05_ROLE_RECEIPT']))['roles']
        b,m,x=r['b'],r['m'],self.runner
        operator='owner@example.invalid'
        pairs=b['baseline'](operator)+[m['phase']['v']['MANAGEMENT'],m['phase']['v']['a']['RULES'],
            ['roles/firestore.serviceAgent',b['PAIRS']['roles/firestore.serviceAgent']]]
        self.assertEqual(len(pairs),9)
        self.assertTrue(all(len(roles[role])>=4 for role in [k for k,_ in pairs]+list(b['RELEASE'])))
        self.assertGreater(len(roles['roles/owner']),10000)
        if change:
            change(roles)
        project=dict(etag='post',bindings=[dict(role=k,members=[v]) for k,v in pairs],
            auditConfigs=[dict(service='iam.googleapis.com',auditLogConfigs=[
                dict(logType='DATA_READ'),dict(logType='ADMIN_READ')])])
        bucket=dict(etag='bucket',bindings=[dict(role='roles/storage.legacyBucketOwner',
                                                 members=['projectOwner:'+p['P'],'projectEditor:'+p['P']])])
        obj='step05/build/abc.tgz'
        x.doc.update(operator=operator,source='abc',sourcePolicyPin=r['digest'](bucket),
            priorPolicy=r['digest'](project),buildPolicy=project,buildReceipt=m['AUDIT_RECEIPT'],
            anticipatedOnly=b['RELEASE'],setup=[dict(body=dict(serviceIds=['cloudbuild.googleapis.com',
            'artifactregistry.googleapis.com']))],oneBuild=dict(body=dict(source=dict(
            storageSource=dict(bucket=p['BUCKET'],object=obj)))))
        x.grants[0].update(read='bucket')
        x.grants[0]['addOnly'].update(role='projects/x/roles/Step05SourceGet')
        x.grants[0]['addOnly']['condition']['expression']='x && resource.name == "projects/_/buckets/'+p['BUCKET']+'/objects/'+obj+'"'
        names=(*b['PRESERVE'],*b['REMAIN'])
        emails=[n+'@'+p['P']+'.iam.gserviceaccount.com' for n in names]+[m['AGENT'],b['DEFAULT']]
        ids={a:str(10**20+i) for i,a in enumerate(emails)}
        x.release['pinned']=dict(uids=dict(zip(('mediator','gateway','backend','reader','client','publisher'),ids.values())))
        x.old=dict(requests=[dict(name='link',body=dict(billingAccountName='bill'))])
        intent=self.out/'build-preflight-test/audit-7674283661/enable/intent.json'
        intent.parent.mkdir(parents=True)
        save(intent,dict(utc=start.isoformat()))
        def api(url,body=None):
            if url==r['CRM']+':getIamPolicy': return project
            if url==r['CRM']: return dict(projectId=p['P'],projectNumber=p['N'],lifecycleState='ACTIVE')
            if url==b['BILL']: return dict(billingEnabled=True,billingAccountName='bill')
            if url.endswith('?fields=state'): return dict(state='DISABLED')
            if url.endswith(':getIamPolicy') or url.endswith('entries:list'): return {}
            if url.startswith(b['IAM']+'?'): return dict(accounts=[
                dict(projectId=p['P'],email=a,uniqueId=i) for a,i in ids.items()])
            if url.endswith('?fields=iamConfiguration'):
                return dict(iamConfiguration=dict(uniformBucketLevelAccess=dict(enabled=True),
                                                  publicAccessPrevention='enforced'))
            if url=='bucket': return bucket
            self.assertTrue(url.startswith('https://iam.googleapis.com/v1/roles/'),url)
            role=url.split('/v1/')[1]
            return dict(name=role,includedPermissions=roles[role])
        x.api=api
        x.readiness()

    def test_expanded_project_creators_and_effective_paths(self):
        self.expanded_preflight()
        x=self.runner
        project=x.api(r['CRM']+':getIamPolicy')
        roles=x.roles
        operator=x.doc['operator']
        cb='roles/cloudbuild.serviceAgent'
        run='roles/run.serviceAgent'
        project['bindings'].extend(dict(role=role,members=[member]) for role,member in r['b']['RELEASE'].items())
        creators=r['creator_gate'](project,roles,operator)
        self.assertEqual({k:v['permission'] for k,v in creators.items()},
                         {run:'artifactregistry.repositories.create',cb:'artifactregistry.repositories.createOnPush'})
        evidence=r['exclusion'](operator,x.controllers['locals'],dict(project=project,repository={}),roles,{})
        self.assertEqual(len(evidence['excluded']),9)
        for role,entry in creators.items():
            self.assertEqual(entry['expanded'],r['digest'](sorted(roles[role])))
            self.assertEqual(evidence['reviewedProviderPaths'][entry['member']]['role'],role)
            self.assertIn(entry['permission'],evidence['graph'][entry['member']]['scopes']['project'])
            binding=next(row for row in project['bindings'] if row['role']==role)
            for changed in (dict(binding,members=['user:other']),dict(binding,condition=dict(expression='true')),
                            dict(binding,members=binding['members']+[p['MEMBER']])):
                altered=dict(bindings=[changed if item is binding else item for item in project['bindings']])
                with self.assertRaisesRegex(ValueError,'OTHER_REPOSITORY_CREATOR'):
                    r['creator_gate'](altered,roles,operator)
            extra={**roles,role:sorted(set(roles[role])|r['CREATORS'])}
            with self.assertRaisesRegex(ValueError,'OTHER_REPOSITORY_CREATOR'):
                r['creator_gate'](project,extra,operator)
        with self.assertRaisesRegex(ValueError,'OTHER_REPOSITORY_CREATOR'):
            r['creator_gate'](project,{**roles,'roles/pubsub.serviceAgent':['artifactregistry.repositories.create']},operator)

    def provider_fixture(self):
        x=self.lease()
        x.selector_since=start.isoformat()
        old=r['read'](Path(__file__).resolve().parents[1]/'deployment/four-role/v2-four-role-private-off-build.request.json')
        build=dict(steps=[],images=[],serviceAccount=p['PROJECT']+'/serviceAccounts/'+p['SA'],
                   source={},queueTtl='600s',timeout='4800s',options={})
        proofs={}
        for role in ('mediator','gateway','backend','reader'):
            tag=p['REGISTRY']+'/'+role+':r'+'1'*24+'-off'
            build['images'].append(tag)
            step=next(s for s in old['steps'] if s['id']=='v2-build-'+role)
            proofs[role]=dict(inventory='a'*64)
            verify="cd /workspace/"+role+"\necho '"+'a'*64+"  SHA256SUMS' | sha256sum -c -\nsha256sum --quiet -c SHA256SUMS\n"
            script=step['script'].replace(step['script'].splitlines()[2],verify+"image='"+tag+"'")
            build['steps'].append(dict(step,script=script.replace('/v2-role-proof/'+role,'/workspace/'+role)))
        x.release.update(proofs=proofs,build=build)
        x.doc['oneBuild']=dict(body=build)
        return x

    def failed_fixture(self):
        x=self.provider_fixture()
        x.__class__=r['FailedOutputs']
        x.release['base']=p['REGISTRY']+'/oldx-step05-v2-custom-base@sha256:'+p['BASE']
        req=x.release['build']
        req['options']['requestedVerifyOption']='VERIFIED'
        for i,tag in enumerate(req['images']):
            new=tag.split(':')[0]+':r6eb5e71f2c915ddaf3c913c3-off'
            req['images'][i]=new
            req['steps'][i]['script']=req['steps'][i]['script'].replace(tag,new)
        rows=[dict(name=name,digest='sha256:'+str(i)*64) for i,name in enumerate(req['images'])]
        build=dict(req,id=r['FAILED_JOB'],projectId=p['P'],status='FAILURE',finishTime=start.isoformat(),
                   steps=[dict(step,status='SUCCESS') for step in req['steps']],results=dict(images=rows))
        x.failed_request=req
        x.subjects=r['failed_subjects'](req,build,x.release['base'])
        listing=dict(dockerImages=[dict(uri=k,tags=v) for k,v in x.subjects.items()])
        return x,build,listing

    def test_cancelled_attachments(self):
        x,_,_=self.failed_fixture()
        x.cancel_mode=True
        x.cancel_request=r['proof']['replacement_request'](x.failed_request)
        kind='application/vnd.in-toto.provenance+dsse'
        namespace='cloudbuild.googleapis.com'
        media=r['proof']['OCI_MANIFEST']
        rows=[]
        extras=[]
        blobs={}
        parent=r['AR'].split('/v1/')[1]
        def manifest(image,**fields):
            raw=r['json'].dumps(dict(schemaVersion=2,mediaType=media,**fields)).encode()
            key='sha256:'+r['proof']['sha'](raw)
            blobs[image,key]=raw
            return key
        x.subjects={x.release['base']:x.subjects[x.release['base']]}
        for image,tag in [name.split(':') for name in x.failed_request['images']]:
            old=manifest(image,config={'size':2},layers=[{'size':2}],package=image)
            x.subjects[image+'@'+old]=[tag]
        for image,tag in [name.split(':') for name in x.cancel_request['images']]:
            root=manifest(image,config={'size':1},layers=[{'size':2}],package=image)
            x.subjects[image+'@'+root]=[tag]
            version=parent+'/packages/'+image.split('/')[-1]+'/versions/'
            for i in range(2):
                key=manifest(image,artifactType=kind,subject=dict(digest=root),layers=[{'size':i+1}])
                extras.append(dict(uri=image+'@'+key))
                rows.append(dict(name=parent+'/attachments/id-'+str(len(rows)),attachmentNamespace=namespace,
                                 type=kind,target=version+root,ociVersionName=version+key))
        x.cancel_pins=tuple(row['target'].split('sha256:')[1] for row in rows[::2])
        original=[dict(uri=k,tags=v) for k,v in x.subjects.items()]
        save(x.out/'quarantine.json',dict(dockerImages=original))
        x.registry=Mock(side_effect=lambda package,path:blobs[package,path.split('/')[1]])
        x.api=Mock(side_effect=[dict(attachments=rows[:3],nextPageToken='n/1'),dict(attachments=rows[3:]),
                                dict(dockerImages=original+extras)])
        x.reconcile_inventory()
        self.assertIn('attachments?pageSize=20&pageToken=n%2F1',x.api.call_args_list[1].args[0])
        receipt=r['read'](x.out/'inventory-reconciled.json')
        self.assertEqual((len(receipt['inventory']),len(receipt['attachments'])),(17,8))
        self.assertFalse(receipt['releaseAccepted'])
        self.assertEqual(r['read'](x.out/'quarantine.json')['dockerImages'],original)
        for change,code in [(dict(attachmentNamespace='other'),'NAMESPACE'),(dict(type='other'),'TYPE'),
                            (dict(name=rows[1]['name']),'IDENTITY'),(dict(target=rows[2]['target']),'TARGET'),
                            (dict(target=rows[0]['target'][:-64]+'f'*64),'TARGET'),
                            (dict(ociVersionName=rows[1]['ociVersionName']),'COLLISION')]:
            x.api=Mock(return_value=dict(attachments=[dict(rows[0],**change),*rows[1:]]))
            with self.assertRaisesRegex(ValueError,'ATTACHMENT_'+code):
                x.reconcile_inventory()
        x.api=Mock(return_value=dict(attachments=rows[:-1]))
        with self.assertRaisesRegex(ValueError,'CANCELLED_ATTACHMENTS_INCOMPLETE'):
            x.reconcile_inventory()
        x.api=Mock(return_value=dict(attachments=rows))
        incorrect=manifest(image,subject=dict(digest='sha256:'+'e'*64))
        x.api=Mock(return_value=dict(attachments=rows[:-1]+[dict(rows[-1],ociVersionName=version+incorrect)]))
        with self.assertRaisesRegex(ValueError,'ATTACHMENT_SUBJECT'):
            x.reconcile_inventory()
        x.after_cancel=True
        x.previous=x.out
        fresh=manifest(image,config={'size':3},layers=[{'size':4}])
        attachment=manifest(image,subject=dict(digest=fresh))
        new=dict(rows[-1],name=parent+'/attachments/new',target=version+fresh,ociVersionName=version+attachment)
        x.api=Mock(return_value=dict(attachments=rows+[new]))
        expected,_=x.expanded_inventory({**x.subjects,image+'@'+fresh:['new']})
        self.assertEqual(expected[image+'@'+attachment],[])
        x.api=Mock(return_value=dict(attachments=rows))
        del x.manifest_cache[image+'@'+key]
        blobs[image,key]+=b' '
        with self.assertRaisesRegex(ValueError,'MANIFEST_DIGEST'):
            x.reconcile_inventory()

    def test_oci_cancelled_inventory(self):
        x,_,_=self.failed_fixture()
        x.cancel_mode=True
        x.attachment_inventory=Mock(return_value={})
        proof=r['proof']
        blobs={}
        roots={x.release['base']:['base']}
        extras=[]
        def put(media,**fields):
            raw=r['json'].dumps(dict(schemaVersion=2,mediaType=media,**fields)).encode()
            key='sha256:'+proof['sha'](raw)
            blobs[image,key]=raw
            return dict(digest=key,size=len(raw),mediaType=media)
        for name in x.failed_request['images']:
            image=name.split(':')[0]
            config=dict(mediaType='application/vnd.oci.image.config.v1+json')
            layers=[dict(mediaType='application/vnd.oci.image.layer.v1.tar+gzip')]
            plain=put(proof['DOCKER_MANIFEST'],config=config,layers=layers)
            platform=put(proof['OCI_MANIFEST'],config=config,layers=layers)
            att=put(proof['OCI_MANIFEST'],config=config,layers=[dict(mediaType='application/vnd.in-toto+json')])
            platform.update(platform=dict(os='linux',architecture='amd64'))
            att.update(platform=dict(os='unknown',architecture='unknown'),annotations={
                'vnd.docker.reference.type':'attestation-manifest','vnd.docker.reference.digest':platform['digest']})
            index=put(proof['OCI_INDEX'],manifests=[att,platform])
            for tag,d in [('old',plain),('cancelled',index)]:
                roots[image+'@'+d['digest']]=[tag]
            extras.extend(dict(uri=image+'@'+d['digest']) for d in (att,platform))
        x.subjects=roots
        x.registry=Mock(side_effect=lambda package,path:blobs[package,path.split('/')[1]])
        original=dict(dockerImages=[dict(uri=k,tags=v) for k,v in roots.items()])
        save(x.out/'quarantine.json',original)
        x.api=Mock(side_effect=[dict(original,nextPageToken='a/b'),dict(dockerImages=extras)])
        x.reconcile_inventory()
        self.assertTrue(x.api.call_args.args[0].endswith('pageToken=a%2Fb'))
        receipt=r['read'](x.out/'inventory-reconciled.json')
        self.assertEqual((len(receipt['inventory']),len(receipt['children'])),(17,4))
        self.assertEqual(r['read'](x.out/'quarantine.json'),original)
        for bad in (extras[:-1],extras+[dict(uri=image+'@sha256:'+'f'*64)],
                    [dict(extras[0],tags=['unexpected'])]+extras[1:]):
            x.api=Mock(return_value=dict(dockerImages=original['dockerImages']+bad))
            with self.assertRaisesRegex(ValueError,'CANCELLED_OUTPUT_DRIFT'):
                x.reconcile_inventory()
        self.assertEqual(x.registry.call_count,16)
        att['annotations']['vnd.docker.reference.digest']=plain['digest']
        bad=put(proof['OCI_INDEX'],manifests=[platform,att])
        with self.assertRaisesRegex(ValueError,'MANIFEST_GRAPH'):
            x.manifest_tree(image+'@'+bad['digest'])
        x.manifest_cache.clear()
        blobs[image,att['digest']]+=b' '
        with self.assertRaisesRegex(ValueError,'MANIFEST_GRAPH'):
            x.manifest_tree(image+'@'+index['digest'])

    def test_cancelled_targeted_inverse(self):
        x=self.lease()
        x.__class__=r['FailedOutputs']
        x.cancel_grants=x.grants
        before=dict(etag='historical',bindings=[dict(role='roles/owner',members=['user:test'])],
             auditConfigs=[dict(service='iam.googleapis.com',auditLogConfigs=[dict(logType='ADMIN_READ'),dict(logType='DATA_READ')])])
        post=dict(r['paired_policy'](before,x.grants),etag='post')
        agent=dict(role='roles/containeranalysis.ServiceAgent',
                   members=['serviceAccount:service-888378486197@container-analysis.iam.gserviceaccount.com'])
        live=dict(post,etag='fresh',bindings=post['bindings']+[agent])
        desired=dict(before,etag='fresh',version=3,bindings=before['bindings']+[agent])
        x.doc.update(buildPolicy=dict(desired,etag='historical'),priorPolicy=r['digest'](dict(desired,etag='historical')),
                     buildReceipt=r['m']['AUDIT_RECEIPT'],anticipatedOnly=r['b']['RELEASE'])
        r['lease_project_gate'](x.doc,live,[])
        for bad in (dict(live,auditConfigs=[]),dict(live,etag='post'),dict(live,bindings=live['bindings']+[agent]),
                    dict(live,bindings=post['bindings']+[dict(agent,members=['other'])])):
            with self.assertRaisesRegex(ValueError,'UNEXPECTED_PROVIDER_DELTA'):
                r['targeted_inverse'](before,post,bad,x.grants)
        x.check=Mock()
        phrase='REMOVE PAIR '+r['digest']([live,desired])[:20]
        x.api=Mock(side_effect=[live,dict(live,etag='race')])
        with patch('builtins.input',return_value=phrase),self.assertRaisesRegex(ValueError,'RECOVERY_ETAG_DRIFT'):
            x.recover_pair(before,post)
        self.assertFalse((self.out/'undo2.intent').exists())
        after=dict(desired,etag='done',version=1)
        x.after_recovery=False
        x.billing=self.out/'billing'
        x.recover_by=r['now']()+minute
        x.uid='uid'
        x.generation='42'
        x.authenticate_job=x.source_vacancy=x.role_shape=x.retired=Mock()
        x.retire_role=Mock()
        x.provider_audit=Mock(side_effect=ValueError('AGENT_AUDIT_ORIGIN'))
        x.doc.update(buildPolicy=before,priorPolicy=r['digest'](before),sourcePolicyPin=r['digest'](before))
        x.close_billing=Mock()
        for key,value in {'before2':before,'project.preimage':before,'grant2.verified':post,'grant2.response':post,
                'before0':before,'undo0.verified':before,'settled.json':dict(utc=start.isoformat()),
                'source.response':dict(bucket=r['BUCKET'],name=x.src['object'],generation='42')}.items():
            save(self.out/key,value)
        for i in range(3):
            save(self.out/f'restore{i}-delete.response',{})
            save(self.out/f'restore{i}.response',{})
        job=dict(id=r['CANCELLED'],projectId=r['P'],status='CANCELLED',finishTime=start.isoformat())
        identity=dict(uniqueId=x.uid,email=r['SA'],projectId=r['P'],disabled=True)
        save(x.consent,dict(utc=(r['now']()-minute).isoformat()))
        x.api=Mock(side_effect=[live,live,after,after])
        with patch('builtins.input',return_value=phrase):
            x.recover_pair(before,post)
        self.assertEqual(x.api.call_args_list[2].args,(r['CRM']+':setIamPolicy',
                         dict(policy=desired,updateMask='bindings,etag')))
        x.api=Mock(side_effect=[job,after,identity,before,404,after])
        x.once=Mock(side_effect=AssertionError('mutation replay'))
        with patch('builtins.input',side_effect=['RECOVER']),self.assertRaisesRegex(ValueError,'AGENT_AUDIT_ORIGIN'):
            x.cancelled(self.out)
        self.assertEqual(r['read'](self.out/'undo2.verified'),after)
        self.assertFalse((self.out/'analysis-recovery.json').exists())
        x.close_billing.assert_not_called()
        x.once.assert_not_called()
        x.retire_role.assert_not_called()

    def test_cancelled_guarded_unlink(self):
        x,_,_=self.failed_fixture()
        x.billing=self.out/'billing'
        x.billing.mkdir()
        x.check=Mock()
        x.recover_by=start+minute
        linked=dict(billingEnabled=True,billingAccountName='billingAccounts/test')
        off=dict(projectId=r['P'],billingEnabled=False)
        link=dict(name='link',body=dict(billingAccountName=linked['billingAccountName']))
        x.old=dict(requests=[link],alert='test',unlink=dict(billingAccountName=''),
                   utc=[start.isoformat()],recoveryExpiry=x.recover_by.isoformat())
        save(x.billing/'link.intent',link)
        x.api=Mock(side_effect=[linked,linked,{},off,off])
        with patch('builtins.input',side_effect=['UNLINK']):
            x.close_billing()
            x.close_billing()
        self.assertEqual([c.kwargs.get('method','GET') for c in x.api.call_args_list],
                         ['GET','GET','PUT','GET','GET'])
        self.assertEqual(r['read'](self.out/'closed.json')['unlink'],r['sha'](x.billing/'unlinked'))

    def test_agent_audit_pages(self):
        x,_,_=self.failed_fixture()
        x.doc['operator']='owner@example.test'
        x.cancel_grants=self.lease().grants
        x.__class__=r['FailedOutputs']
        t=r['instant']('2026-12-14T16:01:46.858967Z')
        save(self.out/'grant2.intent',dict(utc=(t-minute).isoformat()))
        save(self.out/'settled.json',dict(utc=(t+minute).isoformat()))
        def event(actor,changes):
            return dict(timestamp=t.isoformat(),protoPayload=dict(serviceName='cloudresourcemanager.googleapis.com',
                resourceName='projects/'+r['N'],methodName='SetIamPolicy',status=dict(code=0),
                authenticationInfo=dict(principalEmail=actor),metadata=dict(policyDelta=dict(bindingDeltas=changes))))
        agent=event('service-agent-manager@system.gserviceaccount.com',
                    [dict(action='ADD',role=r['AGENT_ROLE'],member=r['AGENT'])])
        owner=event(x.doc['operator'],[dict(action='ADD',role=g['role'],member=p['MEMBER'],condition=g['condition'])
                    for g in (row['addOnly'] for row in x.cancel_grants[1:])])
        owner['timestamp']=(t-minute).isoformat()
        failed=event('service-agent-manager@system.gserviceaccount.com',[])
        failed['timestamp']='2026-12-14T16:01:42.858716Z'
        failed['protoPayload']['status']['code']=3
        second=dict(failed,timestamp='2026-12-14T16:01:43.967642Z')
        other=r['deepcopy'](agent)
        other['protoPayload'].update(resourceName='projects/other/buckets/other',serviceName='storage.googleapis.com',
                                     status=dict(code=7))
        outside=dict(agent,timestamp=(t+minute+r['timedelta'](seconds=1)).isoformat())
        x.api=Mock(side_effect=[dict(entries=[second,other,owner],nextPageToken='a'),dict(nextPageToken='b'),
                                dict(entries=[agent,failed,outside])])
        receipt=x.provider_audit()
        self.assertEqual(receipt['event'],r['digest'](agent))
        self.assertEqual(receipt['failedCount'],2)
        self.assertEqual([row['event'] for row in receipt['failed']],list(map(r['digest'],[failed,second])))
        self.assertEqual([c.args[1].get('pageToken') for c in x.api.call_args_list],[None,'a','b'])
        unknown=r['deepcopy'](owner)
        unknown['protoPayload']['metadata']['policyDelta']['bindingDeltas'][0]['action']='REMOVE'
        changed=r['deepcopy'](failed)
        changed['protoPayload']['metadata']=agent['protoPayload']['metadata']
        for entries,code in [([agent,agent],'DUPLICATE'),([outside],'COUNT'),([agent,unknown],'DELTA'),
                             ([failed,owner],'COUNT'),([failed,agent],'OWNED_COUNT'),([agent,owner],'SEQUENCE'),
                             ([agent,owner,failed,failed],'DUPLICATE'),
                             ([changed,agent,owner],'FAILED_DELTA'),([dict(failed,timestamp=t.isoformat())],'FAILED_ORIGIN')]:
            x.api=Mock(return_value=dict(entries=entries))
            with self.assertRaisesRegex(ValueError,'AGENT_AUDIT_'+code):
                x.provider_audit()
        hidden=r['deepcopy'](second)
        hidden['protoPayload']['serviceData']=dict(policyDelta=dict(auditConfigDeltas=[dict(action='ADD')]))
        x.api=Mock(side_effect=[dict(entries=[hidden],nextPageToken='more'),dict(entries=[unknown,agent])])
        with patch('builtins.print') as output,self.assertRaisesRegex(ValueError,'AGENT_AUDIT_FAILED_DELTA'):
            x.provider_audit()
        self.assertEqual(x.api.call_count,2)
        self.assertIn('AGENT_AUDIT_DELTA',str(output.call_args))
        x.api=Mock(return_value=dict(entries=[agent],nextPageToken='loop'))
        with self.assertRaisesRegex(ValueError,'AGENT_AUDIT_INCOMPLETE'):
            x.provider_audit()

    def test_cancelled_audit_and_prerequisites(self):
        x,_,_=self.failed_fixture()
        t=r['instant']('2026-12-14T16:01:46.858967Z')
        save(self.out/'grant2.intent',dict(utc=t.isoformat()))
        save(self.out/'settled.json',dict(utc=(t+minute).isoformat()))
        auth=dict(principalEmail='service-agent-manager@system.gserviceaccount.com')
        delta=dict(action='ADD',role=r['AGENT_ROLE'],member=r['AGENT'])
        event=dict(timestamp=t.isoformat(),protoPayload=dict(authenticationInfo=auth,methodName='SetIamPolicy',
             resourceName=p['PROJECT'],serviceName='cloudresourcemanager.googleapis.com',
             serviceData=dict(policyDelta=dict(bindingDeltas=[delta]))))
        x.api=Mock(return_value=dict(entries=[event]))
        auth['principalEmail']='other'
        with self.assertRaisesRegex(ValueError,'AGENT_AUDIT_ORIGIN'):
            x.provider_audit()
        x.after_cancel=True
        x.api=lambda url:dict(name=url.split('/v1/')[1].split('?')[0],state='ENABLED')
        roles={**r['b']['RELEASE'],r['AGENT_ROLE']:r['AGENT']}
        project=dict(bindings=[dict(role=k,members=[v]) for k,v in roles.items()])
        x.role_read=lambda role:r['AGENT_POWERS'] if role==r['AGENT_ROLE'] else ['serviceusage.services.use']
        x.require_build_apis(project)
        x.role_read=lambda role:['serviceusage.services.use']
        with self.assertRaisesRegex(ValueError,'AGENT_PERMISSION_DRIFT'):
            x.require_build_apis(project)
        project['bindings'].pop()
        with self.assertRaisesRegex(ValueError,'BUILD_AGENT'):
            x.require_build_apis(project)

    def test_cancelled_history(self):
        x,failed,_=self.failed_fixture()
        req=x.cancel_request=r['proof']['replacement_request'](x.failed_request)
        rows=[dict(name=name,digest='sha256:'+str(i+4)*64) for i,name in enumerate(req['images'])]
        cancelled=dict(req,id=r['CANCELLED'],projectId=p['P'],status='CANCELLED',
                       steps=[dict(step,status='SUCCESS') for step in req['steps']],results=dict(images=rows))
        x.subjects=r['combined_inventory'](x.subjects,req['images'],rows)
        self.assertEqual(len(x.subjects),9)
        x.check_history(failed,cancelled)
        with self.assertRaisesRegex(ValueError,'FAILED_BUILD_IDENTITY'):
            x.check_history(failed,dict(cancelled,status='SUCCESS'))
        new=r['proof']['replacement_request'](req,True)
        self.assertEqual(new,r['proof']['replacement_request'](x.failed_request,True))
        self.assertEqual(len(set(new['images']+req['images']+failed['images'])),12)

    def test_failed_outputs_quarantine_only(self):
        x,build,listing=self.failed_fixture()
        x.forward=False
        x.generation='23'
        x.failure_pins=dict(test='pins')
        x.src=dict(object='archive')
        x.object='object'
        save(x.out/'build.json',build)
        save(x.out/'source.response',dict(generation='23',bucket=p['BUCKET'],name='archive'))
        for i in (0,2):
            save(x.out/('before'+str(i)),dict(etag='old',bindings=[]))
            save(x.out/('undo'+str(i)+'.verified'),dict(etag='new',bindings=[]))
        for i in range(3):
            save(x.out/('restore'+str(i)+'-delete.response'),dict(deleted=True))
        x.project=Mock(return_value=dict(etag='new',bindings=[]))
        x.policy=Mock(return_value=dict(etag='new',bindings=[]))
        x.retired=Mock()
        x.source_vacancy=Mock()
        x.api=Mock(side_effect=[build,listing,404])
        x.verify_failed_state()
        x.retired.assert_called_once()
        x.source_vacancy.assert_called_once()
        self.assertTrue(all(len(c.args)==1 for c in x.api.call_args_list))
        self.assertFalse(r['read'](x.out/'cleanup.json')['releaseAccepted'])
        self.assertFalse((x.out/'provider.json').exists())

    def test_failed_outputs_reject_drift(self):
        x,build,listing=self.failed_fixture()
        for bad in [dict(listing,nextPageToken='more'),dict(listing,dockerImages=listing['dockerImages'][:-1]),
                    dict(listing,dockerImages=listing['dockerImages']+[listing['dockerImages'][0]])]:
            with self.assertRaisesRegex(ValueError,'QUARANTINE_INVENTORY_DRIFT'):
                r['exact_inventory'](bad,x.subjects)
        listing['dockerImages'][1]['tags']=['different']
        with self.assertRaises(ValueError):
            r['exact_inventory'](listing,x.subjects)
        for changed in [dict(status='SUCCESS'),dict(id='other'),dict(results={}),dict(steps=[]),dict(source={'other':1})]:
            with self.assertRaises(ValueError):
                r['failed_subjects'](x.failed_request,dict(build,**changed),x.release['base'])

    def test_failed_outputs_prerequisites(self):
        x,_,_=self.failed_fixture()
        role='roles/cloudbuild.serviceAgent'
        x.project=Mock(return_value=dict(bindings=[dict(role=role,members=[r['b']['RELEASE'][role]])]))
        x.role_read=Mock(return_value=['serviceusage.services.use'])
        def service(url):
            name=url.split('/v1/')[1].split('?')[0]
            return dict(name=name,state='DISABLED' if name.endswith(r['ANALYSIS']) else 'ENABLED')
        x.api=Mock(side_effect=service)
        states,_=x.prerequisites()
        self.assertEqual(len(states),3)
        self.assertEqual(states[r['ANALYSIS']],'DISABLED')
        x.role_read.return_value=[]
        with self.assertRaisesRegex(ValueError,'BUILD_AGENT_USE'):
            x.prerequisites()
        x.project.return_value=dict(bindings=[])
        with self.assertRaisesRegex(ValueError,'BUILD_AGENT_USE'):
            x.prerequisites()

    def test_failed_outputs_separate_analysis_and_replacement(self):
        x,build,listing=self.failed_fixture()
        x.verify_quarantine=Mock()
        x.billing=x.out/'billing'
        x.billing.mkdir()
        x.old=dict(unlink={'body':{'billingAccountName':''}})
        x.root=self.out
        x.doc['source']='b'*64
        now=r['instant']('2026-12-14T15:00:00Z')
        x.recover_by=now+minute
        x.renewal=dict(r['proof']['RENEWAL'],approved='2026-12-14T13:05:47Z',phrase=r['proof']['renewal_phrase']())
        save(x.billing/'unlinked',dict(projectId=p['P'],billingEnabled=False))
        save(x.billing/'unlink.intent',x.old['unlink'])
        save(x.out/'cleanup.json',dict(utc=now.isoformat()))
        save(x.out/'closed.json',dict(utc=now.isoformat(),unlink=r['sha'](x.billing/'unlinked'),
                                     buildVerified=False,executionAllowed=False))
        x.check=Mock()
        x.unlinked=Mock()
        off=({r['ANALYSIS']:'DISABLED'},'unchanged')
        on=({r['ANALYSIS']:'ENABLED'},'unchanged')
        x.prerequisites=Mock(side_effect=[off,off,on,on])
        x.api=Mock(side_effect=[dict(name='operations/one',done=True)])
        x.execute_verified=True
        x.continue_verified=Mock()
        def answer(prompt):
            return 'SETTLED' if 'SETTLED' in prompt else prompt.split('Type ')[1].split(':')[0]
        with patch.dict(x.prepare_verified.__globals__,now=lambda:now),patch('builtins.input',answer),patch.dict(
                r['proof'],CLOSURE=r['sha'](x.out/'closed.json')):
            x.prepare_verified()
            target=x.private/(r['NAME']+'-7703082663')
            x.continue_verified.assert_called_once_with(target)
            x.out=self.out
            x.prepare_verified()
            self.assertEqual(x.api.call_count,1)  # No unlinked registry calls or duplicate enable.
            target.joinpath('billing').mkdir(parents=True)
            save(target/'billing/link.intent',{})
            save(target/'billing/authority.json',dict(scope=dict(risk=x.renewal)))
            x.out=self.out
            x.prepare_verified()
            x.continue_verified.assert_called_with(target,x.renewal)
        writes=[c for c in x.api.call_args_list if c.kwargs.get('method')=='POST']
        self.assertEqual(len(writes),1)
        self.assertEqual(writes[0].args,(r['b']['SU']+'projects/'+p['N']+'/services/'+r['ANALYSIS']+':enable',{}))

    def test_verified_replacement_relink_and_recovery_only(self):
        x,_,_=self.failed_fixture()
        x.previous=self.out/'failed'
        x.previous.mkdir()
        x.archive=self.out
        x.prior=dict(decisions=[1])
        x.history_hashes=dict(failed='receipt')
        x.old=dict(requests=[dict(name='link',method='PUT',url=r['b']['BILL'],body=dict(billingAccountName='bill'))],
                   unlink=dict(body=dict(billingAccountName='')),alert='alert',grossINR=['510','1020'])
        now=r['instant']('2026-12-14T15:35:00Z')
        x.clock=(now,r['time'].monotonic())
        before=dict(etag='before',bindings=[])
        x.doc['sourcePolicyPin']=r['digest'](before)
        for name,value in [('before0',before),('undo0.verified',dict(before,etag='after')),
                           ('closed.json',dict(utc=(now-minute).isoformat())),('handoff.json',{}),('cleanup.json',{})]:
            save(x.previous/name,value)
        for i,step in enumerate(x.doc['setup'][3:]):
            step['body']['roleId']='role'+str(i)
            save(x.previous/('restore'+str(i)+'-delete.response'),dict(step['body']['role'],
                 name=p['PROJECT']+'/roles/role'+str(i),etag='deleted',deleted=True,stage='GA'))
        for name in ('packet.json','source.tgz','consent.json','apis.verified'):
            save(x.archive/name,{})
        target=self.out/'replacement'
        x.prelink_admission=Mock(return_value=dict(pending={}))
        x.recover=Mock()
        off=dict(projectId=p['P'])
        project=dict(bindings=[dict(role='roles/cloudbuild.serviceAgent')])
        x.api=Mock(side_effect=[off,project,off,project,TimeoutError()])
        other=r['copy'](x)
        def answer(prompt):
            if 'ACCEPT 41' in prompt:
                return r['proof']['renewal_phrase']()
            return self.ready_prompt(prompt)
        with patch.dict(x.check.__globals__,now=lambda:now),patch.dict(r['m'],project_gate=Mock()),patch('builtins.print'):
            with patch('builtins.input',answer),self.assertRaises(TimeoutError):
                x.continue_verified(target)
            self.assertEqual(x.doc['sourcePolicyPin'],r['digest'](dict(before,etag='after')))
            self.assertEqual(x.prior['build']['body'],x.release['build'])
            with patch('builtins.input',return_value='RECOVER'):
                other.forward=False
                other.continue_verified(target,x.renewal)
        x.prelink_admission.assert_called_once()
        self.assertEqual(x.api.call_count,5)
        self.assertEqual(x.recover.call_count,2)

    def test_verified_replacement_registry_guard(self):
        x=self.lease()
        x.check=Mock()
        x.s=Mock()
        x.replacement=True
        with self.assertRaisesRegex(ValueError,'REGISTRY_BEFORE_RELINK'):
            x.api(r['AR'])
        x.s.request.assert_not_called()

    def test_verified_replacement_quarantine_merge(self):
        x,failed,listing=self.failed_fixture()
        prior=r['deepcopy'](x.subjects)
        req=r['proof']['replacement_request'](x.release['build'])
        self.assertEqual(r['build_destinations'](dict(x.doc,oneBuild=dict(body=req)),dict(x.release,build=req)),r['digest'](req))
        self.assertFalse(set(req['images']) & set(failed['images']))
        new=[dict(old,name=name) for name,old in zip(req['images'],failed['results']['images'])]
        new[0]['digest']='sha256:'+'a'*64
        combined=r['combined_inventory'](prior,req['images'],new)
        self.assertEqual(len(combined),6)
        self.assertEqual(prior,x.subjects)
        listing=dict(dockerImages=[dict(uri=k,tags=v[::-1]) for k,v in combined.items()])
        x.replacement=True
        x.release['build']=req
        x.api=Mock(return_value=listing)
        save(x.out/'build.json',dict(results=dict(images=new)))
        x.inventory({x.release['base']}|{i['name'].split(':')[0]+'@'+i['digest'] for i in new})
        with self.assertRaisesRegex(ValueError,'UNEXPECTED_IMAGE_OR_TAG'):
            x.inventory({x.release['base']})
        with self.assertRaisesRegex(ValueError,'OUTPUT_SUBJECT'):
            r['combined_inventory'](prior,req['images'],failed['results']['images'])

    def test_verified_replacement_invocation(self):
        import base64,json
        proof=r['proof']
        def entry(job):
            uri='https://cloudbuild.googleapis.com/v1/projects/'+p['P']+'/locations/asia-south1/builds/'+job
            statement=dict(predicate=dict(runDetails=dict(metadata=dict(invocationId=uri))))
            return dict(envelope=dict(payload=base64.b64encode(json.dumps(statement).encode()).decode()))
        good=entry('fresh')
        bundle=dict(provenance_summary=dict(provenance=[entry(r['FAILED_JOB']),good]))
        self.assertEqual(proof['invocation_bundle'](bundle,'fresh')['provenance_summary']['provenance'],[good])
        with self.assertRaises(ValueError):
            proof['invocation_bundle'](bundle,r['FAILED_JOB'])

    def test_verified_replacement_selectors(self):
        x,failed,_=self.failed_fixture()
        x.replacement=True
        x.controllers=dict(selectors={})
        x.api=Mock(side_effect=[{},{},{},dict(builds=[failed])])
        x.selectors()
        x.api=Mock(side_effect=[{},{},{},dict(builds=[failed,failed])])
        with self.assertRaisesRegex(ValueError,'UNEXPECTED_BUILD_HISTORY'):
            x.selectors()

    def test_verified_replacement_recovery(self):
        x,failed,listing=self.failed_fixture()
        x.replacement=True
        x.release['build']=r['proof']['replacement_request'](x.release['build'])
        request=x.release['build']
        names=request['images']
        rows=[dict(old,name=name) for name,old in zip(names,failed['results']['images'])]
        for image,row in zip(listing['dockerImages'][1:],rows):
            image['tags']=image['tags']+[row['name'].split(':')[1]]
        save(x.out/'accepted.json',dict(id='new'))
        save(x.out/'settled.json',dict(id='new',status='FAILURE'))
        save(x.out/'intent.json',dict(generation='1',request=request))
        save(x.out/'source.tgz',{})
        live=dict(failed,id='new',images=names,results=dict(images=rows))
        x.api=Mock(side_effect=[live,listing,live,dict(listing,nextPageToken='x'),dict(listing,nextPageToken='x')])
        with patch.dict(p,build_request=lambda *args:request):
            x.outputs()
            self.assertTrue((x.out/'quarantine.json').exists())
            self.assertFalse((x.out/'provider.json').exists())
            with self.assertRaisesRegex(ValueError,'INCOMPLETE_IMAGE_LIST'):
                x.outputs()

    def test_provider_push_destinations(self):
        x=self.provider_fixture()
        build=x.release['build']
        self.assertEqual(r['build_destinations'](x.doc,x.release),r['digest'](build))
        tag=build['images'][0]
        build['images'][0]='gcr.io/'+p['P']+'/unexpected:tag'
        with self.assertRaisesRegex(ValueError,'FOREIGN_PUSH'):
            r['build_destinations'](x.doc,x.release)
        build['images'][0]=tag
        build['steps'][2]['script']+='\ndocker push unexpected'
        with self.assertRaisesRegex(ValueError,'UNREVIEWED_BUILD_STEP'):
            r['build_destinations'](x.doc,x.release)

    def test_run_selector_or_hidden_locations_rejected(self):
        x=self.provider_fixture()
        for result in (dict(items=[{}]),dict(unreachable=['us-east1']),dict(metadata={'continue':'more'})):
            x.api=Mock(return_value=result)
            with self.assertRaisesRegex(ValueError,'RUN_SELECTOR_OR_PARTIAL'):
                x.provider_selectors()
        x.api=Mock(side_effect=[{},{},dict(entries=[{}])])
        with self.assertRaisesRegex(ValueError,'PROVIDER_SELECTOR_ACTIVITY'):
            x.provider_selectors()
        x.api=Mock(return_value={})
        self.assertEqual(set(x.provider_selectors()['run']),{'services','jobs'})

    def test_prelink_denial_never_relinks(self):
        x=self.lease()
        x.forward=True
        x.end=None
        x.previous=self.out
        x.unlinked=Mock()
        x.prelink_admission=Mock(side_effect=ValueError('OTHER_REPOSITORY'))
        role='roles/cloudbuild.serviceAgent'
        x.api=Mock(return_value=dict(bindings=[dict(role=role,members=[r['b']['RELEASE'][role]])]))
        with patch.dict(r['m'],project_gate=Mock()),patch('builtins.input',side_effect=AssertionError),self.assertRaisesRegex(
                ValueError,'OTHER_REPOSITORY'):
            x.restart_billing(self.out,self.out/'new')
        x.prelink_admission.assert_called_once()
        x.api.assert_called_once_with(r['CRM']+':getIamPolicy',r['m']['POLICY'])
        self.assertFalse((self.out/'new').exists())

    def error_response(self,reason='BILLING_DISABLED',consumer=None):
        obj=Mock(status_code=403,content=b'{}')
        obj.json.return_value=dict(error=dict(code=403,status='PERMISSION_DENIED',message='private message',
            details=[{'@type':'type.googleapis.com/google.rpc.ErrorInfo','domain':'googleapis.com',
                      'reason':reason,'metadata':dict(service='artifactregistry.googleapis.com',
                                                     consumer=consumer or 'projects/'+p['N'])}]))
        return obj

    def test_billing_disabled_only_for_exact_provider_read(self):
        x=self.lease()
        x.check=Mock()
        x.s=Mock()
        x.s.request.return_value=self.error_response()
        with self.assertRaises(r['BillingDisabled']):
            x.api(r['AR'])
        for response in (self.error_response('IAM_PERMISSION_DENIED'),self.error_response('SERVICE_DISABLED'),
                         self.error_response(consumer='projects/other'),Mock(status_code=403)):
            x.s.request.return_value=response
            with self.assertRaisesRegex(ValueError,'HTTP_403'):
                x.api(r['AR'])
        x.s.request.return_value=self.error_response()
        with self.assertRaisesRegex(ValueError,'HTTP_403'):
            x.api(r['AR'],{},method='PUT')

    def propagation(self):
        x=self.lease()
        x.check=Mock()
        x.s=Mock()
        x.propagating=True
        x.propagation_limit=r['time'].monotonic()+180
        x.propagation_count=0
        x.link_visible=True
        x.old=dict(requests=[dict(body=dict(billingAccountName='bill'))])
        return x

    def billing_response(self,**changes):
        response=Mock(status_code=200,content=b'{}')
        response.json.return_value=dict(dict(projectId=p['P'],billingEnabled=True,billingAccountName='bill'),**changes)
        return response

    def legacy_storage_response(self,reason='accountDisabled',message=None):
        message=message or 'The billing account for the owning project is disabled in state absent'
        response=Mock(status_code=403)
        response.json.return_value=dict(error=dict(code=403,message=message,
            errors=[dict(reason=reason,domain='global',message=message)]))
        return response

    def storage_case(self):
        x=self.propagation()
        x.propagating=False
        x.checking_unlinked=True
        x.doc.update(source='b'*64,upload=dict(url='upload?ifGenerationMatch=0'))
        name='step05/build/'+x.doc['source']+'.tgz'
        x.src=dict(bucket=p['BUCKET'],object=name)
        x.object=r['STORAGE']+'/o/'+r['quote'](name,safe='')
        return x

    def test_storage_legacy_requires_billing_off_and_exact_object(self):
        x=self.storage_case()
        x.s.request.return_value=self.legacy_storage_response()
        with self.assertRaisesRegex(ValueError,'HTTP_403'):
            x.source_vacancy()
        off=Mock(status_code=200,content=b'{}')
        off.json.return_value=dict(projectId=p['P'],billingEnabled=False)
        x.s.request.side_effect=[off,self.legacy_storage_response()]
        x.unlinked()
        with self.assertRaises(r['BillingDisabled']):
            x.source_vacancy()
        x.s.request.side_effect=None
        for url in (r['STORAGE']+'/iam',r['STORAGE']+'?fields=iamConfiguration',
                    x.source_probe_url()+'-other',x.object+'?generation=123'):
            with self.assertRaisesRegex(ValueError,'HTTP_403'):
                x.api(url,absent=True)
        with self.assertRaisesRegex(ValueError,'HTTP_403'):
            x.api(x.source_probe_url())
        x.checking_unlinked=False
        with self.assertRaisesRegex(ValueError,'HTTP_403'):
            x.source_vacancy()

    def test_storage_legacy_only_exact_failure_and_actual_404(self):
        x=self.storage_case()
        x.billing_off_verified=True
        x.checking_unlinked=False
        x.propagating=True
        x.link_visible=True
        for response in (self.legacy_storage_response('forbidden'),
                         self.legacy_storage_response(message='The account is suspended'),
                         self.legacy_storage_response(message='Billing account disabled'),
                         Mock(status_code=403)):
            x.s.request.return_value=response
            with patch('time.sleep') as sleep,self.assertRaisesRegex(ValueError,'HTTP_403'):
                x.source_vacancy()
            sleep.assert_not_called()
        x.s.request.side_effect=[self.legacy_storage_response(),self.billing_response(),Mock(status_code=404),Mock(status_code=200)]
        with patch('time.sleep') as sleep:
            self.assertEqual(x.source_vacancy(),404)
            sleep.assert_called_once_with(2)
        with self.assertRaisesRegex(ValueError,'NOT_PROVEN_ABSENT'):
            x.source_vacancy()
        x.api=Mock(return_value=None)
        with self.assertRaisesRegex(ValueError,'SOURCE_VACANCY_UNVERIFIED'):
            x.source_vacancy()

    def test_propagation_retries_reads_only(self):
        x=self.propagation()
        ok=Mock(status_code=200,content=b'{}')
        ok.json.return_value={'name':'repo'}
        x.s.request.side_effect=[self.error_response(),self.billing_response(),self.error_response(),self.billing_response(),ok]
        with patch('time.sleep') as sleep:
            self.assertEqual(x.api(r['AR']),{'name':'repo'})
        self.assertEqual([c.args[0] for c in sleep.call_args_list],[2,4])
        with self.assertRaisesRegex(ValueError,'ADMISSION_READ_ONLY'):
            x.api(r['b']['BILL'],{},method='PUT')
        self.assertEqual([c.args[1] for c in x.s.request.call_args_list],[r['AR'],r['b']['BILL']]*2+[r['AR']])

    def test_post_consent_billing_recheck(self):
        x=self.lease_ready()
        x.s=Mock()
        x.old=dict(requests=[dict(body=dict(billingAccountName='bill'))])
        x.propagating=x.link_visible=True
        x.propagation_count=0
        x.propagation_limit=0
        x.s.request.side_effect=[self.error_response(),self.billing_response(),Mock(status_code=200,content=b'')]
        def restore():
            self.assertTrue((x.out/'handoff.json').exists())
            x.api(r['AR']+':getIamPolicy?options.requestedPolicyVersion=3')
        x.restore_build.side_effect=restore
        def approve(prompt):
            if 'INR rate' in prompt: return '85 1 20 255'
            return 'APPROVE PROJECT IMAGEIO AND RECOVER '+r['digest'](r['read'](x.out/'review.json'))[:20]
        with patch('builtins.input',approve),patch('time.sleep'),patch('builtins.print'):
            x.remaining_build()
        calls=x.s.request.call_args_list
        self.assertEqual(len(calls),3)
        self.assertEqual(calls[0],calls[2])
        self.assertEqual(calls[1].args,('GET',r['b']['BILL']))

    def test_billing_recheck_stop(self):
        x=self.propagation()
        for bad in [self.billing_response(billingEnabled=False),self.billing_response(projectId='other'),
                    self.billing_response(billingAccountName='other'),self.error_response()]:
            x.s.request.reset_mock()
            x.s.request.side_effect=[self.error_response(),bad]
            with patch('time.sleep'),self.assertRaises(ValueError):
                x.api(r['AR'])
            self.assertEqual(x.s.request.call_count,2)
        x.link_visible=False
        x.s.request.side_effect=[self.error_response()]
        with self.assertRaises(r['BillingDisabled']):
            x.api(r['AR'])

    def test_propagation_bound_and_permanent_denial(self):
        x=self.propagation()
        x.s.request.return_value=self.error_response('IAM_PERMISSION_DENIED')
        with patch('time.sleep') as sleep,self.assertRaisesRegex(ValueError,'HTTP_403'):
            x.api(r['AR'])
        sleep.assert_not_called()
        x.s.request.side_effect=lambda method,url,**kw:self.billing_response() if url==r['b']['BILL'] else self.error_response()
        with patch('time.sleep') as sleep,self.assertRaisesRegex(ValueError,'BILLING_PROPAGATION_TIMEOUT'):
            x.api(r['AR'])
        self.assertEqual(sleep.call_count,8)
        x.propagation_count=0
        x.propagation_limit=r['time'].monotonic()+1
        with patch('time.sleep') as sleep,self.assertRaisesRegex(ValueError,'BILLING_PROPAGATION_TIMEOUT'):
            x.api(r['AR'])
        sleep.assert_not_called()

    def test_link_visibility_and_wrong_account(self):
        x=self.propagation()
        link=dict(name='link',body=dict(billingAccountName='bill'))
        off=dict(projectId=p['P'])
        on=dict(off,billingEnabled=True,billingAccountName='bill')
        x.api=Mock(side_effect=[off,on,dict(on,billingAccountName='other')])
        with patch('time.sleep') as sleep:
            self.assertEqual(x.billing_readback(link),on)
            with self.assertRaises(ValueError):
                x.billing_readback(link)
            sleep.assert_called_once_with(2)

    def test_project_relink_lost_ack_recovery_only(self):
        x=self.settled()
        x.__class__=r['ProjectLease']
        x.archive=self.out
        x.history_hashes=x.history()
        x.prelink_admission=Mock(return_value=dict(pending={'repository':'BILLING_DISABLED'}))
        x.remaining_build=Mock()
        x.recover=Mock()
        off=dict(projectId=p['P'])
        before=dict(bindings=[dict(role='roles/cloudbuild.serviceAgent')])
        x.api.side_effect=[off,before,off,before,TimeoutError()]
        folder=self.out/'lease'
        with patch('builtins.input',self.ready_prompt),self.assertRaises(TimeoutError):
            x.restart_billing(self.out,folder)
        x.remaining_build.assert_not_called()
        self.assertEqual(x.recover.call_count,1)
        with patch('builtins.input',return_value='RECOVER'):
            x.restart_billing(self.out,folder)
        self.assertEqual(x.recover.call_count,2)
        self.assertEqual(x.api.call_count,5)
        x.prelink_admission.assert_called_once()
        self.assertFalse((folder/'handoff.json').exists())

    def test_linked_admission_denial_recovers_without_forward_consent(self):
        x=self.settled()
        x.__class__=r['ProjectLease']
        x.archive=self.out
        x.history_hashes=x.history()
        x.prelink_admission=Mock(return_value=dict(pending={'repository':'BILLING_DISABLED'}))
        x.retained_files=Mock()
        x.verify_linked=Mock(side_effect=ValueError('HTTP_403'))
        x.restore_build=Mock()
        x.recover=Mock()
        off=dict(projectId=p['P'])
        on=dict(off,billingEnabled=True,billingAccountName='bill')
        before=dict(bindings=[dict(role='roles/cloudbuild.serviceAgent')])
        x.api.side_effect=[off,before,off,before,on,on,r['read'](self.out/'apis.verified')['service']]
        folder=self.out/'lease'
        with patch('builtins.input',self.ready_prompt),self.assertRaisesRegex(ValueError,'HTTP_403'):
            x.restart_billing(self.out,folder)
        x.recover.assert_called_once()
        x.restore_build.assert_not_called()
        self.assertFalse(x.propagating)
        self.assertFalse((folder/'handoff.json').exists())
        self.assertFalse(r['read'](folder/'billing/authority.json')['scope']['iam'])

    def role_case(self,values,hold=False,granted=False):
        x=self.lease()
        x.checking_unlinked=x.billing_off_verified=True
        x.controllers=dict(locals={})
        role='roles/example'
        x.roles={role:['a','b']}
        policies=dict(project=dict(bindings=[dict(role=role,members=['user:test'])]))
        x.api=Mock(side_effect=[dict(name=role,includedPermissions=list(v)) for v in values])
        review=[]
        def run():
            return x.expand_roles(policies,'enabled',granted,review=review)
        with patch('builtins.print'):
            if hold:
                with self.assertRaisesRegex(ValueError,'ROLE_CHANGED'):
                    run()
            else:
                self.assertEqual(run(),{role:['a','b']})
        self.assertEqual(x.roles,{role:['a','b']})
        self.assertEqual([c.args for c in x.api.call_args_list],[('https://iam.googleapis.com/v1/'+role,)]*len(values))
        return review

    def test_role_disclosed_before_consent(self):
        x=self.settled()
        x.__class__=r['ProjectLease']
        x.archive=self.out
        x.history_hashes=x.history()
        finding=dict(role='roles/example',outcome='TRANSIENT_ROLE_MISMATCH')
        x.prelink_admission=Mock(return_value=dict(pending={},roleReview=[finding]))
        x.api.side_effect=[dict(projectId=p['P']),dict(bindings=[dict(role='roles/cloudbuild.serviceAgent')])]
        with patch('builtins.print') as output:
            def decline(prompt):
                self.assertTrue(any(c.args[:2]==('TRANSIENT_ROLE_MISMATCH',finding) for c in output.call_args_list))
                raise EOFError()
            with patch('builtins.input',decline),self.assertRaises(EOFError):
                x.restart_billing(self.out,self.out/'lease')
        self.assertEqual(x.api.call_count,2)
        self.assertFalse((self.out/'lease/billing/link.intent').exists())

    def test_role_second_mismatch_no_more_reads(self):
        x=self.lease()
        x.checking_unlinked=x.billing_off_verified=True
        x.controllers=dict(locals={})
        x.roles={'roles/a':['a'],'roles/b':['b']}
        policies=dict(project=dict(bindings=[dict(role=k,members=['user:test']) for k in x.roles]))
        x.api=Mock(side_effect=[dict(name='roles/'+k,includedPermissions=[v])
                                for k,v in [('a','x'),('a','a'),('a','a'),('b','x')]])
        with patch('builtins.print'),self.assertRaisesRegex(ValueError,'ROLE_CHANGED'):
            x.expand_roles(policies,'enabled',False,review=[])
        self.assertEqual(x.api.call_count,4)

    def test_role_invalid_recheck(self):
        x=self.lease()
        x.checking_unlinked=x.billing_off_verified=True
        x.controllers=dict(locals={})
        x.roles={'roles/a':['a']}
        x.api=Mock(side_effect=[dict(name='roles/a',includedPermissions=['x']),dict(name='roles/b',includedPermissions=['a'])])
        with patch('builtins.print'),self.assertRaisesRegex(ValueError,'ROLE_UNKNOWN'):
            x.expand_roles(dict(project=dict(bindings=[dict(role='roles/a',members=['user:test'])])),
                           'enabled',False,review=[])
        self.assertEqual(x.api.call_count,2)
        self.assertEqual(r['read'](next(self.out.glob('role-change-*/error.json')))['index'],1)

    def quota_response(self,hint=None):
        response=self.error_response('RATE_LIMIT_EXCEEDED')
        response.status_code=429
        error=response.json()['error']
        error.update(code=429,status='RESOURCE_EXHAUSTED')
        error['details'][0]['metadata'].update(quota_metric='crm/read',quota_limit='ReadsPerMinute',private='hidden')
        response.headers={} if hint is None else {'Retry-After':hint}
        return response

    def test_clock_preflight_and_signed_shift(self):
        x=self.runner
        x.clock=(start,0)
        def sample(seconds):
            return Mock(returncode=0,stdout=str(int((start.timestamp()+seconds)*1000)).encode())
        with patch.dict(x.check.__globals__,now=Mock(side_effect=[start,start,start+minute,start+minute])), \
             patch.object(r['time'],'monotonic',side_effect=[0,0,0,60,60,60]),patch.object(r['time'],'sleep'), \
             patch.object(r['subprocess'],'run',side_effect=[sample(0),sample(60)]):
            x.clock_preflight('pre-dispatch')
        with patch.dict(x.check.__globals__,now=lambda:start),patch.object(r['time'],'monotonic',return_value=0), \
             patch.object(r['subprocess'],'run',return_value=sample(10)),self.assertRaisesRegex(ValueError,'CLOCK_UNSTABLE'):
            x.clock_preflight('pre-billing')
        for seconds in (-30,30):
            with patch.object(r['time'],'monotonic',return_value=0),patch('builtins.print') as log, \
                 self.assertRaisesRegex(ValueError,'CLOCK_SHIFT'):
                x.clock_delta(start+r['timedelta'](seconds=seconds))
            self.assertIn(f'{seconds:+.6f}',str(log.call_args))
        self.assertEqual(x.clock,(start,0))

    def test_clock_scoped_quota(self):
        x=self.propagation()
        x.crm_session=Mock()
        x.crm_session.request.side_effect=[self.quota_response(),self.billing_response()]
        with patch.object(r['time'],'sleep'):
            x.api(r['CRM']+':getIamPolicy',r['m']['POLICY'])
        self.assertEqual(x.crm_session.request.call_count,2)
        x.propagating=False
        x.s.request.return_value=self.quota_response()
        with self.assertRaisesRegex(ValueError,'HTTP_429'):
            x.api(r['CRM']+':setIamPolicy',{})
        x.s.request.assert_called_once()
        x.clock_preview=True
        with self.assertRaisesRegex(ValueError,'LOCAL_ONLY'):
            x.api(r['CRM'])
        self.assertEqual(x.crm_session.request.call_count,2)

    def test_clock_closed_preview(self):
        x,_,listing=self.failed_fixture()
        previous=self.out/'second'
        previous.mkdir()
        x.previous=previous
        save(previous/'inventory-reconciled.json',dict(inventory=x.subjects))
        x.billing=self.out/'billing'
        x.billing.mkdir()
        x.old=dict(unlink={'name':'unlink'})
        save(x.billing/'link.intent',{})
        save(x.billing/'unlink.intent',x.old['unlink'])
        save(x.billing/'unlinked',dict(projectId=r['P'],billingEnabled=False))
        x.recover_by=start+minute
        save(self.out/'closed.json',dict(utc=start.isoformat(),unlink=r['sha'](x.billing/'unlinked'),
             buildVerified=False,executionAllowed=False))
        save(self.out/'cleanup.json',dict(utc=start.isoformat(),deployment=False))
        save(self.out/'settled.json',dict(utc=start.isoformat()))
        save(self.out/'quarantine.json',listing)
        before=dict(etag='before',bindings=[])
        for i in (0,2):
            save(self.out/f'before{i}',before)
            save(self.out/f'undo{i}.verified',dict(before,etag='after'))
        save(self.out/'project.preimage',before)
        x.doc['sourcePolicyPin']=r['digest'](before)
        for i in range(3):
            save(self.out/f'restore{i}-delete.response',{})
        x.history_hashes={}
        x.prior=dict(decisions=[])
        x.renewal=dict(exclusiveEnd='test')
        save(x.consent,{})
        x.clock_preview=True
        x.third_request=x.release['build']
        x.role_shape=Mock()
        x.authenticate_job=Mock()
        x.clock_preflight=Mock()
        x.s=Mock()
        with patch.dict(x.clock_continuation.__globals__,CLOCK_CLOSURE=r['sha'](self.out/'closed.json')):
            x.clock_continuation(self.out)
        x.clock_preflight.assert_called_once_with('local-preview')
        self.assertFalse(x.s.mock_calls)
        self.assertFalse((self.out/(r['NAME']+'-7710136757')).exists())
        with self.assertRaisesRegex(ValueError,'CLOCK_CLOSURE_PIN'):
            x.clock_continuation(self.out)

    def test_clock_third_history_and_tags(self):
        x,failed,_=self.failed_fixture()
        proof=r['proof']
        second=proof['replacement_request'](x.failed_request)
        third=proof['replacement_request'](second,True)
        fresh=proof['replacement_request'](third,True,True)
        self.assertEqual(fresh,proof['replacement_request'](x.failed_request,True,True))
        self.assertEqual(len(set(failed['images']+second['images']+third['images']+fresh['images'])),16)
        with self.assertRaises(ValueError):
            proof['invocation_bundle']({},r['CLOCK_JOB'])
        x.third_request=third
        x.third_settled=start.isoformat()
        x.second_roots=x.subjects
        job=dict(third,id=r['CLOCK_JOB'],projectId=p['P'],status='CANCELLED',finishTime=start.isoformat())
        x.third_history(job)
        with self.assertRaisesRegex(ValueError,'CLOCK_JOB_DRIFT'):
            x.third_history(dict(job,status='SUCCESS'))
        with self.assertRaisesRegex(ValueError,'CLOCK_OUTPUT_DRIFT'):
            x.third_history(dict(job,results=dict(images=[dict(name=third['images'][0],digest='sha256:'+'e'*64)])))

    def test_quota_read_retries(self):
        x=self.propagation()
        ok=Mock(status_code=200,content=b'{}')
        ok.json.return_value={'etag':'same'}
        x.s.request.side_effect=[self.quota_response('10'),self.quota_response(),ok]
        with patch('builtins.print') as output,patch.object(r['random'],'uniform',return_value=.5),patch.object(r['time'],'sleep') as wait:
            self.assertEqual(x.api(r['CRM']+':getIamPolicy',r['m']['POLICY']),{'etag':'same'})
        self.assertEqual([c.args[0] for c in wait.call_args_list],[10,6.5])
        self.assertEqual(len(set(map(str,x.s.request.call_args_list))),1)
        text=str(output.call_args_list)
        self.assertIn('ReadsPerMinute',text)
        self.assertIn('postlink',text)
        self.assertNotIn('hidden',text)
        self.assertNotIn('private message',text)

    def test_quota_recovery_exhaustion_and_budget(self):
        x=self.propagation()
        x.propagating=x.forward=False
        with patch('builtins.print'),patch.object(r['time'],'sleep') as wait:
            x.s.request.return_value=self.quota_response()
            with self.assertRaisesRegex(ValueError,'HTTP_429'):
                x.api(r['b']['BILL'])
            self.assertEqual((wait.call_count,x.s.request.call_count),(5,6))
            x.s.request.return_value=self.quota_response('300')
            with self.assertRaisesRegex(ValueError,'HTTP_429'):
                x.api(r['b']['BILL'])
            self.assertEqual((wait.call_count,x.s.request.call_count),(5,7))

    def test_quota_poll_no_outer_retry(self):
        x=self.propagation()
        x.s.request.return_value=self.quota_response('70')
        with patch('builtins.print'),patch.object(r['time'],'sleep') as wait,self.assertRaisesRegex(ValueError,'HTTP_429'):
            x.poll(lambda:x.api(r['AR']),bool,60)
        self.assertEqual(x.s.request.call_count,1)
        wait.assert_not_called()

    def test_quota_never_replay_writes(self):
        x=self.propagation()
        x.propagating=False
        x.s.request.return_value=self.quota_response()
        with patch('builtins.print'),patch.object(r['time'],'sleep') as wait:
            for method,url in [('POST',r['CRM']+':setIamPolicy'),('PUT',r['b']['BILL']),
                               ('POST',r['BUILD']),('DELETE',r['ACCOUNT']),('PATCH',r['ACCOUNT'])]:
                with self.assertRaisesRegex(ValueError,'HTTP_429'):
                    x.api(url,{},method=method)
            self.assertEqual(x.s.request.call_count,5)
            wait.assert_not_called()

    def test_quota_closed_only_new_journal(self):
        x=self.settled()
        x.__class__=r['ProjectLease']
        x.archive=self.out
        x.history_hashes=x.history()
        initial=dict(x.history_hashes)
        x.settled_inputs=Mock(side_effect=lambda:setattr(x,'history_hashes',dict(initial)))
        x.restart_billing=Mock()
        folder=x.private/(r['NAME']+'-7678288722')
        billing=folder/'billing'
        billing.mkdir(parents=True)
        now=r['instant']('2026-12-14T13:06:39Z')
        x.renewal=dict(r['proof']['RENEWAL'],approved='2026-12-14T13:05:47Z',phrase=r['proof']['renewal_phrase']())
        save(billing/'prelink.json',{})
        x.history_hashes['prelink']=r['digest']({})
        scope=x.authority(now,['85','1','20','255'])
        scope['script']='1f68c25c0ce4759b9f92e599b2f97529802391bf14dff3487a20a340fe6c102a'
        save(billing/'authority.json',dict(scope=scope,phrase='RELINK AND RECOVER '+r['digest'](scope)[:20],utc=now.isoformat()))
        del x.history_hashes['prelink']
        del x.renewal
        save(billing/'link.intent',scope['link'])
        save(billing/'link.verified',dict(billingEnabled=True,billingAccountName='bill'))
        save(billing/'alert.json',dict(name=scope['alert']))
        save(billing/'unlink.intent',x.old['unlink'])
        save(billing/'unlinked',dict(projectId=p['P'],billingEnabled=False))
        save(folder/'cleanup.json',dict(utc=now.isoformat(),deployment=False))
        with patch.dict(x.check.__globals__,now=lambda:now),patch('builtins.input',side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError,'PRIOR_RELINK_NOT_SETTLED'):
                x.run_lease(True)
            x.restart_billing.assert_not_called()
            save(folder/'closed.json',dict(utc=now.isoformat(),unlink=r['sha'](billing/'unlinked'),
                                           buildVerified=False,executionAllowed=False))
            before={f:r['sha'](f) for f in folder.rglob('*') if f.is_file()}
            x.run_lease(True)
            x.restart_billing.assert_called_once_with(x.archive,x.private/(r['NAME']+'-7700080273'))
            self.assertEqual(scope['risk'],x.renewal)
            self.assertEqual(before,{f:r['sha'](f) for f in folder.rglob('*') if f.is_file()})
            quota=x.private/(r['NAME']+'-7700080273')
            with self.assertRaisesRegex(ValueError,'PRIOR_RELINK_NOT_SETTLED'):
                x.run_lease(after_location=True)
            import shutil
            shutil.copytree(folder,quota)
            with self.assertRaisesRegex(ValueError,'PRIOR_RELINK_AUTHORITY'):
                x.run_lease(after_location=True)
            prior=dict(r['read'](billing/'authority.json')['scope'],script='423b621efbad2d89a301ab0ab5b37e27897c8da1f6fb265b78afe5d08f9819e9',
                       history=dict(x.history_hashes,prelink=r['digest']({})))
            auth=quota/'billing/authority.json'
            auth.unlink()
            save(auth,dict(scope=prior,phrase='RELINK AND RECOVER '+r['digest'](prior)[:20],utc=now.isoformat()))
            x.run_lease(after_location=True)
            x.restart_billing.assert_called_with(x.archive,x.private/(r['NAME']+'-7700576980'))
            self.assertEqual(x.history_hashes['closedQuota']['billing/authority.json'],r['sha'](auth))
            latest=x.private/(r['NAME']+'-7700576980')
            shutil.copytree(quota,latest)
            auth=latest/'billing/authority.json'
            auth.unlink()
            bound=dict(prior,script='12f015641e80f7d916af1ebd6525436cba59eadfe3a4f517f7edd143d3e8cdda',
                       history=dict(x.history_hashes,prelink=r['digest']({})))
            save(auth,dict(scope=bound,phrase='RELINK AND RECOVER '+r['digest'](bound)[:20],utc=now.isoformat()))
            x.previous=x.archive
            x.uid='1'*21
            x.created=dict(uniqueId=x.uid)
            x.saved_roles=[]
            for name in ('copy.reconciled.json','handoff.json'):
                save(x.archive/name,{})
            for name in ('project.preimage','access-enabled.json','isolation-review.json','linked-admission.json'):
                save(latest/name,{})
            save(latest/'builder.response',x.created)
            prev=r['copy'](x)
            prev.out,prev.billing,prev.history_hashes=latest,latest/'billing',bound['history']
            prev.bind_restart(bound)
            review=dict(prev.lease_scope(bound['cost']),script=bound['script'])
            save(latest/'review.json',review)
            def handoff(phrase):
                save(latest/'handoff.json',dict(scope=review,phrase=phrase,utc=now.isoformat()))
            handoff('wrong')
            with self.assertRaisesRegex(ValueError,'CONSUMED_HANDOFF_DRIFT'):
                x.run_lease(after_billing=True)
            (latest/'handoff.json').unlink()
            handoff('APPROVE PROJECT IMAGEIO AND RECOVER '+r['digest'](review)[:20])
            x.run_lease(after_billing=True)
            x.restart_billing.assert_called_with(x.archive,x.private/(r['NAME']+'-7701108471'))
            self.assertEqual(x.history_hashes['closedLocation']['handoff.json'],r['sha'](latest/'handoff.json'))
            save(latest/'restore0.intent',{})
            with self.assertRaisesRegex(ValueError,'PRIOR_RELINK_NOT_SETTLED'):
                x.run_lease(after_billing=True)
            save(folder/'handoff.json',{})
            with self.assertRaisesRegex(ValueError,'PRIOR_RELINK_NOT_SETTLED'):
                x.run_lease(True)

    def test_renewal_exact_and_expiry(self):
        x=self.settled()
        x.__class__=r['ProjectLease']
        now=r['instant']('2026-12-14T12:46:00Z')
        proof=r['proof']
        cost=['85','1','20','255']
        x.history_hashes={}
        with self.assertRaisesRegex(ValueError,'RISK_OR_RECOVERY_LIMIT'):
            x.authority(now,cost)
        with patch.dict(x.check.__globals__,now=lambda:now),patch('builtins.print'):
            with patch('builtins.input',return_value=''),self.assertRaisesRegex(ValueError,'NO_RISK_APPROVAL'):
                x.approve_base()
            with patch('builtins.input',return_value=proof['renewal_phrase']()):
                x.renewal=x.approve_base()
        scope=x.authority(now,cost)
        self.assertEqual(scope['risk'],x.renewal)
        self.assertEqual(x.doc['risk']['exclusiveEnd'],'2026-12-14T06:22:59Z')
        for change in (dict(report='other'),dict(base='other'),dict(phrase=''),dict(exclusiveEnd='2026-12-18T00:00:00Z')):
            with self.assertRaises(ValueError):
                proof['validate_renewal'](dict(x.renewal,**change),now)
        with self.assertRaises(ValueError):
            proof['validate_renewal'](x.renewal,r['instant'](x.renewal['exclusiveEnd']))

    def test_renewal_recovery_reuses_decision(self):
        x=self.settled()
        x.__class__=r['ProjectLease']
        x.archive=self.out
        x.history_hashes=x.history()
        x.settled_inputs=Mock()
        x.prelink_admission=Mock(return_value=dict(pending={}))
        x.remaining_build=Mock()
        x.recover=Mock()
        now=r['instant']('2026-12-14T12:46:00Z')
        x.clock=(now,r['time'].monotonic())
        off=dict(projectId=p['P'])
        before=dict(bindings=[dict(role='roles/cloudbuild.serviceAgent')])
        x.api.side_effect=[off,before,off,before,TimeoutError()]
        def answer(prompt):
            if 'ACCEPT 41' in prompt:
                return r['proof']['renewal_phrase']()
            return self.ready_prompt(prompt)
        with patch.dict(x.check.__globals__,now=lambda:now),patch('builtins.print'):
            with patch('builtins.input',answer),self.assertRaises(TimeoutError):
                x.run_lease()
            with patch('builtins.input',return_value='RECOVER'):
                x.run_lease()
        self.assertEqual(x.recover.call_count,2)
        self.assertEqual(x.api.call_count,5)
        x.prelink_admission.assert_called_once()

    def test_role_stable(self):
        self.assertEqual(self.role_case(['ba']),[])
        self.assertFalse(list(self.out.glob('role-change-*')))

    def test_role_transient(self):
        result,=self.role_case(['cca','ab','ba'])
        folder=self.out/result['receipt']
        self.assertEqual(result['outcome'],'TRANSIENT_ROLE_MISMATCH')
        samples=[r['read'](folder/str(i)) for i in range(3)]
        self.assertEqual(result['samples'],r['digest'](samples))
        first=samples[0]
        self.assertEqual((first['added'],first['removed'],first['duplicateChanges']),(['c'],['b'],{'c':[0,2]}))
        self.assertEqual(first['orderChanges'],[[0,'a','c'],[2,'c','a']])
        self.assertEqual([s['matches'] for s in samples],[False,True,True])

    def test_role_persistent(self):
        self.role_case(['ac']*3,True)
        folder,=self.out.glob('role-change-*')
        self.assertEqual(r['read'](folder/'result.json')['outcome'],'ROLE_CHANGED')
        self.assertEqual(set(r['read'](folder/'effects-2')),{'creators','controllersAndExclusion'})

    def test_role_inconsistent(self):
        for values in (['ac','ab','ac'],['ac','ac','ab'],['abb','abb','abb']):
            self.role_case(values,True)

    def test_role_active_strict(self):
        self.role_case(['ac'],True,True)

    def test_full_role_prelink_read_only(self):
        self.full_admission(False)

    def test_full_role_split_admission(self):
        self.full_admission(True)

    def full_admission(self,disabled):
        self.expanded_preflight()
        x=self.provider_fixture()
        x.end=None
        x.doc['operator']='owner@example.invalid'
        x.archive=self.out/'archive'
        x.previous=x.archive/'settled'
        x.previous.mkdir(parents=True)
        x.uid='9'*21
        x.created=dict(email=p['SA'],uniqueId=x.uid,projectId=p['P'])
        x.failed=dict(utc=start.isoformat())
        x.before={'etag':'repo'}
        x.release['base']=p['REGISTRY']+'/oldx-step05-v2-custom-base@sha256:'+p['BASE']
        x.doc['copy']=['gcrane','cp','source',x.release['base'].split('@')[0]+':base-'+p['BASE'][:12]]
        repo=dict(name=r['AR_NAMES'][0],createTime='one',format='DOCKER',dockerConfig=dict(immutableTags=True))
        for name,value in [('repo.verified',repo),('before1',x.before),('builder.response',x.created),
                           ('source.tgz',{}),('packet.json',{}),('base-manifest.json',{}),('copy.reconciled.json',{})]:
            save(x.archive/name,value)
        for name in ('handoff.json','closed.json'):
            save(x.previous/name,{})
        baseline=x.api
        project=baseline(r['CRM']+':getIamPolicy')
        project=dict(project,etag='new',bindings=project['bindings']+[
             dict(role=k,members=[v]) for k,v in r['b']['RELEASE'].items()])
        save(x.previous/'undo0.verified',baseline('bucket'))
        x.grants[0]['read']='bucket'
        x.doc['source']=r['sha'](x.archive/'source.tgz')
        obj='step05/build/'+x.doc['source']+'.tgz'
        x.release['build']['source']=dict(storageSource=dict(bucket=p['BUCKET'],object=obj))
        x.grants[0]['addOnly']['condition']['expression']='time && resource.name == "projects/_/buckets/'+p['BUCKET']+'/objects/'+obj+'"'
        x.saved_roles=[]
        for i,row in enumerate(x.grants):
            step=x.doc['setup'][3+i]['body']
            step['roleId']=row['addOnly']['role'].split('/')[-1]
            x.saved_roles.append(dict(step['role'],name=row['addOnly']['role'],etag='retired',deleted=True,stage='GA'))
        linked=False
        x.s=Mock()
        x.src=x.release['build']['source']['storageSource']
        x.object=r['STORAGE']+'/o/'+r['quote'](obj,safe='')
        x.doc['upload']=dict(url='upload?ifGenerationMatch=0')
        def api(url,body=None,absent=False):
            if absent:
                self.assertEqual(url,x.object+'?fields=generation')
                x.s.request.return_value=self.legacy_storage_response() if disabled and not linked else Mock(status_code=404)
                return r['Runner'].api(x,url,absent=True)
            if body is not None:
                self.assertTrue(url.endswith((':getIamPolicy','entries:list')),url)
            if url==r['b']['BILL']:
                return dict(projectId=p['P'],billingEnabled=True,billingAccountName='bill') if linked else dict(projectId=p['P'])
            if disabled and not linked and url.startswith(r['AR_ROOT']):
                raise r['provider_error'](self.error_response(),'GET',url)
            if url==r['CRM']+':getIamPolicy': return project
            if url==r['AR']: return repo
            if url.startswith(r['AR']+'/dockerImages'):
                return dict(dockerImages=[dict(uri=x.release['base'],tags=['base-'+p['BASE'][:12]])])
            if url.startswith(r['AR']+':getIamPolicy'): return x.before
            if '/locations?pageSize=' in url:
                return dict(locations=[dict(locationId=k) for k in ('us','europe','asia','asia-south1')])
            if url.endswith('/repositories?pageSize=2'):
                return dict(repositories=[repo] if 'asia-south1' in url else [])
            if url==r['ACCOUNT']: return dict(x.created,disabled=True)
            if url.startswith(r['ACCOUNT']+'/keys'): return {}
            if url.startswith(r['b']['IAM']+'?'):
                result=baseline(url)
                result['accounts'].append(x.created)
                return result
            if url.endswith(('/services','/jobs','/builds','/triggers')): return {}
            if url.endswith('/defaultServiceAccount'): return dict(name=url.split('/v1/')[1])
            for role in x.saved_roles:
                if url.endswith('/'+role['name']): return role
            return baseline(url,body)
        x.api=Mock(side_effect=api)
        with patch.dict(p,BASE=r['sha'](x.archive/'base-manifest.json')),patch.dict(
                r['proof'],PACKET=r['sha'](x.archive/'packet.json')):
            x.release['base']=p['REGISTRY']+'/oldx-step05-v2-custom-base@sha256:'+p['BASE']
            x.doc['copy'][3]=x.release['base'].split('@')[0]+':base-'+p['BASE'][:12]
            x.unlinked()
            result=x.prelink_admission(project)
            self.assertFalse(result['fullAdmission'])
            if disabled:
                self.assertEqual(set(result['pending']),{'sourceVacancy','repositoryAndBase','repositoryPolicy','allLocationsAndActivity'})
                self.assertIsNone(result['inventory'])
                self.assertIn('sourcePolicy',result['checked'])
                self.assertIn('sourceConfiguration',result['checked'])
                self.assertNotIn('sourceVacancy',result['checked'])
                self.assertIn('buildSelectors',result['checked'])
                linked=True
                x.out=self.out/'linked'
                x.billing=x.out/'billing'
                x.billing.mkdir(parents=True)
                save(x.billing/'prelink.json',result)
                save(x.billing/'link.verified',api(r['b']['BILL']))
                x.history_hashes=dict(prelink=r['digest'](result))
                x.consent=x.out/'consent.json'
                save(x.consent,{})
                x.propagation_count=1
                x.propagating=True
                for name in ('packet.json','source.tgz'):
                    (x.out/name).write_bytes((x.archive/name).read_bytes())
                x.retained_files()
                x.verify_linked()
                evidence=r['read'](x.out/'linked-admission.json')
                self.assertEqual(evidence['resolved'],sorted(result['pending']))
                self.assertEqual(evidence['sourceVacancyHTTP'],404)
                self.assertFalse(evidence['executionAllowed'])
                self.assertFalse((x.out/'handoff.json').exists())
            else:
                self.assertFalse(result['pending'])
        self.assertEqual(set(result['creators']),set(r['PROVIDER_CREATORS']))
        self.assertEqual(len(result['excluded']),9)
        self.assertFalse(result['billingEnabled'])
        self.assertFalse((self.out/'billing/link.intent').exists())

    def test_real_agent_preconsent(self):
        self.expanded_preflight()
        record=r['read'](self.out/'access-initial.json')
        self.assertIsNone(record['consent'])
        self.assertEqual(len(record['excluded']),9)
        self.assertEqual(len(record['graph']),9)
        projected=record['releaseProjection']
        self.assertEqual(len(projected['graph']),11)
        self.assertEqual(len(projected['reviewedProviderPaths']),3)
        for entry in projected['reviewedProviderPaths'].values():
            self.assertEqual(set(entry['powers']),r['PROVIDER_PATHS'][entry['role']])
        self.assertFalse((self.out/'consent.json').exists())

    def test_provider_path_reachable_by_old_identity(self):
        self.expanded_preflight()
        record=r['read'](self.out/'access-initial.json')
        rows=[dict(role=x['role'],members=[member]) for member,x in
              record['releaseProjection']['reviewedProviderPaths'].items()]
        rows.extend([dict(role='roles/owner',members=['user:owner@example.invalid']),
                     dict(role='roles/storage.legacyBucketOwner',members=[record['excluded'][0]])])
        with self.assertRaisesRegex(ValueError,'INDIRECT_AUTHORITY'):
            r['exclusion']('owner@example.invalid',record['controls']['locals'],
                           dict(project=dict(bindings=rows)),record['roles'],{})

    def test_admission_drift_does_not_consume_consent(self):
        import io
        x=self.runner
        x.doc.update(operator='test',setup=[dict(url='enable',body=dict(serviceIds=[]))],
                     source='archive',inverseBilling='pin',copy=[],upload={},oneBuild={})
        save(self.out/'access-initial.json',dict(policyHashes=dict(project='prior')))
        x.access=r['sha'](self.out/'access-initial.json')
        x.project=Mock(return_value=dict(etag='changed'))
        def approve(prompt):
            return 'BUILD AND RECOVER '+r['digest'](x.scope)[:20]
        with patch.dict(x.check.__globals__,now=lambda:start),patch('builtins.input',side_effect=approve),patch('sys.stdout',io.StringIO()):
            with self.assertRaisesRegex(ValueError,'ADMISSION_CHANGED'):
                x.authorize([],['85','1','20','255'])
        self.assertFalse((self.out/'consent.json').exists())

    def test_extra_agent_power_preconsent(self):
        with self.assertRaisesRegex(ValueError,'OTHER_SUBMITTER'):
            self.expanded_preflight(lambda roles:roles['roles/cloudbuild.serviceAgent'].append(r['POLICY_WRITE']))
        self.assertFalse((self.out/'consent.json').exists())
        self.assertFalse((self.out/'access-initial.json').exists())
        self.assertIsNone(self.runner.access)

    def consumed(self,tamper=False):
        x=self.runner
        x.doc.update(operator='test',setup=[dict(url='enable',body=dict(serviceIds=['api']))],
                     source='archive',inverseBilling='pin',copy=[],upload={},oneBuild={})
        save(self.out/'access-initial.json',dict(consent=None))
        scope=x.exact_scope(['api'],['85','1','20','255'],start)
        if tamper:
            scope['maxSubmissions']=2
        save(self.out/'scope.json',scope)
        save(self.out/'consent.json',dict(scope=scope,utc=start.isoformat(),
                                         phrase='BUILD AND RECOVER '+r['digest'](scope)[:20]))
        x.recover=Mock()
        return x

    def test_exact_consumed_recovery_only(self):
        x=self.consumed()
        with patch.dict(x.check.__globals__,now=lambda:start+200*minute),patch('builtins.input',return_value='RECOVER'):
            x.resume_recovery('test')
        x.recover.assert_called_once()
        with self.assertRaisesRegex(ValueError,'RECOVERY_ONLY'):
            x.start_build()

    def test_recovery_rejects_substituted_inverse(self):
        x=self.consumed()
        x.forward=False
        x.policy=Mock(return_value={})
        x.set_policy=Mock()
        save(self.out/'grant0.intent',{})
        save(self.out/'before0',{})
        leased,begin,expiry=r['grant_plan'](x.doc,start,x.end)
        leased['grants'][0]['addOnly']['role']='roles/owner'
        save(self.out/'approval.json',dict(scope=dict(grantStart=begin.isoformat(),
            grantExpiry=expiry.isoformat(),grants=leased['grants'],ownerConsent=r['sha'](self.out/'consent.json'))))
        with self.assertRaisesRegex(ValueError,'RECOVERY_GRANT_SCOPE'):
            x.undo(0)
        x.set_policy.assert_not_called()

    def test_rehashed_noncanonical_recovery(self):
        x=self.consumed(True)
        with self.assertRaisesRegex(ValueError,'RECOVERY_AUTHORITY'):
            x.resume_recovery('test')
        x.recover.assert_not_called()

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
        x.control=x.builder=x.verify_roles=x.project=x.inventory=Mock(return_value={})
        save(self.out/'access-dispatch.json',{})
        x.admit=Mock(return_value=r['sha'](self.out/'access-dispatch.json'))
        x.policy=Mock(return_value={})
        for i in range(3):
            save(self.out/('grant'+str(i)+'.verified'),{})
        save(self.out/'consent.json',{})
        save(self.out/'approval.json',dict(scope=dict(access=None,request={},generation='123',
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
