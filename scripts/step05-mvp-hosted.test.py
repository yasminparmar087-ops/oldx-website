import copy,json,runpy,tempfile,unittest
from pathlib import Path
from unittest.mock import MagicMock,patch
from datetime import timedelta
h=runpy.run_path(str(Path(__file__).with_name('step05-mvp-hosted.py')))


class HostedTest(unittest.TestCase):
    def test_deploy_recovery(self):
        with tempfile.TemporaryDirectory() as tmp,patch('signal.alarm'):
            s=object.__new__(h['Hosted'])
            s.out=Path(tmp)
            s.ready=False  # real base Command instance attribute
            s.now=h['now']
            s.stop=s.now()+timedelta(minutes=10)
            s.recover_by=s.stop+timedelta(minutes=10)
            s.save=h['save']
            s.account='billingAccounts/TEST'
            s.api=h['x']['g']
            manifest=json.loads((h['HERE'].parent/'deployment/four-role/manifest.json').read_bytes())
            s.plan=dict(privateOff={})
            s.sessions=[MagicMock()]
            r=s.sessions[0].get.return_value.__enter__.return_value
            r.status_code=404
            r.json.return_value={'error':{'status':'NOT_FOUND'}}
            state={'projectId':h['a']['P'],'billingEnabled':False}
            services={}
            def call(url,method='GET',body=None):
                if url==h['b']['LINK']:
                    if body:
                        state.update(body,billingEnabled=bool(body['billingAccountName']))
                    return state.copy()
                if ':getIamPolicy' in url:
                    return dict(etag='a')
                if method in ('POST','PUT'):
                    live=copy.deepcopy(body)
                    name=live['metadata']['name']
                    live['metadata'].update(uid=name,resourceVersion='v',generation=1)
                    live['status']=dict(conditions=[dict(type='Ready',status='True')],observedGeneration=1,
                        latestReadyRevisionName='rev',latestCreatedRevisionName='rev',traffic=[dict(revisionName='rev',percent=100)])
                    services[name]=live
                    return live
                return services[url.split('/')[-1]]
            s.call=call
            s.budget_read=MagicMock()
            s.precheck_recipients=MagicMock()
            for role in h['ROLES']:
                spec=manifest['services'][role]['cloudRunServiceTemplate']
                cfg=spec['spec']['template']['spec']
                cfg.pop('volumes',None)
                box=cfg['containers'][0]
                box.pop('volumeMounts',None)
                box['startupProbe']['httpGet']['path']='/health'
                s.plan['privateOff'][role]=spec
            reader=copy.deepcopy(s.plan['privateOff']['reader'])
            name=reader['metadata']['name']
            reader['metadata'].update(uid=name,resourceVersion='v',generation=1)
            reader['status']=dict(conditions=[dict(type='Ready',status='False',message='Access to the subnetwork '+h['SUBNET']+' is not allowed.')],observedGeneration=1,
                latestCreatedRevisionName=h['FAILED_REV'],traffic=[])
            services[name]=reader
            s.resume_reader=name
            s.plan=h['corrected'](s.plan)
            with patch.dict(h['Hosted'].forward.__globals__['x'],START=s.stop):
                s.forward({})
            s.precheck_recipients.assert_called_once_with()
            self.assertTrue((s.out/'reader-network-fix.intent').exists())
            intent=json.loads((s.out/'reader-network-fix.intent').read_bytes())
            ann=intent['body']['spec']['template']['metadata']['annotations']
            self.assertEqual(json.loads(ann[h['ANNOTATION']])[0]['subnetwork'],
                'projects/'+h['a']['P']+'/regions/asia-south1/subnetworks/'+h['SUBNET'])
            self.assertFalse((s.out/'reader-create.intent').exists())
            self.assertEqual(s.sessions[0].get.call_count,3)
            self.assertTrue((s.out/'reader-pin.intent').exists())
            self.assertEqual(len(list(s.out.glob('*.off'))),4)
            snapshots={r:json.loads((s.out/(r+'.off')).read_bytes()) for r in h['ROLES']}
            baselines=h['off_baselines'](s.plan,snapshots)
            self.assertEqual(len(baselines),4)
            self.assertEqual(baselines['reader']['uid'],name)
            altered=copy.deepcopy(snapshots)
            altered['reader']['service']['spec']['traffic'][0]['percent']=99
            with self.assertRaisesRegex(ValueError,'OFF_PIN'):
                h['off_baselines'](s.plan,altered)
            altered=copy.deepcopy(snapshots)
            altered['reader']['policy']['bindings']=[{'role':'roles/run.invoker','members':['allUsers']}]
            with self.assertRaisesRegex(ValueError,'OFF_POLICY'):
                h['off_baselines'](s.plan,altered)
            s.recover(dict(temporaryDNS=False))
            self.assertFalse(state['billingEnabled'])
            self.assertTrue((s.out/'unlinked.json').exists())
            live=next(iter(services.values()))
            live['metadata']['annotations']['run.googleapis.com/ingress']='all'
            with self.assertRaises(ValueError):
                h['validate'](s.plan['privateOff']['reader'],live)

    def test_rate_stop_before_link(self):
        s=object.__new__(h['Hosted'])
        s.stop=h['now']()+timedelta(minutes=10)
        s.call=MagicMock(return_value={'projectId':h['a']['P'],'billingEnabled':False})
        s.precheck_recipients=MagicMock(side_effect=ValueError('CONTROL_HTTP_429'))
        s.write=MagicMock()
        with self.assertRaisesRegex(ValueError,'CONTROL_HTTP_429'):
            s.forward({})
        s.write.assert_not_called()
        s.precheck_recipients.assert_called_once_with()

    def test_fresh_recipient_cache(self):
        s=object.__new__(h['Hosted'])
        s.prior_alert={}
        s.alert='test'
        with tempfile.TemporaryDirectory() as tmp:
            s.out=Path(tmp)
            with patch.dict(h['b'],verify_budget=lambda *args:(True,False)),patch.object(h['x']['Session'],'recipients') as read:
                s.precheck_recipients()
                read.assert_called_once_with(True,False)
                s.recipients(True,False)
                with self.assertRaisesRegex(ValueError,'RECIPIENT_DRIFT_OR_STALE'):
                    s.recipients(False,True)
                s.recipient_cache=((True,False),h['time'].monotonic()-181)
                with self.assertRaisesRegex(ValueError,'RECIPIENT_DRIFT_OR_STALE'):
                    s.recipients(True,False)
                read.assert_called_once_with(True,False)

    def test_candidate_requests_and_rollback(self):
        role='backend'
        manifest=json.loads((h['HERE'].parent/'deployment/four-role/manifest.json').read_bytes())
        spec=copy.deepcopy(manifest['services'][role]['cloudRunServiceTemplate'])
        cfg=spec['spec']['template']['spec']
        cfg.pop('volumes',None)
        c=cfg['containers'][0]
        c.pop('volumeMounts',None)
        c['startupProbe']['httpGet']['path']='/health'
        project=h['a']['P']
        cfg['serviceAccountName']='oldx-c2-product-backend@'+project+'.iam.gserviceaccount.com'
        c['image']='asia-south1-docker.pkg.dev/'+project+'/'+project+'-images/oldx-c2-backend-h2ah@sha256:'+'a'*64
        plan=dict(target=dict(project=project,number=h['a']['N'],run='r'+'b'*24),privateOff={role:spec})
        live=copy.deepcopy(spec)
        live['metadata'].update(uid='owned',resourceVersion='one',generation=1)
        live['spec']['traffic']=[dict(revisionName='oldx-c2-backend-h2ah-off',percent=100)]
        off=live['spec']['traffic'][0]['revisionName']
        live['status']=dict(conditions=[dict(type='Ready',status='True')],observedGeneration=1,
                            latestReadyRevisionName=off,latestCreatedRevisionName=off,traffic=copy.deepcopy(live['spec']['traffic']))
        baseline=dict(uid='owned',revision=off)
        versions=dict(config='1',trust='2',cursor='3')
        request=h['candidate_request'](plan,role,baseline,live,versions)
        self.assertEqual(request['spec']['traffic'][0],live['spec']['traffic'][0])
        self.assertEqual(request['spec']['template']['spec']['containerConcurrency'],2)
        self.assertEqual(live['spec']['template']['spec']['containerConcurrency'],1)
        pilot=request['spec']['traffic'][1]
        self.assertEqual((pilot['percent'],pilot['tag']),(0,h['PILOT_TAG']))
        self.assertEqual(request['spec']['template']['spec']['volumes'][2]['secret']['items'][0]['key'],'3')
        self.assertEqual(live['spec']['template']['spec']['containers'][0]['env'][0]['value'],'false')
        with self.assertRaisesRegex(ValueError,'SECRET_VERSION'):
            h['candidate_request'](plan,role,baseline,live,dict(versions,cursor='latest'))
        with self.assertRaisesRegex(ValueError,'CANDIDATE_OFF_DRIFT'):
            h['candidate_request'](plan,role,dict(baseline,uid='other'),live,versions)
        actual=copy.deepcopy(request)
        actual['metadata'].update(uid='owned',resourceVersion='two',generation=2)
        actual['status']=dict(conditions=[dict(type='Ready',status='True')],observedGeneration=2,
            latestReadyRevisionName=pilot['revisionName'],latestCreatedRevisionName=pilot['revisionName'],
            traffic=copy.deepcopy(request['spec']['traffic']))
        facts=h['candidate_readback'](request,actual,'owned')
        self.assertFalse(facts['productReadyVerified'])
        self.assertFalse(facts['dispatchAuthorized'])
        restored=h['restore_traffic_request'](request,actual,'owned')
        self.assertEqual(restored['metadata']['resourceVersion'],'two')
        self.assertEqual(restored['spec']['traffic'],[dict(revisionName=off,percent=100)])
        altered=copy.deepcopy(actual)
        altered['status']['traffic'][1]['percent']=1
        with self.assertRaisesRegex(ValueError,'PILOT_TRAFFIC'):
            h['candidate_readback'](request,altered,'owned')

    def test_policy(self):
        with self.assertRaises(ValueError):
            h['restricted'](dict(etag='x',bindings=[{}]),['member'],'expiry')
        self.assertEqual(h['restricted'](dict(etag='x'),['member'],'expiry')['bindings'][0]['role'],'roles/run.invoker')


unittest.main()
