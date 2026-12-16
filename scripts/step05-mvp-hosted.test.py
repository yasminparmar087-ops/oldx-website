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
            s.forward({})
            self.assertTrue((s.out/'reader-network-fix.intent').exists())
            intent=json.loads((s.out/'reader-network-fix.intent').read_bytes())
            ann=intent['body']['spec']['template']['metadata']['annotations']
            self.assertEqual(json.loads(ann[h['ANNOTATION']])[0]['subnetwork'],
                'projects/'+h['a']['P']+'/regions/asia-south1/subnetworks/'+h['SUBNET'])
            self.assertFalse((s.out/'reader-create.intent').exists())
            self.assertEqual(s.sessions[0].get.call_count,3)
            self.assertTrue((s.out/'reader-pin.intent').exists())
            self.assertEqual(len(list(s.out.glob('*.off'))),4)
            s.recover(dict(temporaryDNS=False))
            self.assertFalse(state['billingEnabled'])
            self.assertTrue((s.out/'unlinked.json').exists())
            live=next(iter(services.values()))
            live['metadata']['annotations']['run.googleapis.com/ingress']='all'
            with self.assertRaises(ValueError):
                h['validate'](s.plan['privateOff']['reader'],live)

    def test_policy(self):
        with self.assertRaises(ValueError):
            h['restricted'](dict(etag='x',bindings=[{}]),['member'],'expiry')
        self.assertEqual(h['restricted'](dict(etag='x'),['member'],'expiry')['bindings'][0]['role'],'roles/run.invoker')


unittest.main()
