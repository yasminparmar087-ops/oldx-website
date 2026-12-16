import runpy,unittest
from pathlib import Path
from unittest.mock import MagicMock

a=runpy.run_path(str(Path(__file__).with_name('step05-mvp-admission.py')))
class Admission(unittest.TestCase):
    def test_startup(self):
        import json,os,tempfile
        from unittest.mock import patch
        from types import SimpleNamespace
        from datetime import timedelta
        c=a['c']
        save=a['save']
        entry=a['main'].__globals__
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'step05-review-test'
            review=root/'runtime-review-test'
            prior=review/'continuation-7778080473'
            prior.mkdir(parents=True)
            job=root/'build-7674783913-7710136757'
            billing=job/'billing'
            billing.mkdir(parents=True)
            owner='owner@example.invalid'
            account='billingAccounts/AAAAAA-BBBBBB-CCCCCC'
            link=dict(body=dict(billingAccountName=account))
            save(billing/'authority.json',dict(scope=dict(link=link,alert='test')))
            save(billing/'link.intent',link)
            save(billing/'link.verified',link['body'])
            save(billing/'alert.json',dict(name='test'))
            manifest=json.loads((a['HERE'].parent/'deployment/four-role/manifest.json').read_text().replace('oldx-staging',a['P']))
            off={k:v['cloudRunServiceTemplate'] for k,v in manifest['services'].items()}
            target=dict(project=a['P'],number=a['N'],uids=dict.fromkeys([*off,'client','publisher'],'uid'))
            hold=dict(target=target,privateOff=off,targetSha256='target',inverseBilling='b'*64,
                      packet=save(job/'packet.json',dict(operator=owner)))
            pin=save(root/'hosted-HOLD-test.json',hold)
            save(root/'hosted-HOLD-unrelated.json',{})
            binding=dict(target='target',report=c['REPORT'],hold=pin,expiry=c['END'].isoformat())
            pins=dict(test='retained')
            kms=a['PROJECT']+'/locations/'+a['REG']+'/keyRings/oldx-c2-h2-signing/cryptoKeys/oldx-c2-attestation-rs256'
            plan=dict(prior=pins,executionAllowed=False,target=target,binding=binding,privateOff=off,
                      rights=[['actor','cloudkms.cryptoKeyVersions.useToSign',kms]],recovery={},budget={},
                      operationalGates=[],dnsAlternative={},remainingHostedRequirements='test')
            packet=save(prior/'packet.json',plan)
            simulated={}
            for mode,prefix,phrase in [('off','45256489ede7cfd6','ACCEPT OFF '),
                                       ('dns','1b9df89c4265be78','ACCEPT CONDITIONAL DNS ')]:
                row=dict(mode=mode,packet=packet,prior=pins,binding=binding,owner=owner,decision=phrase+packet[:16],
                         expiry=binding['expiry'],executionAllowed=False,activationAllowed=False,product=False,production=False)
                raw=a['encode'](row)
                save(prior/(mode+'.json'),row)
                simulated[raw]=prefix+a['sha'](raw)[16:]
            digest=lambda raw:simulated.get(raw,a['sha'](raw))
            terminal=SimpleNamespace(isatty=lambda:True)
            sdk=runpy.run_path(str(a['HERE']/'step05-mvp-g2-once.py'))
            with patch.dict(c,dict(HOLD=pin,retained=lambda home:(review,pins,{}, {},owner))), \
                 patch.dict(entry,dict(PACK=packet,sha=digest,now=lambda:c['LATEST']-timedelta(hours=1),
                    os=SimpleNamespace(umask=lambda _:None,geteuid=os.geteuid),
                    sys=SimpleNamespace(stdin=terminal,stdout=terminal),runpy=SimpleNamespace(run_path=lambda path:sdk))), \
                 patch.dict(c['bound'].__globals__,dict(sha=digest)), \
                 patch.object(Path,'stat',self.private_stat(Path.stat)), \
                 patch('builtins.print'),patch('builtins.input',return_value='') as prompt, \
                 patch.object(sdk['command']['Command'],'connect') as connect:
                entry['os'].geteuid=lambda:0
                with self.assertRaisesRegex(ValueError,'NO_AUTHORITY'):
                    a['main']()
                connect.assert_not_called()
                prompt.assert_called_once()
                folder=prior/'admission-7780594171'
                proposal=json.loads((folder/'read-scope.json').read_bytes())
                self.assertEqual(proposal['billingInverse'],hold['inverseBilling'])
                self.assertEqual(len(proposal['queries']),33)
                self.assertEqual(proposal['packet'],packet)
                self.assertEqual(set(proposal['decisions']),{'off','dns'})
                self.assertFalse((folder/'read.intent').exists())
                (root/'hosted-HOLD-test.json').write_text('{}')
                with self.assertRaisesRegex(ValueError,'ORIGINAL_HOLD'):
                    a['receipts'](prior,pins,owner)

    @staticmethod
    def private_stat(stat):
        def check(path,*args,**kwargs):
            result=stat(path,*args,**kwargs)
            if path.name=='admission-7780594171':
                from types import SimpleNamespace
                return SimpleNamespace(st_mode=result.st_mode,st_uid=0)
            return result
        return check

    def test_read_only(self):
        s=MagicMock()
        response=s.request.return_value.__enter__.return_value
        response.status_code=200
        response.content=b'{}'
        for url in (a['CRM']+':getIamPolicy',a['IAM']+'actor@'+a['P']+'.iam.gserviceaccount.com:getIamPolicy'):
            a['observe'](s,dict(url=url,method='POST',body=a['POLICY']),None)
        for method in ('POST','PUT','DELETE'):
            with self.assertRaises(ValueError):
                a['observe'](s,dict(url=a['CRM']+':setIamPolicy',method=method,body=a['POLICY']),None)
        self.assertEqual(s.request.call_count,2)

    def test_dns(self):
        for value in ({'nextPageToken':'more'},{'managedZones':[{'visibility':'private'}]}):
            self.assertTrue(a['assess']({'managedZones':dict(status=200,value=value)},None,None))

    def test_billing(self):
        for value in ({},{'projectId':a['P'],'billingEnabled':True},{'projectId':a['P'],'billingAccountName':'pending'}):
            self.assertTrue(a['assess']({'billing':dict(status=200,value=value)},None,None))

unittest.main()
