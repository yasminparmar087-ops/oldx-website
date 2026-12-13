"""New decision boundary only. No owner files or network."""
import base64
import json
from pathlib import Path
import runpy
import tempfile
import unittest

m=runpy.run_path(str(Path(__file__).with_name('step05-mvp-build-preflight.py')))
proof=m['proof']


class Gate(unittest.TestCase):
    def test_clock_and_gross_stop(self):
        m['timing'](m['START'])
        with self.assertRaises(ValueError):
            m['timing'](m['LATEST'])
        self.assertTrue(m['costs']('90','100','700','270'))
        self.assertFalse(m['costs']('90','380','700','270'))
        self.assertFalse(m['costs']('90','100','700','269'))

    def test_no_credential_proof_from_empty_logs(self):
        calls=[]
        class Session:
            def get(self,url,**kw):
                calls.append(url)
                self.status_code=200
                self.data={}
                return self
            def post(self,url,json,**kw):
                if not url.endswith((':getIamPolicy',':testIamPermissions','/entries:list')):
                    raise AssertionError()
                return self.get(url)
            def json(self):
                return self.data
        old={'requests':[{'body':{'billingAccountName':'billingAccounts/123456-123456-123456'}}]}
        with tempfile.TemporaryDirectory() as tmp:
            result=m['collect'](Session(),old,dict(priorPolicy='prior',setup=[dict(body=dict(serviceIds=[]))]),Path(tmp))
        self.assertFalse(result['checks']['auditControl'])
        self.assertFalse(result['checks']['currentCredentialAuditCoverage'])
        self.assertFalse(result['checks']['policyUnchanged'])
        self.assertFalse(result['checks']['unlink'])
        self.assertTrue(result['missing'])
        self.assertFalse(result['executionAllowed'])
        self.assertEqual(sum('USER_MANAGED' in url for url in calls),8)
        self.assertFalse(any('initializeAuth' in url or 'publicKey' in url for url in calls))

    def test_target_signed_claims(self):
        p=runpy.run_path(str(Path(__file__).with_name('step05-a3v-managed-provenance.py')))
        prior=runpy.run_path(str(Path(__file__).with_name('step05-a4c-four-signed-provenance.py')))
        tag='example:image'
        archive='1'*64
        child='2'*64
        worker='worker@sha256:'+'3'*64
        sa='projects/example/serviceAccounts/worker'
        source=dict(bucket='bucket',object='obj',generation='14')
        hashes=dict(fileHash=[dict(type='SHA256',value=base64.b64encode(bytes.fromhex(archive)).decode())])
        resolved=dict(resolvedStorageSource=source,fileHashes={'obj':hashes})
        step=dict(name=worker)
        req=dict(options={},source=dict(storageSource=source),steps=[step],serviceAccount=sa)
        build=dict(id='job',results=dict(images=[dict(name=tag,digest='sha256:'+child)]),
                   startTime='a',finishTime='b',options={},steps=[dict(step,status='SUCCESS')],sourceProvenance=resolved)
        cfg=dict(steps=[step],sourceProvenance=resolved,options={})
        definition=dict(buildType=p['BUILD_TYPE'],externalParameters=dict(
            buildConfig=base64.b64encode(json.dumps(cfg).encode()).decode()),
            internalParameters=dict(systemSubstitutions=dict(BUILD_ID='job',LOCATION='asia-south1',
                PROJECT_NUMBER=m['N'],SERVICE_ACCOUNT=sa,SERVICE_ACCOUNT_EMAIL='worker')),
            resolvedDependencies=[dict(uri=worker,digest=dict(sha256='3'*64)),
                                  dict(uri='gs://bucket/obj#14',digest=dict(sha256=archive))])
        statement=dict(_type='https://in-toto.io/Statement/v1',predicateType=p['PREDICATE'],
            subject=[dict(name=tag,digest=dict(sha256=child))],
            predicate=dict(buildDefinition=definition,runDetails=dict(builder=dict(id=p['BUILDER']),
                metadata=dict(startedOn='a',finishedOn='b',invocationId=
                'https://cloudbuild.googleapis.com/v1/projects/'+m['P']+'/locations/asia-south1/builds/job'))))
        def check():
            proof['claims'](p,prior,statement,req,build,tag,child,archive)
        check()
        req['source']={'storageSource':dict(source,generation='15')}
        with self.assertRaises(ValueError):
            check()
        req['source']['storageSource']=source
        definition['internalParameters']['systemSubstitutions']['PROJECT_NUMBER']='38472235077'
        with self.assertRaises(ValueError):
            check()


unittest.main()
