"""Eight NEW A2V focused tests, OFFLINE ONLY; no SDK, IAM, Cloud API calls."""
import copy
import importlib.util
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib import error

F=Path(__file__).with_name('step05-a2v-mediator-validateonly-once.py')
spec=importlib.util.spec_from_file_location('a2v',F)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class A2VFocused(unittest.TestCase):
    def test_01_default_off_before_env(self):
        with patch.object(m,'marker_preflight',side_effect=AssertionError('must not execute')):
            with redirect_stdout(io.StringIO()) as output:
                rc=m.main([])
        self.assertEqual(rc,2)
        self.assertIn('DEFAULT_OFF',output.getvalue())

    def test_02_exact_validateonly_url_and_immutable_mediator(self):
        self.assertEqual(m.PROJECT,'oldx-staging')
        self.assertEqual(m.REGION,'asia-south1')
        self.assertEqual(m.SERVICE,'oldx-c2-mediator-h2ah')
        self.assertIn('serviceId=oldx-c2-mediator-h2ah&validateOnly=true',m.URL)
        self.assertIn('11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0',m.IMAGE)

    def test_03_body_strict_private_off_no_secret(self):
        raw=m.validate_payload(m.body())
        x=json.loads(raw)
        self.assertEqual(x['ingress'],'INGRESS_TRAFFIC_INTERNAL_ONLY')
        self.assertIs(x['invokerIamDisabled'],False)
        self.assertEqual(x['scaling'],{'minInstanceCount':0,'maxInstanceCount':1})
        self.assertEqual(x['template']['maxInstanceRequestConcurrency'],1)
        self.assertEqual(x['template']['vpcAccess']['egress'],'ALL_TRAFFIC')
        self.assertEqual(x['template']['containers'][0]['env'],
                         [{'name':'OLDX_H2AH_ENABLED','value':'false'}])
        for forbidden in ('volumeMounts','volumes','secret','allUsers','UNKNOWN_'):
            self.assertNotIn(forbidden,json.dumps(x))

    def test_04_mutated_enabled_or_public_or_secret_rejected(self):
        for path,value in [('ingress','INGRESS_TRAFFIC_ALL'),
                           ('invokerIamDisabled',True)]:
            bad=copy.deepcopy(m.body());bad[path]=value
            with self.subTest(path=path),self.assertRaises(m.Stop):
                m.validate_payload(bad)
        bad=copy.deepcopy(m.body())
        bad['template']['containers'][0]['env'][0]['value']='true'
        with self.assertRaises(m.Stop):m.validate_payload(bad)
        bad=copy.deepcopy(m.body())
        bad['template']['volumes']=[{'name':'runtime-config'}]
        with self.assertRaises(m.Stop):m.validate_payload(bad)

    def test_05_mutated_image_or_service_account_rejected(self):
        bad=copy.deepcopy(m.body())
        bad['template']['containers'][0]['image']='gcr.io/other/latest'
        with self.assertRaises(m.Stop):m.validate_payload(bad)
        bad=copy.deepcopy(m.body())
        bad['template']['serviceAccount']='other@oldx-staging.iam.gserviceaccount.com'
        with self.assertRaises(m.Stop):m.validate_payload(bad)

    def test_06_post_exact_url_and_accepted_operation(self):
        class Response:
            status=200
            def __enter__(self):return self
            def __exit__(self,*args):return False
            def read(self,n):
                return json.dumps({'name':'projects/oldx-staging/locations/asia-south1/operations/op001',
                                   'done':True}).encode()
        class Opener:
            def __init__(self):self.requests=[]
            def open(self,req,timeout):
                self.requests.append((req.get_method(),req.full_url,timeout))
                return Response()
        o=Opener()
        self.assertEqual(m.validate_once(m.validate_payload(m.body()),'synthetic-token',o),
                         'DONE_NO_ERROR')
        self.assertEqual(o.requests,[('POST',m.URL,45)])
        self.assertIsNone(m.NoRedirect().redirect_request(None,None,302,'',{},'https://evil.invalid'))

    def test_07_http_conflict_is_stop(self):
        class Opener:
            def open(self,*args,**kwargs):
                raise error.HTTPError('synthetic',409,'collision',{},None)
        with self.assertRaises(m.Stop) as ex:
            m.validate_once(m.validate_payload(m.body()),'synthetic',Opener())
        self.assertIn('409',str(ex.exception))

    def test_08_marker_is_consumed_before_auth_or_post(self):
        events=[]
        with (patch.object(m,'marker_preflight',side_effect=lambda:events.append('preflight')),
              patch.object(m,'consume_once',side_effect=lambda:events.append('marker')),
              patch.object(m,'token_from_existing_owner',
                           side_effect=lambda:events.append('auth') or 'synthetic-token'),
              patch.object(m,'validate_once',
                           side_effect=lambda raw,token,opener:events.append('post') or 'DONE_NO_ERROR'),
              redirect_stdout(io.StringIO()) as out):
            rc=m.main([m.FLAG])
        self.assertEqual(rc,0)
        self.assertEqual(events,['preflight','marker','auth','post'])
        self.assertIn('SERVICE_CREATED=NO',out.getvalue())
        self.assertIn('PRODUCT_OFF',out.getvalue())

if __name__=='__main__':
    unittest.main()
