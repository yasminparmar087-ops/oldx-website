"""Focused A2R tests: all offline; no gcloud/cloud/WSL requests."""
import importlib.util
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

PATH=Path(__file__).with_name('step05-a2r-deployer-four-sa-readonly.py')
spec=importlib.util.spec_from_file_location('a2r',PATH)
a2r=importlib.util.module_from_spec(spec)
spec.loader.exec_module(a2r)

class A2RFocused(unittest.TestCase):
    def test_default_off_no_cloud(self):
        with patch.object(a2r,'preflight',side_effect=AssertionError('called')):
            with redirect_stdout(io.StringIO()) as s:
                self.assertEqual(a2r.main([]),2)
        self.assertIn('DEFAULT_OFF',s.getvalue())
    def test_exact_scope(self):
        self.assertEqual(len(a2r.SAS),4)
        self.assertEqual(set(a2r.SAS),{'mediator','gateway','backend','reader'})
        self.assertEqual(len(set(a2r.SAS.values())),4)
        self.assertEqual(len(a2r.ALLOWED),5)
        self.assertEqual(a2r.ALLOWED[a2r.PROJECT_URL],('run.services.create','run.services.update'))
        self.assertTrue(all(a2r.ALLOWED[v]==('iam.serviceAccounts.actAs',) for v in a2r.SA_URLS.values()))
    def test_parse_protobuf_empty_not_returned(self):
        self.assertEqual(a2r.parse_permissions(b'{}',a2r.SA_PERMS),set())
        self.assertEqual(a2r.parse_permissions(b'{"permissions":[]}',a2r.SA_PERMS),set())
    def test_parse_unexpected_permission_stop(self):
        with self.assertRaises(a2r.Stop):
            a2r.parse_permissions(b'{"permissions":["iam.serviceAccounts.setIamPolicy"]}', a2r.SA_PERMS)
    def test_parse_invalid_shape_stop(self):
        for x in [b'null',b'{"permissions":null}',b'{"permissions":true}',b'{"permissions":"foo"}',b'notjson',b'']:
            with self.subTest(x=x),self.assertRaises(a2r.Stop):
                a2r.parse_permissions(x,a2r.SA_PERMS)
    def test_parse_duplicate_stop(self):
        with self.assertRaises(a2r.Stop):
            a2r.parse_permissions(b'{"permissions":["run.services.create","run.services.create"]}', a2r.PROJECT_PERMS)
    def test_exact_post_and_no_redirect(self):
        class FakeResp:
            status=200
            def read(self,n):return b'{"permissions":["iam.serviceAccounts.actAs"]}'
            def __enter__(self):return self
            def __exit__(self,*x):return False
        class Opener:
            def __init__(self):self.calls=[]
            def open(self,req,timeout):
                self.calls.append((req.get_method(),req.full_url,req.data,timeout))
                return FakeResp()
        op=Opener()
        role='mediator';url=a2r.SA_URLS[role]
        out=a2r.permission_test(url,'synthetic-token',op)
        self.assertEqual(out,{'iam.serviceAccounts.actAs'})
        self.assertEqual(len(op.calls),1)
        m,u,b,t=op.calls[0]
        self.assertEqual((m,u,t),('POST',url,30))
        self.assertEqual(json.loads(b),{'permissions':['iam.serviceAccounts.actAs']})
        self.assertIsNone(a2r.NoRedirect().redirect_request(None,None,302,'',{},'https://evil.invalid'))
    def test_unknown_url_stop_without_network(self):
        with self.assertRaises(a2r.Stop):
            a2r.permission_test('https://evil.invalid/v1/test','synthetic',None)
    def test_5_calls_mocked_and_no_secret(self):
        calls=[]
        def fake(url,token,opener):
            calls.append(url)
            return set(a2r.ALLOWED[url])
        with patch.object(a2r,'permission_test',side_effect=fake), redirect_stdout(io.StringIO()) as out:
            rc=a2r.probe('synthetic-secret')
        self.assertEqual(rc,0)
        self.assertEqual(len(calls),5)
        self.assertEqual(set(calls),set(a2r.ALLOWED))
        self.assertNotIn('synthetic-secret',out.getvalue())
        self.assertIn('A2R_RESULT=PERMISSION_PROJECTION_RETURNED_WITH_LIMITS',out.getvalue())
    def test_partial_return_is_hold(self):
        def fake(url,token,opener):
            return set() if url==a2r.SA_URLS['reader'] else set(a2r.ALLOWED[url])
        with patch.object(a2r,'permission_test',side_effect=fake),redirect_stdout(io.StringIO()) as out:
            rc=a2r.probe('synthetic-secret')
        self.assertEqual(rc,2)
        self.assertIn('A2R_READER_ACTAS=NOT_RETURNED',out.getvalue())
        self.assertIn('HOLD',out.getvalue())
    def test_marker_before_auth_and_failure_no_cleanup(self):
        order=[]
        with (patch.object(a2r,'preflight',side_effect=lambda:order.append('preflight')),
              patch.object(a2r,'consume_once',side_effect=lambda:order.append('marker')),
              patch.object(a2r,'owner_token',side_effect=lambda:order.append('token') or 'synthetic'),
              patch.object(a2r,'probe',side_effect=lambda tok:order.append('remote') or 0),
              redirect_stdout(io.StringIO())):
            rc=a2r.main([a2r.FLAG])
        self.assertEqual(rc,0)
        self.assertEqual(order,['preflight','marker','token','remote'])

if __name__=='__main__':unittest.main()
