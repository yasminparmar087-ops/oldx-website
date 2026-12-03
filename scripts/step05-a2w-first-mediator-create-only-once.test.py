"""Eight NEW mock-only A2W tests; no network, IAM, Cloud Run, or filesystem writes."""
import importlib.util
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib import error

F=Path(__file__).with_name('step05-a2w-first-mediator-create-only-once.py')
spec=importlib.util.spec_from_file_location('a2w',F)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

OP='projects/oldx-staging/locations/asia-south1/operations/op007'

class A2WNewFocused(unittest.TestCase):
    def test_01_default_off_no_marker_no_network(self):
        with patch.object(m,'preflight',side_effect=AssertionError('called')):
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(m.main([]),2)
        self.assertIn('DEFAULT_OFF',out.getvalue())

    def test_02_exact_create_only_url_and_no_rollback(self):
        self.assertEqual(m.POST_URL,('https://run.googleapis.com/v2/projects/oldx-staging/'
                                   'locations/asia-south1/services?serviceId=oldx-c2-mediator-h2ah'))
        self.assertNotIn('validateOnly',m.POST_URL)
        self.assertNotIn('allowMissing',m.POST_URL)
        self.assertIn('MEDIATOR',m.FLAG.upper())
        self.assertNotEqual(m.A2W_MARK,m.A2V_MARK)
        self.assertNotEqual(m.A2W_MARK,m.A2U_MARK)

    def test_03_import_frozen_a2v_body_no_change(self):
        self.assertRegex(m.BODY_SHA, r'^[0-9a-f]{64}
        self.assertEqual(a.URL,m.POST_URL+'&validateOnly=true')
        self.assertEqual(a.SERVICE,'oldx-c2-mediator-h2ah')
        self.assertEqual(a.SA,'oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com')
        import hashlib
        self.assertEqual(hashlib.sha256(raw).hexdigest(),m.BODY_SHA)
        p=json.loads(raw)
        self.assertEqual(p['ingress'],'INGRESS_TRAFFIC_INTERNAL_ONLY')
        self.assertIs(p['invokerIamDisabled'],False)
        self.assertEqual(p['template']['containers'][0]['env'],
                         [{'name':'OLDX_H2AH_ENABLED','value':'false'}])
        for forbidden in ('"volumes"','"volumeMounts"','"secret"','"allUsers"','UNKNOWN_'):
            self.assertNotIn(forbidden,raw.decode())

    def test_04_parse_operation_pending_and_done(self):
        p=m.operation_response(json.dumps({'name':OP}).encode())
        self.assertEqual(p['operation'],OP)
        self.assertFalse(p['done'])
        self.assertEqual(p['result'],'OPERATION_ACCEPTED_PENDING')
        d=m.operation_response(json.dumps({'name':OP,'done':True}).encode())
        self.assertTrue(d['done'])

    def test_05_reject_error_or_wrong_operation(self):
        cases=[b'{}',b'null',b'notjson',
               json.dumps({'name':'projects/other/locations/asia-south1/operations/x'}).encode(),
               json.dumps({'name':OP,'error':{'code':7}}).encode()]
        for payload in cases:
            with self.subTest(payload=payload),self.assertRaises(m.Stop):
                m.operation_response(payload)

    def test_06_one_post_and_receipt_metadata_only(self):
        class Resp:
            status=200
            def __enter__(self):return self
            def __exit__(self,*args):return False
            def read(self,n):return json.dumps({'name':OP}).encode()
        class Opener:
            def __init__(self):self.calls=[]
            def open(self,req,timeout):
                self.calls.append((req.get_method(),req.full_url,timeout,req.data))
                return Resp()
        o=Opener()
        records=[]
        with patch.object(m,'persist_receipt',side_effect=lambda x:records.append(x)):
            a,raw=m.load_a2v()
            val=m.create_once(raw,'synthetic-token',o)
        self.assertEqual(val['operation'],OP)
        self.assertEqual(len(records),1)
        self.assertEqual(records[0]['production'],False)
        self.assertEqual(len(o.calls),1)
        method,url,seconds,data=o.calls[0]
        self.assertEqual((method,url,seconds),('POST',m.POST_URL,45))
        self.assertEqual(data,raw)
        self.assertIsNone(m.NoRedirect().redirect_request(None,None,302,'',{},'https://evil.invalid'))

    def test_07_collision_409_stops_no_second_post(self):
        class Opener:
            def __init__(self):self.count=0
            def open(self,*args,**kwargs):
                self.count+=1
                raise error.HTTPError('mock',409,'existing service',{},None)
        o=Opener()
        with patch.object(m,'persist_receipt',side_effect=AssertionError('receipt should not be called')):
            with self.assertRaises(m.Stop) as err:
                m.create_once(b'{"safe":true}','synthetic-token',o)
        self.assertIn('409',str(err.exception))
        self.assertEqual(o.count,1)

    def test_08_marker_before_auth_before_one_post(self):
        events=[]
        class FakeFrozen:
            def token_from_existing_owner(self):
                events.append('auth')
                return 'synthetic'
        with (patch.object(m,'preflight',side_effect=lambda:events.append('preflight')),
              patch.object(m,'load_a2v',return_value=(FakeFrozen(),b'{}')),
              patch.object(m,'consume_once',side_effect=lambda:events.append('marker')),
              patch.object(m,'create_once',
                           side_effect=lambda raw,token,opener:events.append('post') or
                           {'operation':OP,'result':'OPERATION_ACCEPTED_PENDING'}),
              redirect_stdout(io.StringIO()) as out):
            rc=m.main([m.FLAG])
        self.assertEqual(rc,0)
        self.assertEqual(events,['preflight','marker','auth','post'])
        self.assertIn('CREATE_POST_COUNT=1',out.getvalue())
        self.assertIn('PRODUCT=OFF PRODUCTION=OFF',out.getvalue())

if __name__=='__main__':
    unittest.main()
)
        a,raw=m.load_a2v()
        self.assertEqual(a.URL,m.POST_URL+'&validateOnly=true')
        self.assertEqual(a.SERVICE,'oldx-c2-mediator-h2ah')
        self.assertEqual(a.SA,'oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com')
        import hashlib
        self.assertEqual(hashlib.sha256(raw).hexdigest(),m.BODY_SHA)
        p=json.loads(raw)
        self.assertEqual(p['ingress'],'INGRESS_TRAFFIC_INTERNAL_ONLY')
        self.assertIs(p['invokerIamDisabled'],False)
        self.assertEqual(p['template']['containers'][0]['env'],
                         [{'name':'OLDX_H2AH_ENABLED','value':'false'}])
        for forbidden in ('"volumes"','"volumeMounts"','"secret"','"allUsers"','UNKNOWN_'):
            self.assertNotIn(forbidden,raw.decode())

    def test_04_parse_operation_pending_and_done(self):
        p=m.operation_response(json.dumps({'name':OP}).encode())
        self.assertEqual(p['operation'],OP)
        self.assertFalse(p['done'])
        self.assertEqual(p['result'],'OPERATION_ACCEPTED_PENDING')
        d=m.operation_response(json.dumps({'name':OP,'done':True}).encode())
        self.assertTrue(d['done'])

    def test_05_reject_error_or_wrong_operation(self):
        cases=[b'{}',b'null',b'notjson',
               json.dumps({'name':'projects/other/locations/asia-south1/operations/x'}).encode(),
               json.dumps({'name':OP,'error':{'code':7}}).encode()]
        for payload in cases:
            with self.subTest(payload=payload),self.assertRaises(m.Stop):
                m.operation_response(payload)

    def test_06_one_post_and_receipt_metadata_only(self):
        class Resp:
            status=200
            def __enter__(self):return self
            def __exit__(self,*args):return False
            def read(self,n):return json.dumps({'name':OP}).encode()
        class Opener:
            def __init__(self):self.calls=[]
            def open(self,req,timeout):
                self.calls.append((req.get_method(),req.full_url,timeout,req.data))
                return Resp()
        o=Opener()
        records=[]
        with patch.object(m,'persist_receipt',side_effect=lambda x:records.append(x)):
            a,raw=m.load_a2v()
            val=m.create_once(raw,'synthetic-token',o)
        self.assertEqual(val['operation'],OP)
        self.assertEqual(len(records),1)
        self.assertEqual(records[0]['production'],False)
        self.assertEqual(len(o.calls),1)
        method,url,seconds,data=o.calls[0]
        self.assertEqual((method,url,seconds),('POST',m.POST_URL,45))
        self.assertEqual(data,raw)
        self.assertIsNone(m.NoRedirect().redirect_request(None,None,302,'',{},'https://evil.invalid'))

    def test_07_collision_409_stops_no_second_post(self):
        class Opener:
            def __init__(self):self.count=0
            def open(self,*args,**kwargs):
                self.count+=1
                raise error.HTTPError('mock',409,'existing service',{},None)
        o=Opener()
        with patch.object(m,'persist_receipt',side_effect=AssertionError('receipt should not be called')):
            with self.assertRaises(m.Stop) as err:
                m.create_once(b'{"safe":true}','synthetic-token',o)
        self.assertIn('409',str(err.exception))
        self.assertEqual(o.count,1)

    def test_08_marker_before_auth_before_one_post(self):
        events=[]
        class FakeFrozen:
            def token_from_existing_owner(self):
                events.append('auth')
                return 'synthetic'
        with (patch.object(m,'preflight',side_effect=lambda:events.append('preflight')),
              patch.object(m,'load_a2v',return_value=(FakeFrozen(),b'{}')),
              patch.object(m,'consume_once',side_effect=lambda:events.append('marker')),
              patch.object(m,'create_once',
                           side_effect=lambda raw,token,opener:events.append('post') or
                           {'operation':OP,'result':'OPERATION_ACCEPTED_PENDING'}),
              redirect_stdout(io.StringIO()) as out):
            rc=m.main([m.FLAG])
        self.assertEqual(rc,0)
        self.assertEqual(events,['preflight','marker','auth','post'])
        self.assertIn('CREATE_POST_COUNT=1',out.getvalue())
        self.assertIn('PRODUCT=OFF PRODUCTION=OFF',out.getvalue())

if __name__=='__main__':
    unittest.main()
