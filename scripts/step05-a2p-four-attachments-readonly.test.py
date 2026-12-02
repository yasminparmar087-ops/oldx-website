"""New A2P focused tests only. Mock auth/network; no cloud calls."""
import importlib.util
import io
import json
import unittest
import urllib.parse
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

P = Path(__file__).with_name('step05-a2p-four-attachments-readonly.py')
spec = importlib.util.spec_from_file_location('a2p_module', P)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class A2PTests(unittest.TestCase):
    def target(self):
        return mod.target_for(*mod.CHILDREN['mediator'])
    def item(self, name='att-01', typ='application/vnd.in-toto+json'):
        return {'name':mod.PARENT+'/attachments/'+name,'target':self.target(), 'type':typ}
    def response(self, items=None, token=None):
        o={}
        if items is not None: o['attachments']=items
        if token is not None: o['nextPageToken']=token
        return json.dumps(o).encode()
    def test_default_off(self):
        with patch.object(mod, 'run', side_effect=AssertionError('network called')):
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(mod.main([]), 2)
        self.assertIn('DEFAULT_OFF', out.getvalue())
    def test_four_frozen_exact_distinct(self):
        self.assertEqual(set(mod.CHILDREN),{'mediator','gateway','backend','reader'})
        self.assertEqual(len(set(v[1] for v in mod.CHILDREN.values())),4)
        self.assertTrue(all(mod.target_for(*x).startswith(mod.PARENT+'/packages/') for x in mod.CHILDREN.values()))
    def test_filter_exact_target(self):
        u=mod.build_url(self.target(),'')
        p=urllib.parse.parse_qs(urllib.parse.urlparse(u).query)
        self.assertEqual(p['filter'],['target="'+self.target()+'"'])
        self.assertEqual(p['pageSize'],['50'])
        self.assertEqual(u.split('?')[0],mod.API_URL)
    def test_non_allowlisted_target_stop(self):
        with self.assertRaises(mod.Stop):mod.build_url(mod.PARENT+'/packages/other/versions/sha256:'+'a'*64)
    def test_empty_missing_zero_null_unknown(self):
        self.assertEqual(mod.parse_page(self.response(),self.target(),set())[0],0)
        self.assertFalse(mod.parse_page(self.response(),self.target(),set())[3])
        self.assertTrue(mod.parse_page(b'{"attachments":null}',self.target(),set())[3])
    def test_type_hint_count(self):
        seen=set(); n,k,token,unknown=mod.parse_page(self.response([self.item(),self.item('sig','application/vnd.sigstore.bundle.v0.3+json')]),self.target(),seen)
        self.assertEqual((n,k['attestation_hints'],k['signature_hints'],token),(2,1,1,''))
        self.assertFalse(unknown)
    def test_mismatched_target_stop(self):
        item=self.item();item['target']=self.target()+'bad'
        with self.assertRaises(mod.Stop):mod.parse_page(self.response([item]),self.target(),set())
    def test_duplicate_attachment_stop(self):
        seen=set();b=self.response([self.item()]);mod.parse_page(b,self.target(),seen)
        with self.assertRaises(mod.Stop):mod.parse_page(b,self.target(),seen)
    def test_null_unknown_all_roles_but_continue(self):
        calls=[]
        def fake(url,bearer,opener):
            calls.append(url)
            return b'{"attachments":null}'
        with patch.object(mod,'check_markers'), patch.object(mod,'owner_token',return_value='private-synthetic-token'),patch.object(mod,'get_metadata',side_effect=fake),redirect_stdout(io.StringIO()) as output:
            mod.run()
        self.assertEqual(len(calls),4)
        self.assertIn('A2P_READ_ROLES=4 NULL_UNKNOWN_ROLES=4 GETS=4',output.getvalue())
        self.assertNotIn('ATTACHMENTS=0',output.getvalue())
    def test_bad_next_token_stop(self):
        with self.assertRaises(mod.Stop):mod.parse_page(self.response([],token='a\n'),self.target(),set())
    def test_no_redirect(self):
        self.assertIsNone(mod.NoRedirect().redirect_request(None,None,302,'',{},'https://evil.invalid'))
    def test_four_roles_mock_network_no_raw(self):
        calls=[]
        def fake(url,bearer,opener):
            calls.append(url)
            return self.response()
        with patch.object(mod,'check_markers'),patch.object(mod,'owner_token',return_value='private-synthetic-token'),patch.object(mod,'get_metadata',side_effect=fake),redirect_stdout(io.StringIO()) as output:
            mod.run()
        self.assertEqual(len(calls),4)
        self.assertEqual(len(set(calls)),4)
        self.assertIn('A2P_READ_ROLES=4 NULL_UNKNOWN_ROLES=0 GETS=4',output.getvalue())
        self.assertNotIn('private-synthetic-token',output.getvalue())
    def test_pagination_mock_two_pages(self):
        calls=[]
        def fake(url,bearer,opener):
            calls.append(url)
            p=urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            if p.get('pageToken'):
                return b'{"attachments":[]}'
            return b'{"attachments":[],"nextPageToken":"next001"}'
        with patch.object(mod,'check_markers'),patch.object(mod,'owner_token',return_value='private-synthetic-token'),patch.object(mod,'get_metadata',side_effect=fake),redirect_stdout(io.StringIO()) as output:
            mod.run()
        self.assertEqual(len(calls),8)
        self.assertIn('A2P_READ_ROLES=4 NULL_UNKNOWN_ROLES=0 GETS=8',output.getvalue())

if __name__=='__main__': unittest.main()
