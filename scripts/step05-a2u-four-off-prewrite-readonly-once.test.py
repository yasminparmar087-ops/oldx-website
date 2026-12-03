"""A2U 7 NEW focused mock-only tests: absolutely no cloud/network operations."""
import importlib.util
import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib import error

P=Path(__file__).with_name('step05-a2u-four-off-prewrite-readonly-once.py')
spec=importlib.util.spec_from_file_location('a2u',P)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class Tests(unittest.TestCase):
 def test_01_default_off_never_auth(self):
  with patch.object(m,'marker_check',side_effect=AssertionError('marker touched')):
   with redirect_stdout(io.StringIO()) as out:
    self.assertEqual(m.main([]),2)
  self.assertIn('DEFAULT_OFF',out.getvalue())

 def test_02_exact_unchanged_six_sources_and_four_targets(self):
  self.assertEqual(len(m.FILES),6)
  self.assertTrue(all(len(x)==40 for x in m.FILES.values()))
  self.assertEqual(tuple(m.SERVICE_NAMES),m.ROLES)
  self.assertEqual(len(set(m.SERVICE_NAMES.values())),4)
  self.assertEqual(m.PROJECT,'oldx-staging')
  self.assertEqual(m.REGION,'asia-south1')

 def test_03_sha_git_blob_style(self):
  import hashlib
  raw=b'example'
  self.assertEqual(m.blob_sha(raw),hashlib.sha1(b'blob 7\0example').hexdigest())

 def test_04_404_not_found_or_not_visible(self):
  class Opener:
   def open(self,*args,**kwargs):
    raise error.HTTPError('synthetic',404,'not found',{},None)
  self.assertEqual(m.one_read('mediator','synthetic',Opener()),
                   'NOT_FOUND_OR_NOT_VISIBLE')

 def test_05_existing_200_stops_before_mutation(self):
  class Response:
   status=200
   def __enter__(self):return self
   def __exit__(self,*args):return False
   def read(self,size):return b'{"name":"occupied"}'
  class Opener:
   def open(self,*args,**kwargs):return Response()
  self.assertEqual(m.one_read('backend','synthetic',Opener()),'EXISTS_STOP')

 def test_06_403_is_fail_closed_not_silent_404(self):
  class Opener:
   def open(self,*args,**kwargs):
    raise error.HTTPError('synthetic',403,'forbidden',{},None)
  with self.assertRaises(m.Stop) as ex:
   m.one_read('reader','synthetic',Opener())
  self.assertIn('403',str(ex.exception))

 def test_07_marker_before_auth_and_no_repeat(self):
  events=[]
  def mark():events.append('mark')
  def auth():events.append('auth');return 'synthetic'
  def check():events.append('check')
  def get(role,token,opener):
   events.append(role)
   return 'NOT_FOUND_OR_NOT_VISIBLE'
  with (patch.object(m,'marker_check',side_effect=check),
        patch.object(m,'download_source'),
        patch.object(m,'run_a2t_tests'),
        patch.object(m,'consume_once',side_effect=mark),
        patch.object(m,'owner_token',side_effect=auth),
        patch.object(m,'one_read',side_effect=get),
        redirect_stdout(io.StringIO()) as out):
   result=m.main([m.FLAG])
  self.assertEqual(result,0)
  self.assertEqual(events,['check','check','mark','auth',*m.ROLES])
  self.assertIn('READONLY_PREWRITE_COMPLETE_WITH_LIMITS',out.getvalue())

if __name__=='__main__':unittest.main()
