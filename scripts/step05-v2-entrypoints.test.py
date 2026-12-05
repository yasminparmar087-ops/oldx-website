from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).parent
M = runpy.run_path(str(ROOT/'step05-v2-metadata-preflight.py'))
D = runpy.run_path(str(ROOT/'step05-v2-resource-discovery.py'))
fixture = runpy.run_path(str(ROOT/'step05-v2-metadata-preflight.test.py'))['matrix']


class Entrypoints(unittest.TestCase):
    def test_cli_approval_required_before_credentials(self):
        for file, prefix in [('step05-v2-metadata-preflight.py','V2_METADATA'),('step05-v2-resource-discovery.py','V2_DISCOVERY')]:
            completed = subprocess.run([sys.executable,str(ROOT/file)],capture_output=True,text=True,timeout=5)
            self.assertEqual(completed.returncode,1)
            self.assertEqual(completed.stderr,prefix+'_HOLD_PHASE=APPROVAL\n')
            self.assertEqual(completed.stdout,'')

    def test_full_metadata_entrypoint_preserves_partial_rows_at_deadline(self):
        raw = json.dumps(fixture()).encode()
        digest = sha256(raw).hexdigest()
        scope = M['main'].__globals__
        helpers, files = M['load_helpers']()
        helpers['access_token'] = lambda: 'private-test-token'
        clock = [0]
        wire = MagicMock()
        reply = wire.getresponse.return_value.__enter__.return_value
        reply.status, reply.read.return_value = 200, b'{}'
        wire.request.side_effect = lambda *_a, **_k: clock.__setitem__(0,clock[0]+1.1)
        limited = M['ReadBudget'](lambda:clock[0],1,1,1)
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state/'oldx-step05-v2-resource-selection.json').write_bytes(raw)
            files['read'] = lambda p,_n: p.read_bytes()
            with patch.dict(scope, {'STATE':state,'load_helpers':lambda:(helpers,files),
                                    'ReadBudget':lambda *_:limited}), \
                 patch.object(M['os'],'geteuid',return_value=0), \
                 patch.object(M['http'].client,'HTTPSConnection',return_value=wire), \
                 redirect_stdout(io.StringIO()) as out:
                args = [M['APPROVAL'],'--matrix-sha256='+digest]
                self.assertEqual(M['main'](args),1)
                self.assertEqual(wire.request.call_count,1)
                receipt = state/('oldx-step05-v2-metadata-'+digest+'.json')
                first = receipt.read_bytes()
                self.assertEqual(M['main'](args),1)
                self.assertEqual(first,receipt.read_bytes())
                self.assertEqual(wire.request.call_count,1)
            data = json.loads(first)
            self.assertEqual(data['state'],'HOLD')
            self.assertEqual(data['results']['config_secret'],'HOLD_METADATA')
            self.assertEqual(data['results']['config_version'],'HOLD_TOTAL_DEADLINE')
            self.assertNotIn('private-test-token',first.decode())
            self.assertIn('RECEIPT_SAVED_HOLD',out.getvalue())

    def test_host_budget_keeps_other_hosts_available(self):
        clock = [0]
        budget = M['ReadBudget'](lambda:clock[0],100,2,1)
        def api(*args):
            clock[0] += args[-1]
            return 200, {}
        self.assertEqual(budget.call(api,'POST',M['POLICY'],'/',{}),(200,{}))
        self.assertEqual(budget.call(api,'POST',M['POLICY'],'/',{})[0],'HOLD_HOST_BUDGET')
        self.assertEqual(budget.call(api,'GET','storage.googleapis.com','/',None),(200,{}))

    def test_discovery_entrypoint_pages_filters_and_never_reads_payload(self):
        original_loader = runpy.run_path
        scope = D['main'].__globals__
        token = 'test-private-token'
        private_account = 'do-not-retain@oldx-staging.iam.gserviceaccount.com'
        calls = []
        def api(method,host,path,body,timeout):
            self.assertEqual((method,body),('GET',None))
            self.assertNotIn('alt=media',path)
            self.assertNotIn(':access',path)
            calls.append((host,path))
            if host == 'iam.googleapis.com':
                if 'pageToken=' not in path:
                    return 200, {'accounts':[{'email':private_account}],'nextPageToken':'abc/+ '}
                self.assertIn('pageToken=abc%2F%2B+',path)
                return 200, {'accounts':[{'email':D['CLIENT']+M['SUFFIX'],'projectId':M['PROJECT'],'uniqueId':'7'*21}]}
            if '/storage/v1/b?' in path:
                return 200, {'items':[{'name':D['MEDIA'],'projectNumber':M['NUMBER'],'location':M['REGION'],
                    'iamConfiguration':{'uniformBucketLevelAccess':{'enabled':True},'publicAccessPrevention':'enforced'}}]}
            if '/o?' in path:
                self.assertIn('prefix=step05%2Fv2%2Fsynthetic%2F',path)
                return 200, {'items':[{'name':'customer/file.webp','generation':'4'},
                                      {'name':D['PREFIX']+'1'*32+'.webp','generation':'5'}]}
            return 403, {}
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            def loader(path):
                preflight = original_loader(path)
                helpers, files = preflight['load_helpers']()
                helpers['access_token'] = lambda: token
                return {**preflight,'STATE':state,'load_helpers':lambda:(helpers,files),'transport':lambda *_:api}
            with patch.object(scope['runpy'],'run_path',side_effect=loader), \
                 patch.object(M['os'],'geteuid',return_value=0), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(D['main']([D['APPROVAL']]),0)
            receipt, = state.iterdir()
            data = json.loads(receipt.read_text())
            self.assertEqual(receipt.stat().st_mode & 0o777,0o600)
            self.assertEqual(data['state'],'HOLD')
            self.assertEqual(len(data['candidates']['fixtures']),1)
            self.assertEqual(data['results']['custodyKeys'],'HOLD_HTTP_403')
            self.assertEqual(len(calls),5)
            for excluded in (token,private_account,'customer/file.webp'):
                self.assertNotIn(excluded,receipt.read_text()+output.getvalue())


if __name__ == '__main__':
    unittest.main()
