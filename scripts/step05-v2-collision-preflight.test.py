import contextlib
import hashlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import MagicMock, patch

HERE = Path(__file__).parent
S = runpy.run_path(str(HERE/'step05-v2-collision-preflight.py'))
G = S['main'].__globals__


class Collision(unittest.TestCase):
    def test_real_main_with_pinned_helpers_and_mocked_http(self):
        discovery, preflight, helper, files = S['load']()
        draft_id = 'a'*32
        draft = {'schema':'bajuto.step05.v2.discovery.v1','checkpoint':discovery['CHECKPOINT'],
                 'retainedCheckpoint':preflight['EVIDENCE'],'draftId':draft_id,'state':'HOLD',
                 'phase':'REVIEW_REQUIRED','cloudWrites':0,'executionApproved':False,
                 'productEnabled':False,'productionEnabled':False,
                 'proposals':discovery['proposals'](preflight,draft_id),
                 'candidates':{k:[] for k in ('accounts','buckets','custodyKeys','fixtures')},
                 'results':{'accounts':'VISIBLE_COMPLETE_REVIEW_REQUIRED','buckets':'VISIBLE_COMPLETE_REVIEW_REQUIRED',
                            'custodyKeys':'HOLD_HTTP_404','fixtures':'HOLD_PRIVATE_FIXTURE_BUCKET_UNVERIFIED'}}
        raw = json.dumps(draft).encode()
        pin = hashlib.sha256(raw).hexdigest()
        wire = MagicMock()
        response = wire.getresponse.return_value.__enter__.return_value
        call = []
        def request(method,path,body=None,headers=None):
            call.append((method,path,body))
            response.status = 404
            if path.startswith('/v1/projects/38472235077/services/'):
                response.status = 200
                response.read.return_value = json.dumps({'name':path.split('?')[0][4:],'state':'ENABLED'}).encode()
            if path.startswith('/v1/projects/oldx-staging/serviceAccounts/'):
                response.status = 403
            if method == 'POST':
                response.status = 200
                response.read.return_value = b'{"permissions":["storage.buckets.create"]}'
        wire.request.side_effect = request
        helper['access_token'] = MagicMock(return_value='private-token')
        files['read'] = lambda p,n:p.read_bytes()
        with tempfile.TemporaryDirectory() as root, contextlib.redirect_stdout(io.StringIO()) as output, \
             contextlib.redirect_stderr(io.StringIO()):
            parent = Path(root)
            draft_path = parent/('oldx-step05-v2-discovery-'+draft_id+'.json')
            draft_path.write_bytes(raw)
            with patch.dict(G,{'STATE':parent,'DRAFT_SHA':pin,'load':lambda:(discovery,preflight,helper,files)}), \
                 patch.object(S['os'],'geteuid',return_value=0), \
                 patch.object(preflight['http'].client,'HTTPSConnection',return_value=wire):
                self.assertEqual(S['main']([S['APPROVAL']]),0)
                self.assertEqual(S['main']([S['APPROVAL']]),1)
            helper['access_token'].assert_called_once()
            receipt = (parent/('oldx-step05-v2-collision-'+pin+'.json')).read_text()
            self.assertEqual(draft_path.read_bytes(),raw)
        self.assertEqual(len(call),19)
        self.assertEqual([p for m,p,_ in call if m=='POST'],[S['CRM_PATH']])
        self.assertFalse(any(':access' in p or '/publicKey' in p or 'alt=media' in p for _,p,_ in call))
        report = json.loads(receipt)
        self.assertEqual(report['state'],'HOLD')
        self.assertEqual(report['rows']['account_client'],'HOLD_DENIED_OR_HIDDEN')
        self.assertEqual(report['rows']['kms_ring'],'HOLD_NOT_FOUND_OR_HIDDEN')
        self.assertEqual(report['rows']['api_iam.googleapis.com'],'ENABLED')
        self.assertEqual(report['rows']['owner_project_permissions']['storage.buckets.create'],'REPORTED_EFFECTIVE_AT_PROJECT')
        self.assertEqual(report['rows']['owner_project_permissions']['cloudkms.keyRings.create'],'HOLD_NOT_RETURNED')
        self.assertNotIn('private-token',receipt+output.getvalue())

    def test_tampered_draft_stops_before_token(self):
        discovery, preflight, helper, files=S['load']()
        helper['access_token']=MagicMock()
        files['read']=lambda p,n:p.read_bytes()
        with tempfile.TemporaryDirectory() as root, contextlib.redirect_stderr(io.StringIO()) as output:
            parent=Path(root)
            (parent/('oldx-step05-v2-discovery-'+'f'*32+'.json')).write_text('{}')
            with patch.dict(G,{'STATE':parent,'load':lambda:(discovery,preflight,helper,files)}), \
                 patch.object(S['os'],'geteuid',return_value=0):
                self.assertEqual(S['main']([S['APPROVAL']]),1)
        helper['access_token'].assert_not_called()
        self.assertEqual(output.getvalue(),'V2_COLLISION_HOLD_PHASE=DRAFT\n')


if __name__=='__main__':
    unittest.main()
