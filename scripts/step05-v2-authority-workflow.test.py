from contextlib import redirect_stderr, redirect_stdout
from datetime import date, datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

HERE=Path(__file__).parent
A=runpy.run_path(str(HERE/'step05-v2-scaffold-authority.py'))
S=runpy.run_path(str(HERE/'step05-v2-scaffold-once.py'))
N=runpy.run_path(str(HERE/'step05-v2-node-refresh-candidate.py'))
WIRE=runpy.run_path(str(HERE/'step05-v2-owner-launchers.test.py'))['wire_mock']
FIXED=datetime(2026,12,5,16,tzinfo=timezone.utc)


class AuthorityWorkflow(unittest.TestCase):
    def collect_and_draft(self, hidden=False, denied=False):
        scope=A['main'].__globals__
        a3v=S['pinned']('step05-a3v-managed-stage1-once',S['A3V_PIN'])
        collision=S['pinned']('step05-v2-collision-preflight',S['COLLISION_PIN'])
        _,preflight,helper,files=collision['load']()
        helper['access_token']=MagicMock(return_value='owner-test-token')
        files['read']=lambda path,_:path.read_bytes()
        calls=[]

        def mock(method,path,body,_):
            calls.append((method,path))
            if method=='POST':
                if path.endswith(':testIamPermissions'):
                    return 200,{'permissions':list(A['PERMISSIONS'])}
                self.assertTrue(path.endswith(':getIamPolicy'))
                self.assertEqual(body,{'options':{'requestedPolicyVersion':3}})
                if hidden and '/organizations/' in path:
                    return 403,{}
                return 200,{'version':3,'etag':'test-etag','bindings':[]}
            self.assertEqual(method,'GET')
            if path.startswith('/v3/projects/'):
                return 200,{'name':A['PROJECT'],'projectId':'oldx-staging','state':'ACTIVE','parent':'folders/123'}
            if path.startswith('/v3/folders/'):
                return 200,{'name':'folders/123','state':'ACTIVE','parent':'organizations/456'}
            if path.startswith('/v3/organizations/'):
                return 200,{'name':'organizations/456','state':'ACTIVE'}
            if path.endswith('/denypolicies'):
                return 200,{}
            self.assertTrue(path.endswith(':getEffectivePolicy'))
            name=path.removeprefix('/v2/').removesuffix(':getEffectivePolicy')
            enforce=denied and name.endswith('/iam.disableServiceAccountCreation')
            return 200,{'name':name,'spec':{'rules':[{'enforce':enforce}]}}

        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            state=Path(tmp)
            with patch.dict(scope,{'STATE':state,'now':lambda:FIXED,
                               'load':lambda:(a3v,preflight,helper,files)}), patch.object(os,'geteuid',return_value=0), \
                 patch.object(a3v['http'].client,'HTTPSConnection',return_value=WIRE(mock)):
                self.assertEqual(A['main']([A['READ']]),int(hidden or denied))
                receipt,=state.glob('oldx-step05-v2-authority-*.json')
                receipt_pin=A['sha'](receipt.read_bytes())
                self.assertTrue(receipt.name.endswith(receipt_pin+'.json'))
                review={'schema':'bajuto.step05.v2.authority.review.v1','owner':A['OWNER'],
                        'authoritySha256':receipt_pin,'checkedAt':FIXED.isoformat(),'sections':{}}
                for section in A['SECTIONS']:
                    supplement={'schema':'bajuto.step05.v2.authority.supplement.v1','section':section,
                                'project':A['PROJECT'],'authoritySha256':receipt_pin,'reviewer':'fixture reviewer',
                                'observedAt':FIXED.isoformat(),'findings':'fixture review',
                                'sourceReferences':['fixture-only']}
                    raw=json.dumps(supplement).encode()
                    pin=A['sha'](raw)
                    (state/('oldx-step05-v2-review-evidence-'+pin+'.json')).write_bytes(raw)
                    review['sections'][section]={'decision':'REVIEWED_NO_BLOCKER','evidenceSha256':pin}
                raw=json.dumps(review).encode()
                review_pin=A['sha'](raw)
                (state/'oldx-step05-v2-authority-review.json').write_bytes(raw)
                args=[A['DRAFT'],'--authority-sha256='+receipt_pin,'--review-sha256='+review_pin]
                self.assertEqual(A['main'](args),int(hidden or denied))
                if hidden or denied:
                    self.assertEqual(list(state.glob('oldx-step05-v2-scaffold-draft-*.json')),[])
                else:
                    draft,=state.glob('oldx-step05-v2-scaffold-draft-*.json')
                    data=json.loads(draft.read_bytes())
                    self.assertFalse(data['createOnlyApproved'])
                    self.assertIsNone(data['approvedAt'])
                    self.assertEqual(data['reviewSha256'],review_pin)
                    section=review['sections'][A['SECTIONS'][0]]
                    (state/('oldx-step05-v2-review-evidence-'+section['evidenceSha256']+'.json')).write_bytes(b'{}')
                    self.assertEqual(A['main'](args),1)
            helper['access_token'].assert_called_once()
        self.assertEqual(len(calls),20)
        self.assertFalse(any('/secrets/' in p or '/serviceAccounts/' in p or '/storage/v1/b' in p for _,p in calls))

    def test_real_transport_read_then_offline_draft_and_tamper_refusal(self):
        self.collect_and_draft()

    def test_hidden_inherited_policy_cannot_generate_approval_draft(self):
        self.collect_and_draft(hidden=True)

    def test_explicit_creation_deny_cannot_generate_approval_draft(self):
        self.collect_and_draft(denied=True)

    def test_node_refresh_remains_pre_advisory_hold_and_rejects_missing_advisory_binding(self):
        index=[{'version':'v24.23.1','date':'2026-12-09'}]
        with self.assertRaisesRegex(ValueError,'POST_ADVISORY'):
            N['latest'](index,b'v24.23.1',date(2026,12,5))
        with self.assertRaisesRegex(ValueError,'OFFICIAL_FIXED_RELEASE'):
            N['latest'](index,b'no fixed release named',date(2026,12,10))
        self.assertEqual(N['latest'](index,b'Node v24.23.1',date(2026,12,10)),
                         ('v24.23.1',date(2026,12,9)))


if __name__=='__main__':
    unittest.main()
