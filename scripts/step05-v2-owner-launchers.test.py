from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import MagicMock, patch

HERE=Path(__file__).parent
S=runpy.run_path(str(HERE/'step05-v2-scaffold-once.py'))
B=runpy.run_path(str(HERE/'step05-v2-base-build-once.py'))
V=runpy.run_path(str(HERE/'step05-v2-verify-built-base.py'))
FIXED=datetime(2026,12,10,12,tzinfo=timezone.utc)


def wire_mock(handler):
    wire=MagicMock()
    reply=wire.getresponse.return_value.__enter__.return_value
    def request(method,path,body=None,headers=None):
        status,payload=handler(method,path,json.loads(body) if body else None,headers)
        reply.status=status
        reply.read.return_value=payload if isinstance(payload,bytes) else json.dumps(payload).encode()
    wire.request.side_effect=request
    return wire


def flags(approval,path,data):
    raw=json.dumps(data).encode()
    path.write_bytes(raw)
    return [approval,'--approval-sha256='+hashlib.sha256(raw).hexdigest()]


def timestamps(when):
    return {'approvedAt':(when-timedelta(minutes=1)).isoformat(),
            'expiresAt':(when+timedelta(minutes=5)).isoformat()}


class OwnerLaunchers(unittest.TestCase):
    def scaffold(self,collision_slot):
        scope=S['main'].__globals__
        collision=S['pinned']('step05-v2-collision-preflight',S['COLLISION_PIN'])
        discovery,preflight,helper,files=collision['load']()
        proposals=discovery['proposals'](preflight,'a'*32)
        collision['retained']=lambda *_:proposals
        screenshot={'schema':'bajuto.step05.v2.collision.v1','checkpoint':collision['CHECKPOINT'],
                    'draftSha256':collision['DRAFT_SHA'],'phase':'REVIEW_REQUIRED','state':'HOLD','cloudWrites':0,
                    'productEnabled':False,'productionEnabled':False,'executionApproved':False,
                    'rows':{**{f'api_{a}':'ENABLED' for a in collision['APIS']},
                            **{slot:'HOLD_NOT_FOUND_OR_HIDDEN' for slot in
                               (*S['SLOTS'],'kms_ring','kms_controller','kms_observer','kms_lifecycle')},
                            'owner_project_permissions':{p:'REPORTED_EFFECTIVE_AT_PROJECT' for p in collision['CREATE']},
                            'future_resource_authority':'HOLD_RECHECK_EXACT_PARENT_AFTER_CREATE'}}
        retained=json.dumps(screenshot).encode()
        receipt_pin=S['sha'](retained)
        helper['access_token']=MagicMock(return_value='test-private-token')
        files['read']=lambda path,_:path.read_bytes()
        a3v=S['pinned']('step05-a3v-managed-stage1-once',S['A3V_PIN'])
        collision['load']=lambda:(discovery,preflight,helper,files)
        seen=[]
        def respond(method,path,body,_headers):
            self.assertEqual(method,'POST')
            if path.endswith(':testIamPermissions'):
                return 200,{'permissions':list(S['PERMISSIONS'])}
            self.assertTrue(any(p in path for p in ('/secrets?secretId=','/serviceAccounts','/storage/v1/b?project=')))
            self.assertNotIn('/keys',path)
            self.assertNotIn('addVersion',path)
            slot=S['SLOTS'][len(seen)]
            seen.append(slot)
            if slot==collision_slot:
                return 409,{}
            epoch=FIXED.isoformat()
            if 'secretId=' in path:
                return 200,{**body,'name':'projects/38472235077/secrets/'+path.split('secretId=')[1],
                            'createTime':epoch,'etag':'secret-etag'}
            if path.endswith('/serviceAccounts'):
                account=body['accountId']
                return 200,{**body['serviceAccount'],'email':account+preflight['SUFFIX'],
                            'projectId':'oldx-staging','uniqueId':'1'*21}
            return 200,{**body,'projectNumber':'38472235077','metageneration':'1','timeCreated':epoch,'etag':'bucket-etag'}
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            state=Path(tmp)
            (state/('oldx-step05-v2-collision-'+collision['DRAFT_SHA']+'.json')).write_bytes(retained)
            approved={'schema':'bajuto.step05.v2.scaffold.approval.v2','checkpoint':S['CHECKPOINT'],
                      'collisionSha256':receipt_pin,'owner':S['OWNER'],'attempt':'b'*32,
                      'authoritySha256':'a'*64,'reviewSha256':'b'*64,'createOnlyApproved':True,**timestamps(FIXED)}
            args=flags(S['APPROVAL'],state/'oldx-step05-v2-scaffold-approval.json',approved)
            with patch.dict(scope,{'STATE':state,'COLLISION_SHA':receipt_pin,'now':lambda:FIXED,
                                   'pinned':lambda name,_:collision if 'collision' in name else
                                   ({'evidence':lambda *_:(FIXED-timedelta(minutes=2),FIXED+timedelta(hours=1))}
                                    if 'authority' in name else a3v)}), \
                 patch.object(os,'geteuid',return_value=0), \
                 patch.object(a3v['http'].client,'HTTPSConnection',return_value=wire_mock(respond)):
                self.assertEqual(S['main'](args),int(collision_slot is not None))
                self.assertEqual(S['main'](args),1)
            journal=state/('oldx-step05-v2-scaffold-'+receipt_pin)
            events=[json.loads(p.read_bytes()) for p in sorted(journal.iterdir())]
        helper['access_token'].assert_called_once()
        return seen,events

    def test_exact_scaffold_create_shapes_and_no_replay(self):
        seen,events=self.scaffold(None)
        self.assertEqual(seen,list(S['SLOTS']))
        self.assertEqual(events[-1]['event'],'SCAFFOLD_COMPLETE')
        self.assertEqual(sum(e['event']=='OWNERSHIP' for e in events),7)

    def test_scaffold_collision_stops_after_exact_attempt(self):
        seen,events=self.scaffold('account_publisher')
        self.assertEqual(seen,list(S['SLOTS'][:4]))
        self.assertEqual(events[-1]['event'],'HOLD')
        self.assertFalse(events[-1]['cleanupApproved'])
        self.assertEqual(sum(e['event']=='OWNERSHIP' for e in events),3)

    def base(self,future):
        scope=B['main'].__globals__
        common,a3v,preflight,helper,files=B['load']()
        packet,closure=B['artifacts'](common,helper['decode'])
        if not future:
            closure['node']['sourcePath']='node-v24.23.0.tar.xz'
        helper['access_token']=MagicMock(return_value='test-token')
        files['read']=lambda p,n:p.read_bytes()
        common['fresh'].__globals__['now']=lambda:FIXED
        common['now']=lambda:FIXED
        document=b'Official release v24.24.0'
        release=b'<h2 id="release">\n<a href="#release">\n2026-12-09, Version 24.24.0 (LTS)</a></h2>'
        security=b'Authenticated Debian security snapshot'
        closure['nodeSecurity']={'officialAdvisorySha256':S['sha'](document),
                                 'officialReleasePostSha256':S['sha'](release),
                                 'published':'2026-12-09','indexDate':'2026-12-07'}
        calls=[]
        def respond(method,path,body,headers):
            calls.append((method,path))
            if path==B['ADVISORY']:
                self.assertNotIn('Authorization',headers)
                return 200,document
            if path=='/en/blog/release/v24.24.0':
                self.assertNotIn('Authorization',headers)
                return 200,release
            if path=='/dist/index.json':
                return 200,[{'version':'v24.24.0','date':'2026-12-07','security':True}]
            if path==B['DEBIAN_SECURITY']:
                self.assertNotIn('Authorization',headers)
                return 200,security
            if path.endswith('/branches/security-hardening-review'):
                return 200,{'commit':{'sha':'a'*40}}
            if path==B['REPO']:
                return 200,{'name':B['REPO'][4:],'dockerConfig':{'immutableTags':True}}
            if path.endswith('/commits/'+'a'*40):
                return 200,{'sha':'a'*40}
            if path==B['GIT_API']:
                return 200,{'private':False}
            if path.startswith('/v1/projects/38472235077/services/'):
                return 200,{'state':'ENABLED'}
            if path.endswith(':testIamPermissions'):
                return 200,{'permissions':body['permissions']}
            if path.startswith('/v3beta/iam:troubleshoot'):
                self.assertEqual(headers['x-goog-user-project'],'oldx-staging')
                return 200,{'accessTuple':body['accessTuple'],'overallAccessState':'CAN_ACCESS'}
            if '/tags/' in path:
                return 404,{}
            if path==B['BUILD_PATH']:
                self.assertEqual(method,'POST')
                self.assertEqual(body,exact)
                self.assertEqual(len(body['images']),1)
                return 200,{'name':'projects/oldx-staging/locations/asia-south1/operations/test-id',
                            'metadata':{'build':{'id':'11111111-1111-1111-1111-111111111111','status':'QUEUED'}}}
            self.fail(path)
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            state=Path(tmp)
            (state/'v2-custom-base-inputs.json').write_text(json.dumps({'debian':{
                'validUntil':'2026-12-16T08:06:47+00:00','inReleaseSha256':S['sha'](security)}}))
            approved={'schema':'bajuto.step05.v2.base.approval.v1','checkpoint':B['CHECKPOINT'],
                      'owner':common['OWNER'],'packetSha256':B['PACKET'],'acknowledgedCost':True,
                      'officialAdvisorySha256':S['sha'](document),'signedSourceClosureVerified':True,
                      'sourceRevision':'a'*40,'attempt':'c'*16,**timestamps(FIXED)}
            exact=B['recipe'](packet,{**approved,'nodeSource':closure['node']['sourcePath']})
            approved['recipeSha256']=S['sha'](helper['encode'](exact))
            args=flags(B['APPROVAL'],state/'oldx-step05-v2-base-only-approval.json',approved)
            with patch.dict(scope,{'STATE':state,'ASSETS':state,'load':lambda:(common,a3v,preflight,helper,files),
                                   'artifacts':lambda *_:(packet,closure)}), patch.object(os,'geteuid',return_value=0), \
                 patch.object(a3v['http'].client,'HTTPSConnection',return_value=wire_mock(respond)):
                self.assertEqual(B['main'](args),int(not future))
                if future:
                    self.assertEqual(B['main'](args),1)
            closure_pin=packet['inputs']['deployment/four-role/v2-custom-base-closure.json']
            journal=state/('oldx-step05-v2-base-only-'+closure_pin)
            if future:
                self.assertEqual(S['sha']((journal/'exact-request.json').read_bytes()),approved['recipeSha256'])
                self.assertTrue(list(journal.glob('*-BUILD_ACCEPTED.json')))
            else:
                self.assertIn('NODE_SECURITY',err.getvalue())
                self.assertFalse(journal.exists())
        return calls,helper['access_token'].call_count

    def test_superseded_node_lock_cannot_claim_marker_or_read_credentials(self):
        self.assertEqual(self.base(False),([],0))

    def test_security_release_mock_passes_preflight_and_submits_only_the_approved_request(self):
        calls,count=self.base(True)
        self.assertEqual(sum(path==B['BUILD_PATH'] for _,path in calls),1)
        self.assertEqual(count,1)

    def test_policy_tuple_accepts_only_matching_documented_extras(self):
        expected = {'principal': 'builder@example.test', 'fullResourceName': '//example.test/project',
                    'permission': 'artifactregistry.repositories.uploadArtifacts'}
        matches = B['policy_tuple_matches']
        fqdn = 'artifactregistry.googleapis.com/repositories.uploadArtifacts'
        self.assertTrue(matches(expected, expected))
        self.assertTrue(matches(expected, {**expected, 'conditionContext': {}, 'permissionFqdn': fqdn}))
        for key, value in {
            'principal': 'different@example.test', 'fullResourceName': '//example.test/other',
            'permission': 'artifactregistry.repositories.downloadArtifacts', 'permissionFqdn': fqdn + 'X',
            'conditionContext': {'request': {}}, 'unrecognized': {},
        }.items():
            with self.subTest(key=key):
                self.assertFalse(matches(expected, {**expected, key: value}))
        for key in expected:
            with self.subTest(missing=key):
                self.assertFalse(matches(expected, {k: v for k, v in expected.items() if k != key}))
        self.assertFalse(matches(expected, {**expected, 'conditionContext': None}))
        self.assertFalse(matches(expected, {**expected, 'permissionFqdn': None}))

    def test_policy_preflight_uses_exact_project_name_and_rejects_unknown(self):
        _, a3v, _, _, _ = B['load']()
        source = 'a' * 40
        request = {'source': {'gitSource': {'revision': source}}, 'images': ['example.test/base:tag']}

        class Wire:
            def json(self, method, host, path, body=None, **kwargs):
                if path == B['REPO']:
                    return 200, {'name': B['REPO'][4:], 'dockerConfig': {'immutableTags': True}}
                if path.startswith('/v1/projects/38472235077/services/'):
                    return 200, {'state': 'ENABLED'}
                if path.endswith(':testIamPermissions'):
                    return 200, {'permissions': list(body['permissions'])}
                if '/tags/' in path:
                    return 404, {}
                return 200, {'private': False, 'sha': source, 'commit': {'sha': source}}

        for access in ('CAN_ACCESS', 'UNKNOWN_INFO', 'UNKNOWN_CONDITIONAL', 'CANNOT_ACCESS'):
            seen = []

            def scoped(method, host, path, body, timeout):
                expected = body['accessTuple']
                seen.append(expected['fullResourceName'])
                service, permission = expected['permission'].split('.', 1)
                state = access if expected['permission'] == 'logging.logEntries.create' else 'CAN_ACCESS'
                return 200, {'accessTuple': {**expected, 'conditionContext': {},
                                             'permissionFqdn': f'{service}.googleapis.com/{permission}'},
                             'overallAccessState': state}

            with self.subTest(access=access):
                if access == 'CAN_ACCESS':
                    B['preflight'](a3v, Wire(), scoped, request)
                    self.assertEqual(len(seen), 7)
                    self.assertEqual(seen[6], '//cloudresourcemanager.googleapis.com/projects/oldx-staging')
                else:
                    with self.assertRaisesRegex(a3v['Stop'], 'BUILDER_ACCESS_UNVERIFIED'):
                        B['preflight'](a3v, Wire(), scoped, request)
                self.assertEqual(seen[4], '//cloudresourcemanager.googleapis.com/projects/oldx-staging')

    def test_offline_scan_gate_rejects_stale_database_and_high_findings(self):
        reference='registry.example/base@sha256:'+'a'*64
        config='b'*64
        sbom={'descriptor':{'name':'syft'},'artifacts':[{}],
              'source':{'target':{'userInput':reference,'imageID':'sha256:'+config}}}
        scan={'descriptor':{'name':'grype','db':{'status':{'built':FIXED.isoformat(),'schemaVersion':6}}},'matches':[]}
        policy={'decode':json.loads}
        def check():
            V['verify_scans'](policy,json.dumps(sbom).encode(),json.dumps(scan).encode(),reference,config,FIXED)
        check()
        scan['matches']=[{'vulnerability':{'severity':'High'}}]
        with self.assertRaisesRegex(ValueError,'UNRESOLVED_FINDING'):
            check()
        scan['matches']=[]
        scan['descriptor']['db']['status']['built']=(FIXED-timedelta(days=3)).isoformat()
        with self.assertRaisesRegex(ValueError,'SCANNER_OR_DB_CUSTODY'):
            check()


if __name__=='__main__':
    unittest.main()
