import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


RECOVERY = runpy.run_path(str(Path(__file__).with_name('step05-v2-base-path-recovery.py')))
BASE = runpy.run_path(str(RECOVERY['BASE']))
COMMON, A3V, _, HELPER, FILES = BASE['load']()
PACKET, CLOSURE = BASE['artifacts'](COMMON, HELPER['decode'])
REQUEST = BASE['recipe'](PACKET, {'sourceRevision': RECOVERY['SOURCE'], 'attempt': RECOVERY['ATTEMPT'],
                                  'nodeSource': CLOSURE['node']['sourcePath']})
RAW = HELPER['encode'](REQUEST)


class PathRecovery(unittest.TestCase):
    def test_prior_binding_and_one_post_leave_old_journal_unchanged(self):
        self.assertEqual(COMMON['sha'](RAW), RECOVERY['REQUEST_SHA'])
        self.assertEqual(REQUEST['images'], [RECOVERY['DESTINATION']])
        self.assertEqual(BASE['PACKET'], RECOVERY['PACKET_SHA'])
        self.assertEqual(REQUEST['options']['diskSizeGb'], '100')
        self.assertEqual(REQUEST['options']['requestedVerifyOption'], 'VERIFIED')
        self.assertEqual(REQUEST['timeout'], '5400s')
        self.assertEqual(REQUEST['queueTtl'], '600s')
        calls = []

        class AmbiguousWire:
            def json(self, method, host, path, body, timeout):
                calls.append((method, host, path, body, timeout))
                raise TimeoutError

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            prior = state / ('oldx-step05-v2-base-only-' + RECOVERY['CLOSURE_SHA'])
            prior.mkdir(mode=0o700)
            binding = {'packetSha256': RECOVERY['PRIOR_PACKET_SHA'], 'approvalSha256': 'a' * 64}
            ack = HELPER['encode']({**binding, 'event': 'BUILD_ACCEPTED', 'buildId': RECOVERY['PRIOR_BUILD']})
            old_request = b'{"old":"request"}'
            old_sha = COMMON['sha'](old_request)
            old_files = {
                '000-CLAIMED.json': HELPER['encode']({**binding, 'event': 'CLAIMED'}),
                '002-BUILD_INTENT.json': HELPER['encode']({**binding, 'event': 'BUILD_INTENT',
                                                         'requestSha256': old_sha}),
                '004-BUILD_ACCEPTED.json': ack,
                'exact-request.json': old_request,
            }
            for name, data in old_files.items():
                (prior / name).write_bytes(data)
            bind = RECOVERY['bind_prior']
            files = {**FILES, 'read': lambda p, _: p.read_bytes()}
            with self.assertRaisesRegex(ValueError, 'PRIOR_FAILED_BUILD_BINDING_MISMATCH'):
                bind(state, files, HELPER['decode'])
            with patch.dict(bind.__globals__, PRIOR_ACK_SHA=COMMON['sha'](ack), PRIOR_REQUEST_SHA=old_sha):
                bind(state, files, HELPER['decode'])

            new = state / ('oldx-step05-v2-base-recovery-' + RECOVERY['CLOSURE_SHA'] + '-' + RECOVERY['ATTEMPT'])
            def submit():
                RECOVERY['submit'](BASE, {**COMMON, 'fresh': lambda _: None}, A3V, FILES,
                                   AmbiguousWire(), new, 'b' * 64, {}, [], RAW)
            with self.assertRaises(TimeoutError):
                submit()
            with self.assertRaises(FileExistsError):
                submit()
            self.assertEqual(calls, [('POST', 'cloudbuild.googleapis.com', BASE['BUILD_PATH'], RAW, 15)])
            self.assertEqual({p.name: p.read_bytes() for p in prior.iterdir()}, old_files)
            self.assertEqual((new / 'exact-request.json').read_bytes(), RAW)
            intent = json.loads(next(new.glob('*-BUILD_INTENT.json')).read_bytes())
            self.assertEqual(intent['requestSha256'], RECOVERY['REQUEST_SHA'])
            self.assertEqual(intent['priorAckSha256'], RECOVERY['PRIOR_ACK_SHA'])
            self.assertEqual(intent['priorTagReadbackHttp'], 404)
            self.assertTrue(list(new.glob('*-HOLD.json')))

    def test_exact_branch_and_seven_tuple_gate(self):
        paths = []
        seen = []

        class Wire:
            def json(self, method, host, path, body=None, **kwargs):
                paths.append((method, host, path))
                if path == BASE['REPO']:
                    return 200, {'name': path[4:], 'dockerConfig': {'immutableTags': True}}
                if host == 'serviceusage.googleapis.com':
                    return 200, {'state': 'ENABLED'}
                if path.endswith(':testIamPermissions'):
                    return 200, {'permissions': body['permissions']}
                if '/tags/' in path:
                    return 404, {}
                if host == 'api.github.com':
                    return 200, {'commit': {'sha': RECOVERY['SOURCE']}, 'private': False, 'sha': RECOVERY['SOURCE']}
                raise AssertionError(path)

        def scoped(method, host, path, body, timeout):
            self.assertEqual((method, host, path, timeout),
                             ('POST', RECOVERY['POLICY'], RECOVERY['POLICY_PATH'], 12))
            expected = body['accessTuple']
            seen.append(expected)
            result = {'accessTuple': {**expected, 'conditionContext': {}}, 'overallAccessState': 'CAN_ACCESS'}
            if expected['principal'] == A3V['SERVICE_AGENT']:
                result.update(overallAccessState='UNKNOWN_INFO',
                              allowPolicyExplanation={'allowAccessState': 'ALLOW_ACCESS_STATE_GRANTED'},
                              denyPolicyExplanation={'denyAccessState': 'DENY_ACCESS_STATE_NOT_DENIED'},
                              pabPolicyExplanation={'principalAccessBoundaryAccessState': 'PAB_ACCESS_STATE_UNKNOWN_INFO'})
            return 200, result

        result = RECOVERY['preflight'](BASE, A3V, Wire(), scoped, REQUEST)
        self.assertEqual(paths[0][2], BASE['GIT_API'] + '/branches/' + RECOVERY['SOURCE_BRANCH'])
        self.assertTrue(paths[-1][2].endswith('/tags/' + RECOVERY['DESTINATION'].rsplit(':', 1)[1]))
        self.assertEqual([row['overallAccessState'] for row in result], ['CAN_ACCESS'] * 5 + ['UNKNOWN_INFO'] * 2)
        self.assertEqual([row['disposition'] for row in result],
                         ['VERIFIED_CAN_ACCESS'] * 5 + ['DEFERRED_PAB_UNKNOWN_INFO'] * 2)
        self.assertEqual([row['permission'] for row in seen[-2:]],
                         ['iam.serviceAccounts.getAccessToken', 'containeranalysis.occurrences.create'])

        def changed(method, host, path, body, timeout):
            status, value = scoped(method, host, path, body, timeout)
            if body['accessTuple']['permission'] == 'iam.serviceAccounts.getAccessToken':
                value['denyPolicyExplanation']['denyAccessState'] = 'DENY_ACCESS_STATE_DENIED'
            return status, value

        with self.assertRaisesRegex(ValueError, 'DEFERRED_POLICY_EVIDENCE_CHANGED'):
            RECOVERY['preflight'](BASE, A3V, Wire(), changed, REQUEST)

    def test_fresh_owner_approval_requires_renewed_deferral_and_prior_build(self):
        approved = {'executionApprovalComment': '7569999999', 'mechanismSha256': 'f' * 64,
                    'approvedAt': '2026-12-10T01:00:00Z', 'expiresAt': '2026-12-10T01:20:00Z'}
        body = '\n'.join(('APPROVE STEP05 BASE PATH RECOVERY', 'mechanismSha256=' + 'f' * 64,
                           'requestSha256=' + RECOVERY['REQUEST_SHA'], 'priorBuildId=' + RECOVERY['PRIOR_BUILD'],
                           'deferOnlyTwoPabUnknownInfo=true', 'approvedAt=' + approved['approvedAt'],
                           'expiresAt=' + approved['expiresAt'], 'acknowledgedCost=true'))
        reply = {'id': int(approved['executionApprovalComment']),
                 'issue_url': 'https://api.github.com' + BASE['GIT_API'] + '/issues/17',
                 'user': {'login': 'yasminparmar087-ops'}, 'body': body}

        class Wire:
            answer = reply

            def json(self, method, host, path, *, auth):
                assert (method, host, path, auth) == (
                    'GET', 'api.github.com', BASE['GIT_API'] + '/issues/comments/7569999999', False)
                return 200, self.answer

        wire = Wire()
        RECOVERY['verify_execution_approval'](BASE, wire, approved)
        for field, value in (
            ('user', {'login': 'other-owner'}),
            ('body', body.replace(RECOVERY['PRIOR_BUILD'], 'other-build')),
            ('body', body.replace('deferOnlyTwoPabUnknownInfo=true', 'deferOnlyTwoPabUnknownInfo=false')),
            ('body', body.replace('acknowledgedCost=true', 'acknowledgedCost=false')),
        ):
            with self.subTest(field=field):
                wire.answer = {**reply, field: value}
                with self.assertRaisesRegex(ValueError, 'EXACT_OWNER_EXECUTION_APPROVAL_UNVERIFIED'):
                    RECOVERY['verify_execution_approval'](BASE, wire, approved)


if __name__ == '__main__':
    unittest.main()
