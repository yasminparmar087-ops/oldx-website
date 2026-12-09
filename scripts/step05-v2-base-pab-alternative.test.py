from datetime import datetime, timezone
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name('step05-v2-base-pab-alternative.py')
ALT = runpy.run_path(str(SCRIPT))
BASE = runpy.run_path(str(ALT['BASE']))
COMMON, A3V, _, HELPER, FILES = BASE['load']()
PACKET, CLOSURE = BASE['artifacts'](COMMON, HELPER['decode'])
REQUEST = BASE['recipe'](PACKET, {'sourceRevision': ALT['SOURCE'], 'attempt': ALT['ATTEMPT'],
                                  'nodeSource': CLOSURE['node']['sourcePath']})
RAW = HELPER['encode'](REQUEST)


class AlternativeAdmission(unittest.TestCase):
    def test_node_freshness_accepts_shell_changes_and_holds_security_changes(self):
        advisory = b'<h1>Security release</h1><a href="/dist/v24.24.0/">v24.24.0</a>'
        release = b'<h2 id="release">\n<a href="#release">\n2026-12-09, Version 24.24.0 (LTS)</a></h2>'
        manifest = b'pinned clearsigned manifest'
        index = [{'version': 'v24.24.0', 'date': '2026-12-07', 'security': True}]
        closure = {**CLOSURE, 'node': {**CLOSURE['node'], 'checksumManifestSha256': COMMON['sha'](manifest)}}
        common = {**COMMON, 'now': lambda: datetime(2026, 12, 9, 18, tzinfo=timezone.utc)}

        class Public:
            def __init__(self, wrapper):
                surround = lambda content: wrapper + b'<main id="main">' + content + b'</main>' + wrapper
                self.inputs = {
                    BASE['ADVISORY']: surround(advisory),
                    '/en/blog/release/v24.24.0': surround(release),
                    '/dist/index.json': json.dumps(index).encode(),
                    '/dist/v24.24.0/SHASUMS256.txt.asc': manifest,
                }

            def raw(self, method, host, path, *, auth, **kwargs):
                if method != 'GET' or host != 'nodejs.org' or auth:
                    raise AssertionError('unexpected request')
                return 200, self.inputs[path]

        freshness = ALT['node_security']
        with patch.dict(freshness.__globals__, ADVISORY_MAIN_SHA=COMMON['sha'](advisory),
                        RELEASE_MAIN_SHA=COMMON['sha'](release)):
            freshness(BASE, common, Public(b'<head>asset-1</head>'), closure)
            freshness(BASE, common, Public(b'<head>asset-2</head>'), closure)
            for path, value, reason in (
                (BASE['ADVISORY'], b'<main id="main">Different CVE details v24.24.0</main>',
                 'NODE_ADVISORY_CONTENT_CHANGED'),
                (BASE['ADVISORY'], b'<main id="main">' + advisory + b'</main><main>other</main>',
                 'NODE_ADVISORY_CONTENT_CHANGED'),
                ('/en/blog/release/v24.24.0', b'<main id="main">Different release notes</main>',
                 'NODE_RELEASE_CONTENT_CHANGED'),
                ('/dist/index.json', json.dumps(index + [{'version': 'v24.24.1', 'date': '2026-12-09'}]).encode(),
                 'OFFICIAL_RELEASE_POST_DATE_REQUIRED'),
                ('/dist/v24.24.0/SHASUMS256.txt.asc', b'changed manifest', 'NODE_SIGNED_MANIFEST_CHANGED'),
            ):
                with self.subTest(reason=reason):
                    public = Public(b'')
                    public.inputs[path] = value
                    with self.assertRaisesRegex(ValueError, reason):
                        freshness(BASE, common, public, closure)

    def test_exact_submission_only_and_shared_marker_survives_ambiguous_ack(self):
        self.assertEqual(COMMON['sha'](RAW), ALT['REQUEST_SHA'])
        self.assertEqual(REQUEST['options']['diskSizeGb'], '100')
        self.assertEqual(REQUEST['options']['requestedVerifyOption'], 'VERIFIED')
        called = []

        class AmbiguousWire:
            def json(self, method, host, path, body, timeout):
                called.append((method, host, path, body, timeout))
                raise TimeoutError

        with tempfile.TemporaryDirectory() as tmp:
            closure_pin = PACKET['inputs']['deployment/four-role/v2-custom-base-closure.json']
            directory = Path(tmp) / ('oldx-step05-v2-base-only-' + closure_pin)
            def submit():
                ALT['submit'](BASE, {**COMMON, 'fresh': lambda _: None}, A3V, FILES,
                              AmbiguousWire(), directory, 'a' * 64, {}, [], RAW)
            with self.assertRaises(TimeoutError):
                submit()
            with self.assertRaises(FileExistsError):
                submit()
            self.assertEqual(called, [('POST', 'cloudbuild.googleapis.com', BASE['BUILD_PATH'], RAW, 15)])
            self.assertEqual((directory / 'exact-request.json').read_bytes(), RAW)
            intent = next(directory.glob('*-BUILD_INTENT.json'))
            self.assertEqual(json.loads(intent.read_bytes())['requestSha256'], ALT['REQUEST_SHA'])
            self.assertTrue(list(directory.glob('*-HOLD.json')))

    def test_exact_authority_matrix_and_fail_closed_decisions(self):
        calls = []
        targets = []

        class ReadWire:
            def json(self, method, host, path, body=None, **kwargs):
                calls.append((method, host, path))
                if path == BASE['REPO']:
                    return 200, {'name': path[4:], 'dockerConfig': {'immutableTags': True}}
                if host == 'serviceusage.googleapis.com':
                    return 200, {'state': 'ENABLED'}
                if path.endswith(':testIamPermissions'):
                    return 200, {'permissions': body['permissions']}
                if '/tags/' in path:
                    return 404, {}
                if host == 'api.github.com':
                    return 200, {'commit': {'sha': ALT['SOURCE']}, 'private': False, 'sha': ALT['SOURCE']}
                raise AssertionError(path)

        def response(method, host, path, body, timeout):
            self.assertEqual((method, host, path, timeout), ('POST', ALT['POLICY'], ALT['POLICY_PATH'], 12))
            expected = body['accessTuple']
            targets.append(expected)
            result = {'accessTuple': {**expected, 'conditionContext': {}}, 'overallAccessState': 'CAN_ACCESS'}
            if expected['principal'] == A3V['SERVICE_AGENT']:
                result.update(overallAccessState='UNKNOWN_INFO',
                              allowPolicyExplanation={'allowAccessState': 'ALLOW_ACCESS_STATE_GRANTED'},
                              denyPolicyExplanation={'denyAccessState': 'DENY_ACCESS_STATE_NOT_DENIED'},
                              pabPolicyExplanation={'principalAccessBoundaryAccessState': 'PAB_ACCESS_STATE_UNKNOWN_INFO'})
            return 200, result

        rows = ALT['preflight'](BASE, A3V, ReadWire(), response, REQUEST)
        self.assertEqual([row['overallAccessState'] for row in rows], ['CAN_ACCESS'] * 5 + ['UNKNOWN_INFO'] * 2)
        self.assertEqual([row['disposition'] for row in rows],
                         ['VERIFIED_CAN_ACCESS'] * 5 + ['DEFERRED_PAB_UNKNOWN_INFO'] * 2)
        project_resource = '//cloudresourcemanager.googleapis.com/projects/oldx-staging'
        self.assertEqual(targets[4]['fullResourceName'], project_resource)
        self.assertEqual(targets[5]['fullResourceName'],
                         '//iam.googleapis.com/projects/oldx-staging/serviceAccounts/' + A3V['BUILDER'])
        self.assertEqual(targets[6]['fullResourceName'], project_resource)
        self.assertTrue(calls[-1][2].endswith('/tags/v2-base-9d10e2e93f21-826f911fcd84c4b5'))

        def changed(field, value):
            def scoped(*args):
                status, result = response(*args)
                return status, {**result, field: value}
            return scoped

        decision = ALT['policy_decision']
        for field, value in (
            ('overallAccessState', 'CANNOT_ACCESS'),
            ('overallAccessState', 'CAN_ACCESS'),
            ('allowPolicyExplanation', {'allowAccessState': 'ALLOW_ACCESS_STATE_NOT_GRANTED'}),
            ('denyPolicyExplanation', {'denyAccessState': 'DENY_ACCESS_STATE_DENIED'}),
            ('pabPolicyExplanation', {'principalAccessBoundaryAccessState': 'PAB_ACCESS_STATE_DENIED'}),
            ('accessTuple', {**targets[5], 'fullResourceName': project_resource}),
        ):
            with self.subTest(field=field, value=value):
                with self.assertRaises(ValueError):
                    decision(BASE, changed(field, value), targets[5], True)
        with self.assertRaisesRegex(ValueError, 'BUILDER_ACCESS_UNVERIFIED'):
            decision(BASE, changed('overallAccessState', 'UNKNOWN_INFO'), targets[0], False)

    def test_live_approval_must_bind_both_hashes_window_cost_and_owner(self):
        approved = {'executionApprovalComment': '7569999999', 'mechanismSha256': 'f' * 64,
                    'approvedAt': '2026-12-10T01:00:00Z', 'expiresAt': '2026-12-10T01:20:00Z'}
        body = '\n'.join(('APPROVE STEP05 PAB ALTERNATIVE', 'mechanismSha256=' + 'f' * 64,
                           'requestSha256=' + ALT['REQUEST_SHA'], 'approvedAt=' + approved['approvedAt'],
                           'expiresAt=' + approved['expiresAt'], 'acknowledgedCost=true'))
        reply = {'id': int(approved['executionApprovalComment']),
                 'issue_url': 'https://api.github.com' + BASE['GIT_API'] + '/issues/17',
                 'user': {'login': 'yasminparmar087-ops'}, 'body': body}

        class CommentWire:
            value = reply

            def json(self, method, host, path, *, auth):
                if (method, host, path, auth) != (
                    'GET', 'api.github.com', BASE['GIT_API'] + '/issues/comments/7569999999', False
                ):
                    raise AssertionError(path)
                return 200, self.value

        wire = CommentWire()
        ALT['verify_execution_approval'](BASE, wire, approved)
        for field, value in (
            ('user', {'login': 'other-owner'}), ('issue_url', 'https://example.test'),
            ('body', body.replace('acknowledgedCost=true', 'acknowledgedCost=false')),
            ('body', body.replace(approved['expiresAt'], '2026-12-10T01:10:00Z')),
            ('body', body.replace(ALT['REQUEST_SHA'], '0' * 64)),
        ):
            with self.subTest(field=field):
                wire.value = {**reply, field: value}
                with self.assertRaisesRegex(ValueError, 'EXACT_OWNER_EXECUTION_APPROVAL_UNVERIFIED'):
                    ALT['verify_execution_approval'](BASE, wire, approved)


if __name__ == '__main__':
    unittest.main()
