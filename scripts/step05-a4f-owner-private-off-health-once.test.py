import copy
from datetime import datetime, timedelta
import http.client
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import MagicMock, patch

HERE = Path(__file__).parent
module = runpy.run_path(str(HERE / 'step05-a4f-owner-private-off-health-once.py'))
planner = runpy.run_path(str(HERE / 'step05-a4f-private-off-traffic-plan.py'))
traffic_tests = runpy.run_path(str(HERE / 'step05-a4f-private-off-traffic-plan.test.py'))
transport = runpy.run_path(str(HERE / 'step05-post-a3o-private-off-health-once.py'))
invoker = runpy.run_path(str(HERE / 'step05-a3x-six-private-invokers-once.py'))
access = runpy.run_path(str(HERE / 'step05-a3w-iam-secret-metadata-once.py'))
a4d = runpy.run_path(str(HERE / 'step05-a4d-private-off-preflight-name-recovery.py'))
a4e = runpy.run_path(str(HERE / 'step05-a4e-remaining-private-off-no-traffic.py'))
ROLE = 'reader'


class Journal:
    def __init__(self):
        self.events = []

    def record(self, event, **details):
        self.events.append((event, details))


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.journal = Journal()
        self.writes = []
        self.policy_state = 'CAN_ACCESS'
        self.health_state = 'SUCCEEDED'
        self.fail_add = False
        self.lose_execution = False
        self.workflow_drift = False
        self.tagged = False
        self.generation = 2
        self.workflow = None
        fixture = traffic_tests['TrafficTests']()
        self.bases = {role: fixture.snapshot(role) for role in planner['ORDER']}
        self.tag_snapshot = fixture.snapshot(ROLE, 'tag')
        for snap in [*self.bases.values(), self.tag_snapshot]:
            snap['candidate']['conditions'].append({'type': 'ContainerReady', 'state': 'CONDITION_SUCCEEDED'})
        self.runner = module['Runner'](self.api, self.journal, planner, transport,
                                       invoker, access, self.bases, sleep=lambda _: None)

    @staticmethod
    def operation(result):
        return {'name': invoker['LOC'] + '/operations/mock', 'done': True, 'response': result}

    def api(self, method, host, path, body, timeout):
        self.assertEqual(timeout, 12)
        run, wf, executions = module['RUN'], module['WF'], module['EXEC']
        if host == run:
            base = invoker['path'](ROLE)
            self.assertTrue(path.startswith(base))
            snap = copy.deepcopy(self.tag_snapshot if self.tagged else self.bases[ROLE])
            service = snap['service']
            service.update(generation=str(self.generation), observedGeneration=str(self.generation),
                           etag=f'etag-{self.generation}')
            if method == 'PATCH':
                self.assertEqual(path, base + '?updateMask=traffic&allowMissing=false')
                self.assertEqual(set(body), {'name', 'etag', 'traffic'})
                self.assertEqual(body['etag'], service['etag'])
                self.assertEqual(body['traffic'][0]['percent'], 100)
                self.assertEqual(body['traffic'][0]['revision'], planner['revisions'](ROLE)[0])
                self.tagged = len(body['traffic']) == 2
                self.writes.append('tag' if self.tagged else 'restore')
                event = 'TAG_ADD_INTENT' if self.tagged else 'TAG_REMOVE_INTENT'
                self.assertIn(event, [name for name, _ in self.journal.events])
                self.generation += 1
                if self.fail_add and self.tagged:
                    raise OSError('lost response')
                return 200, self.operation({'name': invoker['service'](ROLE),
                                            'generation': str(self.generation),
                                            'etag': f'etag-{self.generation}'})
            self.assertEqual(method, 'GET')
            suffix = path.removeprefix(base)
            if suffix.startswith(':getIamPolicy'):
                return 200, snap['policy']
            if suffix.startswith('/revisions/'):
                old, candidate = planner['revisions'](ROLE)
                return 200, snap[{old: 'rollback', candidate: 'candidate'}[suffix.rsplit('/', 1)[1]]]
            return 200, service
        if host == 'iam.googleapis.com':
            self.assertEqual(method, 'GET')
            return 200, {'email': invoker['email']('gateway'), 'projectId': 'oldx-staging',
                         'uniqueId': invoker['ROLES']['gateway'][1]}
        if host == access['IAM_HOST']:
            self.assertEqual((method, path), ('POST', access['IAM_PATH']))
            return 200, {'accessTuple': body['accessTuple'], 'overallAccessState': self.policy_state}
        if host == wf:
            if method == 'POST':
                self.assertIn('workflows?workflowId=oldx-a4f-reader-', path)
                self.assertEqual(body['serviceAccount'], invoker['email']('gateway'))
                self.writes.append('workflow-create')
                name = invoker['LOC'] + '/workflows/' + path.split('=')[1]
                self.workflow = {**body, 'name': name, 'revisionId': '000001-mock',
                                 'createTime': '2026-12-05T12:00:00Z', 'state': 'ACTIVE'}
                return 200, self.operation(self.workflow)
            if method == 'DELETE':
                self.assertEqual(path, '/v1/' + self.workflow['name'])
                self.writes.append('workflow-delete')
                self.workflow = None
                return 200, self.operation({})
            self.assertEqual(method, 'GET')
            if self.workflow and self.workflow_drift and 'execute' in self.writes:
                return 200, {**self.workflow, 'revisionId': 'changed'}
            return (200, self.workflow) if self.workflow else (404, {})
        self.assertEqual(host, executions)
        name = self.workflow['name'] + '/executions/mock'
        if method == 'POST':
            self.writes.append('execute')
            if self.lose_execution:
                raise OSError('lost execution response')
            return 200, {'name': name}
        self.assertEqual((method, path), ('GET', '/v1/' + name))
        result = {'code': 200, 'contentType': 'application/json', 'exactOffBody': True}
        return 200, {'name': name, 'workflowRevisionId': self.workflow['revisionId'],
                     'state': self.health_state, 'result': json.dumps(result)}

    def check_role(self):
        self.runner.run_role(ROLE, self.runner.authorize(ROLE))

    def test_exact_off_probe_and_both_cleanups(self):
        self.check_role()
        self.assertEqual(self.writes, ['tag', 'workflow-create', 'execute', 'workflow-delete', 'restore'])
        self.assertFalse(self.tagged)
        self.assertIsNone(self.workflow)
        self.assertIn(('HOSTED_HEALTH', {'role': ROLE, 'passed': True}), self.journal.events)

    def test_failed_health_still_deletes_workflow_and_tag(self):
        self.health_state = 'FAILED'
        with self.assertRaisesRegex(ValueError, 'HOSTED_OFF_HEALTH_FAILED'):
            self.check_role()
        self.assertEqual(self.writes[-2:], ['workflow-delete', 'restore'])

    def test_ambiguous_tag_write_is_not_retried_or_reversed_blindly(self):
        self.fail_add = True
        with self.assertRaisesRegex(ValueError, 'TAG_OWNERSHIP_UNVERIFIED'):
            self.check_role()
        self.assertEqual(self.writes, ['tag'])

    def test_ambiguous_execution_still_cleans_owned_tag(self):
        self.lose_execution = True
        with self.assertRaisesRegex(ValueError, 'WORKFLOW_CLEANUP_OWNERSHIP_HOLD'):
            self.check_role()
        self.assertEqual(self.writes[-2:], ['execute', 'restore'])
        self.assertIsNotNone(self.workflow)

    def test_foreign_workflow_revision_is_preserved(self):
        self.workflow_drift = True
        with self.assertRaisesRegex(ValueError, 'WORKFLOW_CLEANUP_DRIFT'):
            self.check_role()
        self.assertNotIn('workflow-delete', self.writes)
        self.assertEqual(self.writes[-1], 'restore')

    def test_evidence_expiry_after_tag_still_restores_owned_traffic(self):
        self.runner.freshness = MagicMock(side_effect=[None, ValueError('A4D_EVIDENCE_STALE_OR_INVALID')])
        with self.assertRaisesRegex(ValueError, 'A4D_EVIDENCE_STALE_OR_INVALID'):
            self.check_role()
        self.assertEqual(self.writes, ['tag', 'restore'])
        self.assertFalse(self.tagged)

    def test_caller_must_have_fresh_effective_access(self):
        self.policy_state = 'CANNOT_ACCESS'
        with self.assertRaisesRegex(ValueError, 'CALLER_INVOKER_UNVERIFIED'):
            self.check_role()
        self.assertEqual(self.writes, [])

    def receipt_fixture(self):
        expected = {'order': list(planner['ORDER']), 'source': a4d['SOURCE'], 'job': a4d['JOB'],
                    'trafficPromotion': False, 'productEnabled': False, 'productionEnabled': False}
        prior, original, remaining, a3x = (module[k] for k in ('A4D', 'READER', 'A4E', 'A3X'))
        rows, completed = [], []
        files = {
            (prior, 'summary.json'): {'result': 'PASS_FOUR_PRIVATE_OFF_PREFLIGHT', 'source': a4d['SOURCE'],
                                     'job': a4d['JOB'], 'cloudWrites': 0, 'roles': rows,
                                     'checkedAt': '2026-12-05T10:00:00+00:00',
                                     'productEnabled': False, 'productionEnabled': False},
            (original, 'intent.json'): expected,
            (remaining, 'intent.json'): {**expected, 'order': list(planner['ORDER'][1:])},
            (remaining, 'summary.json'): {'result': 'PASS_THREE_CREATED_NO_TRAFFIC', 'roles': completed,
                                         'productEnabled': False, 'productionEnabled': False,
                                         'trafficPromotion': False},
            (a3x, 'summary.json'): {'result': 'PASS_SIX_EFFECTIVE_INVOKERS', 'policyWrites': 3,
                                   'effectiveEdges': 6, 'productEnabled': False,
                                   'productionEnabled': False, 'networkVerified': False},
        }
        for role, snap in self.bases.items():
            old, candidate = planner['revisions'](role)
            note = {'role': role, 'candidateRevision': candidate, 'servingRevision': old,
                    'digest': 'sha256:' + a4d['NEW'][role]}
            before = copy.deepcopy(snap['service'])
            before.update(etag='before', generation='1', observedGeneration='1', latestCreatedRevision=old)
            before['template']['containers'] = copy.deepcopy(snap['rollback']['containers'])
            before['template']['containers'][0]['startupProbe'] = {'httpGet': {'path': '/healthz'}}
            snap['rollback']['containers'][0]['startupProbe'] = {'httpGet': {'path': '/healthz'}}
            snap['service']['template']['containers'][0]['startupProbe'] = {'httpGet': {'path': '/health'}}
            snap['candidate']['containers'][0]['startupProbe'] = {'httpGet': {'path': '/health'}}
            request = a4e['plan'](before, old, candidate, snap['candidate']['containers'][0]['image'])
            rows.append({**note, 'previousRevision': old, 'uid': before['uid'], 'generation': '1'})
            for name, value in (('before', before), ('policy', snap['policy']),
                                ('rollback-revision', snap['rollback']), ('candidate-plan', request)):
                files[prior, role + '-' + name + '.json'] = value
            folder = original if role == ROLE else remaining
            terminal = self.operation({})
            for name, value in (('request', request), ('operation', {'name': terminal['name']}),
                                ('terminal', terminal), ('after', snap['service']),
                                ('policy-after', snap['policy']), ('candidate-revision', snap['candidate']),
                                ('verified', note)):
                files[folder, role + '/' + name + '.json'] = value
            if role == ROLE:
                files[remaining, 'reader-observed.json'] = {
                    'service': snap['service'], 'policy': snap['policy'], 'revision': snap['candidate']}
            else:
                completed.append(note)
        for index, edge in enumerate(access['EDGES'], 1):
            files[a3x, f'post-edge-{index}.json'] = {'edge': list(edge), 'result': 'CAN_ACCESS', 'http': 200}
        return files

    def bind_receipts(self, files):
        x = {**invoker, 'snapshot': lambda role, service: (
            service['uid'], service['generation'], service['latestReadyRevision'])}
        return module['receipts'](lambda folder, key: files[folder, key], planner,
                                  a4d, a4e, x, transport, access)

    def test_receipt_schema_binds_reader_and_remaining_roles(self):
        self.assertEqual(self.bind_receipts(self.receipt_fixture()),
                         (self.bases, '2026-12-05T10:00:00+00:00'))

    def test_receipt_rejects_changed_historical_operation(self):
        files = self.receipt_fixture()
        files[module['READER'], 'reader/terminal.json']['name'] = invoker['LOC'] + '/operations/foreign'
        with self.assertRaisesRegex(ValueError, 'A4E_OPERATION_BINDING'):
            self.bind_receipts(files)

    def test_packaged_health_source_and_exact_workflow_route(self):
        source_path = 'functions/staging-marketplace/four-role/server.mjs'
        source = subprocess.check_output(['git', 'show', a4d['SOURCE'] + ':' + source_path], cwd=HERE.parent)
        self.assertEqual(hashlib.sha256(source).hexdigest(),
                         '7db09aa62047abde517bac858a6d072ef70195948848d82e4d24d7fbc74b131d')
        self.assertIn(b"req.method==='GET'&&(req.url==='/health'||legacyLocalHealth)", source)
        self.assertIn(b"res.writeHead(200,{'content-type':'application/json'", source)
        self.assertIn(b"JSON.stringify({ok:true,role,state:bound()?'BOUND':'OFF',productReady:false})", source)
        for role in planner['ORDER']:
            closure = json.loads(subprocess.check_output(
                ['git', 'show', a4d['SOURCE'] + ':deployment/four-role/' + role + '/copy-closure.json'],
                cwd=HERE.parent))
            self.assertIn(source_path, closure['files'])
        probe = planner['probe'](ROLE, self.bases[ROLE], self.tag_snapshot, 'tag')
        steps = json.loads(module['workflow_source'](probe, ROLE))['main']['steps']
        self.assertEqual(steps[0], {'health': {'call': 'http.get', 'args': {'url': probe['url'],
                         'timeout': 20, 'auth': {'type': 'OIDC', 'audience': probe['oidcAudience']}},
                         'result': 'r'}})
        self.assertIn('len(keys(r.body)) == 4', steps[1]['report']['return']['exactOffBody'])


class PermissionTransportTests(unittest.TestCase):
    def setUp(self):
        self.connection = MagicMock()
        self.response = self.connection.getresponse.return_value.__enter__.return_value
        self.response.status = 200
        self.response.read.return_value = b'{}'
        connection = patch.object(http.client, 'HTTPSConnection', return_value=self.connection)
        self.https = connection.start()
        self.addCleanup(connection.stop)
        self.accounts = {invoker['email'](role) for role in planner['CALLER'].values()}
        self.api = module['ScopedTransport']('mock-owner-token', transport, self.accounts)

    def test_real_iam_get_transport_accepts_body_none_without_lint_clock(self):
        account = invoker['email']('gateway')
        path = module['SA_PATH'] + account + module['SA_FIELDS']
        self.response.read.return_value = json.dumps({'email': account}).encode()
        self.assertEqual(self.api('GET', module['IAM'], path, None, 12), (200, {'email': account}))
        self.assertEqual(self.connection.request.call_args.args, ('GET', path))
        self.assertIsNone(self.connection.request.call_args.kwargs['body'])
        self.response.getheader.assert_not_called()
        self.connection.close.assert_called_once()

    def test_historical_transport_still_validates_iam_lint_date(self):
        self.response.getheader.return_value = 'synthetic-server-date'
        condition = {'title': 'historical-test'}
        # Patch only the clock verifier to prove the original dispatch still calls it.
        with patch.dict(transport['Transport'].__call__.__globals__, {'verify_lint_clock': MagicMock()}):
            verify_clock = transport['Transport'].__call__.__globals__['verify_lint_clock']
            transport['Transport']('mock-owner-token')(
                'POST', module['IAM'], '/v1/iamPolicies:lintPolicy', {'condition': condition}, 12)
            verify_clock.assert_called_once_with('synthetic-server-date', condition)

    def test_owner_preflight_uses_exact_project_and_two_act_as_reads(self):
        self.response.read.side_effect = [
            json.dumps({'permissions': list(reversed(module['WORKFLOW_PERMISSIONS']))}).encode(),
            b'{"permissions":["iam.serviceAccounts.actAs"]}',
            b'{"permissions":["iam.serviceAccounts.actAs"]}',
        ]
        runner = module['Runner'](self.api, Journal(), planner, transport, invoker, access, {})
        runner.owner_permissions()
        expected_paths = [module['PROJECT_PERMISSIONS_PATH']] + [
            module['SA_PATH'] + account + ':testIamPermissions' for account in sorted(self.accounts)]
        calls = self.connection.request.call_args_list
        self.assertEqual([call.args for call in calls], [('POST', path) for path in expected_paths])
        self.assertEqual([json.loads(call.kwargs['body']) for call in calls], [
            {'permissions': list(module['WORKFLOW_PERMISSIONS'])},
            {'permissions': ['iam.serviceAccounts.actAs']},
            {'permissions': ['iam.serviceAccounts.actAs']},
        ])
        self.assertEqual(runner.journal.events, [('OWNER_PERMISSIONS_VERIFIED', {})])

    def test_missing_owner_permissions_fail_closed_at_each_gate(self):
        runner = module['Runner'](self.api, Journal(), planner, transport, invoker, access, {})
        with self.assertRaisesRegex(ValueError, 'OWNER_WORKFLOW_PERMISSIONS'):
            runner.owner_permissions()
        self.assertEqual(self.connection.request.call_count, 1)
        self.connection.reset_mock()
        self.response.read.side_effect = [
            json.dumps({'permissions': list(module['WORKFLOW_PERMISSIONS'])}).encode(), b'{}']
        with self.assertRaisesRegex(ValueError, 'OWNER_ACT_AS_PERMISSION'):
            runner.owner_permissions()
        self.assertEqual(self.connection.request.call_count, 2)
        self.assertEqual(runner.journal.events, [])

    def test_iam_mutation_and_unapproved_account_rejected_before_socket(self):
        for method, path, body in (
            ('POST', '/v1/iamPolicies:lintPolicy', {'condition': {}}),
            ('GET', module['SA_PATH'] + invoker['email']('backend') + module['SA_FIELDS'], None),
        ):
            with self.assertRaisesRegex(ValueError, 'IAM_READ_REQUEST_SCOPE'):
                self.api(method, module['IAM'], path, body, 12)
        self.https.assert_not_called()

    def test_real_permission_transport_bounds_and_closes_response(self):
        self.response.read.return_value = b' ' * (module['LIMIT'] + 1)
        with self.assertRaisesRegex(ValueError, 'PERMISSION_RESPONSE_TOO_LARGE'):
            self.api('GET', module['IAM'], module['SA_PATH'] + invoker['email']('gateway')
                     + module['SA_FIELDS'], None, 2)
        self.response.read.assert_called_once_with(module['LIMIT'] + 1)
        self.assertEqual(self.https.call_args.kwargs['timeout'], 2)
        self.connection.close.assert_called_once()

    def test_real_permission_transport_fails_closed_on_timeout(self):
        self.response.read.side_effect = TimeoutError()
        with self.assertRaisesRegex(ValueError, 'PERMISSION_READ_UNCERTAIN'):
            self.api('GET', module['IAM'], module['SA_PATH'] + invoker['email']('gateway')
                     + module['SA_FIELDS'], None, 2)
        self.connection.close.assert_called_once()


class TimeGuardTests(unittest.TestCase):
    def test_evidence_age_and_residual_review_deadline(self):
        fresh = module['evidence_fresh']
        now = datetime.fromisoformat('2026-12-05T11:00:00+00:00')
        fresh('2026-12-05T10:00:00+00:00', a4d['DB'], now)
        for checked, database in (
            ('2026-12-05T08:59:59+00:00', a4d['DB']),
            ('2026-12-05T10:00:00+00:00', '2026-12-03T10:59:59+00:00'),
            ('2026-12-05T11:00:01+00:00', a4d['DB']),
            ('2026-12-05T10:00:00', a4d['DB']),
        ):
            with self.subTest(checked=checked, database=database), self.assertRaisesRegex(
                    ValueError, 'A4D_EVIDENCE_STALE_OR_INVALID'):
                fresh(checked, database, now)
        with self.assertRaisesRegex(ValueError, 'RESIDUAL_ACCEPTANCE_REVIEW_DUE'):
            fresh('2026-12-11T23:00:00+05:30', '2026-12-11T00:00:00+05:30',
                  module['RISK_REVIEW_BY'])

    def test_operation_respects_deadline_and_caps_poll_timeout(self):
        now = [0]
        calls = []
        operation = {'name': invoker['LOC'] + '/operations/fixture'}

        def api(method, host, path, body, timeout):
            calls.append((method, path, timeout))
            now[0] += timeout
            return 200, operation

        def sleep(seconds):
            now[0] += seconds

        runner = module['Runner'](api, Journal(), planner, transport, invoker, access, {},
                                   clock=lambda: now[0], sleep=sleep)
        with self.assertRaisesRegex(ValueError, 'API_DEADLINE_EXCEEDED'):
            runner.operation(module['RUN'], '/v2/', operation, 'TEST', deadline=8)
        self.assertEqual(calls, [('GET', '/v2/' + operation['name'], 5)])


class FreshnessReceiptTests(unittest.TestCase):
    def setUp(self):
        self.historical = '2026-12-05T10:00:00+00:00'
        self.started = datetime.fromisoformat('2026-12-05T12:15:00+00:00')
        self.completed = self.started + timedelta(seconds=45)
        self.bindings = {'history/summary.json': 'a' * 64}
        fixture = traffic_tests['TrafficTests']()
        self.snapshots = {role: fixture.snapshot(role) for role in planner['ORDER']}
        for snap in self.snapshots.values():
            snap['candidate']['conditions'].append({'type': 'ContainerReady', 'state': 'CONDITION_SUCCEEDED'})
        self.receipt = module['freshness_receipt'](
            self.historical, self.bindings, self.snapshots, self.started, self.completed)

    def verify(self, receipt, snapshots=None, now=None, bindings=None):
        module['verify_freshness'](receipt, self.historical, bindings or self.bindings,
                                   a4d['DB'], now or self.completed, snapshots)

    def test_refresh_accepts_old_historical_timestamp_and_binds_new_observation(self):
        before = copy.deepcopy(self.snapshots)
        read_only = MagicMock()
        read_only.preflight_snapshots.return_value = self.snapshots
        save = MagicMock()
        clock = iter((self.started, self.completed))
        name = module['refresh'](read_only, self.historical, self.bindings, a4d['DB'],
                                 save, lambda: next(clock))
        save.assert_called_once_with(module['STATE'] / name, self.receipt)
        self.assertRegex(name, module['FRESHNESS_NAME'])
        self.assertEqual(self.snapshots, before)
        self.verify(self.receipt, self.snapshots)

    def test_refresh_failure_does_not_save(self):
        read_only = MagicMock()
        read_only.preflight_snapshots.side_effect = ValueError('IAM_DRIFT')
        save = MagicMock()
        with self.assertRaisesRegex(ValueError, 'IAM_DRIFT'):
            module['refresh'](read_only, self.historical, self.bindings, a4d['DB'],
                              save, lambda: self.started)
        save.assert_not_called()

    def test_refresh_expiry_is_counted_from_start_and_checks_historical_hashes(self):
        with self.assertRaisesRegex(ValueError, 'A4D_EVIDENCE_STALE_OR_INVALID'):
            self.verify(self.receipt, now=self.started + timedelta(hours=2, seconds=1))
        with self.assertRaisesRegex(ValueError, 'FRESHNESS_HISTORICAL_BINDING'):
            self.verify(self.receipt, bindings={'history/summary.json': 'b' * 64})
        late = self.started + timedelta(seconds=module['REFRESH_SECONDS'] + 1)
        with self.assertRaisesRegex(ValueError, 'FRESHNESS_OBSERVATION_WINDOW'):
            self.verify({**self.receipt, 'completedAt': late.isoformat()}, now=late)

    def test_exact_snapshot_drift_rejects_before_marker(self):
        self.snapshots['gateway']['service']['etag'] = 'different'
        runner = module['Runner'](MagicMock(), None, planner, transport, invoker, access, self.snapshots)
        runner.preflight_snapshots = MagicMock(return_value=self.snapshots)
        runner.owner_permissions = MagicMock()
        claim = MagicMock()
        with self.assertRaisesRegex(ValueError, 'FRESHNESS_SNAPSHOT_DRIFT'):
            runner.run(lambda snaps: self.verify(self.receipt, snaps), claim)
        runner.owner_permissions.assert_not_called()
        claim.assert_not_called()

    def test_permission_denial_cannot_consume_marker(self):
        runner = module['Runner'](MagicMock(), None, planner, transport, invoker, access, self.snapshots)
        runner.preflight_snapshots = MagicMock(return_value=self.snapshots)
        runner.owner_permissions = MagicMock(side_effect=ValueError('OWNER_WORKFLOW_PERMISSIONS'))
        claim = MagicMock()
        with self.assertRaisesRegex(ValueError, 'OWNER_WORKFLOW_PERMISSIONS'):
            runner.run(lambda snaps: self.verify(self.receipt, snaps), claim)
        claim.assert_not_called()

    def test_marker_is_between_all_checks_and_first_write(self):
        runner = module['Runner'](MagicMock(), None, planner, transport, invoker, access, self.snapshots)
        stages = MagicMock()
        stages.snapshots.return_value = self.snapshots
        runner.preflight_snapshots = stages.snapshots
        runner.owner_permissions = stages.permissions
        runner.authorize = stages.authorize
        runner.run_role = stages.forward
        runner.run(stages.verify, stages.claim)
        self.assertEqual([call[0] for call in stages.mock_calls][:7],
                         ['snapshots', 'verify', 'permissions', 'authorize', 'authorize', 'authorize', 'claim'])
        self.assertEqual(stages.forward.call_count, 3)
        stages.claim.return_value.close.assert_called_once()

    def test_four_role_snapshot_reads_exact_uris_and_rejects_traffic_drift(self):
        replies = {}
        for role, snap in self.snapshots.items():
            path = invoker['path'](role)
            old, candidate = planner['revisions'](role)
            replies.update({path: snap['service'], invoker['policy_path'](role): snap['policy'],
                            path + '/revisions/' + old: snap['rollback'],
                            path + '/revisions/' + candidate: snap['candidate']})
        api = MagicMock(side_effect=lambda method, host, path, body, timeout: (200, replies[path]))
        runner = module['Runner'](module['read_only_run_transport'](api, replies), None,
                                   planner, transport, invoker, access, copy.deepcopy(self.snapshots))
        self.assertEqual(runner.preflight_snapshots(), self.snapshots)
        self.assertEqual([call.args for call in api.call_args_list],
                         [('GET', module['RUN'], path, None, 12) for path in replies])
        self.snapshots['mediator']['service']['trafficStatuses'][0]['percent'] = 99
        with self.assertRaisesRegex(ValueError, 'TRAFFIC_RECONCILIATION_UNKNOWN'):
            runner.preflight_snapshots()

    def test_refresh_transport_allows_only_exact_bodyless_run_reads(self):
        api = MagicMock()
        path = invoker['path']('reader')
        read = module['read_only_run_transport'](api, {path})
        read('GET', module['RUN'], path, None, 12)
        for invalid in (('PATCH', module['RUN'], path, None, 12),
                        ('GET', module['RUN'], path + ':getIamPolicy', None, 12),
                        ('GET', module['WF'], path, None, 12),
                        ('GET', module['RUN'], path, {}, 12)):
            with self.assertRaisesRegex(ValueError, 'FRESHNESS_GET_ONLY_SCOPE'):
                read(*invalid)
        api.assert_called_once_with('GET', module['RUN'], path, None, 12)


if __name__ == '__main__':
    unittest.main()
