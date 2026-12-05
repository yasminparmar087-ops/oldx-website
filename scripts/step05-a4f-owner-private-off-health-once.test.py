import copy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import unittest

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
            snap['candidate']['conditions'].append({'type': 'ContainerReady', 'state': 'CONDITION_SUCCEEDED'})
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
        self.assertEqual(self.bind_receipts(self.receipt_fixture()), self.bases)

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


if __name__ == '__main__':
    unittest.main()
