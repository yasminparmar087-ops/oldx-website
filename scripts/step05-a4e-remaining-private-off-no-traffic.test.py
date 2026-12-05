import copy
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'continuation', Path(__file__).with_name('step05-a4e-remaining-private-off-no-traffic.py'))
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


class ContinuationTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name) / 'new-journal'
        self.addCleanup(patch.stopall)
        patch.object(launcher, 'OUT', self.out).start()
        self.saved, self.before, self.after, self.revisions, self.policies = {}, {}, {}, {}, {}
        self.original, self.paths, self.pending, self.mutations = {}, {}, set(), []
        self.summary = {'roles': []}
        self.patch_status = 200
        self.occupied = set()
        self.n = {'SOURCE': 'source', 'JOB': 'job', 'NEW': {},
                  'containers_equivalent': lambda a, b: a == b, 'save': self.save}
        self.b = {'same_policy': lambda a, b, *, etag: etag and a == b,
                  'operation_name': lambda name: name}
        self.x = {'path': lambda role: self.paths[role], 'policy_path': self.policy_path,
                  'snapshot': self.snapshot, 'ROLES': {}, 'REGISTRY': 'example.invalid/'}
        ready = {'type': 'Ready', 'state': 'CONDITION_SUCCEEDED'}
        for role, previous in launcher.OLD.items():
            candidate = role + '-a4d-20261205'
            image = self.x['REGISTRY'] + role + '@sha256:' + 'a' * 64
            self.n['NEW'][role] = 'a' * 64
            self.x['ROLES'][role] = (None, None, role, role)
            path = self.paths[role] = '/v2/projects/staging/locations/region/services/' + role
            old = {'name': path[4:], 'uid': role + '-uid', 'etag': 'before', 'generation': '1',
                   'ingress': 'INGRESS_TRAFFIC_INTERNAL_ONLY',
                   'template': {'revision': previous, 'serviceAccount': role + '@example.invalid',
                                'containers': [{'image': 'old', 'env': [
                                    {'name': 'OLDX_H2AH_ENABLED', 'value': 'false'}],
                                    'startupProbe': {'httpGet': {'path': '/healthz'}}}]}}
            body = launcher.plan(old, previous, candidate, image)
            old['traffic'] = copy.deepcopy(body['traffic'])
            policy = {'etag': 'iam', 'bindings': []}
            prev = {'name': previous, 'uid': role + '-rollback', 'conditions': [ready],
                    **{k: old['template'][k] for k in ('containers', 'serviceAccount')}}
            self.before[role] = copy.deepcopy(old)
            self.revisions[role, previous] = copy.deepcopy(prev)
            self.policies[role] = copy.deepcopy(policy)
            self.saved[role] = dict(before=old, policy=policy, **{
                'rollback-revision': prev, 'candidate-plan': body})
            after = copy.deepcopy(old)
            after.update(etag='after', generation='2', observedGeneration='2',
                         latestCreatedRevision=candidate, latestReadyRevision=previous,
                         terminalCondition=ready, trafficStatuses=copy.deepcopy(body['traffic']))
            after['template'].update(copy.deepcopy(body['template']))
            self.after[role] = after
            self.revisions[role, candidate] = {
                'name': path[4:] + '/revisions/' + candidate,
                'containers': copy.deepcopy(body['template']['containers']),
                'serviceAccount': old['template']['serviceAccount'],
                'conditions': [ready, {'type': 'ContainerReady', 'state': 'CONDITION_SUCCEEDED'},
                               {'type': 'Active', 'state': 'CONDITION_FAILED'},
                               {'type': 'ResourcesAvailable', 'state': 'CONDITION_RECONCILING'}]}
            self.summary['roles'].append({'role': role, 'uid': old['uid'], 'generation': '1',
                                          'previousRevision': previous, 'candidateRevision': candidate,
                                          'digest': 'sha256:' + self.n['NEW'][role]})
        self.original = copy.deepcopy({
            'reader/request.json': self.saved['reader']['candidate-plan'],
            'reader/operation.json': {'name': 'reader-op'},
            'reader/terminal.json': {'name': 'reader-op', 'done': True, 'response': {}},
            'reader/after.json': self.after['reader'],
            'reader/policy-after.json': self.policies['reader']})

    def save(self, path, value):
        with path.open('x') as handle:
            json.dump(value, handle)

    def snapshot(self, role, obj):
        self.assertEqual(obj['ingress'], 'INGRESS_TRAFFIC_INTERNAL_ONLY')
        return obj['uid'], obj['generation'], launcher.OLD[role]

    def policy_path(self, role):
        return self.paths[role] + ':getIamPolicy'

    def api(self, method, host, path, body, timeout):
        self.assertEqual(host, 'run.googleapis.com')
        service = path.split('?')[0].split('/revisions/')[0].split(':getIamPolicy')[0]
        role = next(role for role, url in self.paths.items() if url == service)
        deployed = role == 'reader' or role in self.pending
        if method == 'PATCH':
            self.assertIn(role, launcher.REMAINING)
            self.assertNotIn(role, self.pending)
            self.assertEqual(path, service + '?updateMask=' + launcher.MASK + '&allowMissing=false')
            self.assertEqual(body, self.saved[role]['candidate-plan'])
            self.assertEqual(json.loads((self.out / role / 'request.json').read_text()), body)
            self.mutations.append(role)
            self.pending.add(role)
            return self.patch_status, {'name': role + '-op', 'done': True, 'response': {}}
        self.assertEqual(method, 'GET')
        if path.endswith(':getIamPolicy'):
            return 200, self.policies[role]
        if '/revisions/' in path:
            revision = path.rsplit('/', 1)[1]
            if revision != launcher.OLD[role] and not deployed and role not in self.occupied:
                return 404, {}
            return 200, self.revisions[role, revision]
        return 200, self.after[role] if deployed else self.before[role]

    def run_batch(self):
        launcher.run(self.n, self.b, self.x, lambda role, suffix: self.saved[role][suffix],
                     self.summary, self.original.__getitem__, lambda: self.api)

    def test_inactive_candidate_and_exact_three_writes(self):
        original = copy.deepcopy(self.original)
        self.run_batch()
        self.assertEqual(self.mutations, ['backend', 'gateway', 'mediator'])
        self.assertEqual(self.original, original)
        self.assertFalse((self.out / 'reader').exists())
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertEqual(summary['result'], 'PASS_THREE_CREATED_NO_TRAFFIC')
        self.assertFalse(summary['trafficPromotion'])

    def test_reader_operation_identity_mismatch_stops_before_writes(self):
        self.original['reader/terminal.json']['name'] = 'other-op'
        with self.assertRaisesRegex(ValueError, 'READER_OPERATION_BINDING'):
            self.run_batch()
        self.assertEqual(self.mutations, [])
        self.assertFalse(self.out.exists())

    def test_reader_iam_drift_stops_before_writes(self):
        self.policies['reader']['etag'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'POST_IAM_DRIFT_READER'):
            self.run_batch()
        self.assertEqual(self.mutations, [])

    def test_mediator_preflight_drift_stops_all_writes(self):
        self.before['mediator']['etag'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'SERVICE_DRIFT_MEDIATOR'):
            self.run_batch()
        self.assertEqual(self.mutations, [])

    def test_existing_gateway_candidate_blocks_all_writes(self):
        self.occupied.add('gateway')
        with self.assertRaisesRegex(ValueError, 'CANDIDATE_EXISTS_OR_UNKNOWN_GATEWAY'):
            self.run_batch()
        self.assertEqual(self.mutations, [])
        self.assertFalse(self.out.exists())

    def test_consumed_continuation_stops_before_network(self):
        self.out.mkdir()
        with patch.object(launcher.os, 'geteuid', return_value=0), \
             patch.object(launcher.os, 'umask'), patch.object(launcher.os, 'chdir'), \
             patch.object(launcher.sys, 'argv', ['launcher', launcher.APPROVAL]), \
             patch.object(launcher.urllib.request, 'urlopen') as urlopen:
            with self.assertRaisesRegex(ValueError, 'ONE_SHOT_EXISTS_NO_REPLAY'):
                launcher.main()
            urlopen.assert_not_called()

    def test_backend_not_ready_stops_later_roles(self):
        candidate = self.saved['backend']['candidate-plan']['template']['revision']
        self.revisions['backend', candidate]['conditions'][1]['state'] = 'CONDITION_FAILED'
        with self.assertRaisesRegex(ValueError, 'NEW_REVISION_UNVERIFIED'):
            self.run_batch()
        self.assertEqual(self.mutations, ['backend'])
        self.assertTrue((self.out / 'backend' / 'terminal.json').is_file())
        self.assertFalse((self.out / 'summary.json').exists())

    def test_traffic_change_stops_later_roles(self):
        self.after['backend']['trafficStatuses'][0]['percent'] = 99
        with self.assertRaisesRegex(ValueError, 'OLD_TRAFFIC_OR_SETTINGS_UNVERIFIED_BACKEND'):
            self.run_batch()
        self.assertEqual(self.mutations, ['backend'])

    def test_template_security_drift_stops_later_roles(self):
        self.after['backend']['template']['serviceAccount'] = 'changed@example.invalid'
        with self.assertRaisesRegex(ValueError, 'POST_TEMPLATE_DRIFT'):
            self.run_batch()
        self.assertEqual(self.mutations, ['backend'])

    def test_patch_conflict_does_not_retry(self):
        self.patch_status = 409
        with self.assertRaisesRegex(ValueError, 'PATCH_HTTP_409_NO_RETRY'):
            self.run_batch()
        self.assertEqual(self.mutations, ['backend'])
        self.assertTrue((self.out / 'backend' / 'request.json').is_file())


if __name__ == '__main__':
    unittest.main()
