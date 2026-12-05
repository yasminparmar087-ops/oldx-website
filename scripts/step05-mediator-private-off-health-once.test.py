import copy
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).parent
m = runpy.run_path(str(HERE / 'step05-mediator-private-off-health-once.py'))
fix = runpy.run_path(str(HERE / 'step05-a4f-owner-private-off-health-audience-continuation.test.py'))
p, b, a = (fix[k] for k in ('p', 'b', 'module'))


def response(overall='CANNOT_ACCESS', allow='NOT_GRANTED', deny='NOT_DENIED', pab='NOT_ENFORCED'):
    return {'accessTuple': m['ACCESS'], 'overallAccessState': overall,
            'allowPolicyExplanation': {'allowAccessState': 'ALLOW_ACCESS_STATE_' + allow},
            'denyPolicyExplanation': {'denyAccessState': 'DENY_ACCESS_STATE_' + deny},
            'pabPolicyExplanation': {'principalAccessBoundaryAccessState': 'PAB_ACCESS_STATE_' + pab}}


class ScopeTests(unittest.TestCase):
    def test_distinguishes_missing_allow_and_existing_allow(self):
        self.assertEqual(m['access_state'](response()), 'MISSING_ALLOW')
        self.assertEqual(m['access_state'](response('CAN_ACCESS', 'GRANTED', pab='ALLOWED')), 'EXISTING_ALLOW')

    def test_deny_pab_unknown_and_wrong_tuple_are_never_grant_dispositions(self):
        for value, label in (
            (response(deny='DENIED'), 'EXPLICIT_DENY'),
            (response(pab='NOT_ALLOWED'), 'PRINCIPAL_BOUNDARY_RESTRICTED'),
            (response(deny='UNKNOWN_INFO'), 'DENY_OR_BOUNDARY_UNKNOWN'),
            (response(pab='UNKNOWN_INFO'), 'DENY_OR_BOUNDARY_UNKNOWN'),
            (response(allow='UNKNOWN_CONDITIONAL'), 'ALLOW_UNKNOWN_OR_INCONSISTENT'),
            ({**response(), 'accessTuple': {**m['ACCESS'], 'permission': 'run.services.update'}},
             'ACCESS_TUPLE_MISMATCH'),
        ):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, label):
                m['access_state'](value)

    def test_exact_mediator_tag_preserves_old_pin_and_rejects_promotion(self):
        fixture = fix['AudienceTests']()
        fixture.setUp()
        base = fixture.bases['mediator']
        planner = m['mediator_planner'](p, a)
        request = planner['plan']('mediator', base, base, 'old', 'tag')
        self.assertEqual(request['body']['traffic'], p['layouts']('mediator')['tag'])
        self.assertEqual(request['body']['traffic'][0]['percent'], 100)
        with self.assertRaisesRegex(ValueError, 'MEDIATOR_TRAFFIC_SCOPE'):
            planner['plan']('mediator', base, base, 'old', 'promotion')
        with self.assertRaisesRegex(ValueError, 'MEDIATOR_TRAFFIC_SCOPE'):
            planner['plan']('gateway', base, base, 'old', 'tag')

    def test_condition_rejects_foreign_host_or_non_health_path(self):
        condition = m['condition_for']
        for url in ('https://foreign.run.app/health', 'https://' + p['TAG'] + '---'
                    + a['roots']('mediator', p)[0][8:] + '/wrong'):
            with self.assertRaisesRegex(ValueError, 'CONDITION_ROUTE_SCOPE'):
                condition({'url': url}, 1200, 'a' * 16, a, p)


class GrantTests(unittest.TestCase):
    def setUp(self):
        self.now = 1700000000
        self.original = {'version': 3, 'etag': 'pre', 'bindings': [
            {'role': 'roles/run.invoker', 'members': ['serviceAccount:other@example.invalid'],
             'condition': {'title': 'other', 'expression': 'true'}}]}
        self.live = copy.deepcopy(self.original)
        self.writes = []
        self.journal = fix['previous']['Journal']()
        self.bases = {'mediator': {'policy': self.original}}
        self.b = b
        self.x = fix['x']
        self.lose = False
        self.lint = {}
        url = 'https://' + p['TAG'] + '---' + a['roots']('mediator', p)[0][8:] + '/health'
        self.guard = m['TemporaryInvoker'](self, self.original, {'url': url}, a, p,
                                           self.journal, wall=lambda: self.now, clock=lambda: self.now)

    def check_freshness(self):
        pass

    def sleep(self, seconds):
        self.now += seconds

    def call(self, method, host, path, body=None):
        if method == 'GET':
            self.assertEqual(path, self.x['policy_path']('mediator'))
            return copy.deepcopy(self.live)
        if host == 'iam.googleapis.com':
            self.assertEqual(path, '/v1/iamPolicies:lintPolicy')
            self.assertEqual(body['fullResourceName'], '//run.googleapis.com/' + m['SERVICE'])
            return self.lint
        self.assertEqual((method, host, path), ('POST', 'run.googleapis.com', m['IAM_PATH']))
        request = body['policy']
        self.assertEqual(body['updateMask'], 'bindings,etag')
        self.assertEqual(request['etag'], self.live['etag'])
        self.writes.append(copy.deepcopy(request))
        self.live = {**copy.deepcopy(request), 'etag': str(len(self.writes))}
        if self.lose:
            raise OSError('lost response')
        return copy.deepcopy(self.live)

    def test_conditional_grant_and_restore_preserve_unrelated_policy(self):
        self.guard.add()
        binding = self.writes[0]['bindings'][-1]
        self.assertEqual(binding['members'], [m['MEMBER']])
        self.assertIn("request.path == '/health'", binding['condition']['expression'])
        self.assertIn('request.time < timestamp(', binding['condition']['expression'])
        self.assertEqual(self.writes[0]['bindings'][:-1], self.original['bindings'])
        self.guard.remove()
        self.assertEqual(self.writes[1]['bindings'], self.original['bindings'])
        self.assertEqual(self.bases['mediator']['policy'], self.live)

    def test_concurrent_drift_blocks_cleanup_write(self):
        self.guard.add()
        self.live['etag'] = 'foreign'
        with self.assertRaisesRegex(ValueError, 'INVOKER_CLEANUP_POLICY_DRIFT'):
            self.guard.remove()
        self.assertEqual(len(self.writes), 1)

    def test_lost_grant_ack_does_not_attempt_blind_restore(self):
        self.lose = True
        with self.assertRaises(OSError):
            self.guard.add()
        with self.assertRaisesRegex(ValueError, 'INVOKER_MUTATION_OWNERSHIP_UNKNOWN'):
            self.guard.remove()
        self.assertEqual(len(self.writes), 1)

    def test_expiry_stops_forward_but_owned_grant_can_be_removed(self):
        self.guard.add()
        self.now += m['GRANT_SECONDS']
        with self.assertRaisesRegex(ValueError, 'INVOKER_EXPIRY_RESERVE'):
            self.guard.check_expiry()
        self.guard.remove()
        self.assertEqual(len(self.writes), 2)

    def test_failed_lint_never_writes_policy(self):
        self.lint = {'lintResults': [{'severity': 'WARNING'}]}
        with self.assertRaisesRegex(ValueError, 'INVOKER_CONDITION_LINT'):
            self.guard.add()
        self.guard.remove()
        self.assertEqual(self.writes, [])


class WorkflowCompositionTests(unittest.TestCase):
    def test_lost_health_response_still_removes_grant_before_tag_cleanup(self):
        events = []
        fixture = fix['AudienceTests']()
        fixture.setUp()
        base = fixture.bases['mediator']
        root = a['roots']('mediator', p)[0]
        snapshot = fixture.tagged('mediator', root)
        snapshot['service']['generation'] = '3'
        snapshot['service']['observedGeneration'] = '3'
        current = snapshot['service']
        ownership = int(current['generation']), current['etag']
        request = a['probe']('mediator', base, snapshot, 'tag', {**p, 'CALLER': {'mediator': 'gateway'}})

        class Parent:
            def __init__(self, api, journal, planner, b, x, access, bases, freshness):
                self.p, self.bases, self.freshness = planner, bases, freshness
                self.journal = journal

            def snapshot(self, role):
                return snapshot

            def workflow(self, role, caller, probe, owned):
                self.freshness()
                events.append('workflow')
                raise ValueError('HOSTED_OFF_HEALTH_FAILED')

        guard = Mock()
        guard.add.side_effect = lambda: events.append('grant')
        guard.remove.side_effect = lambda: events.append('restore-iam')
        with patch.dict(m['build_runner'].__globals__, {'TemporaryInvoker': Mock(return_value=guard)}):
            runner = m['build_runner']({'Runner': Parent}, b, p, fix['x'], a, {}, None,
                                       {'mediator': base}, 'MISSING_ALLOW', lambda: None,
                                       lambda: 'MISSING_ALLOW')
            with self.assertRaisesRegex(ValueError, 'HOSTED_OFF_HEALTH_FAILED'):
                runner.workflow('mediator', m['CALLER'], request, ownership)
        self.assertEqual(events, ['grant', 'workflow', 'restore-iam'])
        guard.check_expiry.assert_called_once()


if __name__ == '__main__':
    unittest.main()
