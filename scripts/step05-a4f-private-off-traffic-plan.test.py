import copy
from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).parent
a4f = runpy.run_path(str(HERE / 'step05-a4f-private-off-traffic-plan.py'))
PINS, ORDER, TAG = (a4f[key] for key in ('PINS', 'ORDER', 'TAG'))


class TrafficTests(unittest.TestCase):
    def snapshot(self, role, state='old'):
        service, image, _, digest = PINS[role]
        old, candidate = a4f['revisions'](role)
        name = a4f['LOCATION'] + service
        root = 'https://' + service + '-private.run.app'
        container = {'image': a4f['REGISTRY'] + image + '@sha256:' + digest,
                     'env': [{'name': 'OLDX_H2AH_ENABLED', 'value': 'false'}]}
        ready = {'type': 'Ready', 'state': 'CONDITION_SUCCEEDED'}
        traffic = a4f['layouts'](role)[state]
        observed = copy.deepcopy(traffic)
        if state == 'tag':
            del observed[1]['percent']
            observed[1]['uri'] = 'https://' + TAG + '---' + root.removeprefix('https://')
        template = {'serviceAccount': 'role@example.invalid', 'containers': [container]}
        return {
            'service': {'name': name, 'uid': 'service-id', 'etag': 'new-etag',
                        'generation': '2', 'observedGeneration': '2', 'uri': root,
                        'latestCreatedRevision': candidate, 'latestReadyRevision': old,
                        'terminalCondition': ready, 'ingress': 'INGRESS_TRAFFIC_INTERNAL_ONLY',
                        'template': template, 'traffic': traffic, 'trafficStatuses': observed},
            'policy': {'etag': 'policy-etag', 'bindings': []},
            'rollback': {'name': name + '/revisions/' + old, 'uid': 'old-id',
                         'conditions': [ready], 'serviceAccount': template['serviceAccount'],
                         'containers': [{**container, 'image': 'old-image'}]},
            'candidate': {'name': name + '/revisions/' + candidate, 'uid': 'candidate-id',
                          'conditions': [ready], 'serviceAccount': template['serviceAccount'],
                          'containers': [copy.deepcopy(container)]},
        }

    def test_pins_match_a4d_and_a4e(self):
        a4d = runpy.run_path(str(HERE / 'step05-a4d-private-off-preflight-name-recovery.py'))
        a4e = runpy.run_path(str(HERE / 'step05-a4e-remaining-private-off-no-traffic.py'))
        self.assertEqual({r: PINS[r][3] for r in ORDER}, a4d['NEW'])
        self.assertEqual({r: a4f['revisions'](r)[0] for r in ORDER}, a4e['OLD'])

    def test_tag_plan_pins_old_and_limits_patch(self):
        baseline = self.snapshot('reader')
        current = copy.deepcopy(baseline)
        current['service']['etag'] = 'fresh'
        prior = copy.deepcopy(current)
        result = a4f['plan']('reader', baseline, current, 'old', 'tag')
        self.assertEqual(current, prior)
        self.assertEqual(set(result['body']), {'name', 'etag', 'traffic'})
        self.assertEqual(result['body']['etag'], 'fresh')
        self.assertTrue(result['path'].endswith('?updateMask=traffic&allowMissing=false'))
        self.assertEqual([t['percent'] for t in result['body']['traffic']], [100, 0])

    def test_probe_targets_tag_with_untagged_audience(self):
        probe = a4f['probe']('reader', self.snapshot('reader'), self.snapshot('reader', 'tag'), 'tag')
        self.assertEqual(probe['method'], 'GET')
        self.assertEqual(probe['callerRole'], 'gateway')
        self.assertTrue(probe['url'].startswith('https://' + TAG + '---'))
        self.assertTrue(probe['url'].endswith('/health'))
        self.assertNotIn(TAG, probe['oidcAudience'])

    def test_probe_rejects_ordinary_url_and_unproved_mediator_caller(self):
        for role in ('reader', 'mediator'):
            with self.subTest(role=role), self.assertRaises(ValueError):
                a4f['probe'](role, self.snapshot(role), self.snapshot(role), 'tag')
        with self.assertRaisesRegex(ValueError, 'PROBE_CALLER_UNAPPROVED'):
            a4f['plan']('mediator', self.snapshot('mediator'), self.snapshot('mediator'), 'old', 'promotion')

    def test_mismatched_tag_uri_fails_closed(self):
        current = self.snapshot('reader', 'tag')
        current['service']['trafficStatuses'][1]['uri'] = 'https://other.run.app'
        with self.assertRaisesRegex(ValueError, 'TAG_URI_UNVERIFIED'):
            a4f['probe']('reader', self.snapshot('reader'), current, 'tag')

    def test_off_health_contract(self):
        body = dict(ok=True, role='reader', state='OFF', productReady=False)
        self.assertTrue(a4f['off_health']('reader', 200, 'application/json; charset=utf-8', body))
        self.assertFalse(a4f['off_health']('reader', 302, 'application/json', body))
        self.assertFalse(a4f['off_health']('reader', 200, 'text/html', body))
        self.assertFalse(a4f['off_health']('reader', 200, 'application/json', {**body, 'role': 'backend'}))
        self.assertFalse(a4f['off_health']('reader', 200, 'application/json', {**body, 'state': 'BOUND'}))

    def test_full_preflight_rejects_security_drift(self):
        bases = {r: self.snapshot(r) for r in ORDER}
        a4f['initial_preflight'](bases, bases)
        for section, key, value in (
            ('service', 'ingress', 'INGRESS_TRAFFIC_ALL'), ('policy', 'etag', 'changed'),
            ('candidate', 'uid', 'changed'), ('rollback', 'uid', 'changed'),
        ):
            with self.subTest(key=key):
                current = copy.deepcopy(bases)
                current['mediator'][section][key] = value
                with self.assertRaises(ValueError):
                    a4f['initial_preflight'](bases, current)

    def test_even_matching_baseline_cannot_override_digest_or_off_flag(self):
        for key, value in (('image', 'different@sha256:' + 'a' * 64), ('env', [])):
            with self.subTest(key=key):
                snapshot = self.snapshot('backend')
                snapshot['candidate']['containers'][0][key] = value
                with self.assertRaises(ValueError):
                    a4f['plan']('backend', snapshot, snapshot, 'old', 'promotion')

    def test_rollback_removes_tag_or_promotion_to_exact_old_pin(self):
        role = 'gateway'
        baseline = self.snapshot(role)
        baseline['service']['etag'] = 'stale'
        for expected in ('tag', 'promotion'):
            current = self.snapshot(role, expected)
            result = a4f['plan'](role, baseline, current, expected, 'old')
            self.assertEqual(result['body']['traffic'], baseline['service']['traffic'])
            self.assertEqual(result['body']['etag'], 'new-etag')
        self.assertIsNone(a4f['plan'](role, baseline, self.snapshot(role), 'promotion', 'old'))

    def test_rollback_reverse_order_skips_already_old(self):
        bases = {r: self.snapshot(r) for r in ORDER}
        observed = {r: self.snapshot(r, 'promotion') for r in ORDER[:2]}
        observed['gateway'] = self.snapshot('gateway')
        self.assertEqual(a4f['rollback_order'](ORDER[:3], bases, observed, 'promotion'),
                         ('backend', 'reader'))

    def test_ambiguous_or_foreign_traffic_returns_no_rollback_plan(self):
        for drift in ('mixed', 'foreign', 'pending'):
            with self.subTest(drift=drift):
                current = self.snapshot('backend', 'promotion')
                if drift == 'mixed':
                    current['service']['trafficStatuses'] = self.snapshot('backend')['service']['traffic']
                elif drift == 'foreign':
                    for key in ('traffic', 'trafficStatuses'):
                        current['service'][key][0]['percent'] = 90
                else:
                    current['service']['reconciling'] = True
                with self.assertRaises(ValueError):
                    a4f['rollback_order'](ORDER[:2], {'reader': self.snapshot('reader'),
                                                     'backend': self.snapshot('backend')},
                                          {'reader': self.snapshot('reader', 'promotion'),
                                           'backend': current}, 'promotion')


if __name__ == '__main__':
    unittest.main()
