import copy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).parent
r = runpy.run_path(str(HERE / 'step05-mediator-post-health-read-only.py'))
fixtures = runpy.run_path(str(HERE / 'step05-mediator-private-off-health-once.test.py'))
m, a, p, b = (fixtures[key] for key in ('m', 'a', 'p', 'b'))
x, q = (fixtures['fix'][key] for key in ('x', 'quota'))
ROLE = 'mediator'


class CleanupTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures['fix']['AudienceTests']()
        fixture.setUp()
        self.base = fixture.bases[ROLE]
        self.base['candidate']['conditions'].append({'type': 'ContainerReady', 'state': 'CONDITION_SUCCEEDED'})
        self.events = {event: {'event': event} for event in r['EVENTS']}
        self.events['MEDIATOR_PREFLIGHT'].update(reconciliationSha256=r['REPORT_PIN'], disposition='MISSING_ALLOW')
        self.events['MEDIATOR_HEALTH_AND_CLEANUP_PASS'].update(productEnabled=False, productionEnabled=False)
        for prefix in ('TAG_ADD', 'TAG_REMOVE', 'WORKFLOW_CREATE', 'WORKFLOW_DELETE'):
            for suffix in ('_ACK', '_TERMINAL'):
                self.events[prefix + suffix]['operation'] = x['LOC'] + '/operations/' + prefix.lower().replace('_', '-')
        for prefix, traffic, etag in (('TAG_ADD', 'tag', 'pre'), ('TAG_REMOVE', 'old', 'tag')):
            self.events[prefix + '_INTENT']['request'] = {'method': 'PATCH',
                'path': m['SERVICE_PATH'] + '?updateMask=traffic&allowMissing=false',
                'body': {'name': self.base['service']['name'], 'etag': etag, 'traffic': p['layouts'](ROLE)[traffic]}}
        self.events['TAG_OWNERSHIP_VERIFIED'].update(generation=3, etag='tag')
        tagged = 'https://' + p['TAG'] + '---' + self.base['service']['uri'][8:] + '/health'
        probe = {'url': tagged, 'oidcAudience': self.base['service']['uri']}
        condition = m['condition_for'](probe, 1799999999, 'a' * 16, a, p)
        self.events['MEDIATOR_INVOKER_ADD_INTENT']['policy'] = {
            **self.base['policy'], 'version': 3,
            'bindings': [{'role': 'roles/run.invoker', 'members': [m['MEMBER']], 'condition': condition}]}
        self.events['MEDIATOR_INVOKER_OWNERSHIP']['etag'] = 'owned'
        self.events['MEDIATOR_INVOKER_REMOVE_INTENT']['policy'] = {**self.base['policy'], 'etag': 'owned'}
        self.workflow = x['LOC'] + '/workflows/oldx-a4f-mediator-' + 'b' * 16
        self.events['WORKFLOW_CREATE_INTENT'].update(workflow=self.workflow, body={
            'serviceAccount': m['CALLER'], 'sourceContents': q['workflow_source'](probe, ROLE),
            'labels': {'oldx-a4f-owner': 'b' * 16}, 'callLogLevel': 'LOG_NONE',
            'executionHistoryLevel': 'EXECUTION_HISTORY_BASIC'})
        self.events['EXECUTION_ACK']['execution'] = self.workflow + '/executions/fixture'
        for name in ('EXECUTION_INTENT', 'WORKFLOW_DELETE_INTENT'):
            self.events[name].update(workflow=self.workflow, revision='000001-abc')
        self.events['HOSTED_HEALTH'].update(role=ROLE, passed=True)

    def verify(self):
        raw = b''.join(json.dumps(row).encode() + b'\n' for row in self.events.values())
        return r['verify_journal'](raw, self.base['policy'], self.base, p, q, b, x, a, m)

    def test_final_success_has_verified_invoker_and_tag_restoration(self):
        self.assertEqual(self.verify(), self.workflow)
        self.events['MEDIATOR_INVOKER_REMOVE_INTENT']['policy']['etag'] = 'foreign'
        with self.assertRaisesRegex(ValueError, 'MEDIATOR_IAM_RESTORE'):
            self.verify()

    def test_reconciliation_calls_only_exact_five_gets_and_rejects_policy_drift(self):
        live = copy.deepcopy(self.base)
        live['service'].update(generation='4', observedGeneration='4')
        live['policy']['etag'] = 'post'
        old, candidate = p['revisions'](ROLE)
        paths = {
            x['path'](ROLE): live['service'], x['policy_path'](ROLE): live['policy'],
            x['path'](ROLE) + '/revisions/' + old: live['rollback'],
            x['path'](ROLE) + '/revisions/' + candidate: live['candidate'],
        }
        api = Mock(side_effect=lambda method, host, path, body, timeout:
                   (404, {}) if host == q['WF'] else (200, paths[path]))
        self.assertEqual(r['reconcile'](api, self.workflow, self.base, p, q, b, x, a), q['digest_json'](live))
        self.assertEqual([call.args for call in api.call_args_list],
            [('GET', q['RUN'], path, None, 12) for path in paths] +
            [('GET', q['WF'], '/v1/' + self.workflow, None, 12)])
        live['policy']['bindings'] = [{'role': 'roles/run.invoker', 'members': [m['MEMBER']]}]
        with self.assertRaisesRegex(ValueError, 'MEDIATOR_POLICY_DRIFT'):
            r['reconcile'](api, self.workflow, self.base, p, q, b, x, a)


if __name__ == '__main__':
    unittest.main()
