import copy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).parent
m = runpy.run_path(str(HERE / 'step05-a4f-post-health-read-only.py'))
fixtures = runpy.run_path(str(HERE / 'step05-a4f-owner-private-off-health-audience-continuation.test.py'))
p, b, x, q, a = (fixtures[k] for k in ('p', 'b', 'x', 'quota', 'module'))
access = fixtures['previous']['access']


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures['AudienceTests']()
        fixture.setUp()
        self.bases = fixture.bases
        self.receipt = {'snapshotSha256': {role: 'a' * 64 for role in p['ORDER']}}
        self.original = 'b' * 64
        self.events = [{'event': 'A4F_ORIGINAL_CLEANUP_BOUND', 'journalSha256': self.original,
                        'freshnessReceipt': m['FRESHNESS'], 'freshnessSha256': q['digest_json'](self.receipt)},
                       {'event': 'OWNER_AND_CALLERS_PREFLIGHT_VERIFIED', 'roles': list(q['ROLES']),
                        'snapshotSha256': self.receipt['snapshotSha256']}]
        for role in q['ROLES']:
            events = {label: {'event': label} for label in m['ROLE_EVENTS']}
            for op in ('TAG_ADD', 'TAG_REMOVE', 'WORKFLOW_CREATE', 'WORKFLOW_DELETE'):
                for suffix in ('_ACK', '_TERMINAL'):
                    events[op + suffix]['operation'] = x['LOC'] + '/operations/' + role + '-' + op.lower().replace('_', '-')
            for label, mode, etag in (('TAG_ADD_INTENT', 'tag', 'old'), ('TAG_REMOVE_INTENT', 'old', 'owned')):
                events[label].update(role=role, request={'method': 'PATCH',
                    'path': x['path'](role) + '?updateMask=traffic&allowMissing=false',
                    'body': {'name': x['service'](role), 'etag': etag, 'traffic': p['layouts'](role)[mode]}})
            events['TAG_OWNERSHIP_VERIFIED'].update(role=role, etag='owned',
                                                   generation=a['CLEAN_GENERATIONS'][role] + 1)
            suffix = 'a' * 16
            name = x['LOC'] + '/workflows/oldx-a4f-' + role + '-' + suffix
            uri = a['roots'](role, p)[0]
            source = q['workflow_source']({'url': 'https://' + p['TAG'] + '---' + uri[8:] + '/health',
                                           'oidcAudience': uri}, role)
            events['WORKFLOW_CREATE_INTENT'].update(role=role, workflow=name, body={
                'serviceAccount': x['email'](p['CALLER'][role]), 'sourceContents': source,
                'labels': {'oldx-a4f-owner': suffix}, 'callLogLevel': 'LOG_NONE',
                'executionHistoryLevel': 'EXECUTION_HISTORY_BASIC'})
            events['EXECUTION_ACK']['execution'] = name + '/executions/test'
            events['EXECUTION_INTENT'].update(role=role, workflow=name, revision='000001-aaa')
            events['WORKFLOW_DELETE_INTENT'].update(workflow=name, revision='000001-aaa')
            events['HOSTED_HEALTH'].update(role=role, passed=True)
            for label in ('WORKFLOW_REMOVAL_VERIFIED', 'TAG_REMOVAL_VERIFIED'):
                events[label]['role'] = role
            self.events.extend(events.values())
        self.events.append({'event': 'A4F_PASS', 'roles': list(q['ROLES']), 'mediator': 'HOLD',
                            'productEnabled': False, 'productionEnabled': False})

    def verify(self):
        raw = b''.join(json.dumps(event).encode() + b'\n' for event in self.events)
        return m['verify_journal'](raw, self.receipt, self.original, self.bases, p, q, b, x, a)

    def test_complete_journal_yields_exact_three_owned_workflows(self):
        self.assertEqual(list(self.verify()), ['reader', 'backend', 'gateway'])

    def test_failed_health_or_missing_cleanup_is_rejected(self):
        next(e for e in self.events if e['event'] == 'HOSTED_HEALTH')['passed'] = False
        with self.assertRaisesRegex(ValueError, 'JOURNAL_HEALTH_OR_CLEANUP'):
            self.verify()
        self.events.pop(-2)
        with self.assertRaisesRegex(ValueError, 'JOURNAL_EVENT_SEQUENCE'):
            self.verify()

    def test_workflow_source_or_operation_drift_is_rejected(self):
        source = next(e for e in self.events if e['event'] == 'WORKFLOW_CREATE_INTENT')['body']
        source['sourceContents'] = '{}'
        with self.assertRaisesRegex(ValueError, 'JOURNAL_WORKFLOW_CONTRACT'):
            self.verify()
        next(e for e in self.events if e['event'] == 'TAG_ADD_TERMINAL')['operation'] += '-foreign'
        with self.assertRaisesRegex(ValueError, 'JOURNAL_OPERATION_CHAIN'):
            self.verify()

    def test_current_reconciliation_reads_only_19_exact_paths(self):
        workflows = self.verify()
        live = copy.deepcopy(self.bases)
        responses = {}
        for role, snapshot in live.items():
            service = snapshot['service']
            generation = int(service['generation']) + (2 if role in workflows else 0)
            service.update(generation=str(generation), observedGeneration=str(generation))
            snapshot['candidate']['conditions'].append({'type': 'ContainerReady', 'state': 'CONDITION_SUCCEEDED'})
            path = x['path'](role)
            old, candidate = p['revisions'](role)
            responses.update({(q['RUN'], path): (200, service),
                              (q['RUN'], x['policy_path'](role)): (200, snapshot['policy']),
                              (q['RUN'], path + '/revisions/' + old): (200, snapshot['rollback']),
                              (q['RUN'], path + '/revisions/' + candidate): (200, snapshot['candidate'])})
        for workflow in workflows.values():
            responses[q['WF'], '/v1/' + workflow] = (404, {})
        api = Mock(side_effect=lambda method, host, path, body, timeout: responses[host, path])
        self.assertEqual(m['reconcile'](api, workflows, self.bases, p, q, b, x, access, a),
                         q['snapshot_digests'](live))
        self.assertEqual([call.args for call in api.call_args_list],
                         [('GET', host, path, None, 12) for host, path in responses])
        responses[q['WF'], '/v1/' + workflows['reader']] = (200, {})
        with self.assertRaisesRegex(ValueError, 'WORKFLOW_ABSENCE_UNVERIFIED'):
            m['reconcile'](api, workflows, self.bases, p, q, b, x, access, a)


if __name__ == '__main__':
    unittest.main()
