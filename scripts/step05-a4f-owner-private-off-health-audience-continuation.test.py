import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).parent
module = runpy.run_path(str(HERE / 'step05-a4f-owner-private-off-health-audience-continuation.py'))
quota_path = HERE / 'step05-a4f-owner-private-off-health-quota-recovery.py'
quota = runpy.run_path(str(quota_path))
previous = runpy.run_path(str(HERE / 'step05-a4f-owner-private-off-health-once.test.py'))
p, b, x = (previous[key] for key in ('planner', 'transport', 'invoker'))


class AudienceTests(unittest.TestCase):
    def setUp(self):
        fixture = previous['traffic_tests']['TrafficTests']()
        self.bases = {role: fixture.snapshot(role) for role in p['ORDER']}
        for role, snap in self.bases.items():
            snap['service']['uri'] = module['roots'](role, p)[0]
            snap['service']['generation'] = str(module['CLEAN_GENERATIONS'][role])
            snap['service']['observedGeneration'] = snap['service']['generation']

    def tagged(self, role, root):
        snap = copy.deepcopy(self.bases[role])
        service = snap['service']
        service['traffic'] = p['layouts'](role)['tag']
        service['trafficStatuses'] = copy.deepcopy(service['traffic'])
        service['trafficStatuses'][1]['uri'] = 'https://' + p['TAG'] + '---' + root[8:]
        return snap

    def test_four_exact_uri_pairs_and_all_candidate_probe_contracts(self):
        for role, baseline in self.bases.items():
            with self.subTest(role=role):
                for root in module['roots'](role, p):
                    snap = copy.deepcopy(baseline['service'])
                    snap['uri'] = root
                    self.assertEqual(module['canonical'](role, snap, p), root)
        module['post_cleanup_preflight'](self.bases, self.bases, p, quota)

    def test_api_reported_either_tag_uses_untagged_canonical_audience(self):
        for role in quota['ROLES']:
            legacy, deterministic = module['roots'](role, p)
            for root in (legacy, deterministic):
                with self.subTest(role=role, root=root):
                    snap = self.tagged(role, root)
                    result = module['probe'](role, self.bases[role], snap, 'tag', p)
                    self.assertEqual(result['oidcAudience'], legacy)
                    self.assertEqual(result['url'], snap['service']['trafficStatuses'][1]['uri'] + '/health')

    def test_malformed_foreign_and_cross_role_audiences_rejected(self):
        legacy, deterministic = module['roots']('reader', p)
        for bad in (legacy + '/', legacy + '?x', legacy + '#x', legacy.replace('https:', 'http:'),
                    legacy.replace('://', '://user@'), legacy + ':443', legacy.upper(),
                    legacy.replace('lqpaz3pd5a', 'foreign'), legacy + '.evil.example',
                    deterministic.replace('38472235077', '123'), deterministic.replace('asia-south1', 'us-east1'),
                    module['roots']('gateway', p)[0]):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'SERVICE_AUDIENCE_SCOPE'):
                module['canonical']('reader', {'uri': bad}, p)

    def test_wrong_tag_role_and_revision_are_rejected(self):
        role = 'reader'
        good = self.tagged(role, module['roots'](role, p)[0])
        for key, value in (('uri', good['service']['trafficStatuses'][1]['uri'] + '/health'),
                           ('uri', 'https://' + p['TAG'] + '---' + module['roots']('gateway', p)[0][8:]),
                           ('uri', good['service']['trafficStatuses'][1]['uri'].replace(p['TAG'], 'foreign')),
                           ('revision', p['revisions'](role)[0])):
            snap = copy.deepcopy(good)
            snap['service']['trafficStatuses'][1][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                module['probe'](role, self.bases[role], snap, 'tag', p)

    def test_mediator_probe_and_post_cleanup_drift_hold(self):
        snap = self.tagged('mediator', module['roots']('mediator', p)[0])
        with self.assertRaisesRegex(ValueError, 'PROBE_ROUTE_OR_CALLER_UNAPPROVED'):
            module['probe']('mediator', self.bases['mediator'], snap, 'tag', p)
        changed = copy.deepcopy(self.bases)
        changed['reader']['service'].update(generation='5', observedGeneration='5')
        with self.assertRaisesRegex(ValueError, 'POST_CLEANUP_GENERATION_DRIFT'):
            module['post_cleanup_preflight'](self.bases, changed, p, quota)

    def test_quota_transport_unchanged_and_verified(self):
        self.assertEqual(hashlib.sha256(quota_path.read_bytes()).hexdigest(), module['QUOTA_SHA'])
        quota['quota_transport_selftest']()

    def mock_workflow_runner(self):
        fixture = previous['RunnerTests']()
        fixture.setUp()
        role = 'reader'
        root, alias = module['roots'](role, p)
        fixture.bases[role]['service']['uri'] = root
        fixture.tag_snapshot['service']['uri'] = root
        fixture.tag_snapshot['service']['trafficStatuses'][1]['uri'] = (
            'https://' + p['TAG'] + '---' + alias[8:])
        corrected = {**p, 'probe': lambda role, base, live, mode: module['probe'](role, base, live, mode, p)}
        requests = []

        def api(method, host, path, body, timeout):
            requests.append((method, host, path, copy.deepcopy(body)))
            return fixture.api(method, host, path, body, timeout)

        runner = quota['Runner'](api, fixture.journal, corrected, b, x, previous['access'],
                                 fixture.bases, sleep=lambda _: None)
        return runner, fixture, requests

    def test_actual_quota_workflow_contract_mock_cleanup_and_no_promotion(self):
        runner, fixture, requests = self.mock_workflow_runner()
        root = module['roots']('reader', p)[0]
        runner.run_role('reader', x['email']('gateway'))
        self.assertEqual(fixture.writes, ['tag', 'workflow-create', 'execute', 'workflow-delete', 'restore'])
        self.assertNotIn('setIamPolicy', ' '.join(path for _, _, path, _ in requests))
        create = next(body for verb, host, _, body in requests if (verb, host) == ('POST', quota['WF']))
        self.assertEqual(create['callLogLevel'], 'LOG_NONE')
        self.assertEqual(create['executionHistoryLevel'], 'EXECUTION_HISTORY_BASIC')
        args = json.loads(create['sourceContents'])['main']['steps'][0]['health']['args']
        self.assertEqual(args['auth'], {'type': 'OIDC', 'audience': root})
        self.assertEqual(args['url'], fixture.tag_snapshot['service']['trafficStatuses'][1]['uri'] + '/health')
        execute = next(body for verb, host, _, body in requests if (verb, host) == ('POST', quota['EXEC']))
        self.assertIs(execute['disableConcurrencyQuotaOverflowBuffering'], True)

    def test_bad_platform_tag_uri_rolls_back_before_workflow_creation(self):
        runner, fixture, _ = self.mock_workflow_runner()
        fixture.tag_snapshot['service']['trafficStatuses'][1]['uri'] = 'https://foreign.run.app'
        with self.assertRaisesRegex(ValueError, 'TAG_URI_UNVERIFIED'):
            runner.run_role('reader', x['email']('gateway'))
        self.assertEqual(fixture.writes, ['tag', 'restore'])

    def test_workflow_identity_drift_preserves_workflow_and_restores_tag(self):
        runner, fixture, _ = self.mock_workflow_runner()
        fixture.workflow_drift = True
        with self.assertRaisesRegex(ValueError, 'WORKFLOW_CLEANUP_DRIFT'):
            runner.run_role('reader', x['email']('gateway'))
        self.assertEqual(fixture.writes, ['tag', 'workflow-create', 'execute', 'restore'])


class CleanupBindingTests(unittest.TestCase):
    def setUp(self):
        self.bindings = {'a4e/summary.json': 'a' * 64}
        hashes = {role: 'b' * 64 for role in p['ORDER']}
        self.old = {'schema': quota['FRESHNESS_SCHEMA'], 'historicalReceipts': self.bindings,
                    'snapshotSha256': hashes, 'cloudWrites': 0}
        self.entries = [{'event': event} for event in module['EVENTS']]
        self.entries[0].update(roles=list(quota['ROLES']), snapshotSha256=hashes)
        for index, mode, etag in ((1, 'tag', 'original'), (5, 'old', 'owned')):
            self.entries[index].update(role='reader', request={'method': 'PATCH',
                'path': x['path']('reader') + '?updateMask=traffic&allowMissing=false',
                'body': {'name': x['service']('reader'), 'etag': etag,
                         'traffic': p['layouts']('reader')[mode]}})
        self.entries[4].update(role='reader', generation=3, etag='owned')
        self.entries[8].update(role='reader')
        for indices, op in (((2, 3), 'add'), ((6, 7), 'remove')):
            for index in indices:
                self.entries[index]['operation'] = x['LOC'] + '/operations/' + op

    def check(self, entries, marker=b''):
        raw = b''.join(json.dumps(event).encode() + b'\n' for event in entries)
        module['verify_cleanup'](marker, raw, self.old, self.bindings, p, quota, b, x)

    def test_exact_consumed_cleanup_chain(self):
        self.check(self.entries)

    def test_missing_cleanup_foreign_binding_and_workflow_events_hold(self):
        for events in (self.entries[:-1], self.entries + [{'event': 'EXECUTION_ACK'}]):
            with self.assertRaisesRegex(ValueError, 'ORIGINAL_EVENT_SCOPE'):
                self.check(events)
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_MARKER_OR_JOURNAL'):
            self.check(self.entries, marker=b'foreign')
        changed = copy.deepcopy(self.entries)
        changed[5]['request']['body']['etag'] = 'other'
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_TRAFFIC_REQUEST'):
            self.check(changed)

    def test_freshness_must_be_newer_than_cleanup_and_bind_journal(self):
        cleanup = datetime(2026, 12, 5, 12, 45, tzinfo=timezone.utc)
        historical = '2026-12-05T10:00:00+00:00'
        database = '2026-12-05T06:20:24+00:00'
        bindings = {**self.bindings, 'old.jsonl': 'c' * 64}
        name = 'oldx-a4f-freshness-' + 'a' * 24 + '.json'
        snapshots = {'reader': {'fixture': True}}
        start = cleanup + timedelta(seconds=1)
        receipt = quota['freshness_receipt'](historical, bindings, snapshots, start, start)
        verify = module['verify_continuation_freshness']
        verify(name, receipt, historical, bindings, database, start, cleanup, quota, snapshots)
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_FRESHNESS_NO_REUSE'):
            verify(module['OLD_RECEIPT'], receipt, historical, bindings, database, start, cleanup, quota)
        with self.assertRaisesRegex(ValueError, 'REFRESH_PREDATES_CLEANUP'):
            verify(name, {**receipt, 'startedAt': cleanup.isoformat()}, historical, bindings,
                   database, start, cleanup, quota)
        with self.assertRaisesRegex(ValueError, 'FRESHNESS_HISTORICAL_BINDING'):
            verify(name, receipt, historical, self.bindings, database, start, cleanup, quota)


if __name__ == '__main__':
    unittest.main()
