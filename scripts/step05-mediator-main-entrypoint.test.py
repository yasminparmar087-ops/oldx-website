"""Run the actual CLI and pinned helpers through fake disk, SDK and HTTPS boundaries."""
from contextlib import ExitStack, redirect_stdout
from datetime import datetime, timedelta, timezone
import copy
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.request

HERE = Path(__file__).parent
m = runpy.run_path(str(HERE / 'step05-mediator-private-off-health-once.py'))
reconciliation = runpy.run_path(str(HERE / 'step05-a4f-post-health-read-only.test.py'))
existing = runpy.run_path(str(HERE / 'step05-mediator-private-off-health-once.test.py'))
fix = existing['fix']
p, b, x, q, a = (reconciliation[key] for key in ('p', 'b', 'x', 'q', 'a'))
a4d, a4e = (fix['previous'][key] for key in ('a4d', 'a4e'))
STATE = q['STATE']
MARKER = 'oldx-step05-mediator-private-off-health-20261205'
UTC = timezone.utc


def json_bytes(value):
    return json.dumps(value, sort_keys=True).encode()


class EntryPointTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.calls = []
        self.downloads = []
        self.network_error = None
        self.permission_denied = False
        self.expire_during_preflight = False
        self.tag_etag_drift = False
        self.tagged = False
        self.diagnostic = existing['response']()
        self.now = datetime(2026, 12, 5, 13, 25, tzinfo=UTC)
        self.base_time = self.now - timedelta(minutes=55)
        self.inputs, self.snapshot = self.make_evidence()
        self.report = {'result': 'A4F_RECONCILED_READ_ONLY', 'checkedAt': self.now.isoformat(),
                       'journalSha256': self.hash(self.inputs['audience-journal']),
                       'snapshotSha256': {role: q['digest_json'](snap) for role, snap in self.snapshot.items()},
                       'hostedEvidence': list(q['ROLES']), 'mediator': 'HOLD', 'cloudWrites': 0,
                       'productEnabled': False, 'productionEnabled': False}

    @staticmethod
    def hash(raw):
        return hashlib.sha256(raw).hexdigest()

    def make_evidence(self):
        fixture = fix['previous']['RunnerTests']()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        for role, base in fixture.bases.items():
            base['service']['uri'] = a['roots'](role, p)[0]
            base['service']['template']['serviceAccount'] = x['email'](role)
            for revision in ('rollback', 'candidate'):
                base[revision]['serviceAccount'] = x['email'](role)
        files = fixture.receipt_fixture()
        prior, remaining, orig = q['A4D'], q['A4E'], q['READER']
        files[prior, 'summary.json']['checkedAt'] = self.base_time.isoformat()
        for role, base in fixture.bases.items():
            folder = orig if role == 'reader' else remaining
            before = files[prior, role + '-before.json']
            limits = {'cpu': '1', 'memory': '1Gi' if role == 'backend' else '512Mi'}
            vpc = {'egress': 'ALL_TRAFFIC', 'networkInterfaces': [
                {'network': 'oldx-c2-staging-private-vpc', 'subnetwork': 'oldx-c2-staging-asia-south1'}]}
            containers = {'command': ['/nodejs/bin/node'],
                          'args': [f'functions/staging-marketplace/four-role/{role}.mjs'],
                          'ports': [{'containerPort': 8080}], 'resources': {'limits': limits}}
            old = before['template']['containers'][0]
            old.update(containers, image=x['image'](role))
            old['startupProbe']['httpGet'] = {'path': '/health' if role == 'gateway' else '/healthz', 'port': 8080}
            before.update(terminalCondition={'type': 'Ready', 'state': 'CONDITION_SUCCEEDED'},
                          scaling={'maxInstanceCount': 1})
            before['template'].update(vpcAccess=vpc, maxInstanceRequestConcurrency=1)
            after = base['service']
            after.update(terminalCondition=before['terminalCondition'], scaling=before['scaling'])
            after['template'].update(vpcAccess=vpc, maxInstanceRequestConcurrency=1)
            rollback = base['rollback']
            rollback['containers'] = copy.deepcopy(before['template']['containers'])
            old_name, candidate = p['revisions'](role)
            request = a4e['plan'](before, old_name, candidate, base['candidate']['containers'][0]['image'])
            after['template']['containers'] = copy.deepcopy(request['template']['containers'])
            base['candidate']['containers'] = copy.deepcopy(request['template']['containers'])
            files[prior, role + '-candidate-plan.json'] = request
            files[folder, role + '/request.json'] = request
        inputs = {folder + '/' + name: json_bytes(value) for (folder, name), value in files.items()
                  if not (folder == orig and name in ('reader/candidate-revision.json', 'reader/verified.json'))
                  and not (folder == q['A3X'] and name in {f'post-edge-{i}.json' for i in (4, 5, 6)})}
        bindings = {name: self.hash(value) for name, value in inputs.items()}
        first = fix['CleanupBindingTests']()
        first.setUp()
        first.old.update(historicalCheckedAt=self.base_time.isoformat(),
                         historicalReceipts=bindings,
                         startedAt=(self.base_time + timedelta(minutes=1)).isoformat(),
                         completedAt=(self.base_time + timedelta(minutes=2)).isoformat())
        original_name = q['MARKER'].name
        original_journal = original_name + '.jsonl'
        encode_events = lambda events: b''.join(json_bytes(event) + b'\n' for event in events)
        inputs.update({original_name: b'', original_journal: encode_events(first.entries),
                       a['OLD_RECEIPT']: json_bytes(first.old)})
        evidence = {**bindings, **{name: self.hash(inputs[name])
                    for name in (original_name, original_journal, a['OLD_RECEIPT'])}}
        second = reconciliation['ReconciliationTests']()
        second.setUp()
        start = self.base_time + timedelta(minutes=8)
        recent = q['freshness_receipt'](self.base_time.isoformat(), evidence, fixture.bases, start, start)
        second.events[0].update(journalSha256=self.hash(inputs[original_journal]),
                                freshnessSha256=q['digest_json'](recent))
        second.events[1]['snapshotSha256'] = recent['snapshotSha256']
        audience_marker = 'oldx-a4f-private-off-audience-continuation-20261205'
        inputs.update({audience_marker: b'', audience_marker + '.jsonl': encode_events(second.events),
                       reconciliation['m']['FRESHNESS']: json_bytes(recent)})
        live = copy.deepcopy(fixture.bases)
        med = live['mediator']['service']
        med.update(generation='2', observedGeneration='2')
        inputs['audience-journal'] = inputs[audience_marker + '.jsonl']
        return inputs, live

    def disk(self):
        inputs = {key: value for key, value in self.inputs.items() if key != 'audience-journal'}
        inputs[m['REPORT']] = json_bytes(self.report)
        for name, raw in inputs.items():
            file = self.directory / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(raw)
            file.chmod(0o600)
            minutes = 0
            if name == q['MARKER'].name + '.jsonl':
                minutes = 5
            if 'audience-continuation' in name:
                minutes = 10 if not name.endswith('.jsonl') else 20
            at = (self.base_time + timedelta(minutes=minutes)).timestamp()
            os.utime(file, (at, at))
        return self.hash(inputs[m['REPORT']])

    def socket(self, host, timeout=None, context=None):
        test = self

        class HTTPS:
            def request(self, method, path, body=None, headers=None):
                payload = json.loads(body) if body else None
                test.calls.append((method, host, path, payload, headers))
                self.status, self.value = test.reply(method, host, path, payload, headers)

            def getresponse(self):
                return self

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def read(self, limit):
                return json_bytes(self.value)[:limit]

            def close(self):
                pass

        return HTTPS()

    def reply(self, method, host, path, body, headers):
        if host == m['POLICY_HOST']:
            self.assertEqual((method, path, body), ('POST', m['POLICY_PATH'], {'accessTuple': m['ACCESS']}))
            self.assertEqual(headers['x-goog-user-project'], 'oldx-staging')
            if self.network_error:
                raise self.network_error
            return 200, self.diagnostic
        self.assertNotIn('x-goog-user-project', headers)
        if method == 'PATCH':
            self.assertEqual(host, q['RUN'])
            self.assertEqual(path, m['SERVICE_PATH'] + '?updateMask=traffic&allowMissing=false')
            self.assertEqual(body['traffic'], p['layouts']('mediator')['tag'])
            if not self.tag_etag_drift:
                raise TimeoutError('private simulated payload never printed')
            self.tagged = True
            return 200, {'name': x['LOC'] + '/operations/tag-add', 'done': True,
                         'response': {'name': x['service']('mediator'), 'generation': '3', 'etag': 'ack'}}
        if method == 'POST':
            self.assertIn(':testIamPermissions', path)
            if host == q['RUN'] and self.expire_during_preflight:
                self.now += timedelta(hours=3)
            return 200, {'permissions': [] if self.permission_denied else body['permissions']}
        if host == q['IAM']:
            return 200, {'email': m['CALLER'], 'uniqueId': x['ROLES']['gateway'][1],
                         'projectId': 'oldx-staging'}
        self.assertEqual((method, host), ('GET', q['RUN']))
        snap = copy.deepcopy(self.snapshot['mediator'])
        if self.tagged:
            service = snap['service']
            traffic = p['layouts']('mediator')['tag']
            service.update(generation='3', observedGeneration='3', etag='foreign-after-ack',
                           traffic=traffic, trafficStatuses=traffic)
        old, candidate = p['revisions']('mediator')
        values = {m['SERVICE_PATH']: snap['service'], x['policy_path']('mediator'): snap['policy'],
                  m['SERVICE_PATH'] + '/revisions/' + old: snap['rollback'],
                  m['SERVICE_PATH'] + '/revisions/' + candidate: snap['candidate']}
        return 200, values[path]

    def invoke(self, flags, stale=False):
        pin = self.disk()
        test = self

        class OwnerClock(datetime):
            @classmethod
            def now(cls, tz=None):
                instant = test.now + (timedelta(hours=3) if stale else timedelta())
                return instant.astimezone(tz) if tz else instant

        def download(url, timeout):
            self.assertIn('raw.githubusercontent.com/yasminparmar087-ops/oldx-website/', url)
            self.downloads.append(url)
            return io.BytesIO((HERE / url.rsplit('/', 1)[1]).read_bytes())

        real_open, real_fstat = os.open, os.fstat

        def owner_open(path, *args, **kwargs):
            actual = Path(path)
            if actual.is_relative_to(STATE):
                actual = self.directory / actual.relative_to(STATE)
            return real_open(actual, *args, **kwargs)

        def owner_fstat(fd):
            stat = real_fstat(fd)
            return SimpleNamespace(**{attr: (0 if attr == 'st_uid' else getattr(stat, attr))
                                      for attr in dir(stat) if attr.startswith('st_')})

        # Fixed paths, pinned bytes, validators, runner and transports stay real.
        with ExitStack() as stack:
            for obj, name, value in (
                (os, 'geteuid', lambda: 0), (os, 'open', owner_open), (os, 'fstat', owner_fstat),
                (os, 'umask', lambda _: None), (os, 'access', lambda *args: True),
                (Path, 'is_file', lambda *_: True), (Path, 'is_dir', lambda *_: True),
                (subprocess, 'run', lambda *args, **kw: SimpleNamespace(
                    returncode=0, stdout=b'mocked-owner-access-token-123456\n')),
                (urllib.request, 'urlopen', download), (http.client, 'HTTPSConnection', self.socket),
                (sys, 'argv', ['runner', *flags, m['REPORT_PIN'] + pin]),
            ):
                stack.enter_context(patch.object(obj, name, value))
            stack.enter_context(patch.dict(m['run'].__globals__, {'urlopen': download, 'datetime': OwnerClock}))
            out = stack.enter_context(redirect_stdout(io.StringIO()))
            status = m['main']()
        return status, out.getvalue()

    def test_read_only_main_loads_all_pins_and_sends_only_diagnostic(self):
        code, output = self.invoke([m['READ_ONLY']])
        self.assertEqual(code, 0, output)
        self.assertIn('MEDIATOR_ACCESS=MISSING_ALLOW; CLOUD_WRITES=0', output)
        self.assertEqual(len(self.downloads), 10)
        self.assertEqual([(verb, host) for verb, host, *_ in self.calls],
                         [('POST', m['POLICY_HOST'])])
        self.assertFalse((self.directory / MARKER).exists())

    def test_live_main_reaches_only_first_tag_submission_with_real_preflight(self):
        code, output = self.invoke([m['PROBE'], m['EXCLUSIVE'], m['RISK'], m['GRANT']])
        self.assertEqual(code, 1)
        self.assertIn('MEDIATOR_HOLD=TAG_WRITE_UNCERTAIN_OLD_OBSERVED; PHASE=PROBE_AND_CLEANUP', output)
        self.assertTrue((self.directory / MARKER).exists())
        self.assertEqual([verb for verb, _, _, _, _ in self.calls].count('PATCH'), 1)
        self.assertFalse(any('setIamPolicy' in call[2] for call in self.calls))
        self.assertNotIn('private simulated', output)

    def test_live_permission_denial_stops_before_marker(self):
        self.permission_denied = True
        code, output = self.invoke([m['PROBE'], m['EXCLUSIVE'], m['RISK'], m['GRANT']])
        self.assertEqual(code, 1)
        self.assertIn('PHASE=OWNER_PERMISSIONS', output)
        self.assertFalse((self.directory / MARKER).exists())
        self.assertFalse(any(call[0] == 'PATCH' for call in self.calls))

    def test_stale_or_malformed_report_stops_before_auth(self):
        for stale in (True, False):
            if not stale:
                self.report['checkedAt'] = 'fixture-secret-not-for-output'
            with self.subTest(stale=stale):
                code, output = self.invoke([m['READ_ONLY']], stale=stale)
                self.assertEqual(code, 1)
                self.assertIn('PHASE=' + ('EVIDENCE_FRESHNESS' if stale else 'RECONCILIATION_REPORT'), output)
                self.assertNotIn('fixture-secret', output)
                self.assertEqual(self.calls, [])
                self.assertFalse((self.directory / MARKER).exists())

    def test_evidence_expiring_during_live_preflight_leaves_marker_unclaimed(self):
        self.expire_during_preflight = True
        code, output = self.invoke([m['PROBE'], m['EXCLUSIVE'], m['RISK'], m['GRANT']])
        self.assertEqual(code, 1)
        self.assertIn('MEDIATOR_HOLD=A4D_EVIDENCE_STALE_OR_INVALID; PHASE=FINAL_FRESHNESS', output)
        self.assertFalse((self.directory / MARKER).exists())
        self.assertFalse(any(call[0] == 'PATCH' for call in self.calls))

    def test_tag_etag_drift_blocks_rollback_and_never_grants_iam(self):
        self.tag_etag_drift = True
        code, output = self.invoke([m['PROBE'], m['EXCLUSIVE'], m['RISK'], m['GRANT']])
        self.assertEqual(code, 1)
        self.assertIn('MEDIATOR_HOLD=TAG_OWNERSHIP_UNVERIFIED; PHASE=PROBE_AND_CLEANUP', output)
        self.assertEqual([call[0] for call in self.calls].count('PATCH'), 1)
        self.assertFalse(any('setIamPolicy' in call[2] for call in self.calls))
        self.assertTrue((self.directory / (MARKER + '.jsonl')).exists())

    def test_unexpected_transport_error_has_phase_and_type_only(self):
        self.network_error = RuntimeError('PRIVATE_STRING')
        code, output = self.invoke([m['READ_ONLY']])
        self.assertEqual(code, 1)
        self.assertIn('PHASE=ACCESS_EXPLANATION; TYPE=RuntimeError', output)
        self.assertNotIn('PRIVATE_STRING', output)


if __name__ == '__main__':
    unittest.main()
