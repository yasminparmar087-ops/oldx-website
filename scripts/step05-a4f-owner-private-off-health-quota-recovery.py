#!/usr/bin/env python3
"""Owner-approved, one-shot A4F tag-only health checks. No IAM or promotion path."""
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sys
import time
from urllib.request import urlopen

ROOT = 'https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/'
STATE = Path('/root/.local/state')
A4D = 'oldx-a4d-private-off-deploy-preflight-name-recovery-20261205'
READER = 'oldx-a4e-four-private-off-no-traffic-20261205'
A4E = 'oldx-a4e-remaining-private-off-no-traffic-20261205'
A3X = 'oldx-a3x-invoker-batch-20261205'
MARKER = STATE / 'oldx-a4f-private-off-health-20261205'
REFRESH = '--owner-approved-a4f-read-only-freshness'
RECEIPT_FLAG = '--freshness-receipt='
FRESHNESS_SCHEMA = 'bajuto.step05.a4f.post-deployment-freshness.v1'
FRESHNESS_NAME = r'oldx-a4f-freshness-[0-9a-f]{24}\.json'
REFRESH_SECONDS = 240
APPROVAL = '--owner-approved-a4f-private-tags-and-workflows'
EXCLUSIVE = '--exclusive-a4f-services-and-workflows-window'
ROLES = ('reader', 'backend', 'gateway')
VERIFIED = '5dfa72fcfddff5c1bd6dc855a6acd952cc82422c'
RUN, WF, EXEC = 'run.googleapis.com', 'workflows.googleapis.com', 'workflowexecutions.googleapis.com'
LIMIT = 262144
IAM = 'iam.googleapis.com'
CRM = 'cloudresourcemanager.googleapis.com'
POLICY_HOST = 'policytroubleshooter.googleapis.com'
POLICY_PATH = '/v3beta/iam:troubleshoot?fields=overallAccessState%2CaccessTuple'
QUOTA_PROJECT = 'oldx-staging'
POLICY_EDGES = (('oldx-c2-private-gateway','oldx-c2-kms-reader-h2ah'),
                ('oldx-c2-private-gateway','oldx-c2-backend-h2ah'),
                ('oldx-c2-web-mediator','oldx-c2-gateway-h2ah'))

def policy_requests():
    return [{'accessTuple': {'principal': sa+'@oldx-staging.iam.gserviceaccount.com',
                             'fullResourceName': '//run.googleapis.com/projects/oldx-staging/locations/asia-south1/services/'+service,
                             'permission': 'run.routes.invoke'}} for sa,service in POLICY_EDGES]
PROJECT_PERMISSIONS_PATH = '/v1/projects/oldx-staging:testIamPermissions'
WORKFLOW_PERMISSIONS = ('workflows.workflows.create', 'workflows.workflows.get',
                        'workflows.workflows.delete', 'workflows.operations.get',
                        'workflows.executions.create', 'workflows.executions.get')
SA_PATH = '/v1/projects/oldx-staging/serviceAccounts/'
SA_FIELDS = '?fields=email,uniqueId,disabled,projectId'
RISK_RECONFIRMED = '--owner-reconfirmed-a4d-private-off-residual-risk'
RISK_REVIEW_BY = datetime.fromisoformat('2026-12-12T00:00:00+05:30')
CALL_SECONDS, OP_SECONDS, EXEC_SECONDS = 12, 120, 150
POLL_SECONDS, OP_POLLS, EXEC_POLLS = 3, 9, 12


def need(ok, label):
    if not ok:
        raise ValueError(label)


def pinned(revision, name, digest):
    with urlopen(ROOT + revision + '/scripts/' + name + '.py', timeout=20) as response:
        raw = response.read(65537)
    need(0 < len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == digest, 'HELPER_SOURCE_PIN')
    namespace = {'__name__': '_verified_a4f_helper'}
    exec(compile(raw, name, 'exec'), namespace)
    return namespace


def evidence_fresh(checked_at, db_built, now):
    try:
        checked, database = map(datetime.fromisoformat, (checked_at, db_built))
        fresh = (timedelta(0) <= now - checked <= timedelta(hours=2)
                 and timedelta(0) <= now - database <= timedelta(days=2)
                 and database <= checked)
    except (TypeError, ValueError):
        fresh = False
    need(now < RISK_REVIEW_BY, 'RESIDUAL_ACCEPTANCE_REVIEW_DUE')
    need(fresh, 'A4D_EVIDENCE_STALE_OR_INVALID')


def digest_json(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode()).hexdigest()


def snapshot_digests(snapshots):
    return {role: digest_json(snapshot) for role, snapshot in snapshots.items()}


def freshness_receipt(historical, bindings, snapshots, started, completed):
    return {'schema': FRESHNESS_SCHEMA, 'historicalCheckedAt': historical,
            'historicalReceipts': dict(bindings), 'snapshotSha256': snapshot_digests(snapshots),
            'startedAt': started.isoformat(), 'completedAt': completed.isoformat(),
            'cloudWrites': 0}


def verify_freshness(receipt, historical, bindings, db_built, now, snapshots=None):
    need(receipt.get('schema') == FRESHNESS_SCHEMA
         and receipt.get('historicalCheckedAt') == historical
         and receipt.get('historicalReceipts') == bindings
         and type(receipt.get('cloudWrites')) is int and receipt['cloudWrites'] == 0,
         'FRESHNESS_HISTORICAL_BINDING')
    evidence_fresh(receipt.get('startedAt'), db_built, now)
    try:
        started = datetime.fromisoformat(receipt['startedAt'])
        completed = datetime.fromisoformat(receipt['completedAt'])
        historical_time = datetime.fromisoformat(historical)
        bound = (datetime.fromisoformat(db_built) <= historical_time <= started <= completed <= now
                 and completed - started <= timedelta(seconds=REFRESH_SECONDS))
    except (TypeError, ValueError, KeyError):
        bound = False
    need(bound, 'FRESHNESS_OBSERVATION_WINDOW')
    if snapshots is not None:
        need(receipt.get('snapshotSha256') == snapshot_digests(snapshots),
             'FRESHNESS_SNAPSHOT_DRIFT')


def refresh(runner, historical, bindings, db_built, save, now):
    started = now()
    evidence_fresh(started.isoformat(), db_built, started)
    snapshots = runner.preflight_snapshots()
    completed = now()
    receipt = freshness_receipt(historical, bindings, snapshots, started, completed)
    verify_freshness(receipt, historical, bindings, db_built, completed, snapshots)
    name = 'oldx-a4f-freshness-' + secrets.token_hex(12) + '.json'
    save(STATE / name, receipt)
    return name


def read_only_run_transport(api, paths):
    def get(method, host, path, body, timeout):
        need(method == 'GET' and host == RUN and path in paths and body is None,
             'FRESHNESS_GET_ONLY_SCOPE')
        return api(method, host, path, body, timeout)
    return get


class ScopedTransport:
    """Delegate ordinary calls to A3O, with explicit read-only permission exceptions."""

    def __init__(self, token, helper, callers):
        self.token, self.helper = token, helper
        self.base = helper['Transport'](token)
        self.accounts = {SA_PATH + caller for caller in callers}

    def __call__(self, method, host, path, body, timeout):
        need(0 < timeout <= CALL_SECONDS, 'API_TIMEOUT_OUT_OF_SCOPE')
        if host == CRM:
            need((method, path, body) == ('POST', PROJECT_PERMISSIONS_PATH,
                                         {'permissions': list(WORKFLOW_PERMISSIONS)}),
                 'PROJECT_PERMISSION_REQUEST_SCOPE')
        elif host == IAM:
            account_get = (method == 'GET' and body is None
                           and path in {account + SA_FIELDS for account in self.accounts})
            act_as = (method == 'POST'
                      and path in {account + ':testIamPermissions' for account in self.accounts}
                      and body == {'permissions': ['iam.serviceAccounts.actAs']})
            need(account_get or act_as, 'IAM_READ_REQUEST_SCOPE')
        elif host == POLICY_HOST:
            need(method == 'POST' and path == POLICY_PATH and body in policy_requests()
                 and SA_PATH + body['accessTuple']['principal'] in self.accounts,
                 'POLICY_TROUBLESHOOTER_REQUEST_SCOPE')
        else:
            need(host in (RUN, WF, EXEC), 'API_HOST_OUT_OF_SCOPE')
            return self.base(method, host, path, body, timeout)

        old_handler = signal.signal(signal.SIGALRM, self.helper['deadline_alarm'])
        connection = None
        try:
            signal.setitimer(signal.ITIMER_REAL, timeout)
            connection = http.client.HTTPSConnection(host, timeout=timeout, context=self.base.context)
            headers = {'Authorization': 'Bearer ' + self.token,
                       'Accept': 'application/json', 'Content-Type': 'application/json'}
            if host == POLICY_HOST:
                headers['x-goog-user-project'] = QUOTA_PROJECT
            connection.request(method, path, body=None if body is None else self.helper['encode'](body),
                               headers=headers)
            with connection.getresponse() as response:
                if response.status != 200:
                    return response.status, {}
                raw = response.read(LIMIT + 1)
            need(len(raw) <= LIMIT, 'PERMISSION_RESPONSE_TOO_LARGE')
            value = self.helper['decode'](raw)
            need(isinstance(value, dict), 'PERMISSION_RESPONSE_SHAPE')
            return 200, value
        except (OSError, OverflowError, RecursionError, http.client.HTTPException) as exc:
            raise ValueError('PERMISSION_READ_UNCERTAIN') from exc
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
            if connection is not None:
                connection.close()


def quota_transport_selftest():
    from unittest.mock import MagicMock, patch
    connection = MagicMock()
    response = connection.getresponse.return_value.__enter__.return_value
    response.status = 200
    response.read.return_value = b'{}'
    base = MagicMock()
    helper = {'Transport': lambda _: base, 'deadline_alarm': lambda *_: None,
              'encode': lambda value: json.dumps(value).encode(), 'decode': json.loads}
    bodies = policy_requests()
    callers = {body['accessTuple']['principal'] for body in bodies}
    api = ScopedTransport('mock-token', helper, callers)
    with patch.object(http.client, 'HTTPSConnection', return_value=connection) as https:
        for body in bodies:
            need(api('POST', POLICY_HOST, POLICY_PATH, body, 12) == (200, {}), 'SELFTEST_POLICY_RESULT')
            args = connection.request.call_args
            need(args.args == ('POST', POLICY_PATH) and json.loads(args.kwargs['body']) == body
                 and args.kwargs['headers'].get('x-goog-user-project') == QUOTA_PROJECT,
                 'SELFTEST_QUOTA_HEADER')
        bad = {'accessTuple': {**bodies[0]['accessTuple'], 'permission': 'run.services.update'}}
        for method,path,body in [('GET', POLICY_PATH, bodies[0]), ('POST', '/wrong', bodies[0]),
                                 ('POST', POLICY_PATH, bad), ('POST', POLICY_PATH, None)]:
            count = https.call_count
            try: api(method, POLICY_HOST, path, body, 12)
            except ValueError as exc: need(str(exc)=='POLICY_TROUBLESHOOTER_REQUEST_SCOPE','SELFTEST_SCOPE_ERROR')
            else: raise ValueError('SELFTEST_SCOPE_NOT_REJECTED')
            need(https.call_count==count,'SELFTEST_SCOPE_SOCKET')
        api('GET', IAM, SA_PATH+sorted(callers)[0]+SA_FIELDS, None, 12)
        need('x-goog-user-project' not in connection.request.call_args.kwargs['headers'],
             'SELFTEST_HEADER_ISOLATION')
        response.status = 403
        need(api('POST', POLICY_HOST, POLICY_PATH, bodies[0], 12)==(403,{}),'SELFTEST_403')
        need(connection.close.call_count==5,'SELFTEST_CONNECTION_CLEANUP')
    base.assert_not_called()
    print('A4F_QUOTA_TRANSPORT_SELFTEST=PASS',flush=True)


def receipts(read, p, d, e, x, b, access):
    expected_intent = {'order': list(p['ORDER']), 'source': d['SOURCE'], 'job': d['JOB'],
                       'trafficPromotion': False, 'productEnabled': False, 'productionEnabled': False}
    prior = read(A4D, 'summary.json')
    need(prior['result'] == 'PASS_FOUR_PRIVATE_OFF_PREFLIGHT'
         and (prior['source'], prior['job']) == (d['SOURCE'], d['JOB'])
         and prior['cloudWrites'] == 0
         and prior['productEnabled'] is prior['productionEnabled'] is False
         and [row['role'] for row in prior['roles']] == list(p['ORDER']), 'A4D_RECEIPT')
    need(read(READER, 'intent.json') == expected_intent
         and read(A4E, 'intent.json') == {**expected_intent, 'order': list(p['ORDER'][1:])},
         'A4E_INTENT_SCOPE')
    summary = read(A4E, 'summary.json')
    rows = []
    bases = {}
    for row in prior['roles']:
        role = row['role']
        old, candidate = p['revisions'](role)
        digest = d['NEW'][role]
        need(digest == p['PINS'][role][3] and row['digest'] == 'sha256:' + digest, 'DIGEST_RECEIPT')
        previous = read(A4D, role + '-before.json')
        policy = read(A4D, role + '-policy.json')
        rollback = read(A4D, role + '-rollback-revision.json')
        request = read(A4D, role + '-candidate-plan.json')
        snap = x['snapshot'](role, previous)
        need((row['uid'], row['generation'], row['previousRevision'], row['candidateRevision'])
             == (snap[0], snap[1], old, candidate)
             and request == e['plan'](previous, old, candidate, p['REGISTRY'] + p['PINS'][role][1]
                                      + '@sha256:' + digest)
             and p['short_revision'](rollback['name'], p['PINS'][role][0]) == old
             and d['containers_equivalent'](previous['template']['containers'], rollback['containers']),
             'A4D_PLAN_OR_ROLLBACK_BINDING')
        folder = READER if role == 'reader' else A4E
        local = lambda name: read(folder, role + '/' + name + '.json')
        need(local('request') == request, 'A4E_REQUEST_BINDING')
        accepted, terminal = local('operation'), local('terminal')
        need(b['operation_name'](accepted['name']) == terminal.get('name'), 'A4E_OPERATION_BINDING')
        e['verify_operation'](terminal)
        after, post = local('after'), local('policy-after')
        e['verify_service'](role, previous, policy, request, old, candidate, after,
                            post, b['same_policy'], d['containers_equivalent'])
        if role == 'reader':
            observed = read(A4E, 'reader-observed.json')
            e['verify_service'](role, previous, policy, request, old, candidate, observed['service'],
                                observed['policy'], b['same_policy'], d['containers_equivalent'])
            need((after['generation'], after['etag']) ==
                 (observed['service']['generation'], observed['service']['etag']), 'READER_RECEIPT_DRIFT')
            after, post, revision = (observed[key] for key in ('service', 'policy', 'revision'))
        else:
            revision = local('candidate-revision')
            verified = {'role': role, 'candidateRevision': candidate,
                        'servingRevision': old, 'digest': 'sha256:' + digest}
            need(local('verified') == verified, 'A4E_ROLE_RECEIPT')
            rows.append(verified)
        e['verify_revision'](x['path'](role), after, request, candidate, revision, d['containers_equivalent'])
        bases[role] = {'service': after, 'policy': post, 'rollback': rollback, 'candidate': revision}
    need(summary == {'result': 'PASS_THREE_CREATED_NO_TRAFFIC', 'roles': rows,
                     'productEnabled': False, 'productionEnabled': False, 'trafficPromotion': False},
         'A4E_SUMMARY')
    a3x = read(A3X, 'summary.json')
    need(a3x == {'result': 'PASS_SIX_EFFECTIVE_INVOKERS', 'policyWrites': 3, 'effectiveEdges': 6,
                 'productEnabled': False, 'productionEnabled': False, 'networkVerified': False},
         'A3X_SUMMARY')
    for role in ROLES:
        edge = (p['CALLER'][role], role)
        i = access['EDGES'].index(edge) + 1
        need(read(A3X, f'post-edge-{i}.json') == {'edge': list(edge), 'result': 'CAN_ACCESS', 'http': 200},
             'A3X_EDGE_RECEIPT')
    return bases, prior['checkedAt']


def workflow_source(probe, role):
    # The pinned /health handler returns directly. Export only a bounded classification.
    body = ('${get_type(r.body) == "map" and len(keys(r.body)) == 4 and '
            'map.get(r.body, "ok") == true and map.get(r.body, "role") == ' + json.dumps(role)
            + ' and map.get(r.body, "state") == "OFF" and map.get(r.body, "productReady") == false}')
    return json.dumps({'main': {'steps': [
        {'health': {'call': 'http.get', 'args': {'url': probe['url'], 'timeout': 20,
                    'auth': {'type': 'OIDC', 'audience': probe['oidcAudience']}}, 'result': 'r'}},
        {'report': {'return': {'code': '${r.code}', 'contentType': '${default(map.get(r.headers, "Content-Type"), map.get(r.headers, "content-type"))}',
                               'exactOffBody': body}}}
    ]}}, separators=(',', ':'))


class Runner:
    def __init__(self, api, journal, p, b, x, access, baselines, sleep=time.sleep, clock=time.monotonic, freshness=None):
        self.api, self.journal, self.p, self.b = api, journal, p, b
        self.x, self.access, self.bases, self.sleep = x, access, baselines, sleep
        self.clock, self.freshness = clock, freshness

    def call(self, method, host, path, body=None, status=200, deadline=None):
        timeout = CALL_SECONDS if deadline is None else min(CALL_SECONDS, deadline - self.clock())
        need(timeout > 0, 'API_DEADLINE_EXCEEDED')
        code, value = self.api(method, host, path, body, timeout)
        need(code == status, 'API_HTTP_' + str(code))
        return value

    def poll_pause(self, deadline):
        need(deadline - self.clock() > POLL_SECONDS, 'API_DEADLINE_EXCEEDED')
        self.sleep(POLL_SECONDS)

    def check_freshness(self):
        if self.freshness is not None:
            self.freshness()

    def owner_permissions(self):
        self.require_permissions(CRM, PROJECT_PERMISSIONS_PATH, WORKFLOW_PERMISSIONS,
                                 'OWNER_WORKFLOW_PERMISSIONS')
        for caller in sorted(set(self.p['CALLER'].values())):
            self.require_permissions(IAM, SA_PATH + self.x['email'](caller) + ':testIamPermissions',
                                     ('iam.serviceAccounts.actAs',), 'OWNER_ACT_AS_PERMISSION')
        if self.journal is not None:
            self.journal.record('OWNER_PERMISSIONS_VERIFIED')

    def require_permissions(self, host, path, permissions, label):
        reply = self.call('POST', host, path, {'permissions': list(permissions)})
        actual = reply.get('permissions')
        need(isinstance(actual, list) and all(isinstance(item, str) for item in actual)
             and len(actual) == len(permissions) and set(actual) == set(permissions), label)

    def snapshot(self, role):
        path = self.x['path'](role)
        old, candidate = self.p['revisions'](role)
        snapshot = {'service': self.call('GET', RUN, path),
                    'policy': self.call('GET', RUN, self.x['policy_path'](role)),
                    'rollback': self.call('GET', RUN, path + '/revisions/' + old),
                    'candidate': self.call('GET', RUN, path + '/revisions/' + candidate)}
        self.p['verified_snapshot'](role, self.bases[role], snapshot)
        conditions = snapshot['candidate'].get('conditions', [])
        need([c.get('state') for c in conditions if c.get('type') == 'ContainerReady']
             == ['CONDITION_SUCCEEDED'], 'CANDIDATE_CONTAINER_NOT_READY')
        return snapshot

    def authorize(self, role):
        caller = self.p['CALLER'][role]
        expected = self.access['request'](caller, role)
        email = self.x['email'](caller)
        need(expected['principal'] == email, 'CALLER_SCOPE')
        sa = self.call('GET', IAM, SA_PATH + email + SA_FIELDS)
        need(sa.get('email') == email and sa.get('projectId') == 'oldx-staging'
             and sa.get('uniqueId') == self.x['ROLES'][caller][1]
             and sa.get('disabled', False) is False, 'CALLER_IDENTITY')
        reply = self.call('POST', self.access['IAM_HOST'], self.access['IAM_PATH'], {'accessTuple': expected})
        need(self.access['state'](200, reply, expected) == 'CAN_ACCESS', 'CALLER_INVOKER_UNVERIFIED')
        if self.journal is not None:
            self.journal.record('CALLER_VERIFIED', role=role, caller=caller)
        return email

    def operation(self, host, version, initial, label, deadline):
        name = self.b['operation_name'](initial.get('name'))
        self.journal.record(label + '_ACK', operation=name)
        response = initial
        for index in range(OP_POLLS):
            need(self.clock() < deadline, 'API_DEADLINE_EXCEEDED')
            need(response.get('name') == name and 'error' not in response
                 and type(response.get('done', False)) is bool, 'OPERATION_FAILED_OR_DRIFT')
            if response.get('done') is True:
                need(isinstance(response.get('response'), dict), 'OPERATION_RESPONSE')
                self.journal.record(label + '_TERMINAL', operation=name)
                return response['response']
            if index < OP_POLLS - 1:
                self.poll_pause(deadline)
                response = self.call('GET', host, version + name, deadline=deadline)
        raise ValueError('OPERATION_PENDING_HOLD')

    def patch_tag(self, role, proposal, label):
        self.journal.record(label + '_INTENT', role=role, request=proposal)
        deadline = self.clock() + OP_SECONDS
        reply = self.call('PATCH', RUN, proposal['path'], proposal['body'], deadline=deadline)
        result = self.operation(RUN, '/v2/', reply, label, deadline)
        need(result.get('name') in (self.x['service'](role),
                                   self.x['service'](role).replace(self.x['LOC'], self.x['NUMLOC'], 1)),
             'TAG_OPERATION_TARGET_DRIFT')
        return result

    def cleanup_tag(self, role, before, ownership):
        current = self.snapshot(role)
        service = current['service']
        if self.p['state'](role, service) == 'old':
            # An unacknowledged PATCH may still complete later.
            need(ownership is not None, 'TAG_WRITE_UNCERTAIN_OLD_OBSERVED')
            self.journal.record('TAG_ALREADY_ABSENT', role=role)
            return
        need(ownership == (int(service['generation']), service['etag'])
             and service['etag'] != before['service']['etag'], 'TAG_OWNERSHIP_UNVERIFIED')
        restore = self.p['plan'](role, self.bases[role], current, 'tag', 'old')
        self.patch_tag(role, restore, 'TAG_REMOVE')
        restored = self.snapshot(role)
        need(self.p['state'](role, restored['service']) == 'old', 'TAG_REMOVAL_UNVERIFIED')
        self.journal.record('TAG_REMOVAL_VERIFIED', role=role)

    def run_role(self, role, caller):
        before = self.snapshot(role)
        proposal = self.p['plan'](role, self.bases[role], before, 'old', 'tag')
        self.check_freshness()
        ownership = None
        try:
            result = self.patch_tag(role, proposal, 'TAG_ADD')
            expected_generation = int(before['service']['generation']) + 1
            etag = result.get('etag')
            need(str(result.get('generation')) == str(expected_generation)
                 and isinstance(etag, str) and etag and etag != before['service']['etag'],
                 'TAG_OPERATION_GENERATION_OR_ETAG')
            ownership = expected_generation, etag
            self.journal.record('TAG_OWNERSHIP_VERIFIED', role=role, generation=expected_generation, etag=etag)
            tagged = self.snapshot(role)
            need((int(tagged['service']['generation']), tagged['service']['etag']) == ownership,
                 'TAG_READBACK_GENERATION_OR_ETAG')
            probe = self.p['probe'](role, self.bases[role], tagged, 'tag')
            self.workflow(role, caller, probe, ownership)
        finally:
            self.cleanup_tag(role, before, ownership)

    def workflow(self, role, caller, probe, ownership):
        suffix = secrets.token_hex(8)
        workflow_id = 'oldx-a4f-' + role + '-' + suffix
        names = tuple(self.x[key] + '/workflows/' + workflow_id for key in ('LOC', 'NUMLOC'))
        path = '/v1/' + names[0]
        self.call('GET', WF, path, status=404)
        source = workflow_source(probe, role)
        labels = {'oldx-a4f-owner': suffix}
        body = {'serviceAccount': caller, 'sourceContents': source, 'labels': labels,
                'callLogLevel': 'LOG_NONE', 'executionHistoryLevel': 'EXECUTION_HISTORY_BASIC'}

        def identity(value):
            revision, created = value.get('revisionId'), value.get('createTime')
            need(value.get('name') in names and value.get('serviceAccount') in
                 (caller, *(f'projects/{k}/serviceAccounts/{caller}' for k in
                            ('-', 'oldx-staging', '38472235077')))
                 and all(value.get(k) == body[k] for k in body if k != 'serviceAccount')
                 and value.get('state') == 'ACTIVE' and not value.get('userEnvVars')
                 and not value.get('cryptoKeyName') and isinstance(revision, str)
                 and re.fullmatch(r'[A-Za-z0-9-]{1,100}', revision)
                 and isinstance(created, str) and created, 'WORKFLOW_IDENTITY')
            return revision, created

        self.check_freshness()
        self.journal.record('WORKFLOW_CREATE_INTENT', role=role, workflow=names[0], body=body)
        owned = None
        attempted = terminal = False
        try:
            deadline = self.clock() + OP_SECONDS
            created = self.call('POST', WF, '/v1/' + self.x['LOC'] + '/workflows?workflowId=' + workflow_id,
                                body, deadline=deadline)
            result = self.operation(WF, '/v1/', created, 'WORKFLOW_CREATE', deadline)
            need(result.get('name') in names, 'WORKFLOW_CREATE_TARGET_DRIFT')
            observed = identity(self.call('GET', WF, path))
            need(result.get('revisionId') == observed[0] and result.get('createTime') == observed[1],
                 'WORKFLOW_READBACK_DRIFT')
            owned = observed
            tagged = self.snapshot(role)
            service = tagged['service']
            need((int(service['generation']), service['etag']) == ownership
                 and self.p['probe'](role, self.bases[role], tagged, 'tag') == probe,
                 'TAG_DRIFT_BEFORE_EXECUTION')
            self.check_freshness()
            self.journal.record('EXECUTION_INTENT', role=role, workflow=names[0], revision=owned[0])
            attempted = True
            deadline = self.clock() + EXEC_SECONDS
            reply = self.call('POST', EXEC, path + '/executions',
                              {'callLogLevel': 'LOG_NONE', 'executionHistoryLevel': 'EXECUTION_HISTORY_BASIC',
                               'disableConcurrencyQuotaOverflowBuffering': True}, deadline=deadline)
            name = reply.get('name')
            need(isinstance(name, str) and any(re.fullmatch(re.escape(n) + r'/executions/[A-Za-z0-9-]{1,120}',
                                                           name) for n in names), 'EXECUTION_ID_SCOPE')
            self.journal.record('EXECUTION_ACK', execution=name)
            for index in range(EXEC_POLLS):
                reply = self.call('GET', EXEC, '/v1/' + name, deadline=deadline)
                need(reply.get('name') == name and reply.get('workflowRevisionId') == owned[0],
                     'EXECUTION_ID_DRIFT')
                state = reply.get('state')
                if state in ('SUCCEEDED', 'FAILED', 'CANCELLED'):
                    terminal = True
                    result = self.b['decode'](reply['result']) if state == 'SUCCEEDED' else {}
                    expected_body = {'ok': True, 'role': role, 'state': 'OFF', 'productReady': False}
                    passed = (isinstance(result, dict) and result.get('exactOffBody') is True
                              and self.p['off_health'](role, result.get('code'),
                                                       result.get('contentType'), expected_body))
                    self.journal.record('HOSTED_HEALTH', role=role, passed=passed)
                    need(passed, 'HOSTED_OFF_HEALTH_FAILED')
                    return
                need(state in ('QUEUED', 'ACTIVE'), 'EXECUTION_STATE_UNKNOWN')
                if index < EXEC_POLLS - 1:
                    self.poll_pause(deadline)
            raise ValueError('EXECUTION_PENDING_HOLD')
        finally:
            need(owned is not None and (not attempted or terminal), 'WORKFLOW_CLEANUP_OWNERSHIP_HOLD')
            need(identity(self.call('GET', WF, path)) == owned, 'WORKFLOW_CLEANUP_DRIFT')
            self.journal.record('WORKFLOW_DELETE_INTENT', workflow=names[0], revision=owned[0])
            deadline = self.clock() + OP_SECONDS
            deleted = self.call('DELETE', WF, path, deadline=deadline)
            result = self.operation(WF, '/v1/', deleted, 'WORKFLOW_DELETE', deadline)
            need(result in ({}, {'@type': 'type.googleapis.com/google.protobuf.Empty'}), 'WORKFLOW_DELETE_RESULT')
            self.call('GET', WF, path, status=404)
            self.journal.record('WORKFLOW_REMOVAL_VERIFIED', role=role)

    def preflight_snapshots(self):
        snapshots = {role: self.snapshot(role) for role in self.p['ORDER']}
        self.p['initial_preflight'](self.bases, snapshots)
        return snapshots

    def run(self, verify_snapshots, claim_and_open_journal):
        self.check_freshness()
        snapshots = self.preflight_snapshots()
        verify_snapshots(snapshots)
        self.owner_permissions()
        callers = {role: self.authorize(role) for role in ROLES}
        self.check_freshness()
        journal = claim_and_open_journal()
        self.journal = journal
        try:
            journal.record('OWNER_AND_CALLERS_PREFLIGHT_VERIFIED', roles=list(ROLES),
                           snapshotSha256=snapshot_digests(snapshots))
            for role in ROLES:
                self.run_role(role, callers[role])
            journal.record('A4F_PASS', roles=list(ROLES), mediator='HOLD',
                           productEnabled=False, productionEnabled=False)
        finally:
            journal.close()


def main():
    args = sys.argv[1:]
    readonly = args == [REFRESH]
    named = (len(args) == 4 and args[:3] == [APPROVAL, EXCLUSIVE, RISK_RECONFIRMED]
             and args[3].startswith(RECEIPT_FLAG)
             and re.fullmatch(FRESHNESS_NAME, args[3][len(RECEIPT_FLAG):]))
    need(os.geteuid() == 0 and not sys.flags.optimize and (readonly or named), 'OWNER_EXACT_SCOPE')
    os.umask(0o077)
    quota_transport_selftest()
    if not readonly:
        need(not os.path.lexists(MARKER) and not os.path.lexists(str(MARKER) + '.jsonl'),
             'ONE_SHOT_CONSUMED')
    p = pinned(VERIFIED, 'step05-a4f-private-off-traffic-plan',
               '12fbc836ecede70c9841efd2a9f56b1afd9fa4a16429acc4ef044da99f56ddf3')
    d = pinned('3530e6a7a7fc0e30b22387a1c08aafa21eb40a7e', 'step05-a4d-private-off-preflight-name-recovery',
               'e95d16b21db63dd3235b85b336f6faa5e4f7a34d3259873883a8c47aba75162c')
    e = pinned('9e74035d8bbe04e1439fff21ed8483c61707a810', 'step05-a4e-remaining-private-off-no-traffic',
               'b19f5600e6aab77882d2f508e2057cba4a7eeec5ac505ed35c9a3380ae141f4d')
    b = pinned('6b7aa7f6835d73a31a9cf1568302631bfa1e9748', 'step05-post-a3o-private-off-health-once',
               'ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b')
    x = pinned('eddd99f9933b1ced79abe7cde4b7e9a68d342424', 'step05-a3x-six-private-invokers-once',
               'befd245ac45791d74beb7977cc27f581646a1874368b0e510d4d4b15d37ae759')
    access = pinned('bb62a319d4dc953457193d80625726c5f957e4bb', 'step05-a3w-iam-secret-metadata-once',
                    '24f873a80270a63e91c8556406d4e370a574222c116d271ecde5a9b94406ec09')
    bindings = {}

    def read(folder, name):
        raw = d['read'](STATE / folder / name, LIMIT)
        bindings[folder + '/' + name] = hashlib.sha256(raw).hexdigest()
        return b['decode'](raw)

    bases, checked = receipts(read, p, d, e, x, b, access)
    now = lambda: datetime.now(timezone.utc)
    if readonly:
        start = now()
        evidence_fresh(start.isoformat(), d['DB'], start)
        paths = set()
        for role in p['ORDER']:
            path = x['path'](role)
            paths.update((path, x['policy_path'](role)))
            paths.update(path + '/revisions/' + rev for rev in p['revisions'](role))
        api = read_only_run_transport(b['Transport'](b['access_token']()), paths)
        runner = Runner(api, None, p, b, x, access, bases)
        name = refresh(runner, checked, bindings, d['DB'], access['save'], now)
        print('A4F_FRESHNESS_RECEIPT=' + name + '; CLOUD_WRITES=0')
        return

    receipt_name = args[3][len(RECEIPT_FLAG):]
    receipt = b['decode'](d['read'](STATE / receipt_name, LIMIT))

    def freshness(snapshots=None):
        verify_freshness(receipt, checked, bindings, d['DB'], now(), snapshots)

    freshness()
    callers = {x['email'](role) for role in p['CALLER'].values()}
    api = ScopedTransport(b['access_token'](), b, callers)

    def claim():
        b['claim_marker'](MARKER)
        return b['Journal'](str(MARKER) + '.jsonl')

    Runner(api, None, p, b, x, access, bases, freshness=freshness).run(freshness, claim)
    print('A4F=PASS_THREE_PRIVATE_OFF_TAG_CLEANUPS; MEDIATOR=HOLD; PRODUCT=OFF; PRODUCTION=OFF')


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        label = str(exc)
        print('A4F_HOLD=' + (label if re.fullmatch(r'[A-Z][A-Z0-9_]{2,120}', label)
                             else 'LOCAL_OR_API_EVIDENCE_UNAVAILABLE') + '; PRESERVE_JOURNAL_NO_REPLAY')
        sys.exit(1)
