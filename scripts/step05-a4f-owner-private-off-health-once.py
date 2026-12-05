#!/usr/bin/env python3
"""Owner-approved, one-shot A4F tag-only health checks. No IAM or promotion path."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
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
APPROVAL = '--owner-approved-a4f-private-tags-and-workflows'
EXCLUSIVE = '--exclusive-a4f-services-and-workflows-window'
ROLES = ('reader', 'backend', 'gateway')
VERIFIED = '5dfa72fcfddff5c1bd6dc855a6acd952cc82422c'
RUN, WF, EXEC = 'run.googleapis.com', 'workflows.googleapis.com', 'workflowexecutions.googleapis.com'
LIMIT = 262144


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
    return bases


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
    def __init__(self, api, journal, p, b, x, access, baselines, sleep=time.sleep):
        self.api, self.journal, self.p, self.b = api, journal, p, b
        self.x, self.access, self.bases, self.sleep = x, access, baselines, sleep

    def call(self, method, host, path, body=None, status=200):
        code, value = self.api(method, host, path, body, 12)
        need(code == status, 'API_HTTP_' + str(code))
        return value

    def snapshot(self, role):
        path = self.x['path'](role)
        old, candidate = self.p['revisions'](role)
        snapshot = {'service': self.call('GET', RUN, path),
                    'policy': self.call('GET', RUN, self.x['policy_path'](role)),
                    'rollback': self.call('GET', RUN, path + '/revisions/' + old),
                    'candidate': self.call('GET', RUN, path + '/revisions/' + candidate)}
        self.p['verified_snapshot'](role, self.bases[role], snapshot)
        return snapshot

    def authorize(self, role):
        caller = self.p['CALLER'][role]
        expected = self.access['request'](caller, role)
        email = self.x['email'](caller)
        need(expected['principal'] == email, 'CALLER_SCOPE')
        sa = self.call('GET', 'iam.googleapis.com', '/v1/projects/oldx-staging/serviceAccounts/'
                       + email + '?fields=email,uniqueId,disabled,projectId')
        need(sa.get('email') == email and sa.get('projectId') == 'oldx-staging'
             and sa.get('uniqueId') == self.x['ROLES'][caller][1]
             and sa.get('disabled', False) is False, 'CALLER_IDENTITY')
        reply = self.call('POST', self.access['IAM_HOST'], self.access['IAM_PATH'], {'accessTuple': expected})
        need(self.access['state'](200, reply, expected) == 'CAN_ACCESS', 'CALLER_INVOKER_UNVERIFIED')
        self.journal.record('CALLER_VERIFIED', role=role, caller=caller)
        return email

    def operation(self, host, version, initial, label):
        name = self.b['operation_name'](initial.get('name'))
        self.journal.record(label + '_ACK', operation=name)
        response = initial
        for index in range(9):
            need(response.get('name') == name and 'error' not in response
                 and type(response.get('done', False)) is bool, 'OPERATION_FAILED_OR_DRIFT')
            if response.get('done') is True:
                need(isinstance(response.get('response'), dict), 'OPERATION_RESPONSE')
                self.journal.record(label + '_TERMINAL', operation=name)
                return response['response']
            if index < 8:
                self.sleep(3)
                response = self.call('GET', host, version + name)
        raise ValueError('OPERATION_PENDING_HOLD')

    def patch_tag(self, role, proposal, label):
        self.journal.record(label + '_INTENT', role=role, request=proposal)
        reply = self.call('PATCH', RUN, proposal['path'], proposal['body'])
        result = self.operation(RUN, '/v2/', reply, label)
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

        self.journal.record('WORKFLOW_CREATE_INTENT', role=role, workflow=names[0], body=body)
        owned = None
        attempted = terminal = False
        try:
            result = self.operation(WF, '/v1/', self.call('POST', WF, '/v1/' + self.x['LOC']
                                    + '/workflows?workflowId=' + workflow_id, body), 'WORKFLOW_CREATE')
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
            self.journal.record('EXECUTION_INTENT', role=role, workflow=names[0], revision=owned[0])
            attempted = True
            reply = self.call('POST', EXEC, path + '/executions',
                              {'callLogLevel': 'LOG_NONE', 'executionHistoryLevel': 'EXECUTION_HISTORY_BASIC',
                               'disableConcurrencyQuotaOverflowBuffering': True})
            name = reply.get('name')
            need(isinstance(name, str) and any(re.fullmatch(re.escape(n) + r'/executions/[A-Za-z0-9-]{1,120}',
                                                           name) for n in names), 'EXECUTION_ID_SCOPE')
            self.journal.record('EXECUTION_ACK', execution=name)
            for index in range(12):
                reply = self.call('GET', EXEC, '/v1/' + name)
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
                if index < 11:
                    self.sleep(3)
            raise ValueError('EXECUTION_PENDING_HOLD')
        finally:
            need(owned is not None and (not attempted or terminal), 'WORKFLOW_CLEANUP_OWNERSHIP_HOLD')
            need(identity(self.call('GET', WF, path)) == owned, 'WORKFLOW_CLEANUP_DRIFT')
            self.journal.record('WORKFLOW_DELETE_INTENT', workflow=names[0], revision=owned[0])
            result = self.operation(WF, '/v1/', self.call('DELETE', WF, path), 'WORKFLOW_DELETE')
            need(result in ({}, {'@type': 'type.googleapis.com/google.protobuf.Empty'}), 'WORKFLOW_DELETE_RESULT')
            self.call('GET', WF, path, status=404)
            self.journal.record('WORKFLOW_REMOVAL_VERIFIED', role=role)

    def run(self):
        self.p['initial_preflight'](self.bases, {role: self.snapshot(role) for role in self.p['ORDER']})
        callers = {role: self.authorize(role) for role in ROLES}
        for role in ROLES:
            self.run_role(role, callers[role])
        self.journal.record('A4F_PASS', roles=list(ROLES), mediator='HOLD',
                            productEnabled=False, productionEnabled=False)


def main():
    need(os.geteuid() == 0 and not sys.flags.optimize
         and sys.argv[1:] == [APPROVAL, EXCLUSIVE], 'OWNER_EXACT_SCOPE')
    os.umask(0o077)
    need(not os.path.lexists(MARKER), 'ONE_SHOT_CONSUMED')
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
    bases = receipts(lambda folder, name: b['decode'](d['read'](STATE / folder / name, LIMIT)),
                    p, d, e, x, b, access)
    b['claim_marker'](MARKER)
    journal = b['Journal'](str(MARKER) + '.jsonl')
    try:
        Runner(b['Transport'](b['access_token']()), journal, p, b, x, access, bases).run()
    finally:
        journal.close()
    print('A4F=PASS_THREE_PRIVATE_OFF_TAG_CLEANUPS; MEDIATOR=HOLD; PRODUCT=OFF; PRODUCTION=OFF')


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        label = str(exc)
        print('A4F_HOLD=' + (label if re.fullmatch(r'[A-Z][A-Z0-9_]{2,120}', label)
                             else 'LOCAL_OR_API_EVIDENCE_UNAVAILABLE') + '; PRESERVE_JOURNAL_NO_REPLAY')
        sys.exit(1)
