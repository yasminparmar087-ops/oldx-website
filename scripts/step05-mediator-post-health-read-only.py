#!/usr/bin/env python3
"""Owner-side Mediator cleanup reconciliation. The only API calls are five GETs."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from urllib.request import urlopen

SOURCE = 'fe8ac9b3052bff709d654fdd9d725d67bad116cd'
PIN = '04428fff88d4c395d8460be5f71fe94a151b1717c75eb39d2e7a3fc809a77eb5'
REPORT_PIN = '7e6d5c4279294bde2eaa32ac0ef123b2311ae1977fa561a13dbf71c8e5840efe'
FLAG = '--owner-approved-mediator-post-health-read-only'
ROLE = 'mediator'
EVENTS = (
    'MEDIATOR_PREFLIGHT', 'TAG_ADD_INTENT', 'TAG_ADD_ACK', 'TAG_ADD_TERMINAL', 'TAG_OWNERSHIP_VERIFIED',
    'MEDIATOR_INVOKER_ADD_INTENT', 'MEDIATOR_INVOKER_OWNERSHIP',
    'WORKFLOW_CREATE_INTENT', 'WORKFLOW_CREATE_ACK', 'WORKFLOW_CREATE_TERMINAL',
    'EXECUTION_INTENT', 'EXECUTION_ACK', 'HOSTED_HEALTH', 'WORKFLOW_DELETE_INTENT',
    'WORKFLOW_DELETE_ACK', 'WORKFLOW_DELETE_TERMINAL', 'WORKFLOW_REMOVAL_VERIFIED',
    'MEDIATOR_INVOKER_REMOVE_INTENT', 'MEDIATOR_INVOKER_REMOVAL_VERIFIED',
    'TAG_REMOVE_INTENT', 'TAG_REMOVE_ACK', 'TAG_REMOVE_TERMINAL', 'TAG_REMOVAL_VERIFIED',
    'MEDIATOR_HEALTH_AND_CLEANUP_PASS',
)


def need(ok, label):
    if not ok:
        raise ValueError(label)


def verify_journal(raw, original, baseline, p, q, b, x, a, m, *, admission=None):
    need(raw.endswith(b'\n'), 'MEDIATOR_JOURNAL_INCOMPLETE')
    rows = [b['decode'](line) for line in raw.splitlines()]
    need(tuple(row.get('event') for row in rows) == EVENTS, 'MEDIATOR_JOURNAL_SEQUENCE')
    events = {row['event']: row for row in rows}
    need(events['MEDIATOR_PREFLIGHT'] == {'event': 'MEDIATOR_PREFLIGHT',
         'reconciliationSha256': REPORT_PIN, 'disposition': 'MISSING_ALLOW'}, 'MEDIATOR_PREFLIGHT_BINDING')
    for key, row in events.items():
        need(row.get('role', ROLE) == ROLE, 'MEDIATOR_JOURNAL_ROLE')
        if key.endswith('_ACK') and key != 'EXECUTION_ACK':
            operation = b['operation_name'](row['operation'])
            need(events[key.removesuffix('_ACK') + '_TERMINAL']['operation'] == operation,
                 'MEDIATOR_OPERATION_CHAIN')
    need(len({row['operation'] for key, row in events.items()
              if key.endswith('_ACK') and key != 'EXECUTION_ACK'}) == 4, 'MEDIATOR_OPERATION_DUPLICATE')
    owned = events['TAG_OWNERSHIP_VERIFIED']
    desired = p['layouts'](ROLE)
    old_service = baseline['service']
    initial_etag = events['TAG_ADD_INTENT']['request']['body']['etag']
    need(owned.get('generation') == int(old_service['generation']) + 1
         and isinstance(initial_etag, str) and bool(initial_etag)
         and isinstance(owned.get('etag'), str) and bool(owned['etag'])
         and owned['etag'] != initial_etag, 'MEDIATOR_TAG_OWNERSHIP')
    for label, mode, etag in (('TAG_ADD', 'tag', initial_etag), ('TAG_REMOVE', 'old', owned['etag'])):
        need(events[label + '_INTENT']['request'] == {'method': 'PATCH',
             'path': x['path'](ROLE) + '?updateMask=traffic&allowMissing=false', 'body': {
             'name': old_service['name'], 'etag': etag, 'traffic': desired[mode]}}, 'MEDIATOR_TRAFFIC_SCOPE')
    granted = events['MEDIATOR_INVOKER_ADD_INTENT']['policy']
    grant_rows, grant_audit = b['policy_contents'](granted)
    original_rows, original_audit = b['policy_contents'](original)
    extras = [row for row in grant_rows if row not in original_rows]
    need(granted['version'] == 3 and granted['etag'] == original['etag']
         and all(row in grant_rows for row in original_rows) and grant_audit == original_audit
         and len(extras) == 1 and len(grant_rows) == len(original_rows) + 1, 'MEDIATOR_IAM_OWNERSHIP')
    extra = extras[0]
    condition = extra.get('condition', {})
    match = re.fullmatch(r"request.host == '([^']+)' && request.path == '/health' && request.time < timestamp\('([^']+)'\)",
                         condition.get('expression', ''))
    title = re.fullmatch(r'oldx-mediator-health-([0-9a-f]{16})', condition.get('title', ''))
    need(extra.get('role') == 'roles/run.invoker' and extra.get('members') == [m['MEMBER']]
         and match is not None and title is not None, 'MEDIATOR_IAM_CONDITION')
    expires = int(datetime.fromisoformat(match[2]).timestamp())
    if admission is not None:
        claimed, terminal = admission
        need(claimed.timestamp() < expires <= terminal.timestamp() + m['GRANT_SECONDS'],
             'MEDIATOR_IAM_EXPIRY_WINDOW')
    probe = {'url': 'https://' + match[1] + '/health', 'oidcAudience': a['canonical'](ROLE, old_service, p)}
    need(condition == m['condition_for'](probe, expires, title[1], a, p), 'MEDIATOR_IAM_CONDITION')
    restored = events['MEDIATOR_INVOKER_REMOVE_INTENT']['policy']
    need(restored['etag'] == events['MEDIATOR_INVOKER_OWNERSHIP']['etag']
         and restored['etag'] != original['etag'] and b['same_policy'](restored, original, etag=False),
         'MEDIATOR_IAM_RESTORE')
    creation = events['WORKFLOW_CREATE_INTENT']
    workflow = creation['workflow']
    label = re.fullmatch(re.escape(x['LOC'] + '/workflows/oldx-a4f-mediator-') + '([0-9a-f]{16})', workflow)
    need(label is not None and creation['body'] == {'serviceAccount': m['CALLER'],
         'sourceContents': q['workflow_source'](probe, ROLE), 'labels': {'oldx-a4f-owner': label[1]},
         'callLogLevel': 'LOG_NONE', 'executionHistoryLevel': 'EXECUTION_HISTORY_BASIC'}, 'MEDIATOR_WORKFLOW_SCOPE')
    execution = events['EXECUTION_ACK']['execution']
    start, delete = (events[label] for label in ('EXECUTION_INTENT', 'WORKFLOW_DELETE_INTENT'))
    need(start['workflow'] == delete['workflow'] == workflow and start['revision'] == delete['revision']
         and any(re.fullmatch(re.escape(name) + r'/executions/[A-Za-z0-9-]{1,120}', execution)
                 for name in (workflow, workflow.replace(x['LOC'], x['NUMLOC'], 1)))
         and events['HOSTED_HEALTH'] == {'event': 'HOSTED_HEALTH', 'role': ROLE, 'passed': True}
         and rows[-1] == {'event': EVENTS[-1], 'productEnabled': False, 'productionEnabled': False},
         'MEDIATOR_SUCCESS_CHAIN')
    return workflow


def reconcile(api, workflow, baseline, p, q, b, x, a):
    path = x['path'](ROLE)
    old, candidate = p['revisions'](ROLE)
    snapshot = {}
    for key, endpoint in (
         ('service', path), ('policy', x['policy_path'](ROLE)),
         ('rollback', path + '/revisions/' + old), ('candidate', path + '/revisions/' + candidate)):
        status, snapshot[key] = api('GET', q['RUN'], endpoint, None, q['CALL_SECONDS'])
        need(status == 200, 'MEDIATOR_RUN_READ_HOLD')
    need(b['same_policy'](snapshot['policy'], baseline['policy'], etag=False), 'MEDIATOR_POLICY_DRIFT')
    b['policy_contents'](snapshot['policy'])
    baseline_policy = {**baseline, 'policy': snapshot['policy']}
    service = p['verified_snapshot'](ROLE, baseline_policy, snapshot)
    need(p['state'](ROLE, service) == 'old'
         and int(service['generation']) == int(baseline['service']['generation']) + 2,
         'MEDIATOR_TRAFFIC_OR_GENERATION_DRIFT')
    a['canonical'](ROLE, service, p)
    need([item['state'] for item in snapshot['candidate']['conditions'] if item['type'] == 'ContainerReady']
         == ['CONDITION_SUCCEEDED'], 'MEDIATOR_CANDIDATE_NOT_READY')
    status, _ = api('GET', q['WF'], '/v1/' + workflow, None, q['CALL_SECONDS'])
    need(status == 404, 'MEDIATOR_WORKFLOW_ABSENCE_UNVERIFIED')
    return q['digest_json'](snapshot)


def main():
    need(os.geteuid() == 0 and not sys.flags.optimize and sys.argv[1:] == [FLAG], 'MEDIATOR_READ_ONLY_SCOPE')
    url = ('https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/' + SOURCE
           + '/scripts/step05-mediator-private-off-health-once.py')
    with urlopen(url, timeout=20) as response:
        raw = response.read(65537)
    need(hashlib.sha256(raw).hexdigest() == PIN, 'MEDIATOR_RUNNER_PIN')
    m = {'__name__': '_verified_mediator'}
    exec(compile(raw, 'pinned_mediator', 'exec'), m)
    previous = m['load'](m['PREVIOUS'] + '/scripts/step05-a4f-post-health-read-only.py', m['PREVIOUS_SHA'])
    a = previous['load_audience']()
    q = a['quota_runner']()
    pinned = q['pinned']
    p = pinned(q['VERIFIED'], 'step05-a4f-private-off-traffic-plan',
               '12fbc836ecede70c9841efd2a9f56b1afd9fa4a16429acc4ef044da99f56ddf3')
    b = pinned('6b7aa7f6835d73a31a9cf1568302631bfa1e9748', 'step05-post-a3o-private-off-health-once',
               'ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b')
    x = pinned('eddd99f9933b1ced79abe7cde4b7e9a68d342424', 'step05-a3x-six-private-invokers-once',
               'befd245ac45791d74beb7977cc27f581646a1874368b0e510d4d4b15d37ae759')
    state, limit = q['STATE'], q['LIMIT']
    marker = state / 'oldx-step05-mediator-private-off-health-20261205'
    _, claimed = a['private_evidence'](marker, 0, empty=True)
    journal, terminal = a['private_evidence'](Path(str(marker) + '.jsonl'), limit)
    need(claimed <= terminal, 'MEDIATOR_JOURNAL_TIMESTAMP')
    report, _ = a['private_evidence'](state / m['REPORT'], limit)
    need(hashlib.sha256(report).hexdigest() == REPORT_PIN, 'MEDIATOR_REPORT_PIN')

    def read(folder, name):
        raw, _ = a['private_evidence'](state / folder / name, limit)
        return b['decode'](raw)

    old_policy = read(q['A4D'], 'mediator-policy.json')
    baseline = {'service': read(q['A4E'], 'mediator/after.json'),
                'policy': read(q['A4E'], 'mediator/policy-after.json'),
                'rollback': read(q['A4D'], 'mediator-rollback-revision.json'),
                'candidate': read(q['A4E'], 'mediator/candidate-revision.json')}
    accepted = b['decode'](report)
    need(accepted.get('result') == 'A4F_RECONCILED_READ_ONLY'
         and accepted.get('mediator') == 'HOLD'
         and b['same_policy'](old_policy, baseline['policy'], etag=True), 'MEDIATOR_BASELINE_REPORT_BINDING')
    workflow = verify_journal(journal, old_policy, baseline, p, q, b, x, a, m, admission=(claimed, terminal))
    snapshot = reconcile(b['Transport'](b['access_token']()), workflow, baseline, p, q, b, x, a)
    print(json.dumps({'result': 'MEDIATOR_CLEANUP_RECONCILED_READ_ONLY',
                      'checkedAt': datetime.now(timezone.utc).isoformat(),
                      'journalSha256': hashlib.sha256(journal).hexdigest(), 'snapshotSha256': snapshot,
                      'workflowHttp': 404, 'cloudWrites': 0, 'productEnabled': False, 'productionEnabled': False},
                     sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt):
        print('MEDIATOR_CLEANUP_RECONCILIATION=HOLD; PRESERVE_RECEIPTS')
        sys.exit(1)
