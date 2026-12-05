#!/usr/bin/env python3
"""Reconcile completed A4F journal and current Run/Workflow metadata with GETs only."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from urllib.request import urlopen

ROOT = 'https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/'
SOURCE = 'eb91cf3a2abcaa98ad3fd45a4e259435d79e9e87'
PIN = '7e2fa706b2905e0314df28baa59c606cafe21fd9e8915428701f256d8634e9c2'
FLAG = '--owner-approved-a4f-post-health-read-only'
FRESHNESS = 'oldx-a4f-freshness-6469e47200b33a9d630ed027.json'
ROLE_EVENTS = (
    'TAG_ADD_INTENT', 'TAG_ADD_ACK', 'TAG_ADD_TERMINAL', 'TAG_OWNERSHIP_VERIFIED',
    'WORKFLOW_CREATE_INTENT', 'WORKFLOW_CREATE_ACK', 'WORKFLOW_CREATE_TERMINAL',
    'EXECUTION_INTENT', 'EXECUTION_ACK', 'HOSTED_HEALTH',
    'WORKFLOW_DELETE_INTENT', 'WORKFLOW_DELETE_ACK', 'WORKFLOW_DELETE_TERMINAL',
    'WORKFLOW_REMOVAL_VERIFIED', 'TAG_REMOVE_INTENT', 'TAG_REMOVE_ACK',
    'TAG_REMOVE_TERMINAL', 'TAG_REMOVAL_VERIFIED',
)


def need(ok, label):
    if not ok:
        raise ValueError(label)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def load_audience():
    url = ROOT + SOURCE + '/scripts/step05-a4f-owner-private-off-health-audience-continuation.py'
    with urlopen(url, timeout=20) as response:
        raw = response.read(65537)
    need(digest(raw) == PIN, 'AUDIENCE_SOURCE_PIN')
    namespace = {'__name__': '_verified_audience'}
    exec(compile(raw, 'pinned_audience', 'exec'), namespace)
    return namespace


def verify_journal(raw, receipt, original_hash, bases, p, q, b, x, audience):
    need(raw.endswith(b'\n'), 'JOURNAL_INCOMPLETE')
    entries = [b['decode'](line) for line in raw.splitlines()]
    roles = q['ROLES']
    expect = ('A4F_ORIGINAL_CLEANUP_BOUND', 'OWNER_AND_CALLERS_PREFLIGHT_VERIFIED',
              *(ROLE_EVENTS * len(roles)), 'A4F_PASS')
    need(tuple(e.get('event') for e in entries) == expect, 'JOURNAL_EVENT_SEQUENCE')
    need(entries[0] == {'event': expect[0], 'journalSha256': original_hash,
                       'freshnessReceipt': FRESHNESS, 'freshnessSha256': q['digest_json'](receipt)}
         and entries[1] == {'event': expect[1], 'roles': list(roles),
                            'snapshotSha256': receipt['snapshotSha256']}, 'JOURNAL_RECEIPT_BINDING')
    need(entries[-1] == {'event': 'A4F_PASS', 'roles': list(roles), 'mediator': 'HOLD',
                        'productEnabled': False, 'productionEnabled': False}, 'JOURNAL_FINAL_SCOPE')
    operations, outputs = set(), {}
    for index, role in enumerate(roles):
        start = 2 + index * len(ROLE_EVENTS)
        events = {e['event']: e for e in entries[start:start + len(ROLE_EVENTS)]}
        for event in events.values():
            need('role' not in event or event['role'] == role, 'JOURNAL_ROLE_DRIFT')
        for prefix in ('TAG_ADD', 'WORKFLOW_CREATE', 'WORKFLOW_DELETE', 'TAG_REMOVE'):
            operation = b['operation_name'](events[prefix + '_ACK']['operation'])
            need(operation == events[prefix + '_TERMINAL']['operation']
                 and operation not in operations, 'JOURNAL_OPERATION_CHAIN')
            operations.add(operation)
        ownership = events['TAG_OWNERSHIP_VERIFIED']
        need(ownership['generation'] == audience['CLEAN_GENERATIONS'][role] + 1, 'TAG_GENERATION_CHAIN')
        add, remove = (events[label]['request'] for label in ('TAG_ADD_INTENT', 'TAG_REMOVE_INTENT'))
        service = bases[role]['service']['name']
        etag = add['body']['etag']
        need(isinstance(etag, str) and bool(etag) and isinstance(ownership['etag'], str)
             and bool(ownership['etag']) and etag != ownership['etag'], 'TAG_ETAG_CHAIN')
        for request, mode, tag_etag in ((add, 'tag', etag), (remove, 'old', ownership['etag'])):
            need(request == {'method': 'PATCH', 'path': x['path'](role) + '?updateMask=traffic&allowMissing=false',
                             'body': {'name': service, 'etag': tag_etag, 'traffic': p['layouts'](role)[mode]}},
                 'JOURNAL_TRAFFIC_SCOPE')
        create = events['WORKFLOW_CREATE_INTENT']
        workflow = create['workflow']
        match = re.fullmatch(re.escape(x['LOC'] + '/workflows/oldx-a4f-' + role + '-') + '([0-9a-f]{16})',
                             workflow)
        need(match is not None, 'JOURNAL_WORKFLOW_SCOPE')
        caller = x['email'](p['CALLER'][role])
        root = audience['canonical'](role, bases[role]['service'], p)
        expected = [{'serviceAccount': caller, 'callLogLevel': 'LOG_NONE',
                     'executionHistoryLevel': 'EXECUTION_HISTORY_BASIC',
                     'labels': {'oldx-a4f-owner': match[1]},
                     'sourceContents': q['workflow_source']({
                         'url': 'https://' + p['TAG'] + '---' + alias[8:] + '/health',
                         'oidcAudience': root}, role)} for alias in audience['roots'](role, p)]
        need(create['body'] in expected, 'JOURNAL_WORKFLOW_CONTRACT')
        execution = events['EXECUTION_ACK']['execution']
        aliases = (workflow, workflow.replace(x['LOC'], x['NUMLOC'], 1))
        begin, end = events['EXECUTION_INTENT'], events['WORKFLOW_DELETE_INTENT']
        need(begin['workflow'] == end['workflow'] == workflow
             and re.fullmatch(r'[A-Za-z0-9-]{1,100}', begin['revision'])
             and begin['revision'] == end['revision']
             and any(re.fullmatch(re.escape(alias) + r'/executions/[A-Za-z0-9-]{1,120}', execution)
                     for alias in aliases)
             and events['HOSTED_HEALTH'] == {'event': 'HOSTED_HEALTH', 'role': role, 'passed': True}
             and events['WORKFLOW_REMOVAL_VERIFIED'].get('role') == role
             and events['TAG_REMOVAL_VERIFIED'].get('role') == role, 'JOURNAL_HEALTH_OR_CLEANUP')
        outputs[role] = workflow
    return outputs


def reconcile(api, workflows, bases, p, q, b, x, access, audience):
    paths = set()
    for role in p['ORDER']:
        path = x['path'](role)
        paths.update((path, x['policy_path'](role)))
        paths.update(path + '/revisions/' + rev for rev in p['revisions'](role))
    scoped = q['read_only_run_transport'](api, paths)
    runner = q['Runner'](scoped, None, p, b, x, access, bases)
    live = runner.preflight_snapshots()
    for role, snapshot in live.items():
        expected = audience['CLEAN_GENERATIONS'][role] + (2 if role in workflows else 0)
        need(str(snapshot['service']['generation']) == str(expected), 'POST_HEALTH_GENERATION_DRIFT')
        audience['canonical'](role, snapshot['service'], p)
    for workflow in workflows.values():
        status, _ = api('GET', q['WF'], '/v1/' + workflow, None, q['CALL_SECONDS'])
        need(status == 404, 'WORKFLOW_ABSENCE_UNVERIFIED')
    return q['snapshot_digests'](live)


def main():
    need(os.geteuid() == 0 and not sys.flags.optimize and sys.argv[1:] == [FLAG], 'OWNER_READ_ONLY_SCOPE')
    os.umask(0o077)
    audience = load_audience()
    q = audience['quota_runner']()
    load = q['pinned']
    p = load(q['VERIFIED'], 'step05-a4f-private-off-traffic-plan',
             '12fbc836ecede70c9841efd2a9f56b1afd9fa4a16429acc4ef044da99f56ddf3')
    d = load('3530e6a7a7fc0e30b22387a1c08aafa21eb40a7e', 'step05-a4d-private-off-preflight-name-recovery',
             'e95d16b21db63dd3235b85b336f6faa5e4f7a34d3259873883a8c47aba75162c')
    e = load('9e74035d8bbe04e1439fff21ed8483c61707a810', 'step05-a4e-remaining-private-off-no-traffic',
             'b19f5600e6aab77882d2f508e2057cba4a7eeec5ac505ed35c9a3380ae141f4d')
    b = load('6b7aa7f6835d73a31a9cf1568302631bfa1e9748', 'step05-post-a3o-private-off-health-once',
             'ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b')
    x = load('eddd99f9933b1ced79abe7cde4b7e9a68d342424', 'step05-a3x-six-private-invokers-once',
             'befd245ac45791d74beb7977cc27f581646a1874368b0e510d4d4b15d37ae759')
    access = load('bb62a319d4dc953457193d80625726c5f957e4bb', 'step05-a3w-iam-secret-metadata-once',
                  '24f873a80270a63e91c8556406d4e370a574222c116d271ecde5a9b94406ec09')
    state, limit = q['STATE'], q['LIMIT']
    bindings = {}

    def read(folder, name):
        raw = d['read'](state / folder / name, limit)
        bindings[folder + '/' + name] = digest(raw)
        return b['decode'](raw)

    bases, historical = q['receipts'](read, p, d, e, x, b, access)
    original = q['MARKER']
    old_journal = Path(str(original) + '.jsonl')
    consumed, consumed_time = audience['private_evidence'](original, 0, empty=True)
    old_raw, cleanup_time = audience['private_evidence'](old_journal, limit)
    older = state / audience['OLD_RECEIPT']
    older_raw = d['read'](older, limit)
    audience['verify_cleanup'](consumed, old_raw, b['decode'](older_raw), bindings, p, q, b, x)
    bindings.update({path.name: digest(raw) for path, raw in
                     ((original, consumed), (old_journal, old_raw), (older, older_raw))})
    marker = state / 'oldx-a4f-private-off-audience-continuation-20261205'
    marker_raw, marker_time = audience['private_evidence'](marker, 0, empty=True)
    journal, journal_time = audience['private_evidence'](Path(str(marker) + '.jsonl'), limit)
    receipt = b['decode'](d['read'](state / FRESHNESS, limit))
    completed = datetime.fromisoformat(receipt['completedAt'])
    # Evaluate the historical admission window at marker claim, then independently read current state.
    audience['verify_continuation_freshness'](FRESHNESS, receipt, historical, bindings, d['DB'],
                                              marker_time, cleanup_time, q)
    need(marker_raw == b'' and consumed_time <= cleanup_time < completed <= marker_time <= journal_time,
         'CONTINUATION_MARKER_ORDER')
    workflows = verify_journal(journal, receipt, digest(old_raw), bases, p, q, b, x, audience)
    snapshots = reconcile(b['Transport'](b['access_token']()), workflows, bases, p, q, b, x, access, audience)
    print(json.dumps({'result': 'A4F_RECONCILED_READ_ONLY', 'checkedAt': datetime.now(timezone.utc).isoformat(),
                      'journalSha256': digest(journal), 'snapshotSha256': snapshots,
                      'hostedEvidence': list(workflows), 'mediator': 'HOLD', 'cloudWrites': 0,
                      'productEnabled': False, 'productionEnabled': False}, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        label = str(exc)
        print('A4F_RECONCILIATION_HOLD=' + (label if re.fullmatch(r'[A-Z][A-Z0-9_]{2,120}', label)
                                           else 'LOCAL_OR_API_EVIDENCE_UNAVAILABLE'))
        sys.exit(1)
