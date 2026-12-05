#!/usr/bin/env python3
"""A4F continuation after verified Reader tag cleanup, with a distinct one-shot journal."""
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from urllib.request import urlopen

ROOT = 'https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/'
QUOTA_COMMIT = '59893b548a36094c389a33277bad4d3883df370e'
QUOTA_SHA = '81cd331b143970bc31a2f59f352cc6c76b3988c7ed492f7541adaa9ad7ffc2b2'
REFRESH = '--owner-approved-a4f-audience-continuation-read-only'
APPROVAL = '--owner-approved-a4f-audience-continuation-private-tags-and-workflows'
OLD_RECEIPT = 'oldx-a4f-freshness-8d76ee9313b2b1ca4e58bd56.json'
CLEAN_GENERATIONS = {'reader': 4, 'backend': 2, 'gateway': 3, 'mediator': 2}
EVENTS = ('OWNER_AND_CALLERS_PREFLIGHT_VERIFIED', 'TAG_ADD_INTENT', 'TAG_ADD_ACK',
          'TAG_ADD_TERMINAL', 'TAG_OWNERSHIP_VERIFIED', 'TAG_REMOVE_INTENT',
          'TAG_REMOVE_ACK', 'TAG_REMOVE_TERMINAL', 'TAG_REMOVAL_VERIFIED')


def need(ok, label):
    if not ok:
        raise ValueError(label)


def quota_runner():
    url = ROOT + QUOTA_COMMIT + '/scripts/step05-a4f-owner-private-off-health-quota-recovery.py'
    with urlopen(url, timeout=20) as response:
        source = response.read(65537)
    need(hashlib.sha256(source).hexdigest() == QUOTA_SHA, 'QUOTA_RUNNER_PIN')
    scope = {'__name__': '_verified_a4f_quota_runner'}
    exec(compile(source, 'pinned_a4f_quota_runner', 'exec'), scope)
    return scope


def roots(role, p):
    service = p['PINS'][role][0]
    # Exact observed host and exact documented deterministic alias for this role.
    return ('https://' + service + '-lqpaz3pd5a-el.a.run.app',
            'https://' + service + '-38472235077.asia-south1.run.app')


def canonical(role, service, p):
    root = service.get('uri')
    need(root in roots(role, p), 'SERVICE_AUDIENCE_SCOPE')
    return root


def probe(role, baseline, current, mode, p):
    need(mode == 'tag' and role in p['CALLER'], 'PROBE_ROUTE_OR_CALLER_UNAPPROVED')
    service = p['verified_snapshot'](role, baseline, current)
    need(p['state'](role, service) == 'tag', 'CANDIDATE_ROUTE_UNVERIFIED')
    root = canonical(role, service, p)
    role_service = p['PINS'][role][0]
    candidate = p['revisions'](role)[1]
    matches = [entry for entry in service['trafficStatuses']
               if entry.get('tag') == p['TAG']
               and p['short_revision'](entry.get('revision'), role_service) == candidate]
    allowed = {'https://' + p['TAG'] + '---' + url.removeprefix('https://') for url in roots(role, p)}
    need(len(matches) == 1 and matches[0].get('uri') in allowed, 'TAG_URI_UNVERIFIED')
    return {'method': 'GET', 'url': matches[0]['uri'] + '/health',
            'oidcAudience': root, 'callerRole': p['CALLER'][role]}


def private_evidence(path, limit, empty=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        before = os.fstat(handle.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == 0
             and stat.S_IMODE(before.st_mode) == 0o600
             and (0 if empty else 1) <= before.st_size <= limit, 'ORIGINAL_EVIDENCE_CUSTODY')
        raw = handle.read(limit + 1)
        after = os.fstat(handle.fileno())
    need(len(raw) == before.st_size == after.st_size
         and (before.st_mtime_ns, before.st_ctime_ns) == (after.st_mtime_ns, after.st_ctime_ns),
         'ORIGINAL_EVIDENCE_CHANGED')
    return raw, datetime.fromtimestamp(after.st_mtime, timezone.utc)


def verify_cleanup(marker, raw, old_receipt, bindings, p, q, b, x):
    need(marker == b'' and raw.endswith(b'\n'), 'ORIGINAL_MARKER_OR_JOURNAL')
    entries = [b['decode'](line) for line in raw.splitlines()]
    need(tuple(entry.get('event') for entry in entries) == EVENTS, 'ORIGINAL_EVENT_SCOPE')
    pre, add, add_ack, add_end, owned, remove, rm_ack, rm_end, final = entries
    need(old_receipt.get('schema') == q['FRESHNESS_SCHEMA']
         and old_receipt.get('historicalReceipts') == bindings
         and old_receipt.get('cloudWrites') == 0
         and isinstance(old_receipt.get('snapshotSha256'), dict)
         and set(old_receipt['snapshotSha256']) == set(p['ORDER'])
         and all(isinstance(v, str) and re.fullmatch('[0-9a-f]{64}', v)
                 for v in old_receipt['snapshotSha256'].values())
         and pre.get('roles') == list(q['ROLES'])
         and pre.get('snapshotSha256') == old_receipt['snapshotSha256'], 'ORIGINAL_PREFLIGHT_BINDING')
    need(all(entry.get('role') == 'reader' for entry in (add, owned, remove, final))
         and type(owned.get('generation')) is int
         and owned['generation'] == CLEAN_GENERATIONS['reader'] - 1, 'ORIGINAL_READER_OWNERSHIP')
    path = x['path']('reader') + '?updateMask=traffic&allowMissing=false'
    layouts = p['layouts']('reader')
    prior_etag = add['request']['body'].get('etag')
    etag = owned.get('etag')
    need(all(isinstance(value, str) and value for value in (prior_etag, etag))
         and prior_etag != etag, 'ORIGINAL_ETAG_CHAIN')
    name = add['request']['body'].get('name')
    need(name in (x['service']('reader'), x['service']('reader').replace(x['LOC'], x['NUMLOC'], 1)),
         'ORIGINAL_READER_TARGET')
    for entry, layout, expected_etag in ((add, 'tag', prior_etag), (remove, 'old', etag)):
        need(entry['request'] == {'method': 'PATCH', 'path': path, 'body': {
            'name': name, 'etag': expected_etag, 'traffic': layouts[layout]}}, 'ORIGINAL_TRAFFIC_REQUEST')
    add_op, rm_op = (b['operation_name'](entry['operation']) for entry in (add_ack, rm_ack))
    need(add_op != rm_op and add_end.get('operation') == add_op and rm_end.get('operation') == rm_op,
         'ORIGINAL_OPERATION_CHAIN')


def post_cleanup_preflight(bases, snapshots, p, q):
    p['initial_preflight'](bases, snapshots)
    for role, current in snapshots.items():
        service = current['service']
        need(str(service.get('generation')) == str(CLEAN_GENERATIONS[role]),
             'POST_CLEANUP_GENERATION_DRIFT')
        canonical(role, service, p)
        if role not in q['ROLES']:
            continue
        # Check both possible platform tag forms through the actual planner and workflow generator.
        preview = copy.deepcopy(current)
        tagged = p['layouts'](role)['tag']
        preview['service']['traffic'] = tagged
        for root in roots(role, p):
            observed = copy.deepcopy(tagged)
            observed[1]['uri'] = 'https://' + p['TAG'] + '---' + root.removeprefix('https://')
            preview['service']['trafficStatuses'] = observed
            request = probe(role, bases[role], preview, 'tag', p)
            steps = json.loads(q['workflow_source'](request, role))['main']['steps']
            need(steps[0] == {'health': {'call': 'http.get', 'args': {
                'url': observed[1]['uri'] + '/health', 'timeout': 20,
                'auth': {'type': 'OIDC', 'audience': service['uri']}}, 'result': 'r'}}
                 and len(steps) == 2 and set(steps[1]) == {'report'}, 'WORKFLOW_SOURCE_CONTRACT')


def verify_continuation_freshness(name, receipt, historical, bindings, database,
                                  now, cleanup_time, q, snapshots=None):
    need(name != OLD_RECEIPT, 'ORIGINAL_FRESHNESS_NO_REUSE')
    q['verify_freshness'](receipt, historical, bindings, database, now, snapshots)
    need(datetime.fromisoformat(receipt['startedAt']) > cleanup_time, 'REFRESH_PREDATES_CLEANUP')


def main():
    args = sys.argv[1:]
    need(os.geteuid() == 0 and not sys.flags.optimize, 'OWNER_EXACT_SCOPE')
    os.umask(0o077)
    q = quota_runner()
    readonly = args == [REFRESH]
    named = (len(args) == 4 and args[:3] == [APPROVAL, q['EXCLUSIVE'], q['RISK_RECONFIRMED']]
             and args[3].startswith(q['RECEIPT_FLAG'])
             and re.fullmatch(q['FRESHNESS_NAME'], args[3][len(q['RECEIPT_FLAG']):]))
    need(readonly or named, 'OWNER_EXACT_SCOPE')
    q['quota_transport_selftest']()
    state = q['STATE']
    original = q['MARKER']
    journal_path = Path(str(original) + '.jsonl')
    continuation = state / 'oldx-a4f-private-off-audience-continuation-20261205'
    need(not os.path.lexists(continuation) and not os.path.lexists(str(continuation) + '.jsonl'),
         'CONTINUATION_ONE_SHOT_CONSUMED')
    marker, marker_time = private_evidence(original, 0, empty=True)
    journal_raw, cleanup_time = private_evidence(journal_path, q['LIMIT'])
    need(marker_time <= cleanup_time, 'ORIGINAL_MARKER_ORDER')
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
    bindings = {}

    def read(folder, name):
        raw = d['read'](state / folder / name, q['LIMIT'])
        bindings[folder + '/' + name] = hashlib.sha256(raw).hexdigest()
        return b['decode'](raw)

    bases, historical = q['receipts'](read, p, d, e, x, b, access)
    previous_raw = d['read'](state / OLD_RECEIPT, q['LIMIT'])
    previous = b['decode'](previous_raw)
    verify_cleanup(marker, journal_raw, previous, bindings, p, q, b, x)
    need(previous.get('historicalCheckedAt') == historical
         and datetime.fromisoformat(previous['completedAt']) <= cleanup_time, 'ORIGINAL_RECEIPT_ORDER')
    bindings.update({path.name: hashlib.sha256(raw).hexdigest() for path, raw in
                     ((original, marker), (journal_path, journal_raw), (state / OLD_RECEIPT, previous_raw))})
    corrected = {**p, 'probe': lambda role, base, live, mode: probe(role, base, live, mode, p)}

    class Continuation(q['Runner']):
        def preflight_snapshots(self):
            snapshots = super().preflight_snapshots()
            post_cleanup_preflight(self.bases, snapshots, p, q)
            return snapshots

    def now():
        return datetime.now(timezone.utc)

    if readonly:
        start = now()
        need(start > cleanup_time, 'REFRESH_PREDATES_CLEANUP')
        q['evidence_fresh'](start.isoformat(), d['DB'], start)
        paths = set()
        for role in p['ORDER']:
            path = x['path'](role)
            paths.update((path, x['policy_path'](role)))
            paths.update(path + '/revisions/' + rev for rev in p['revisions'](role))
        api = q['read_only_run_transport'](b['Transport'](b['access_token']()), paths)
        runner = Continuation(api, None, corrected, b, x, access, bases)
        name = q['refresh'](runner, historical, bindings, d['DB'], access['save'], now)
        print('A4F_AUDIENCE_FRESHNESS_RECEIPT=' + name + '; CLOUD_WRITES=0')
        return

    name = args[3][len(q['RECEIPT_FLAG']):]
    need(name != OLD_RECEIPT, 'ORIGINAL_FRESHNESS_NO_REUSE')
    receipt = b['decode'](d['read'](state / name, q['LIMIT']))

    def freshness(snapshots=None):
        verify_continuation_freshness(name, receipt, historical, bindings, d['DB'], now(),
                                      cleanup_time, q, snapshots)

    freshness()
    callers = {x['email'](role) for role in p['CALLER'].values()}
    api = q['ScopedTransport'](b['access_token'](), b, callers)

    def claim():
        need(private_evidence(original, 0, empty=True) == (marker, marker_time)
             and private_evidence(journal_path, q['LIMIT']) == (journal_raw, cleanup_time),
             'ORIGINAL_EVIDENCE_CHANGED')
        b['claim_marker'](continuation)
        journal = b['Journal'](str(continuation) + '.jsonl')
        try:
            journal.record('A4F_ORIGINAL_CLEANUP_BOUND', journalSha256=bindings[journal_path.name],
                           freshnessReceipt=name, freshnessSha256=q['digest_json'](receipt))
        except BaseException:
            journal.close()
            raise
        return journal

    Continuation(api, None, corrected, b, x, access, bases, freshness=freshness).run(freshness, claim)
    print('A4F_AUDIENCE_CONTINUATION=PASS_THREE; MEDIATOR=HOLD; PRODUCT=OFF; PRODUCTION=OFF')


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        label = str(exc)
        print('A4F_AUDIENCE_HOLD=' + (label if re.fullmatch(r'[A-Z][A-Z0-9_]{2,120}', label)
                                     else 'LOCAL_OR_API_EVIDENCE_UNAVAILABLE')
              + '; PRESERVE_BOTH_JOURNALS_NO_REPLAY')
        sys.exit(1)
