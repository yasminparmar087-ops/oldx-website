#!/usr/bin/env python3
"""Owner-side Mediator-only private OFF probe with optional expiring Invoker."""
import copy
from datetime import datetime, timezone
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
PREVIOUS = 'ea73b75aa96271c13decbfa3b90d92b93ad7145b'
PREVIOUS_SHA = 'b3d9dc48e77d7ce12aac008323c4ae0b67fbe03b96a0a830279e9c296c1d03fb'
QUOTA_SOURCE = '38a7db6a0388b227b20dc2b0a85353c6a35a65ef'
QUOTA_SHA = '2003243ee32700985a00fb6a58aef4c317c4e8d9372e116c9b6e0153c49acb1c'
ROLE = 'mediator'
CALLER = 'oldx-c2-private-gateway@oldx-staging.iam.gserviceaccount.com'
MEMBER = 'serviceAccount:' + CALLER
SERVICE = 'projects/oldx-staging/locations/asia-south1/services/oldx-c2-mediator-h2ah'
SERVICE_PATH = '/v2/' + SERVICE
IAM_PATH = SERVICE_PATH + ':setIamPolicy'
POLICY_HOST = 'policytroubleshooter.googleapis.com'
POLICY_PATH = ('/v3beta/iam:troubleshoot?fields=overallAccessState,accessTuple,'
               'allowPolicyExplanation(allowAccessState),denyPolicyExplanation(denyAccessState),'
               'pabPolicyExplanation(principalAccessBoundaryAccessState)')
ACCESS = {'principal': CALLER, 'fullResourceName': '//run.googleapis.com/' + SERVICE,
          'permission': 'run.routes.invoke'}
REPORT_PIN = '--reconciliation-sha256='
READ_ONLY = '--owner-approved-mediator-explain-read-only'
PROBE = '--owner-approved-mediator-one-private-off-health'
GRANT = '--owner-approved-mediator-temporary-gateway-invoker'
EXCLUSIVE = '--exclusive-mediator-service-policy-and-workflow-window'
RISK = '--owner-reconfirmed-a4d-private-off-residual-risk'
REPORT = 'oldx-a4f-post-health-reconciliation-20261205.json'
GRANT_SECONDS, PROPAGATION_SECONDS, EXPIRY_RESERVE = 1140, 480, 300
PINNED_HOLD_LABELS = frozenset({
    'A4D_EVIDENCE_STALE_OR_INVALID', 'RESIDUAL_ACCEPTANCE_REVIEW_DUE',
    'API_DEADLINE_EXCEEDED', 'OPERATION_PENDING_HOLD', 'EXECUTION_PENDING_HOLD',
    'TAG_WRITE_UNCERTAIN_OLD_OBSERVED', 'TAG_OWNERSHIP_UNVERIFIED',
    'TAG_REMOVAL_UNVERIFIED', 'WORKFLOW_CLEANUP_OWNERSHIP_HOLD', 'WORKFLOW_CLEANUP_DRIFT',
    'HOSTED_OFF_HEALTH_FAILED',
})


class GuardError(ValueError):
    """A Mediator guard with a source-controlled diagnostic label."""


def need(ok, label):
    if not ok:
        raise GuardError(label)


def load(url, pin):
    with urlopen(ROOT + url, timeout=20) as response:
        raw = response.read(65537)
    need(hashlib.sha256(raw).hexdigest() == pin, 'HELPER_SOURCE_PIN')
    namespace = {'__name__': '_verified_mediator_helper'}
    exec(compile(raw, 'pinned', 'exec'), namespace)
    return namespace


def access_state(response):
    need(all(response.get('accessTuple', {}).get(k) == val for k, val in ACCESS.items()),
         'ACCESS_TUPLE_MISMATCH')
    deny = response.get('denyPolicyExplanation', {}).get('denyAccessState')
    boundary = response.get('pabPolicyExplanation', {}).get('principalAccessBoundaryAccessState')
    allow = response.get('allowPolicyExplanation', {}).get('allowAccessState')
    need(deny != 'DENY_ACCESS_STATE_DENIED', 'EXPLICIT_DENY')
    need(boundary != 'PAB_ACCESS_STATE_NOT_ALLOWED', 'PRINCIPAL_BOUNDARY_RESTRICTED')
    need(deny == 'DENY_ACCESS_STATE_NOT_DENIED'
         and boundary in ('PAB_ACCESS_STATE_ALLOWED', 'PAB_ACCESS_STATE_NOT_ENFORCED'),
         'DENY_OR_BOUNDARY_UNKNOWN')
    pair = (response.get('overallAccessState'), allow)
    if pair == ('CAN_ACCESS', 'ALLOW_ACCESS_STATE_GRANTED'):
        return 'EXISTING_ALLOW'
    if pair == ('CANNOT_ACCESS', 'ALLOW_ACCESS_STATE_NOT_GRANTED'):
        return 'MISSING_ALLOW'
    raise ValueError('ALLOW_UNKNOWN_OR_INCONSISTENT')


def condition_for(probe, expiry, label, audience, p):
    roots = {'https://' + p['TAG'] + '---' + root[8:] for root in audience['roots'](ROLE, p)}
    url = probe['url']
    need(url.endswith('/health') and url[:-7] in roots and re.fullmatch('[a-f0-9]{16}', label),
         'CONDITION_ROUTE_SCOPE')
    rendered = datetime.fromtimestamp(expiry, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    return {'title': 'oldx-mediator-health-' + label,
            'expression': f"request.host == '{url[8:-7]}' && request.path == '/health'"
                          f" && request.time < timestamp('{rendered}')"}


class TemporaryInvoker:
    """A3V-style conditional grant with exact policy CAS ownership and readback."""

    def __init__(self, runner, original, probe, audience, p, journal, wall=time.time, clock=time.monotonic):
        self.runner, self.original, self.probe = runner, original, probe
        self.audience, self.p, self.journal = audience, p, journal
        self.wall, self.clock = wall, clock
        self.owned = None
        self.deadline = None
        self.attempted = False

    def check_expiry(self):
        need(self.deadline is not None and self.deadline - self.clock() >= EXPIRY_RESERVE
             and self.expiry - self.wall() >= EXPIRY_RESERVE, 'INVOKER_EXPIRY_RESERVE')

    def read_policy(self):
        runner = self.runner
        policy = runner.call('GET', 'run.googleapis.com', runner.x['policy_path'](ROLE))
        runner.b['policy_contents'](policy)
        return policy

    def add(self):
        runner = self.runner
        self.expiry = int(self.wall()) + GRANT_SECONDS
        self.deadline = self.clock() + GRANT_SECONDS - runner.b['MAX_CLOCK_SKEW'] - 1
        cond = condition_for(self.probe, self.expiry, secrets.token_hex(8), self.audience, self.p)
        lint = runner.call('POST', 'iam.googleapis.com', '/v1/iamPolicies:lintPolicy',
                           {'fullResourceName': '//run.googleapis.com/' + SERVICE, 'condition': cond})
        need(lint in ({}, {'lintResults': []}), 'INVOKER_CONDITION_LINT')
        self.check_expiry()
        need(self.deadline - self.clock() >= PROPAGATION_SECONDS + EXPIRY_RESERVE + 12,
             'INVOKER_PROPAGATION_WINDOW')
        current = self.read_policy()
        need(runner.b['same_policy'](current, self.original, etag=True), 'INVOKER_PREWRITE_POLICY_DRIFT')
        bindings, _ = runner.b['policy_contents'](current)
        need(not any(MEMBER in binding['members'] for binding in bindings), 'CALLER_BINDING_ALREADY_PRESENT')
        desired = copy.deepcopy(current)
        desired['version'] = 3
        desired.setdefault('bindings', []).append(
            {'role': 'roles/run.invoker', 'members': [MEMBER], 'condition': cond})
        runner.check_freshness()
        self.check_expiry()
        self.journal.record('MEDIATOR_INVOKER_ADD_INTENT', policy=desired)
        self.attempted = True
        result = runner.call('POST', 'run.googleapis.com', IAM_PATH,
                             {'policy': desired, 'updateMask': 'bindings,etag'})
        need(result.get('version') == 3 and result.get('etag') != current['etag']
             and runner.b['same_policy'](result, desired, etag=False), 'INVOKER_ADD_UNCERTAIN')
        self.owned = result
        need(runner.b['same_policy'](self.read_policy(), result, etag=True), 'INVOKER_READBACK_DRIFT')
        self.journal.record('MEDIATOR_INVOKER_OWNERSHIP', etag=result['etag'])
        runner.bases[ROLE]['policy'] = result
        until = self.clock() + PROPAGATION_SECONDS
        while self.clock() < until:
            runner.sleep(until - self.clock())
        self.check_expiry()

    def remove(self):
        if not self.attempted:
            return
        need(self.owned is not None, 'INVOKER_MUTATION_OWNERSHIP_UNKNOWN')
        runner = self.runner
        current = self.read_policy()
        need(runner.b['same_policy'](current, self.owned, etag=True), 'INVOKER_CLEANUP_POLICY_DRIFT')
        # Keep audit configs and other conditions. Empty bindings explicitly removes the one owned addition.
        restore = {**self.original, 'etag': current['etag'], 'version': 3}
        restore.setdefault('bindings', [])
        self.journal.record('MEDIATOR_INVOKER_REMOVE_INTENT', policy=restore)
        result = runner.call('POST', 'run.googleapis.com', IAM_PATH,
                             {'policy': restore, 'updateMask': 'bindings,etag'})
        need(result.get('etag') != current['etag']
             and runner.b['same_policy'](result, self.original, etag=False), 'INVOKER_REMOVAL_UNCERTAIN')
        live = self.read_policy()
        need(runner.b['same_policy'](live, result, etag=True), 'INVOKER_RESTORE_READBACK_DRIFT')
        runner.bases[ROLE]['policy'] = live
        self.journal.record('MEDIATOR_INVOKER_REMOVAL_VERIFIED')


def mediator_planner(p, audience):
    private = {**p, 'CALLER': {ROLE: 'gateway'}}

    def plan(role, baseline, current, expected, target):
        need(role == ROLE and (expected, target) in (('old', 'tag'), ('tag', 'old')), 'MEDIATOR_TRAFFIC_SCOPE')
        service = p['verified_snapshot'](role, baseline, current)
        need(p['state'](role, baseline['service']) == 'old'
             and p['state'](role, service) == expected, 'MEDIATOR_TRAFFIC_DRIFT')
        return {'method': 'PATCH', 'path': SERVICE_PATH + '?updateMask=traffic&allowMissing=false',
                'body': {'name': service['name'], 'etag': service['etag'],
                         'traffic': p['layouts'](role)[target]}}

    return {**private, 'plan': plan,
            'probe': lambda role, base, current, mode: audience['probe'](role, base, current, mode, private)}


def build_runner(q, b, p, x, a, access, api, bases, disposition, freshness, authorize_now):
    class Mediator(q['Runner']):
        def workflow(self, role, caller, probe, ownership):
            need(role == ROLE and caller == CALLER, 'MEDIATOR_CALLER_SCOPE')
            guard = TemporaryInvoker(self, self.bases[ROLE]['policy'], probe, a, p, self.journal)
            intrinsic = self.freshness
            try:
                if disposition == 'MISSING_ALLOW':
                    tagged = self.snapshot(role)
                    service = tagged['service']
                    need((int(service['generation']), service['etag']) == ownership
                         and self.p['probe'](role, self.bases[role], tagged, 'tag') == probe,
                         'MEDIATOR_TAG_DRIFT_BEFORE_GRANT')
                    need(authorize_now() == 'MISSING_ALLOW', 'MEDIATOR_ACCESS_CHANGED_BEFORE_GRANT')
                    guard.add()

                    def forward():
                        intrinsic()
                        guard.check_expiry()
                    self.freshness = forward
                super().workflow(role, caller, probe, ownership)
            finally:
                self.freshness = intrinsic
                guard.remove()

    need(disposition in ('MISSING_ALLOW', 'EXISTING_ALLOW'), 'MEDIATOR_DISPOSITION')
    return Mediator(api, None, mediator_planner(p, a), b, x, access, copy.deepcopy(bases),
                    freshness=freshness)


def run(set_phase):
    args = sys.argv[1:]
    pin = args[-1].removeprefix(REPORT_PIN) if args and args[-1].startswith(REPORT_PIN) else ''
    read_only = args[:-1] == [READ_ONLY]
    live = args[:-1] in ([PROBE, EXCLUSIVE, RISK], [PROBE, EXCLUSIVE, RISK, GRANT])
    need(os.geteuid() == 0 and not sys.flags.optimize and re.fullmatch('[a-f0-9]{64}', pin)
         and (read_only or live), 'MEDIATOR_OWNER_SCOPE')
    os.umask(0o077)
    set_phase('PINNED_HELPERS')
    previous = load(PREVIOUS + '/scripts/step05-a4f-post-health-read-only.py', PREVIOUS_SHA)
    digest = previous['digest']
    a = previous['load_audience']()
    q = a['quota_runner']()
    state = q['STATE']
    marker = state / 'oldx-step05-mediator-private-off-health-20261205'
    if live:
        need(not os.path.lexists(marker) and not os.path.lexists(str(marker) + '.jsonl'), 'MEDIATOR_ALREADY_CONSUMED')
    diagnostic = load(QUOTA_SOURCE + '/scripts/step05-a3w-api-recovery-once.py', QUOTA_SHA)
    pinned_helper = q['pinned']
    p = pinned_helper(q['VERIFIED'], 'step05-a4f-private-off-traffic-plan',
             '12fbc836ecede70c9841efd2a9f56b1afd9fa4a16429acc4ef044da99f56ddf3')
    d = pinned_helper('3530e6a7a7fc0e30b22387a1c08aafa21eb40a7e', 'step05-a4d-private-off-preflight-name-recovery',
             'e95d16b21db63dd3235b85b336f6faa5e4f7a34d3259873883a8c47aba75162c')
    e = pinned_helper('9e74035d8bbe04e1439fff21ed8483c61707a810', 'step05-a4e-remaining-private-off-no-traffic',
             'b19f5600e6aab77882d2f508e2057cba4a7eeec5ac505ed35c9a3380ae141f4d')
    b = pinned_helper('6b7aa7f6835d73a31a9cf1568302631bfa1e9748', 'step05-post-a3o-private-off-health-once',
             'ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b')
    x = pinned_helper('eddd99f9933b1ced79abe7cde4b7e9a68d342424', 'step05-a3x-six-private-invokers-once',
             'befd245ac45791d74beb7977cc27f581646a1874368b0e510d4d4b15d37ae759')
    access = pinned_helper('bb62a319d4dc953457193d80625726c5f957e4bb', 'step05-a3w-iam-secret-metadata-once',
                  '24f873a80270a63e91c8556406d4e370a574222c116d271ecde5a9b94406ec09')
    set_phase('HISTORICAL_RECEIPTS')
    state, limit = q['STATE'], q['LIMIT']
    bindings = {}

    def read(folder, name):
        raw = d['read'](state / folder / name, limit)
        bindings[folder + '/' + name] = digest(raw)
        return b['decode'](raw)

    bases, historical = q['receipts'](read, p, d, e, x, b, access)
    original = q['MARKER']
    old_journal = Path(str(original) + '.jsonl')
    consumed, consumed_time = a['private_evidence'](original, 0, empty=True)
    old_raw, cleanup_time = a['private_evidence'](old_journal, limit)
    older = state / a['OLD_RECEIPT']
    older_raw = d['read'](older, limit)
    a['verify_cleanup'](consumed, old_raw, b['decode'](older_raw), bindings, p, q, b, x)
    bindings.update({path.name: digest(raw) for path, raw in
                     ((original, consumed), (old_journal, old_raw), (older, older_raw))})
    original_continuation = state / 'oldx-a4f-private-off-audience-continuation-20261205'
    marker_raw, marker_time = a['private_evidence'](original_continuation, 0, empty=True)
    journal, journal_time = a['private_evidence'](Path(str(original_continuation) + '.jsonl'), limit)
    receipt = b['decode'](d['read'](state / previous['FRESHNESS'], limit))
    completed = datetime.fromisoformat(receipt['completedAt'])
    # Evaluate the historical admission window at marker claim, then independently read current state.
    a['verify_continuation_freshness'](previous['FRESHNESS'], receipt, historical, bindings, d['DB'],
                                              marker_time, cleanup_time, q)
    need(marker_raw == b'' and consumed_time <= cleanup_time < completed <= marker_time <= journal_time,
         'CONTINUATION_MARKER_ORDER')
    previous['verify_journal'](journal, receipt, hashlib.sha256(old_raw).hexdigest(), bases, p, q, b, x, a)
    set_phase('RECONCILIATION_REPORT')
    report_raw, _ = a['private_evidence'](state / REPORT, limit)
    need(hashlib.sha256(report_raw).hexdigest() == pin, 'RECONCILIATION_PIN')
    report = b['decode'](report_raw)
    need(report.get('result') == 'A4F_RECONCILED_READ_ONLY'
         and report.get('journalSha256') == hashlib.sha256(journal).hexdigest()
         and report.get('hostedEvidence') == list(q['ROLES']) and report.get('mediator') == 'HOLD'
         and report.get('cloudWrites') == 0
         and report.get('productEnabled') is report.get('productionEnabled') is False
         and set(report.get('snapshotSha256', {})) == set(p['ORDER'])
         and datetime.fromisoformat(report['checkedAt']) >= journal_time, 'RECONCILIATION_SCOPE')

    def freshness():
        q['evidence_fresh'](report['checkedAt'], d['DB'], datetime.now(timezone.utc))

    set_phase('EVIDENCE_FRESHNESS')
    freshness()
    set_phase('OWNER_AUTHENTICATION')
    token = b['access_token']()
    base_api = q['ScopedTransport'](token, b, {CALLER})
    original = bases[ROLE]['policy']

    def api(method, host, path, body, timeout):
        # Only the condition linter uses A3O IAM handling. Account reads and actAs retain A4F's scoped transport.
        if (method, host, path) == ('POST', 'iam.googleapis.com', '/v1/iamPolicies:lintPolicy'):
            need(body.get('fullResourceName') == '//run.googleapis.com/' + SERVICE, 'MEDIATOR_LINT_SCOPE')
            return base_api.base(method, host, path, body, timeout)
        return base_api(method, host, path, body, timeout)

    def authorize_now():
        code, explanation = diagnostic['transport'](token, 'POST', POLICY_HOST, POLICY_PATH,
                                                     {'accessTuple': ACCESS})
        need(code == 200, 'MEDIATOR_EXPLANATION_UNAVAILABLE')
        return access_state(explanation)

    set_phase('ACCESS_EXPLANATION')
    disposition = authorize_now()
    if read_only:
        print('MEDIATOR_ACCESS=' + disposition + '; CLOUD_WRITES=0')
        return
    need(disposition == 'EXISTING_ALLOW' or GRANT in args[:-1], 'TEMPORARY_INVOKER_APPROVAL_REQUIRED')
    runner = build_runner(q, b, p, x, a, access, api, {ROLE: bases[ROLE]},
                          disposition, freshness, authorize_now)
    set_phase('MEDIATOR_SNAPSHOT')
    snap = runner.snapshot(ROLE)
    need(p['state'](ROLE, snap['service']) == 'old'
         and q['digest_json'](snap) == report['snapshotSha256'][ROLE], 'MEDIATOR_RECONCILIATION_DRIFT')
    a['canonical'](ROLE, snap['service'], p)
    set_phase('OWNER_PERMISSIONS')
    runner.owner_permissions()
    sa_path = q['SA_PATH'] + CALLER
    sa = runner.call('GET', q['IAM'], sa_path + q['SA_FIELDS'])
    need(sa.get('email') == CALLER and sa.get('uniqueId') == x['ROLES']['gateway'][1]
         and sa.get('projectId') == 'oldx-staging' and sa.get('disabled', False) is False, 'MEDIATOR_CALLER_IDENTITY')
    required = ('run.services.update',)
    if disposition == 'MISSING_ALLOW':
        required += ('run.services.setIamPolicy',)
    runner.require_permissions(q['RUN'], SERVICE_PATH + ':testIamPermissions', required, 'MEDIATOR_OWNER_PERMISSIONS')
    set_phase('WORKFLOW_PREVIEW')
    # Verify the workflow contract against both candidate tag forms before consuming the marker.
    preview = copy.deepcopy(snap)
    preview['service']['traffic'] = p['layouts'](ROLE)['tag']
    for root in a['roots'](ROLE, p):
        observed = copy.deepcopy(preview['service']['traffic'])
        observed[1]['uri'] = 'https://' + p['TAG'] + '---' + root[8:]
        preview['service']['trafficStatuses'] = observed
        probe = runner.p['probe'](ROLE, runner.bases[ROLE], preview, 'tag')
        steps = json.loads(q['workflow_source'](probe, ROLE))['main']['steps']
        need(steps[0] == {'health': {'call': 'http.get', 'args': {
            'url': observed[1]['uri'] + '/health', 'timeout': 20,
            'auth': {'type': 'OIDC', 'audience': snap['service']['uri']}}, 'result': 'r'}}
             and len(steps) == 2 and set(steps[1]) == {'report'}, 'MEDIATOR_WORKFLOW_CONTRACT')
    set_phase('FINAL_FRESHNESS')
    freshness()
    set_phase('ONE_SHOT_CLAIM')
    b['claim_marker'](marker)
    runner.journal = b['Journal'](str(marker) + '.jsonl')
    try:
        runner.journal.record('MEDIATOR_PREFLIGHT', reconciliationSha256=pin, disposition=disposition)
        set_phase('PROBE_AND_CLEANUP')
        runner.run_role(ROLE, CALLER)
        set_phase('FINAL_READBACK')
        final = runner.snapshot(ROLE)
        need(p['state'](ROLE, final['service']) == 'old'
             and b['same_policy'](final['policy'], original, etag=False), 'MEDIATOR_FINAL_STATE')
        runner.journal.record('MEDIATOR_HEALTH_AND_CLEANUP_PASS', productEnabled=False, productionEnabled=False)
    finally:
        runner.journal.close()
    print('MEDIATOR_PRIVATE_OFF_HEALTH_AND_CLEANUP=PASS; PRODUCT=OFF; PRODUCTION=OFF')


def main():
    phase = 'ADMISSION'

    def set_phase(value):
        nonlocal phase
        phase = value

    try:
        run(set_phase)
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        kind = next((cls.__name__ for cls in (
            GuardError, KeyboardInterrupt, TimeoutError, OSError, KeyError, ValueError,
            TypeError, NameError, RuntimeError,
        ) if isinstance(exc, cls)), 'Exception')
        message = str(exc)
        label = (message if isinstance(exc, GuardError) or message in PINNED_HOLD_LABELS
                 else 'LOCAL_OR_API_EVIDENCE_UNAVAILABLE')
        print(f'MEDIATOR_HOLD={label}; PHASE={phase}; TYPE={kind}; PRESERVE_JOURNALS_NO_REPLAY')
        return 1


if __name__ == '__main__':
    sys.exit(main())
