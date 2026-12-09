#!/usr/bin/env python3
"""Separately approved one-shot admission for the exact Step05 base request."""

import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import sys

BASE = Path(__file__).with_name('step05-v2-base-build-once.py')
BASE_SHA = 'e7d75ed1cac46a0c7c53bda4b054968d29ee18d41267086f9f4320546748c3fa'
SOURCE = '9d10e2e93f21c5758d8452a9bded1a6c24b5891d'
ATTEMPT = '826f911fcd84c4b5'
REQUEST_SHA = '3745fee880d542666675fde8e5baab026c50952daafbdb1bce97f0a576875940'
ADVISORY_MAIN_SHA = '4672b8ef94443b81c8a70bb8bb17c34ded91244f94060e446db60230da11c32e'
RELEASE_MAIN_SHA = '81e084883bdf379af6d485ea3e6904c71a9b95ce35ec7f403aec8546b6833a34'
POLICY = 'policytroubleshooter.googleapis.com'
POLICY_PATH = ('/v3beta/iam:troubleshoot?fields=accessTuple,overallAccessState,'
               'allowPolicyExplanation(allowAccessState),denyPolicyExplanation(denyAccessState),'
               'pabPolicyExplanation(principalAccessBoundaryAccessState)')
EVIDENCE = {'buildPacketComment': '7560210682', 'authorityComment': '7560346842',
            'pabSearchComment': '7527476326', 'technicalReviewComment': '7560519546',
            'policyApprovalComment': '7560546197', 'freshnessFailureComment': '7560922799'}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def node_article(api, path, expected_sha, reason):
    status, raw = api.raw('GET', 'nodejs.org', path, auth=False, accept='text/html', cap=2*1024*1024)
    markers = list(re.finditer(rb'</?main\b[^>]*>', raw, flags=re.IGNORECASE))
    require(status == 200 and len(markers) == 2
            and re.fullmatch(rb'<main id="main"(?:\s[^>]*)?>', markers[0][0])
            and markers[1][0] == b'</main>', reason)
    content = raw[markers[0].end():markers[1].start()]
    require(hashlib.sha256(content).hexdigest() == expected_sha, reason)
    return content


def node_security(base, common, api, closure):
    archive = base['ARCHIVE'].fullmatch(closure['node']['sourcePath'])
    require(archive is not None, 'NODE_SOURCE_VERSION')
    version = 'v' + '.'.join(archive.groups())
    advisory = node_article(api, base['ADVISORY'], ADVISORY_MAIN_SHA, 'NODE_ADVISORY_CONTENT_CHANGED')
    release = node_article(api, '/en/blog/release/' + version, RELEASE_MAIN_SHA, 'NODE_RELEASE_CONTENT_CHANGED')
    status, index = api.raw('GET', 'nodejs.org', '/dist/index.json', auth=False, cap=4*1024*1024)
    require(status == 200, 'OFFICIAL_RELEASE_INDEX')
    # The base packet verifies the intake helper bytes before this check.
    intake = runpy.run_path(str(BASE.with_name('step05-v2-node-refresh-candidate.py')))
    current, published, indexed = intake['latest'](json.loads(index), advisory, release, common['now']().date())
    pins = closure['nodeSecurity']
    require(current == version and published.isoformat() == pins['published']
            and indexed.isoformat() == pins['indexDate'], 'NODE_LOCK_NOT_CURRENT')

    # This lock binds the exact clearsigned manifest already authenticated by the retained signer.
    status, manifest = api.raw('GET', 'nodejs.org', f'/dist/{version}/SHASUMS256.txt.asc',
                               auth=False, accept='application/octet-stream', cap=1024*1024)
    require(status == 200 and common['sha'](manifest) == closure['node']['checksumManifestSha256'],
            'NODE_SIGNED_MANIFEST_CHANGED')


def policy_decision(base, scoped, expected, deferred):
    status, result = scoped('POST', POLICY, POLICY_PATH, {'accessTuple': expected}, 12)
    observed = result.get('accessTuple')
    require(status == 200 and base['policy_tuple_matches'](expected, observed), 'POLICY_TUPLE_SCOPE')
    overall = result.get('overallAccessState')
    row = {'expectedTuple': expected, 'returnedTuple': observed, 'http': status, 'overallAccessState': overall}
    if deferred:
        allow = result.get('allowPolicyExplanation', {}).get('allowAccessState')
        deny = result.get('denyPolicyExplanation', {}).get('denyAccessState')
        pab = result.get('pabPolicyExplanation', {}).get('principalAccessBoundaryAccessState')
        require((overall, allow, deny, pab) == (
            'UNKNOWN_INFO', 'ALLOW_ACCESS_STATE_GRANTED', 'DENY_ACCESS_STATE_NOT_DENIED',
            'PAB_ACCESS_STATE_UNKNOWN_INFO'), 'DEFERRED_POLICY_EVIDENCE_CHANGED')
        row.update(allowAccessState=allow, denyAccessState=deny,
                   principalAccessBoundaryAccessState=pab, disposition='DEFERRED_PAB_UNKNOWN_INFO')
    else:
        require(overall == 'CAN_ACCESS', 'BUILDER_ACCESS_UNVERIFIED')
        row['disposition'] = 'VERIFIED_CAN_ACCESS'
    return row


def preflight(base, a3v, api, scoped, request):
    # Preserve the pinned launcher's checks and exact target spellings.
    branch = base['GIT_API'] + '/branches/security-hardening-review'
    status, value = api.json('GET', 'api.github.com', branch, auth=False)
    require(status == 200 and value.get('commit', {}).get('sha') == SOURCE, 'GIT_BRANCH_CHANGED')
    status, value = api.json('GET', 'artifactregistry.googleapis.com', base['REPO'])
    names = {base['REPO'][4:], base['REPO'][4:].replace('oldx-staging', a3v['NUMBER'], 1)}
    require(status == 200 and value.get('name') in names
            and value.get('dockerConfig', {}).get('immutableTags') is True, 'IMMUTABLE_TAGS_REQUIRED')

    github = a3v['checked'](api, 'GET', 'api.github.com', base['GIT_API'],
                            'GITSOURCE_REACHABILITY_UNVERIFIED', auth=False)
    commit = a3v['checked'](api, 'GET', 'api.github.com', base['GIT_API'] + '/commits/' + SOURCE,
                            'GITSOURCE_REACHABILITY_UNVERIFIED', auth=False)
    require(github.get('private') is False and commit.get('sha') == SOURCE, 'GITSOURCE_REACHABILITY_UNVERIFIED')
    for service in ('cloudbuild', 'artifactregistry', 'containeranalysis', 'logging'):
        target = f"/v1/projects/{a3v['NUMBER']}/services/{service}.googleapis.com"
        service_info = a3v['checked'](api, 'GET', 'serviceusage.googleapis.com', target, 'REQUIRED_API_UNVERIFIED')
        require(service_info.get('state') == 'ENABLED', 'REQUIRED_API_UNVERIFIED')

    project = a3v['PROJECT']
    builder = a3v['BUILDER']
    owner_checks = (
        ('cloudresourcemanager.googleapis.com', f'/v1/projects/{project}:testIamPermissions',
         ['cloudbuild.builds.create', 'cloudbuild.builds.get', 'serviceusage.services.use',
          'containeranalysis.occurrences.get', 'containeranalysis.occurrences.list']),
        ('iam.googleapis.com', f'/v1/projects/{project}/serviceAccounts/{builder}:testIamPermissions',
         ['iam.serviceAccounts.actAs']),
        ('artifactregistry.googleapis.com', f"/v1/{a3v['REPOSITORY']}:testIamPermissions",
         ['artifactregistry.tags.get', 'artifactregistry.repositories.downloadArtifacts',
          'artifactregistry.dockerimages.get']),
    )
    for host, target, permissions in owner_checks:
        result = a3v['checked'](api, 'POST', host, target, 'SUBMITTER_OR_VERIFIER_ACCESS_UNVERIFIED',
                                {'permissions': permissions})
        observed = result.get('permissions')
        require(isinstance(observed, list) and set(permissions) <= set(observed),
                'SUBMITTER_OR_VERIFIER_ACCESS_UNVERIFIED')

    registry = a3v['REGISTRY_RESOURCE']
    project_resource = '//cloudresourcemanager.googleapis.com/projects/' + project
    builder_resource = f'//iam.googleapis.com/projects/{project}/serviceAccounts/{builder}'
    agent = a3v['SERVICE_AGENT']
    targets = (
        (builder, registry, 'artifactregistry.repositories.uploadArtifacts', False),
        (builder, registry, 'artifactregistry.repositories.downloadArtifacts', False),
        (builder, registry, 'artifactregistry.tags.create', False),
        (builder, registry, 'artifactregistry.tags.get', False),
        (builder, project_resource, 'logging.logEntries.create', False),
        (agent, builder_resource, 'iam.serviceAccounts.getAccessToken', True),
        (agent, project_resource, 'containeranalysis.occurrences.create', True),
    )
    decisions = [
        policy_decision(base, scoped, {'principal': principal, 'fullResourceName': resource,
                                      'permission': permission}, deferred)
        for principal, resource, permission, deferred in targets
    ]
    tag = request['images'][0].rsplit(':', 1)[1]
    target = base['REPO'] + '/packages/oldx-step05-v2-custom-base/tags/' + tag
    status, _ = api.json('GET', 'artifactregistry.googleapis.com', target)
    require(status == 404, 'TAG_OCCUPIED_OR_ABSENCE_UNVERIFIED')
    return decisions


def owner_approval(common, reviewed_sha, packet_sha, advisory_sha):
    def prompt(terminal, label):
        print(label, file=sys.stderr, end='', flush=True)
        return terminal.readline().strip()

    with open('/dev/tty', encoding='utf-8') as terminal:
        print(f'Exact request {REQUEST_SHA}', file=sys.stderr, flush=True)
        comment = prompt(terminal, 'Fresh owner execution approval comment ID for the reviewed hash and exact request: ')
        start = prompt(terminal, 'Approved UTC start (YYYY-MM-DDTHH:MM:SSZ): ')
        end = prompt(terminal, 'Approved UTC end (YYYY-MM-DDTHH:MM:SSZ): ')
        cost = prompt(terminal, 'Type APPROVE COST for one paid 100 GB staging base build: ')
    require(re.fullmatch(r'[0-9]{10,16}', comment) and int(comment) > int(EVIDENCE['freshnessFailureComment']),
            'FRESH_EXECUTION_APPROVAL_REFERENCE_REQUIRED')
    require(all(re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', value) for value in (start, end))
            and cost == 'APPROVE COST', 'UTC_AND_COST_APPROVAL_REQUIRED')
    approval = {'schema': 'bajuto.step05.v2.base-pab-alternative.approval.v1', **EVIDENCE,
                'executionApprovalComment': comment, 'owner': common['OWNER'],
                'mechanismSha256': reviewed_sha, 'packetSha256': packet_sha,
                'recipeSha256': REQUEST_SHA, 'sourceRevision': SOURCE, 'attempt': ATTEMPT,
                'officialAdvisorySha256': advisory_sha, 'acknowledgedCost': True,
                'reviewedAdvisoryMainSha256': ADVISORY_MAIN_SHA, 'reviewedReleaseMainSha256': RELEASE_MAIN_SHA,
                'approvedAt': start, 'expiresAt': end}
    common['fresh'](approval)
    return approval


def verify_execution_approval(base, public, approved):
    path = base['GIT_API'] + '/issues/comments/' + approved['executionApprovalComment']
    status, comment = public.json('GET', 'api.github.com', path, auth=False)
    expected = '\n'.join((
        'APPROVE STEP05 PAB ALTERNATIVE',
        'mechanismSha256=' + approved['mechanismSha256'],
        'requestSha256=' + REQUEST_SHA,
        'approvedAt=' + approved['approvedAt'],
        'expiresAt=' + approved['expiresAt'],
        'acknowledgedCost=true',
    ))
    require(status == 200 and str(comment.get('id')) == approved['executionApprovalComment']
            and comment.get('issue_url') == 'https://api.github.com' + base['GIT_API'] + '/issues/17'
            and comment.get('user', {}).get('login') == 'yasminparmar087-ops'
            and comment.get('body', '').strip() == expected, 'EXACT_OWNER_EXECUTION_APPROVAL_UNVERIFIED')


def submit(base, common, a3v, files, api, directory, approval_pin, approved, decisions, request_raw):
    write = common['journal'](directory, files, {
        'approvalSha256': approval_pin, 'packetSha256': base['PACKET'], **EVIDENCE})
    try:
        a3v['save'](directory / 'exact-request.json', request_raw)
        write('AUTHORITY_ADMISSION', decisions=decisions, actionAttributionVerified=False)
        write('BUILD_INTENT', requestSha256=REQUEST_SHA)
        common['fresh'](approved)
        status, operation = api.json('POST', 'cloudbuild.googleapis.com', base['BUILD_PATH'],
                                     request_raw, timeout=15)
        write('BUILD_HTTP', status=status)
        require(status in (200, 201, 202), 'BUILD_ACK_UNCERTAIN')
        job = a3v['build_id'](operation)
        require(operation.get('metadata', {}).get('build', {}).get('status', 'QUEUED') in
                ('PENDING', 'QUEUED', 'WORKING', 'SUCCESS'), 'BUILD_ACK_STATE')
        write('BUILD_ACCEPTED', buildId=job, operationName=operation['name'],
              publicationVerified=False, provenanceVerified=False, scanVerified=False,
              actionAttributionVerified=False, productEnabled=False, productionEnabled=False)
    except Exception:
        write('HOLD', phase='SUBMIT_RECONCILE_NO_RETRY')
        raise


def main(args):
    phase = 'LOCAL_BINDINGS'
    try:
        require(os.geteuid() == 0 and len(args) == 1
                and re.fullmatch(r'--reviewed-sha256=[a-f0-9]{64}', args[0]), 'OWNER_ROOT_AND_REVIEW_PIN_REQUIRED')
        reviewed_sha = args[0].split('=', 1)[1]
        require(hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == reviewed_sha
                and hashlib.sha256(BASE.read_bytes()).hexdigest() == BASE_SHA, 'SOURCE_PIN')
        base = runpy.run_path(str(BASE))
        common, a3v, scope, helper, files = base['load']()
        packet, closure = base['artifacts'](common, helper['decode'])
        request = base['recipe'](packet, {'sourceRevision': SOURCE, 'attempt': ATTEMPT,
                                          'nodeSource': closure['node']['sourcePath']})
        request_raw = helper['encode'](request)
        require(common['sha'](request_raw) == REQUEST_SHA, 'REQUEST_PIN')
        closure_pin = packet['inputs']['deployment/four-role/v2-custom-base-closure.json']
        directory = base['STATE'] / ('oldx-step05-v2-base-only-' + closure_pin)
        require(not os.path.lexists(directory), 'ONE_SHOT_ALREADY_CLAIMED')
        private_approval = base['STATE'] / 'oldx-step05-v2-base-pab-freshness-approval.json'
        require(not os.path.lexists(private_approval), 'ALTERNATIVE_APPROVAL_ALREADY_RECORDED')

        phase = 'APPROVAL'
        approved = owner_approval(common, reviewed_sha, base['PACKET'], closure['nodeSecurity']['officialAdvisorySha256'])
        public = a3v['HTTP']('')
        verify_execution_approval(base, public, approved)
        common['fresh'](approved)
        os.umask(0o077)
        approval_raw = helper['encode'](approved)
        a3v['save'](private_approval, approval_raw)
        phase = 'NODE_SECURITY'
        node_security(base, common, public, closure)
        phase = 'DEBIAN_SECURITY'
        base['debian_security'](common, public)
        phase = 'AUTHORITY'
        token = helper['access_token']()
        api = a3v['HTTP'](token)
        # The pinned transport permits just one fixed Troubleshooter path.
        # Bind that process-local scope to the explanation fields needed here.
        transport = scope['transport']
        transport.__globals__['POLICY_PATH'] = POLICY_PATH
        decisions = preflight(base, a3v, api, transport(helper, token), request)
        common['fresh'](approved)
        phase = 'CLAIM_OR_SUBMIT'
        submit(base, common, a3v, files, api, directory, common['sha'](approval_raw), approved, decisions, request_raw)
    except Exception as error:
        reason = str(error) if isinstance(error, ValueError) else type(error).__name__
        reason = reason if re.fullmatch(r'[A-Z][A-Z0-9_]{0,79}', reason) else type(error).__name__
        print(f'V2_BASE_ALTERNATIVE_HOLD phase={phase} reason={reason}', file=sys.stderr)
        return 1
    print('V2_BASE_ALTERNATIVE_ACCEPTED_VERIFICATION_AND_ATTRIBUTION_PENDING_PRODUCT_PRODUCTION_OFF')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
