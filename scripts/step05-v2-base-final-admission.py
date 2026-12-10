#!/usr/bin/env python3
"""Retained Step05 path-recovery freshness and bounded PAB checks."""

import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat

BASE = Path(__file__).with_name('step05-v2-base-build-once.py')
CLOSURE_SHA = 'c5e929d69b58353604a2fac33862ebedeb1fd90c570ff7a1516f12e7cb033e5b'
PRIOR_BUILD = '6d0d10f6-8dfe-4634-80d7-ffa89ab00c86'
PRIOR_ACK_SHA = 'ac86d89022d4fcde3a9e64849fffd93d51fa65053c129ea6b56034863f867482'
PRIOR_REQUEST_SHA = '3745fee880d542666675fde8e5baab026c50952daafbdb1bce97f0a576875940'
PRIOR_PACKET_SHA = '09ccede9e722a75f6468a33f34dfeaad999599cf2002d95921107c2f53a8997c'
ADVISORY_MAIN_SHA = '4672b8ef94443b81c8a70bb8bb17c34ded91244f94060e446db60230da11c32e'
RELEASE_MAIN_SHA = '81e084883bdf379af6d485ea3e6904c71a9b95ce35ec7f403aec8546b6833a34'
POLICY = 'policytroubleshooter.googleapis.com'
POLICY_PATH = ('/v3beta/iam:troubleshoot?fields=accessTuple,overallAccessState,'
               'allowPolicyExplanation(allowAccessState),denyPolicyExplanation(denyAccessState),'
               'pabPolicyExplanation(principalAccessBoundaryAccessState)')
EVIDENCE = {'buildPacketComment': '7561920756', 'authorityComment': '7560346842',
            'pabSearchComment': '7527476326', 'technicalReviewComment': '7560519546',
            'policyApprovalComment': '7560546197', 'freshnessFailureComment': '7560922799',
            'freshnessRecoveryComment': '7561077704', 'recoveryTechnicalReviewComment': '7561968816',
            'priorTerminalFailureComment': '7561352981', 'priorFailureAndTagReadbackComment': '7561584866',
            'priorTerminalCommentSha256': 'c1ad380ed2458269ec2d84f72470e04d5a8e728430ebcfd6146b4e29e32797d3',
            'priorTagCommentSha256': '7f20a33767fd30f87947a836b5efbba0088c7dd88b22e6f139332496f1676896',
            'priorBuildId': PRIOR_BUILD, 'priorAckSha256': PRIOR_ACK_SHA,
            'priorRequestSha256': PRIOR_REQUEST_SHA, 'priorTerminalStatus': 'FAILURE',
            'priorTagReadbackHttp': 404, 'priorReportedDigests': []}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def bind_prior(state, files, decode):
    journal = state / ('oldx-step05-v2-base-only-' + CLOSURE_SHA)
    marker = journal.lstat()
    require(stat.S_ISDIR(marker.st_mode) and stat.S_IMODE(marker.st_mode) == 0o700
            and marker.st_uid == os.geteuid(), 'PRIOR_CONSUMED_MARKER_REQUIRED')
    claim = decode(files['read'](journal / '000-CLAIMED.json', 16384))
    intent = decode(files['read'](journal / '002-BUILD_INTENT.json', 16384))
    ack_raw = files['read'](journal / '004-BUILD_ACCEPTED.json', 16384)
    request_raw = files['read'](journal / 'exact-request.json', 16384)
    ack = decode(ack_raw)
    require(hashlib.sha256(ack_raw).hexdigest() == PRIOR_ACK_SHA
            and hashlib.sha256(request_raw).hexdigest() == PRIOR_REQUEST_SHA
            and ack.get('buildId') == PRIOR_BUILD and ack.get('event') == 'BUILD_ACCEPTED'
            and claim.get('event') == 'CLAIMED' and intent.get('event') == 'BUILD_INTENT'
            and intent.get('requestSha256') == PRIOR_REQUEST_SHA
            and ack.get('packetSha256') == claim.get('packetSha256') == intent.get('packetSha256') == PRIOR_PACKET_SHA
            and claim.get('approvalSha256') == intent.get('approvalSha256') == ack.get('approvalSha256'),
            'PRIOR_FAILED_BUILD_BINDING_MISMATCH')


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


def preflight(base, a3v, api, scoped, request, branch_name):
    source = request['source']['gitSource']['revision']
    # Preserve the pinned launcher's checks and exact target spellings.
    branch = base['GIT_API'] + '/branches/' + branch_name
    status, value = api.json('GET', 'api.github.com', branch, auth=False)
    require(status == 200 and value.get('commit', {}).get('sha') == source, 'GIT_BRANCH_CHANGED')
    status, value = api.json('GET', 'artifactregistry.googleapis.com', base['REPO'])
    names = {base['REPO'][4:], base['REPO'][4:].replace('oldx-staging', a3v['NUMBER'], 1)}
    require(status == 200 and value.get('name') in names
            and value.get('dockerConfig', {}).get('immutableTags') is True, 'IMMUTABLE_TAGS_REQUIRED')

    github = a3v['checked'](api, 'GET', 'api.github.com', base['GIT_API'],
                            'GITSOURCE_REACHABILITY_UNVERIFIED', auth=False)
    commit = a3v['checked'](api, 'GET', 'api.github.com', base['GIT_API'] + '/commits/' + source,
                            'GITSOURCE_REACHABILITY_UNVERIFIED', auth=False)
    require(github.get('private') is False and commit.get('sha') == source, 'GITSOURCE_REACHABILITY_UNVERIFIED')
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
