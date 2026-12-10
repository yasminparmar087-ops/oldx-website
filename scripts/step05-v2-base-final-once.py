#!/usr/bin/env python3
"""Submit the final managed base request once, only with fresh exact owner approval."""

import hashlib
import os
from pathlib import Path
import re
import runpy
import stat
import sys

SOURCE = '79f6113dfb4490d4d08104f1ee2b24be062111fb'
BRANCH = 'step05-v2-base-final-source'
ATTEMPT = '5e85291d27f349c6'
REQUEST_SHA = '10e6cdeaffb7a7ec55b0583920a938ca7765da24c3bf8259490768e3f0c51ab3'
BASE_SHA = '1e5cca40e64deef9c923154c6b237b6fa0a03648ea0f30a1bbaf016cb81bc769'
ADMISSION_SHA = 'a5990d89a63c6737628d22e4a759cd857327a32f086219694dbc9e059b05bb30'
DEBIAN_FRESHNESS_SHA = 'ef73cf254e7f91f346382d2263cc11e827ce2661e45477466220ddf05473cd20'
SECOND = {
    'buildId': 'd75888c8-d6f8-44cb-b8db-497c6b8314f3',
    'ackSha256': 'd39dfa4d70f4274a65712da11e1bd66ecdb3ebcae4b0c089387fe583f4bc66b4',
    'requestSha256': 'b44ef1426fdbaaa278f7a4be5ead464bbe1d2f9fbe768e4b87b0392d5438615a',
    'packetSha256': 'adb09b5ed97f5b30eab0fc7693c532cb44abcadcbd3f4b1060ae275c1c0f56da',
    'attempt': '5d1351ec6aafa6e5',
    'terminalStatus': 'FAILURE',
    'tagReadbackHttp': 404,
    'reportedDigests': [],
    'terminalComment': '7562469682',
    'failureAndTagComment': '7562714512',
}
VALIDATION_COMMENT = '7573221385'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(name, digest):
    path = Path(__file__).with_name(name)
    require(sha(path.read_bytes()) == digest, 'HELPER_PIN')
    return runpy.run_path(str(path))


def bind_second(state, closure_sha, files, decode):
    journal = state / ('oldx-step05-v2-base-recovery-' + closure_sha + '-' + SECOND['attempt'])
    marker = journal.lstat()
    require(stat.S_ISDIR(marker.st_mode) and stat.S_IMODE(marker.st_mode) == 0o700
            and marker.st_uid == os.geteuid(), 'SECOND_MARKER_REQUIRED')
    read = lambda name: files['read'](journal / name, 65536)
    claim = decode(read('000-CLAIMED.json'))
    intent = decode(read('002-BUILD_INTENT.json'))
    ack_raw = read('004-BUILD_ACCEPTED.json')
    ack = decode(ack_raw)
    require(sha(read('exact-request.json')) == SECOND['requestSha256']
            and sha(ack_raw) == SECOND['ackSha256']
            and claim.get('event') == 'CLAIMED' and intent.get('event') == 'BUILD_INTENT'
            and ack.get('event') == 'BUILD_ACCEPTED' and ack.get('buildId') == SECOND['buildId']
            and intent.get('requestSha256') == SECOND['requestSha256']
            and all(row.get('packetSha256') == SECOND['packetSha256'] for row in (claim, intent, ack))
            and re.fullmatch(r'[0-9a-f]{64}', ack.get('approvalSha256', ''))
            and claim.get('approvalSha256') == intent.get('approvalSha256') == ack['approvalSha256'],
            'SECOND_JOURNAL_BINDING')


def approval(api, base, common, mechanism_sha, comment_id, first_build):
    status, comment = api.json('GET', 'api.github.com', base['GIT_API'] + '/issues/comments/' + comment_id,
                               auth=False)
    lines = comment.get('body', '').strip().splitlines()
    prefix = [
        'APPROVE STEP05 FINAL BASE BUILD',
        'mechanismSha256=' + mechanism_sha,
        'requestSha256=' + REQUEST_SHA,
        'priorBuildIds=' + first_build + ',' + SECOND['buildId'],
        'deferOnlyTwoPabUnknownInfo=true',
    ]
    require(status == 200 and str(comment.get('id')) == comment_id
            and comment.get('issue_url') == 'https://api.github.com' + base['GIT_API'] + '/issues/17'
            and comment.get('user', {}).get('login') == 'yasminparmar087-ops'
            and len(lines) == 8 and lines[:5] == prefix and lines[7] == 'acknowledgedCost=true'
            and re.fullmatch(r'approvedAt=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', lines[5])
            and re.fullmatch(r'expiresAt=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', lines[6]),
            'EXACT_OWNER_APPROVAL_REQUIRED')
    record = dict(line.split('=', 1) for line in lines[1:])
    record.update(commentId=comment_id, owner=common['OWNER'], packetSha256=base['PACKET'],
                  source=SOURCE, attempt=ATTEMPT)
    common['fresh'](record)
    return record


def exact_request():
    base = pinned('step05-v2-base-build-once.py', BASE_SHA)
    common, a3v, scope, helper, files = base['load']()
    packet, closure = base['artifacts'](common, helper['decode'])
    request = base['recipe'](packet, {'sourceRevision': SOURCE, 'attempt': ATTEMPT,
                                      'nodeSource': closure['node']['sourcePath']})
    raw = helper['encode'](request)
    require(sha(raw) == REQUEST_SHA and packet['gitBranch'] == BRANCH, 'REQUEST_PIN')
    return base, common, a3v, scope, helper, files, closure, request, raw


def main(args):
    phase = 'LOCAL_BINDINGS'
    write = None
    try:
        if args == ['--render-request']:
            sys.stdout.buffer.write(exact_request()[-1])
            return 0
        require(os.geteuid() == 0 and len(args) == 2
                and re.fullmatch(r'--reviewed-sha256=[0-9a-f]{64}', args[0])
                and re.fullmatch(r'--approval-comment=[0-9]{10,16}', args[1]), 'OWNER_ROOT_AND_EXACT_APPROVAL')
        mechanism_sha, comment_id = (arg.split('=', 1)[1] for arg in args)
        require(sha(Path(__file__).read_bytes()) == mechanism_sha
                and int(comment_id) > int(VALIDATION_COMMENT), 'MECHANISM_OR_APPROVAL_PIN')
        admission = pinned('step05-v2-base-final-admission.py', ADMISSION_SHA)
        base, common, a3v, scope, helper, files, closure, request, raw = exact_request()
        directory = base['STATE'] / ('oldx-step05-v2-base-final-' + ATTEMPT)
        require(not os.path.lexists(directory), 'ONE_SHOT_ALREADY_CLAIMED')
        phase = 'CONSUMED_JOURNALS'
        admission['bind_prior'](base['STATE'], files, helper['decode'])
        bind_second(base['STATE'], admission['CLOSURE_SHA'], files, helper['decode'])
        phase = 'APPROVAL'
        public = a3v['HTTP']('')
        approved = approval(public, base, common, mechanism_sha, comment_id, admission['PRIOR_BUILD'])
        approval_raw = helper['encode'](approved)
        phase = 'MATERIAL_FRESHNESS'
        admission['node_security'](base, common, public, closure)
        security = pinned('step05-v2-debian-security-freshness.py', DEBIAN_FRESHNESS_SHA)
        debian_pin = helper['decode']((base['ASSETS'] / 'v2-custom-base-inputs.json').read_bytes())['debian']
        closure_sha = sha((base['ASSETS'] / 'v2-custom-base-closure.json').read_bytes())
        debian_receipt = security['fresh'](public, debian_pin, closure, closure_sha,
                                           common['now'], common['instant'])
        phase = 'AUTHORITY'
        token = helper['access_token']()
        api = a3v['HTTP'](token)
        transport = scope['transport']
        transport.__globals__['POLICY_PATH'] = admission['POLICY_PATH']
        decisions = admission['preflight'](base, a3v, api, transport(helper, token), request, BRANCH)
        common['fresh'](approved)
        require(common['now']() < common['instant'](debian_receipt['validUntil']),
                'DEBIAN_SECURITY_RELEASE_EXPIRED')
        phase = 'CLAIM_AND_SUBMIT'
        os.umask(0o077)
        write = common['journal'](directory, files, {
            'approvalSha256': sha(approval_raw), 'packetSha256': base['PACKET'],
            'requestSha256': REQUEST_SHA, 'mechanismSha256': mechanism_sha, 'attempt': ATTEMPT,
            'firstConsumedBuild': admission['EVIDENCE'], 'secondConsumedBuild': SECOND,
            'hostedValidationComment': VALIDATION_COMMENT, 'debianSecurityFreshness': debian_receipt,
        })
        a3v['save'](directory / 'approval.json', approval_raw)
        a3v['save'](directory / 'exact-request.json', raw)
        write('AUTHORITY_ADMISSION', decisions=decisions, actionAttributionVerified=False)
        write('BUILD_INTENT')
        common['fresh'](approved)
        status, operation = api.json('POST', 'cloudbuild.googleapis.com', base['BUILD_PATH'], raw, timeout=15)
        write('BUILD_HTTP', status=status)
        require(status in (200, 201, 202), 'BUILD_ACK_UNCERTAIN')
        job = a3v['build_id'](operation)
        require(job not in (admission['PRIOR_BUILD'], SECOND['buildId'])
                and operation.get('metadata', {}).get('build', {}).get('status', 'QUEUED')
                in ('PENDING', 'QUEUED', 'WORKING', 'SUCCESS'), 'BUILD_ACK_STATE')
        write('BUILD_ACCEPTED', buildId=job, operationName=operation['name'],
              publicationVerified=False, provenanceVerified=False, scanVerified=False,
              actionAttributionVerified=False, productEnabled=False, productionEnabled=False)
    except Exception as error:
        if write:
            try:
                write('HOLD', phase='RECONCILE_NO_RETRY')
            except Exception:
                pass
        reason = str(error) if isinstance(error, ValueError) else type(error).__name__
        reason = reason if re.fullmatch(r'[A-Z][A-Z0-9_]{0,79}', reason) else type(error).__name__
        print(f'V2_BASE_FINAL_HOLD phase={phase} reason={reason}', file=sys.stderr)
        return 1
    print('V2_BASE_FINAL_ACCEPTED_VERIFICATION_AND_ATTRIBUTION_PENDING_PRODUCT_PRODUCTION_OFF')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
