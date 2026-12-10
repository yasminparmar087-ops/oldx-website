#!/usr/bin/env python3
"""Submit the frozen private OFF four-role request after one exact owner decision."""
from datetime import timedelta
import hashlib
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
STATE = Path('/root/.local/state')
BUILD_ID = '9731857c-c455-4fd8-8cd6-f850bc0ae081'
BASE = 'sha256:c9c1c4093fd6ff1d1ef6d224a04808f607f7309021126962ad5e670f5efdaea3'
ACCEPTANCE = '7590962777'
SOURCE = '617bd70c5bba7253b76be041b27f18e31686d76c'
REQUEST = '71f90d95348c3a8602ecafc015fadd5c7c269965c21953ed787a170619987434'
ATTEMPT = 'v2-617bd70c5bba-private-off-once'
SCOPE = 'one-managed-four-role-build-and-private-registry-publication-default-off-only'
SCOPE_END = '2026-12-11T14:34:35Z'
OWNER = 'yasminparmar087-ops'
GIT_API = '/repos/yasminparmar087-ops/oldx-website'
EVIDENCE = (Path('/var/tmp/oldx-final-base-verification-5e85291d27f349c6')
            / 'local-digest-custody-recovery-7588355841' / 'runtime-file-set-recovery-7588723435')
FROZEN = {
    'verification.json': '1c0f249aa9d494bc5ea2054e67c21aa17cfefe13ddf9bb1170737b23ea8a95f4',
    'verification.sig': '473460795ba7c83a96638d8313fba067b049ae438825bfe0fa4ec1f37419e97d',
    'owner-verification-approval.json': 'def52874b8e3e8d72f20502dd470395ab420f3639d31286f31528706fba2ae8b',
    '001-AUTHORITY_ADMISSION.json': '08a6a056f9125950a36a597c3e35f96db0b593a93abc5e71bc2427cf7c4f31fd',
}
BASE_HELPERS = '1e5cca40e64deef9c923154c6b237b6fa0a03648ea0f30a1bbaf016cb81bc769'
FILE_HELPERS = '8e039920ace1ad9a2adf3fb19e438f4531e2e7bc3adac1df4ee95de1bb012f6c'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, code):
    if not condition:
        raise ValueError(code)


def load(name, expected):
    path = ROOT / 'scripts' / name
    raw = path.read_bytes()
    require(digest(raw) == expected, 'HELPER_PIN')
    scope = {'__file__': str(path), '__name__': 'step05_four_role_helper'}
    exec(compile(raw, str(path), 'exec'), scope)
    return scope


def approval_lines(mechanism):
    return [
        'APPROVE STEP05 ONE PRIVATE OFF FOUR-ROLE BUILD',
        'mechanismSha256=' + mechanism,
        'requestSha256=' + REQUEST,
        'sourceRevision=' + SOURCE,
        'attempt=' + ATTEMPT,
        'baseAcceptanceComment=' + ACCEPTANCE,
        'baseBuildId=' + BUILD_ID,
        'baseDigest=' + BASE,
        'baseReceiptSha256=' + FROZEN['verification.json'],
        'baseOwnerRecordSha256=' + FROZEN['owner-verification-approval.json'],
        'retainedAdmissionSha256=' + FROZEN['001-AUTHORITY_ADMISSION.json'],
        'scopeExtension=' + SCOPE,
        'baseCveAndPabDispositionExpiry=' + SCOPE_END,
        'acceptExistingBaseCveRiskAndBothUnattributedActionsForThisBuildOnly=true',
        'maxSubmitPosts=1',
        'acknowledgedCost=true',
    ]


def validity(common, record):
    common['fresh'](record)
    end = common['instant'](SCOPE_END)
    # Reserve the full approved queue and build budget within the existing dispositions.
    require(common['instant'](record['expiresAt']) + timedelta(seconds=5400) <= end, 'BASE_SCOPE_WINDOW')


def owner_approval(api, common, mechanism, comment_id):
    status, comment = api.json('GET', 'api.github.com', GIT_API + '/issues/comments/' + comment_id, auth=False)
    prefix = approval_lines(mechanism)
    lines = comment.get('body', '').strip().splitlines()
    require(status == 200 and str(comment.get('id')) == comment_id
            and int(comment_id) > int(ACCEPTANCE)
            and comment.get('issue_url') == 'https://api.github.com' + GIT_API + '/issues/17'
            and comment.get('user', {}).get('login') == OWNER and comment['user'].get('id') == 354381495
            and lines[:-2] == prefix
            and re.fullmatch(r'approvedAt=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', lines[-2])
            and re.fullmatch(r'expiresAt=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', lines[-1]),
            'EXACT_OWNER_APPROVAL_REQUIRED')
    record = dict(line.split('=', 1) for line in lines[1:])
    record['commentId'] = comment_id
    require(common['instant'](comment['created_at']) <= common['now']()
            and common['instant'](record['approvedAt']) <= common['instant'](comment['updated_at'])
            < common['instant'](record['expiresAt']), 'APPROVAL_PUBLICATION_WINDOW')
    validity(common, record)
    return record


def preflight(api, a3v, request):
    checked = a3v['checked']
    repo = checked(api, 'GET', 'api.github.com', GIT_API, 'GITSOURCE_UNVERIFIED', auth=False)
    commit = checked(api, 'GET', 'api.github.com', GIT_API + '/commits/' + SOURCE,
                     'GITSOURCE_UNVERIFIED', auth=False)
    require(repo.get('private') is False and commit.get('sha') == SOURCE, 'GITSOURCE_UNVERIFIED')
    target = '/v1/' + a3v['REPOSITORY']
    repository = checked(api, 'GET', 'artifactregistry.googleapis.com', target, 'REPOSITORY_UNVERIFIED')
    require(repository.get('name') in {target[4:], target[4:].replace('oldx-staging', a3v['NUMBER'], 1)}
            and repository.get('dockerConfig', {}).get('immutableTags') is True, 'IMMUTABLE_TAGS_REQUIRED')
    for host, path, permissions in (
        ('cloudresourcemanager.googleapis.com', '/v1/projects/oldx-staging:testIamPermissions',
         ['cloudbuild.builds.create', 'cloudbuild.builds.get', 'serviceusage.services.use']),
        ('iam.googleapis.com', '/v1/' + request['serviceAccount'] + ':testIamPermissions',
         ['iam.serviceAccounts.actAs']),
        ('artifactregistry.googleapis.com', target + ':testIamPermissions', ['artifactregistry.tags.get']),
    ):
        observed = checked(api, 'POST', host, path, 'CURRENT_SUBMITTER_ACCESS_UNVERIFIED',
                           {'permissions': permissions})
        require(set(permissions) <= set(observed.get('permissions', [])), 'CURRENT_SUBMITTER_ACCESS_UNVERIFIED')
    for image in request['images']:
        package, tag = image.rsplit('/', 1)[-1].rsplit(':', 1)
        status, _ = api.json('GET', 'artifactregistry.googleapis.com', f'{target}/packages/{package}/tags/{tag}')
        require(status == 404, 'DERIVATIVE_TAG_OCCUPIED_OR_UNKNOWN')


def main(args):
    mechanism = digest(Path(__file__).read_bytes())
    if args == ['--print-approval']:
        print('\n'.join(approval_lines(mechanism) + ['approvedAt=<UTC>', 'expiresAt=<UTC>']))
        return
    require(os.geteuid() == 0 and not sys.flags.optimize and len(args) == 1
            and re.fullmatch(r'--approval-comment=[0-9]{10,16}', args[0]), 'ROOT_AND_EXACT_APPROVAL_REQUIRED')
    os.umask(0o077)
    directory = STATE / ('oldx-step05-' + ATTEMPT)
    require(not os.path.lexists(directory), 'ONE_SHOT_ALREADY_CLAIMED')
    base = load('step05-v2-base-build-once.py', BASE_HELPERS)
    common, a3v, _, helper, files = base['load']()
    local = load('step05-a3v-managed-provenance.py', FILE_HELPERS)
    raw = (ROOT / 'deployment/four-role/v2-four-role-private-off-build.request.json').read_bytes()
    require(digest(raw) == REQUEST, 'REQUEST_PIN')
    request = helper['decode'](raw)
    for name, expected in FROZEN.items():
        require(digest(local['bounded_read'](EVIDENCE / name, 65536)) == expected, 'FROZEN_BASE_EVIDENCE_CHANGED')
    mechanism_approval = owner_approval(a3v['HTTP'](''), common, mechanism, args[0].split('=', 1)[1])
    api = a3v['HTTP'](helper['access_token']())
    preflight(api, a3v, request)
    validity(common, mechanism_approval)
    write = common['journal'](directory, files, {
        'attempt': ATTEMPT, 'sourceRevision': SOURCE, 'requestSha256': REQUEST,
        'mechanismSha256': mechanism, 'approvalComment': mechanism_approval['commentId'],
        'baseAcceptanceComment': ACCEPTANCE, 'baseEvidenceSha256': FROZEN,
        'productEnabled': False, 'productionEnabled': False,
    })
    a3v['save'](directory / 'exact-request.json', raw)
    a3v['save'](directory / 'approval.json', helper['encode'](mechanism_approval))
    write('BUILD_INTENT', images=request['images'], maxSubmitPosts=1)
    validity(common, mechanism_approval)
    status, response = api.json('POST', 'cloudbuild.googleapis.com', base['BUILD_PATH'], raw, timeout=15)
    write('BUILD_HTTP', status=status)
    require(status in (200, 201, 202), 'BUILD_ACK_UNCERTAIN_NO_RETRY')
    job = a3v['build_id'](response)
    write('BUILD_ACCEPTED', buildId=job, operationName=response['name'], publicationVerified=False)
    print('V2_FOUR_ROLE_BUILD_ID=' + job)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (Exception, KeyboardInterrupt) as error:
        label = str(error)
        if not re.fullmatch(r'[A-Z][A-Z0-9_]{2,100}', label):
            label = 'LOCAL_OR_API_UNCERTAIN'
        print('V2_FOUR_ROLE_HOLD=' + label + ' NO_AUTO_RETRY', file=sys.stderr)
        raise SystemExit(1)
