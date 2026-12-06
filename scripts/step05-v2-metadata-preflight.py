#!/usr/bin/env python3
"""Collect bounded staging metadata and effective IAM decisions. No cloud writes."""
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import sys
import time
from urllib.parse import quote

PROJECT = 'oldx-staging'
NUMBER = '38472235077'
REGION = 'asia-south1'
SUFFIX = '@oldx-staging.iam.gserviceaccount.com'
STATE = Path('/root/.local/state')
APPROVAL = '--owner-approved-step05-v2-metadata-only'
BASE = 'ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b'
A3W_PIN = '24f873a80270a63e91c8556406d4e370a574222c116d271ecde5a9b94406ec09'
EVIDENCE = '96714b65f5040e409e77dac051873b37384fefe9'
KMS = 'projects/oldx-staging/locations/asia-south1/keyRings/oldx-c2-h2-signing/cryptoKeys/oldx-c2-attestation-rs256'
KMS_SPKI = '69a50043b9979b8b695ca4dc426bcb58d14666b0dc2da27ce823f57f53d46aba'
ROLES = {
    'mediator': ('oldx-c2-web-mediator', '100779414920484819274', 'oldx-c2-mediator-h2ah'),
    'gateway': ('oldx-c2-private-gateway', '107238619872767759560', 'oldx-c2-gateway-h2ah'),
    'backend': ('oldx-c2-product-backend', '106984791114720194680', 'oldx-c2-backend-h2ah'),
    'reader': ('oldx-c2-kms-reader', '107336955065718475994', 'oldx-c2-kms-reader-h2ah'),
}
EDGES = (('mediator', 'gateway'), ('gateway', 'backend'), ('gateway', 'reader'),
         ('backend', 'reader'), ('mediator', 'backend'), ('reader', 'backend'))
PURPOSES = {'config': tuple(ROLES), 'trust': tuple(ROLES), 'cursor': ('backend',)}
POLICY = 'policytroubleshooter.googleapis.com'
POLICY_PATH = '/v3beta/iam:troubleshoot?fields=accessTuple,overallAccessState'
DB = 'projects/oldx-staging/databases/(default)'
HEX = r'[a-f0-9]{64}'


def need(condition, label):
    if not condition:
        raise ValueError(label)


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def keys(value, *expected):
    return isinstance(value, dict) and set(value) == set(expected)


def validate(matrix):
    need(keys(matrix, 'checkpoint', 'preflightId', 'secrets', 'authority', 'activation', 'actors', 'media'), 'MATRIX_FIELDS')
    need(matrix['checkpoint'] == EVIDENCE and matches(matrix['preflightId'], r'[a-f0-9]{32}'), 'CHECKPOINT')
    secrets = matrix['secrets']
    need(keys(secrets, *PURPOSES), 'SECRET_PURPOSES')
    for value in secrets.values():
        need(keys(value, 'id', 'location', 'version', 'mode') and matches(value['id'], r'[A-Za-z0-9_-]{1,255}')
             and value['location'] == REGION and matches(value['version'], r'[1-9][0-9]{0,18}')
             and (value['mode'] == 'existing' or (value['mode'] == 'proposed-new' and value['version'] == '1')),
             'SECRET_SELECTION')
    need(len({(s['location'], s['id']) for s in secrets.values()}) == 3, 'SECRET_ALIAS')
    authority = matrix['authority']
    need(keys(authority, 'controller', 'observer', 'lifecycle'), 'AUTHORITY_FIELDS')
    for value in authority.values():
        need(keys(value, 'custodian', 'spki') and matches(value['custodian'], r'[A-Za-z0-9_.@-]{3,128}')
             and matches(value['spki'], HEX) and value['spki'] not in ('0'*64, KMS_SPKI), 'AUTHORITY_SELECTION')
    need(all(len({v[k].lower() for v in authority.values()}) == 3 for k in ('custodian', 'spki')),
         'AUTHORITY_ALIAS')
    activation, actors = matrix['activation'], matrix['actors']
    account = r'[a-z][a-z0-9-]{4,28}[a-z0-9]' + re.escape(SUFFIX)
    need(keys(activation, 'bucket', 'object', 'publisher', 'publisherUid') and
         matches(activation['bucket'], r'oldx-staging-[a-z0-9-]{3,48}') and
         matches(activation['object'], r'step05/activation/[a-f0-9]{32}\.json') and
         matches(activation['publisher'], account) and matches(activation['publisherUid'], r'[0-9]{21}'),
         'ACTIVATION_SELECTION')
    need(keys(actors, 'client', 'clientUid', 'sellerUid', 'buyerUid') and matches(actors['client'], account)
         and matches(actors['clientUid'], r'[0-9]{21}')
         and all(matches(actors[field], r'[A-Za-z0-9_-]{1,128}') for field in ('sellerUid', 'buyerUid'))
         and actors['buyerUid'] != actors['sellerUid'], 'ACTOR_SELECTION')
    need(len({activation['publisher'], actors['client'], *(r[0]+SUFFIX for r in ROLES.values())}) == 6
         and len({activation['publisherUid'], actors['clientUid'], *(r[1] for r in ROLES.values())}) == 6,
         'SERVICE_ACCOUNT_ALIAS')
    media = matrix['media']
    need(keys(media, 'bucket', 'object', 'generation', 'sha256', 'derivativeId', 'version', 'contentType') and
         matches(media['bucket'], r'oldx-staging[-.][a-z0-9][a-z0-9.-]{2,56}') and
         media['bucket'] != activation['bucket'] and
         matches(media['object'], r'[A-Za-z0-9_/-]{1,240}\.(webp|jpg|png)') and
         all(part not in ('','.','..') for part in media['object'].split('/')) and
         matches(media['generation'], r'[1-9][0-9]{0,19}') and matches(media['sha256'], HEX) and
         matches(media['derivativeId'], r'image_[A-Za-z0-9_-]{20,80}') and
         type(media['version']) is int and 0 < media['version'] <= 9007199254740991 and
         media['contentType'] == {'webp':'image/webp','jpg':'image/jpeg','png':'image/png'}[media['object'].split('.')[-1]],
         'MEDIA_SELECTION')


def secret_resource(value):
    return f'projects/{PROJECT}/secrets/{value["id"]}'


class ReadBudget:
    def __init__(self, clock, total, host_limit, policy_limit):
        self.clock = clock
        self.deadline = clock() + total
        self.limits = {}
        self.host_limit = host_limit
        self.policy_limit = policy_limit

    def call(self, api, method, host, path, body):
        now = self.clock()
        remaining = self.deadline - now
        if remaining < 0.05:
            return 'HOLD_TOTAL_DEADLINE', {}
        host_limit = self.policy_limit if host == POLICY else self.host_limit
        available = self.limits.get(host, host_limit)
        if available < 0.05:
            return 'HOLD_HOST_BUDGET', {}
        try:
            return api(method, host, path, body, min(8, remaining, available))
        except Exception:
            return 'UNKNOWN_TRANSPORT', {}
        finally:
            self.limits[host] = available - max(0, self.clock() - now)


def collect(matrix, api, *, rows=None, budget=None):
    validate(matrix)
    rows = {} if rows is None else rows
    budget = budget or ReadBudget(time.monotonic, 420, 45, 300)

    def request(label, host, path, check, body=None):
        need(label not in rows, 'DUPLICATE_ROW')
        code, value = budget.call(api, 'GET' if body is None else 'POST', host, path, body)
        if isinstance(code, str):
            rows[label] = code
            return
        try:
            rows[label] = check(code, value) if code in (200, 404) else f'UNKNOWN_HTTP_{code}'
        except (KeyError, TypeError, AttributeError, ValueError):
            rows[label] = 'UNKNOWN_RESPONSE'

    def exact(code, valid):
        return 'VERIFIED' if code == 200 and valid else 'HOLD_METADATA'

    def name_is(actual, name):
        return actual in (name, name.replace('projects/'+PROJECT+'/', 'projects/'+NUMBER+'/', 1))

    def decision(label, principal, host, target, permission, expected='CAN_ACCESS'):
        tup = dict(principal=principal, fullResourceName='//'+host+'/'+target, permission=permission)
        def check(code, value):
            echoed = value.get('accessTuple')
            if code == 200 and isinstance(echoed, dict) and all(echoed.get(key) == expected_value
                                                               for key, expected_value in tup.items()):
                state = value.get('overallAccessState')
                if state in ('CAN_ACCESS', 'CANNOT_ACCESS'):
                    return 'VERIFIED' if state == expected else 'HOLD_IAM_MISMATCH'
            return 'UNKNOWN_IAM'
        request(label, POLICY, POLICY_PATH, check, {'accessTuple': tup})

    for purpose, roles in PURPOSES.items():
        selected = matrix['secrets'][purpose]
        resource = secret_resource(selected)
        def secret_check(code, v):
            if selected['mode'] == 'proposed-new':
                return 'HOLD_CREATION_UNVERIFIED' if code == 404 else 'HOLD_NAME_OCCUPIED'
            return exact(code, name_is(v.get('name'), resource) and
                         [replica['location'] for replica in v['replication']['userManaged']['replicas']] == [REGION])
        request(purpose+'_secret', 'secretmanager.googleapis.com',
                '/v1/'+resource+'?fields=name,replication', secret_check)
        if selected['mode'] == 'existing':
            version = resource+'/versions/'+selected['version']
            request(purpose+'_version', 'secretmanager.googleapis.com', '/v1/'+version+'?fields=name,state',
                    lambda c,v: exact(c, name_is(v.get('name'), version) and v.get('state') == 'ENABLED'))
            for role in roles:
                decision(f'{role}_{purpose}_access', ROLES[role][0]+SUFFIX, 'secretmanager.googleapis.com',
                         resource, 'secretmanager.versions.access')
            if purpose == 'cursor':
                for role in sorted(set(ROLES).difference(roles)):
                    decision(f'{role}_cursor_denied', ROLES[role][0]+SUFFIX, 'secretmanager.googleapis.com',
                             resource, 'secretmanager.versions.access', 'CANNOT_ACCESS')

    activation, actors = matrix['activation'], matrix['actors']
    for label, email, uid in [('client', actors['client'], actors['clientUid']),
                              ('publisher', activation['publisher'], activation['publisherUid'])]:
        request(label+'_identity', 'iam.googleapis.com',
                '/v1/projects/'+PROJECT+'/serviceAccounts/'+quote(email, safe='')+'?fields=email,uniqueId,disabled,projectId',
                lambda c,v: exact(c, v.get('email') == email and v.get('uniqueId') == uid
                                  and v.get('projectId') == PROJECT and v.get('disabled', False) is False))

    bucket = activation['bucket']
    storage_path = '/storage/v1/b/'+bucket
    object_name = activation['object']
    request('activation_bucket','storage.googleapis.com',
            storage_path+'?fields=name,location,projectNumber,iamConfiguration',
            lambda c,v: exact(c, v.get('name') == bucket and
                              v.get('location','').lower() == REGION and str(v.get('projectNumber')) == NUMBER
                              and v['iamConfiguration']['uniformBucketLevelAccess']['enabled'] is True
                              and v['iamConfiguration']['publicAccessPrevention'] == 'enforced'))
    request('activation_object', 'storage.googleapis.com',
            storage_path+'/o/'+quote(object_name, safe='')+'?fields=bucket,name,generation',
            lambda c,v: 'NOT_VISIBLE_REQUIRES_CREATE_PRECONDITION' if c == 404 else 'HOLD_OBJECT_OCCUPIED')
    def policy_readback(code, value):
        if code != 200 or not isinstance(value.get('bindings', []), list) or not value.get('etag'):
            return 'HOLD_BUCKET_POLICY_UNVERIFIED'
        if any(member in ('allUsers','allAuthenticatedUsers') for binding in value.get('bindings', [])
               for member in binding['members']):
            return 'HOLD_BUCKET_PUBLIC_BINDING'
        # A local policy hash requires independent inherited-policy and CEL review.
        pin = hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',', ':')).encode()).hexdigest()
        return 'HOLD_BUCKET_POLICY_REVIEW_'+pin

    request('activation_bucket_policy','storage.googleapis.com',
            storage_path+'/iam?optionsRequestedPolicyVersion=3',policy_readback)
    target = 'projects/_/buckets/'+bucket+'/objects/'+object_name
    for label, principal in [(r, p[0]+SUFFIX) for r,p in ROLES.items()] + [('publisher', activation['publisher'])]:
        for verb in ('get', 'create', 'delete', 'update'):
            expect = 'CAN_ACCESS' if verb == ('create' if label == 'publisher' else 'get') else 'CANNOT_ACCESS'
            decision(f'activation_{label}_{verb}', principal, 'storage.googleapis.com', target,
                     'storage.objects.'+verb, expect)
        decision(f'activation_{label}_list', principal, 'storage.googleapis.com',
                 'projects/_/buckets/'+bucket, 'storage.objects.list', 'CANNOT_ACCESS')

    media = matrix['media']
    bucket_path = '/storage/v1/b/'+media['bucket']
    request('media_bucket','storage.googleapis.com', bucket_path+'?fields=name,projectNumber,iamConfiguration',
            lambda c,v: exact(c, v.get('name') == media['bucket'] and str(v.get('projectNumber')) == NUMBER
                              and v['iamConfiguration']['uniformBucketLevelAccess']['enabled'] is True
                              and v['iamConfiguration']['publicAccessPrevention'] == 'enforced'))
    request('media_generation','storage.googleapis.com',
            bucket_path+'/o/'+quote(media['object'],safe='')+'?generation='+media['generation']+
            '&fields=bucket,name,generation,size,contentType,contentEncoding,crc32c',
            lambda c,v: exact(c, v.get('bucket') == media['bucket'] and v.get('name') == media['object'] and
                              v.get('generation') == media['generation'] and v.get('contentType') == media['contentType'] and
                              0 < int(v['size']) <= 3145728 and not v.get('contentEncoding') and bool(v.get('crc32c'))))
    media_target = 'projects/_/buckets/'+media['bucket']+'/objects/'+media['object']
    for role, permission, expected in [('backend','get','CAN_ACCESS'), ('backend','create','CANNOT_ACCESS'),
                                       ('backend','delete','CANNOT_ACCESS')]:
        decision('media_'+role+'_'+permission,ROLES[role][0]+SUFFIX,'storage.googleapis.com',
                 media_target,'storage.objects.'+permission,expected)
    for role in ('gateway','backend','reader'):
        decision('client_denied_'+role, actors['client'], 'run.googleapis.com',
                 f'projects/{PROJECT}/locations/{REGION}/services/{ROLES[role][2]}',
                 'run.routes.invoke', 'CANNOT_ACCESS')

    for origin, destination in (*EDGES, ('client','mediator')):
        principal = actors['client'] if origin == 'client' else ROLES[origin][0]+SUFFIX
        decision(origin+'_to_'+destination, principal, 'run.googleapis.com',
                 f'projects/{PROJECT}/locations/{REGION}/services/{ROLES[destination][2]}', 'run.routes.invoke')

    request('kms_version','cloudkms.googleapis.com','/v1/'+KMS+'/cryptoKeyVersions/1?fields=name,state,algorithm',
            lambda c,v: exact(c, name_is(v.get('name'), KMS+'/cryptoKeyVersions/1') and v.get('state') == 'ENABLED'
                              and v.get('algorithm') == 'RSA_SIGN_PKCS1_2048_SHA256'))
    for role in ROLES:
        for operation, allowed in (('useToSign','gateway'), ('viewPublicKey','reader')):
            decision(f'kms_{role}_{operation}', ROLES[role][0]+SUFFIX, 'cloudkms.googleapis.com',
                     KMS, 'cloudkms.cryptoKeyVersions.'+operation, 'CAN_ACCESS' if role == allowed else 'CANNOT_ACCESS')
    decision('kms_reader_status', ROLES['reader'][0]+SUFFIX, 'cloudkms.googleapis.com', KMS,
             'cloudkms.cryptoKeyVersions.get')
    request('firestore', 'firestore.googleapis.com', '/v1/'+DB+'?fields=name,locationId,type',
            lambda c,v: exact(c, name_is(v.get('name'), DB) and v.get('locationId') == REGION
                              and v.get('type') == 'FIRESTORE_NATIVE'))
    for role in ROLES:
        for verb in ('get', 'list', 'create', 'update', 'delete'):
            decision(f'firestore_{role}_{verb}', ROLES[role][0]+SUFFIX, 'firestore.googleapis.com', DB,
                     'datastore.entities.'+verb, 'CAN_ACCESS' if role == 'backend' else 'CANNOT_ACCESS')
    request('firebase_config','identitytoolkit.googleapis.com',
            '/admin/v2/projects/'+PROJECT+'/config?fields=name',
            lambda c,v: exact(c, name_is(v.get('name'), 'projects/'+PROJECT+'/config')))
    decision('mediator_firebase_lookup', ROLES['mediator'][0]+SUFFIX, 'cloudresourcemanager.googleapis.com',
             'projects/'+NUMBER, 'firebaseauth.users.get')
    return rows


def transport(helper, token):
    base = helper['Transport'](token)

    def call(method, host, path, body, timeout):
        # Historical IAM lint transport is unsuitable for IAM GETs. Scope the
        # two exceptions here and retain its ordinary bounded GET implementation.
        if host not in ('iam.googleapis.com', POLICY):
            need(method == 'GET' and body is None and ':access' not in path and 'alt=media' not in path, 'GET_SCOPE')
            return base(method,host,path,body,timeout)
        need((host == 'iam.googleapis.com' and method == 'GET' and body is None and
              (path.startswith('/v1/projects/oldx-staging/serviceAccounts/') or
               path.startswith('/v1/projects/oldx-staging/serviceAccounts?pageSize=25&fields='))) or
             (host == POLICY and method == 'POST' and path == POLICY_PATH and keys(body,'accessTuple')), 'IAM_SCOPE')
        old = signal.signal(signal.SIGALRM, helper['deadline_alarm'])
        connection = None
        try:
            signal.setitimer(signal.ITIMER_REAL, timeout)
            connection = http.client.HTTPSConnection(host, timeout=timeout, context=base.context)
            headers = {'Authorization': 'Bearer '+token, 'Accept': 'application/json'}
            if body is not None:
                headers.update({'Content-Type': 'application/json', 'x-goog-user-project': PROJECT})
            connection.request(method, path, body=helper['encode'](body) if body is not None else None, headers=headers)
            with connection.getresponse() as reply:
                if reply.status != 200:
                    return reply.status, {}
                raw = reply.read(262145)
            need(len(raw) <= 262144, 'RESPONSE_SIZE')
            value = helper['decode'](raw)
            need(isinstance(value, dict), 'RESPONSE_SHAPE')
            return 200, value
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)
            if connection is not None:
                connection.close()
    return call


def load_helpers():
    base = Path(__file__).with_name('step05-post-a3o-private-off-health-once.py')
    raw_helper = base.read_bytes()
    need(hashlib.sha256(raw_helper).hexdigest() == BASE, 'HELPER_PIN')
    helper = {'__name__': '_step05_metadata_baseline'}
    exec(compile(raw_helper,str(base),'exec'), helper)
    # Reuse the private-file and create-exclusive receipt helpers from A3W.
    a3w = Path(__file__).with_name('step05-a3w-iam-secret-metadata-once.py')
    raw_a3w = a3w.read_bytes()
    need(hashlib.sha256(raw_a3w).hexdigest() == A3W_PIN, 'RECEIPT_HELPER_PIN')
    a3w_scope = {'__name__': '_step05_metadata_receipt'}
    exec(compile(raw_a3w,str(a3w),'exec'), a3w_scope)
    return helper, a3w_scope


def main(args):
    phase = 'APPROVAL'
    try:
        need(os.geteuid() == 0 and len(args) == 2 and args[0] == APPROVAL and
             matches(args[1], '--matrix-sha256='+HEX), 'ROOT_EXACT_APPROVAL')
        phase = 'HELPERS'
        helper, files = load_helpers()
        phase = 'MATRIX'
        return run_matrix(args[1].split('=',1)[1], helper, files)
    except Exception:
        print('V2_METADATA_HOLD_PHASE='+phase, file=sys.stderr)
        return 1


def run_matrix(h, helper, files):
    os.umask(0o077)
    raw = files['read'](STATE/'oldx-step05-v2-resource-selection.json', 16384)
    need(hashlib.sha256(raw).hexdigest() == h, 'MATRIX_PIN')
    matrix = helper['decode'](raw)
    validate(matrix)
    receipt = STATE/('oldx-step05-v2-metadata-'+h+'.json')
    need(not os.path.lexists(receipt), 'RECEIPT_ALREADY_EXISTS')
    started = datetime.now(timezone.utc).isoformat()
    rows = {}
    phase = 'AUTH'
    try:
        api = transport(helper, helper['access_token']())
        phase = 'COLLECTION'
        collect(matrix, api, rows=rows)
        phase = 'COMPLETE'
    except Exception:
        pass
    held = phase != 'COMPLETE' or any(status != 'VERIFIED' for status in rows.values())
    try:
        files['save'](receipt, {
            'schema': 'bajuto.step05.v2.metadata.v2', 'checkpoint': EVIDENCE, 'matrixSha256': h,
            'startedAt': started, 'completedAt': datetime.now(timezone.utc).isoformat(),
            'phase': phase, 'state': 'HOLD' if held else 'REVIEW_REQUIRED', 'results': rows,
            'cloudWrites': 0, 'productEnabled': False, 'productionEnabled': False, 'executionApproved': False,
        })
    except Exception:
        print('V2_METADATA_HOLD_PHASE=RECEIPT', file=sys.stderr)
        return 1
    print('V2_METADATA_RECEIPT_SAVED_'+('HOLD' if held else 'REVIEW_REQUIRED'))
    return int(held)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
