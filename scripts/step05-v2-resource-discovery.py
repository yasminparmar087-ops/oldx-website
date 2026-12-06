#!/usr/bin/env python3
"""Owner-side staging resource discovery. Only metadata GETs and private local evidence."""
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import runpy
import secrets
import sys
from urllib.parse import urlencode

CHECKPOINT = '34a4261faff19432b43ab27c850fc018f001c4ca'
APPROVAL = '--owner-approved-step05-v2-resource-discovery'
PUBLISHER = 'oldx-step05-v2-publisher'
CLIENT = 'oldx-step05-v2-client'
ACTIVATION = 'oldx-staging-step05-v2-38472235077'
MEDIA = 'oldx-staging-step05-fixtures-38472235077'
RING = 'projects/oldx-staging/locations/asia-south1/keyRings/oldx-step05-v2-custody'
PURPOSES = ('controller', 'observer', 'lifecycle')
PREFIX = 'step05/v2/synthetic/'
READ_COUNT = 2
BASELINE = Path(__file__).with_name('step05-v2-metadata-preflight.py')
BASELINE_SHA256 = '14d3fc501e0ca4acc794ad95d91be35012b28550dc7220a66cc79d98089b8b14'


def inventory(api, preflight, draft, budget):
    rows = draft['results']
    selected = draft['candidates']

    def pages(label, host, path, params, field, project):
        token = ''
        seen = set()
        found = []
        for _ in range(READ_COUNT):
            query = dict(params, **({'pageToken': token} if token else {}))
            code, payload = budget.call(api, 'GET', host, path+'?'+urlencode(query), None)
            if code != 200:
                rows[label] = code if isinstance(code, str) else f'HOLD_HTTP_{code}'
                break
            try:
                items = payload.get(field, [])
                next_token = payload.get('nextPageToken', '')
                if (not isinstance(items, list) or len(items) > 25 or
                    not isinstance(next_token, str) or len(next_token) > 512 or
                    (next_token and next_token in seen)):
                    raise ValueError('PAGE_SHAPE')
                found.extend(value for item in items if (value := project(item)) is not None)
            except (AttributeError, KeyError, TypeError, ValueError):
                rows[label] = 'HOLD_RESPONSE_SHAPE'
                break
            if not next_token:
                rows[label] = 'VISIBLE_COMPLETE_REVIEW_REQUIRED'
                break
            seen.add(next_token)
            token = next_token
        else:
            rows[label] = 'HOLD_PAGINATION_CAP'
        return found

    def account(v):
        email = v.get('email')
        for name in (PUBLISHER, CLIENT):
            if email == name+preflight['SUFFIX']:
                return {'email': email, 'uid': v.get('uniqueId') if re.fullmatch(r'[0-9]{21}', str(v.get('uniqueId'))) else None,
                        'eligibleMetadata': v.get('projectId') == 'oldx-staging' and v.get('disabled',False) is False
                        and re.fullmatch(r'[0-9]{21}', str(v.get('uniqueId'))) is not None}
        return None

    def bucket(v):
        if v.get('name') not in (ACTIVATION, MEDIA):
            return None
        iam = v.get('iamConfiguration', {})
        return {'name': v['name'], 'eligibleMetadata': str(v.get('projectNumber')) == '38472235077'
                and str(v.get('location')).lower() == 'asia-south1'
                and iam.get('uniformBucketLevelAccess', {}).get('enabled') is True
                and iam.get('publicAccessPrevention') == 'enforced'}

    def key(v):
        if v.get('name') not in {RING+'/cryptoKeys/'+p for p in PURPOSES}:
            return None
        return {'name': v['name'], 'purpose': v.get('purpose') if v.get('purpose') == 'ASYMMETRIC_SIGN' else None}

    def fixture(v):
        name, generation = v.get('name'), v.get('generation')
        if not isinstance(name, str) or not re.fullmatch(PREFIX+r'[a-f0-9]{32}\.(webp|jpg|png)',name):
            return None
        if not isinstance(generation,str) or not re.fullmatch(r'[1-9][0-9]{0,19}',generation):
            return None
        return {'object': name, 'generation': generation, 'status': 'HOLD_REQUIRES_FIXTURE_RECEIPT'}

    selected['accounts'] = pages('accounts','iam.googleapis.com','/v1/projects/oldx-staging/serviceAccounts',
                                 {'pageSize':25,'fields':'accounts(email,uniqueId,disabled,projectId),nextPageToken'},'accounts',account)
    selected['buckets'] = pages('buckets','storage.googleapis.com','/storage/v1/b',
                                {'project':'38472235077','prefix':'oldx-staging-step05-','maxResults':25,
                                 'fields':'items(name,location,projectNumber,iamConfiguration),nextPageToken'},'items',bucket)
    selected['custodyKeys'] = pages('custodyKeys','cloudkms.googleapis.com','/v1/'+RING+'/cryptoKeys',
                                    {'pageSize':25,'fields':'cryptoKeys(name,purpose),nextPageToken'},'cryptoKeys',key)
    for item in selected['custodyKeys']:
        version = item['name']+'/cryptoKeyVersions/1'
        label = item['name'].rsplit('/',1)[1]+'_version_1'
        code, payload = budget.call(api,'GET','cloudkms.googleapis.com',
                                    '/v1/'+version+'?fields=name,state,algorithm,protectionLevel',None)
        if (code == 200 and payload.get('name') == version and payload.get('state') == 'ENABLED' and
            payload.get('algorithm') == 'RSA_SIGN_PKCS1_3072_SHA256' and
            payload.get('protectionLevel') == 'HSM' and item['purpose'] == 'ASYMMETRIC_SIGN'):
            item['version'] = version
            rows[label] = 'VISIBLE_METADATA_CUSTODY_UNVERIFIED'
        else:
            rows[label] = 'HOLD_VERSION_METADATA'
    selected['fixtures'] = []
    if any(v == {'name':MEDIA,'eligibleMetadata':True} for v in selected['buckets']):
        selected['fixtures'] = pages('fixtures','storage.googleapis.com','/storage/v1/b/'+MEDIA+'/o',
                                     {'prefix':PREFIX,'maxResults':25,'fields':'items(name,generation),nextPageToken'},'items',fixture)
    else:
        rows['fixtures'] = 'HOLD_PRIVATE_FIXTURE_BUCKET_UNVERIFIED'


def proposals(preflight, run_id):
    return {
        'secrets': {purpose: {'id': 'oldx-step05-v2-'+purpose,'numericVersion':'1','state':'PROPOSED_VERIFY_COLLISIONS'}
                    for purpose in preflight['PURPOSES']},
        'publisher': PUBLISHER+preflight['SUFFIX'], 'client': CLIENT+preflight['SUFFIX'],
        'activationBucket': ACTIVATION, 'activationObject': 'step05/activation/'+run_id+'.json',
        'fixtureBucket': MEDIA, 'fixtureObject': PREFIX+run_id+'.webp',
        'kmsCustodyRing': RING, 'kmsPurposeIds': list(PURPOSES),
        'firebaseActors': {'sellerUid':'step05-v2-seller-'+run_id,'buyerUid':'step05-v2-buyer-'+run_id,
                           'state':'PROPOSED_REQUIRE_SYNTHETIC_FIXTURE_RECEIPT'},
        'custody': 'HOLD_REQUIRE_INDEPENDENT_NAMED_CUSTODIANS_AND_SPKI',
    }


def main(args):
    phase = 'APPROVAL'
    try:
        if os.geteuid() != 0 or args != [APPROVAL]:
            raise ValueError('APPROVAL')
        phase = 'HELPERS'
        raw = BASELINE.read_bytes()
        if hashlib.sha256(raw).hexdigest() != BASELINE_SHA256:
            raise ValueError('BASELINE_PIN')
        preflight = runpy.run_path(str(BASELINE))
        helper, files = preflight['load_helpers']()
        os.umask(0o077)
        run_id = secrets.token_hex(16)
        receipt = preflight['STATE']/('oldx-step05-v2-discovery-'+run_id+'.json')
        if os.path.lexists(receipt):
            raise ValueError('RECEIPT_OCCUPIED')
    except Exception:
        print('V2_DISCOVERY_HOLD_PHASE='+phase,file=sys.stderr)
        return 1

    draft = {'schema':'bajuto.step05.v2.discovery.v1','checkpoint':CHECKPOINT,
             'retainedCheckpoint':preflight['EVIDENCE'],'draftId':run_id,
             'startedAt':datetime.now(timezone.utc).isoformat(),'state':'HOLD',
             'results':{},'candidates':{},'proposals':proposals(preflight,run_id),'cloudWrites':0,'executionApproved':False,
             'productEnabled':False,'productionEnabled':False,
             'secretInventory':'RETAINED_A3W_VISIBLE_GLOBAL_ZERO_NO_REPLAY'}
    phase = 'AUTH'
    try:
        api = preflight['transport'](helper,helper['access_token']())
        phase = 'INVENTORY'
        budget = preflight['ReadBudget'](preflight['time'].monotonic,88,40,0)
        inventory(api,preflight,draft,budget)
        phase = 'REVIEW_REQUIRED'
    except Exception:
        pass
    draft.update(phase=phase,completedAt=datetime.now(timezone.utc).isoformat())
    try:
        files['save'](receipt,draft)
    except Exception:
        print('V2_DISCOVERY_HOLD_PHASE=RECEIPT',file=sys.stderr)
        return 1
    print('V2_DISCOVERY_PRIVATE_DRAFT_SAVED_HOLD')
    return int(phase != 'REVIEW_REQUIRED')


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
