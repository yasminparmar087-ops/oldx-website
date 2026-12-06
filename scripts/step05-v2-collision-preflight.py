#!/usr/bin/env python3
"""Exact-name collision and owner permission checks bound to the actual discovery draft."""
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import runpy
import sys
from urllib.parse import quote

APPROVAL = '--owner-approved-step05-v2-collision-read-only'
CHECKPOINT = '22a01c27d98b35026d1314468ec6f97cca7b484e'
DRAFT_SHA = 'f2413f8efc26af452b84f6b5255343dcae89ef8ec076b2086487fa2d435ca2f3'
DISCOVERY_PIN = '329b20420b0d661cf0d8ac38d3ab010ffea114d23b7abaddc80a781f5dff2cc9'
APIS = ('secretmanager.googleapis.com','iam.googleapis.com','storage.googleapis.com','cloudkms.googleapis.com',
        'identitytoolkit.googleapis.com','cloudresourcemanager.googleapis.com','serviceusage.googleapis.com')
CREATE = ('secretmanager.secrets.create','iam.serviceAccounts.create','storage.buckets.create',
          'cloudkms.keyRings.create','cloudkms.cryptoKeys.create','firebaseauth.users.create','iam.roles.create')
CRM = 'cloudresourcemanager.googleapis.com'
CRM_PATH = '/v1/projects/oldx-staging:testIamPermissions'
NOW = datetime.now
STATE = Path('/root/.local/state')


def need(ok, label):
    if not ok:
        raise ValueError(label)


def load():
    path = Path(__file__).with_name('step05-v2-resource-discovery.py')
    need(hashlib.sha256(path.read_bytes()).hexdigest()==DISCOVERY_PIN,'DISCOVERY_SOURCE')
    discovery = runpy.run_path(str(path))
    baseline = discovery['BASELINE']
    need(hashlib.sha256(baseline.read_bytes()).hexdigest()==discovery['BASELINE_SHA256'],'PREFLIGHT_SOURCE')
    preflight = runpy.run_path(str(baseline))
    helper, files = preflight['load_helpers']()
    return discovery, preflight, helper, files


def retained(discovery, preflight, helper, files):
    names = []
    with os.scandir(STATE) as listing:
        for index, entry in enumerate(listing):
            need(index<4096,'STATE_DIRECTORY_CAP')
            if re.fullmatch(r'oldx-step05-v2-discovery-[a-f0-9]{32}\.json', entry.name):
                names.append(entry.name)
                need(len(names)<=32,'DRAFT_COUNT_CAP')
    for name in sorted(names):
        raw = files['read'](STATE/name,65536)
        if hashlib.sha256(raw).hexdigest() != DRAFT_SHA:
            continue
        draft = helper['decode'](raw)
        draft_id = name.removeprefix('oldx-step05-v2-discovery-').removesuffix('.json')
        need(draft.get('schema')=='bajuto.step05.v2.discovery.v1'
             and draft.get('checkpoint')==discovery['CHECKPOINT']
             and draft.get('retainedCheckpoint')==preflight['EVIDENCE'] and draft.get('draftId')==draft_id
             and draft.get('state')=='HOLD' and draft.get('phase')=='REVIEW_REQUIRED'
             and type(draft.get('cloudWrites')) is int and draft['cloudWrites']==0
             and all(draft.get(flag) is False for flag in ('executionApproved','productEnabled','productionEnabled'))
             and draft.get('proposals')==discovery['proposals'](preflight,draft_id)
             and draft.get('candidates')=={'accounts':[],'buckets':[],'custodyKeys':[],'fixtures':[]}
             and draft.get('results')=={'accounts':'VISIBLE_COMPLETE_REVIEW_REQUIRED',
                                         'buckets':'VISIBLE_COMPLETE_REVIEW_REQUIRED',
                                         'custodyKeys':'HOLD_HTTP_404',
                                         'fixtures':'HOLD_PRIVATE_FIXTURE_BUCKET_UNVERIFIED'},'DRAFT_SCOPE')
        return draft['proposals']
    raise ValueError('DRAFT_PIN')


def collect(proposed, api, budget, rows):
    def request(label, host, path, classify, body=None):
        code, value = budget.call(api,'GET' if body is None else 'POST',host,path,body)
        if isinstance(code,str):
            rows[label]=code
        elif code==200:
            rows[label]=classify(value)
        else:
            rows[label]={401:'HOLD_UNAUTHENTICATED',403:'HOLD_DENIED_OR_HIDDEN',
                         404:'HOLD_NOT_FOUND_OR_HIDDEN'}.get(code,f'HOLD_HTTP_{code}')

    def occupied(_value):
        return 'HOLD_NAME_OCCUPIED_REVIEW_OWNERSHIP'

    def permissions(value):
        actual = value.get('permissions', [])
        if not isinstance(actual,list) or any(not isinstance(p,str) or p not in CREATE for p in actual):
            return {p:'HOLD_UNKNOWN_RESPONSE' for p in CREATE}
        return {p:('REPORTED_EFFECTIVE_AT_PROJECT' if p in actual else 'HOLD_NOT_RETURNED')
                for p in CREATE}

    for service in APIS:
        name=f'projects/38472235077/services/{service}'
        request('api_'+service,'serviceusage.googleapis.com','/v1/'+name+'?fields=name,state',
                lambda v: 'ENABLED' if v.get('name')==name and v.get('state')=='ENABLED' else 'HOLD_API_STATE')
    for purpose, selected in proposed['secrets'].items():
        request('secret_'+purpose,'secretmanager.googleapis.com',
                '/v1/projects/oldx-staging/secrets/'+selected['id']+'?fields=name',occupied)
    for label in ('publisher','client'):
        request('account_'+label,'iam.googleapis.com','/v1/projects/oldx-staging/serviceAccounts/'+
                quote(proposed[label],safe='')+'?fields=email,uniqueId,disabled,projectId',occupied)
    for label in ('activationBucket','fixtureBucket'):
        request(label,'storage.googleapis.com','/storage/v1/b/'+proposed[label]+'?fields=name,projectNumber',occupied)
    ring=proposed['kmsCustodyRing']
    request('kms_ring','cloudkms.googleapis.com','/v1/'+ring+'?fields=name',occupied)
    for purpose in proposed['kmsPurposeIds']:
        request('kms_'+purpose,'cloudkms.googleapis.com','/v1/'+ring+'/cryptoKeys/'+purpose+'?fields=name,purpose',occupied)
    request('owner_project_permissions',CRM,CRM_PATH,permissions,{'permissions':list(CREATE)})
    # A project-level result cannot establish permission on a future ring or
    # authorize follow-on version, object, policy or signing writes.
    rows['future_resource_authority']='HOLD_RECHECK_EXACT_PARENT_AFTER_CREATE'


def main(args):
    phase='APPROVAL'
    try:
        need(os.geteuid()==0 and args==[APPROVAL],'APPROVAL')
        phase='HELPERS'
        discovery, preflight, helper, files=load()
        phase='DRAFT'
        proposals=retained(discovery,preflight,helper,files)
        receipt=STATE/('oldx-step05-v2-collision-'+DRAFT_SHA+'.json')
        need(not os.path.lexists(receipt),'RECEIPT_OCCUPIED')
    except Exception:
        print('V2_COLLISION_HOLD_PHASE='+phase,file=sys.stderr)
        return 1

    os.umask(0o077)
    started=NOW(timezone.utc).isoformat()
    rows={}
    phase='AUTH'
    try:
        token=helper['access_token']()
        ordinary=preflight['transport'](helper,token)
        project_transport=helper['Transport'](token)

        def api(method,host,path,body,timeout):
            if (method,host,path,body)==('POST',CRM,CRM_PATH,{'permissions':list(CREATE)}):
                return project_transport(method,host,path,body,timeout)
            need(method=='GET' and body is None,'GET_ONLY')
            return ordinary(method,host,path,body,timeout)

        phase='COLLECTION'
        budget=preflight['ReadBudget'](preflight['time'].monotonic,150,48,0)
        collect(proposals,api,budget,rows)
        phase='REVIEW_REQUIRED'
    except Exception:
        pass
    try:
        files['save'](receipt,{'schema':'bajuto.step05.v2.collision.v1','checkpoint':CHECKPOINT,
                              'draftSha256':DRAFT_SHA,'startedAt':started,'completedAt':NOW(timezone.utc).isoformat(),
                              'phase':phase,'state':'HOLD','rows':rows,'cloudWrites':0,'executionApproved':False,
                              'productEnabled':False,'productionEnabled':False})
    except Exception:
        print('V2_COLLISION_HOLD_PHASE=RECEIPT',file=sys.stderr)
        return 1
    print('V2_COLLISION_PRIVATE_RECEIPT_SAVED_HOLD')
    return int(phase!='REVIEW_REQUIRED')


if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
