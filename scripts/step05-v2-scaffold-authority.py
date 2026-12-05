#!/usr/bin/env python3
"""Read-only staging authority evidence and an offline, nonauthorizing scaffold draft."""
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import re
import runpy
import sys
from urllib.parse import quote

STATE=Path('/root/.local/state')
CHECKPOINT='1e370de8c4ed671ea4c51878fbece64687930d87'
COLLISION_SHA='4c3c2f73ff71359c71d07c3dca44d7c00ac48924f3231d7282aaaeeddd44be58'
COLLISION_PIN='3746a32df96119d40798e1c0cdf377904efa6030282cb20e17df7cd7986da157'
TRANSPORT_PIN='8041388ba9ee5467885144905adbf5a8032a4a3c7c608c685bf6c659c95af070'
READ='--owner-approved-step05-v2-authority-read-only'
DRAFT='--draft-step05-v2-scaffold-approval'
PROJECT='projects/38472235077'
OWNER='yasminparmar087@gmail.com'
CRM='cloudresourcemanager.googleapis.com'
IAM='iam.googleapis.com'
ORG='orgpolicy.googleapis.com'
PERMISSIONS=('secretmanager.secrets.create','iam.serviceAccounts.create','storage.buckets.create')
CONSTRAINTS=('gcp.resourceLocations','gcp.restrictNonCmekServices','iam.disableServiceAccountCreation',
             'iam.disableServiceAccountKeyCreation','iam.managed.disableServiceAccountKeyCreation',
             'iam.disableServiceAccountKeyUpload','iam.managed.disableServiceAccountKeyUpload',
             'iam.automaticIamGrantsForDefaultServiceAccounts','storage.publicAccessPrevention',
             'storage.uniformBucketLevelAccess')
SECTIONS=('mumbai_and_custom_constraints','pap_ubla_and_inherited_storage_access',
          'inherited_secret_access','publisher_client_impersonation_and_key_controls',
          'deny_pab_groups_roles_and_conditions','exact_names_owner_corroboration')
HEX=r'[a-f0-9]{64}'


def need(ok,label):
    if not ok:
        raise ValueError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def now():
    return datetime.now(timezone.utc)


def instant(value):
    val=datetime.fromisoformat(value.replace('Z','+00:00'))
    need(val.utcoffset()==timedelta(0),'UTC')
    return val


def load():
    def pinned(name,pin):
        path=Path(__file__).with_name(name+'.py')
        need(sha(path.read_bytes())==pin,'HELPER_PIN')
        return runpy.run_path(str(path))
    collision=pinned('step05-v2-collision-preflight',COLLISION_PIN)
    a3v=pinned('step05-a3v-managed-stage1-once',TRANSPORT_PIN)
    _,preflight,helper,files=collision['load']()
    path=STATE/('oldx-step05-v2-collision-'+collision['DRAFT_SHA']+'.json')
    raw=files['read'](path,65536)
    need(sha(raw)==COLLISION_SHA,'RETAINED_COLLISION_PIN')
    return a3v,preflight,helper,files


def collect(api,budget,rows):
    def read(label,host,path,body=None,check=lambda v:isinstance(v,dict)):
        code,value=budget.call(lambda *args: api.json(*args[:-1], timeout=args[-1],cap=65536),
                               'GET' if body is None else 'POST',host,path,body)
        ok=code==200 and check(value)
        rows[label]={'state':'COLLECTED','value':value} if ok else {'state':'HOLD_RESPONSE_CONTRACT' if code==200 else 'HOLD_'+str(code)}
        return value if ok else None

    project=read('project',CRM,'/v3/'+PROJECT+'?fields=name,projectId,state,parent',
                 check=lambda v: v.get('name')==PROJECT and v.get('projectId')=='oldx-staging'
                 and v.get('state')=='ACTIVE')
    read('owner_creation_permissions',CRM,'/v1/projects/oldx-staging:testIamPermissions',
         {'permissions':list(PERMISSIONS)},lambda v: sorted(v.get('permissions',[]))==sorted(PERMISSIONS))
    chain=[]
    if project is not None:
        chain.append(PROJECT)
        parent=project.get('parent','')
        for _ in range(4):
            if not parent:
                break
            if not isinstance(parent,str) or not re.fullmatch(r'(folders|organizations)/[1-9][0-9]{0,20}',parent) or parent in chain:
                break
            node=read('parent_'+str(len(chain)),CRM,'/v3/'+parent+'?fields=name,state'+
                      (',parent' if parent.startswith('folders/') else ''),
                      check=lambda v: v.get('name')==parent and v.get('state')=='ACTIVE')
            if node is None:
                break
            chain.append(parent)
            parent=node.get('parent','')
            if chain[-1].startswith('folders/') and not parent:
                parent='UNRESOLVED_FOLDER_PARENT'
                break
        rows['ancestry']={'state':'COLLECTED','value':chain} if not parent else {'state':'HOLD_ANCESTRY'}

    deny_count=0
    for i,resource in enumerate(chain):
        read(f'allow_{i}',CRM,'/v3/'+resource+':getIamPolicy',{'options':{'requestedPolicyVersion':3}},
             lambda v: isinstance(v.get('etag'),str) and bool(v['etag'])
             and isinstance(v.get('bindings',[]),list)
             and all(isinstance(b,dict) and isinstance(b.get('members',[]),list)
                     and all(isinstance(m,str) for m in b.get('members',[])) for b in v.get('bindings',[])))
        attachment=quote(CRM+'/'+resource,safe='')
        path='policies/'+attachment+'/denypolicies'
        entries=read(f'deny_list_{i}',IAM,'/v2/'+path,
                     check=lambda v: isinstance(v.get('policies',[]),list) and not v.get('nextPageToken'))
        if entries is None:
            continue
        for entry in entries.get('policies',[]):
            name=entry.get('name','')
            if deny_count>=4 or not re.fullmatch(re.escape(path)+r'/[a-z][a-z0-9.-]{2,62}',name):
                rows[f'deny_scope_{i}']={'state':'HOLD_DENY_SCOPE_OR_CAP'}
                break
            deny_count+=1
            read(f'deny_rules_{deny_count}',IAM,'/v2/'+name,
                 check=lambda v: v.get('name')==name and isinstance(v.get('rules',[]),list))

    for constraint in CONSTRAINTS:
        name=PROJECT+'/policies/'+constraint
        read('constraint_'+constraint,ORG,'/v2/'+name+':getEffectivePolicy',
             check=lambda v: v.get('name')==name and isinstance(v.get('spec'),dict)
             and isinstance(v['spec'].get('rules',[]),list)
             and all(isinstance(r,dict) and isinstance(r.get('values',{}),dict)
                     and isinstance(r.get('values',{}).get('deniedValues',[]),list)
                     for r in v['spec'].get('rules',[])))


def known_blockers(rows):
    def rules(constraint):
        return rows.get('constraint_'+constraint,{}).get('value',{}).get('spec',{}).get('rules',[])

    blockers=[]
    if any(r.get('enforce') is True and not r.get('condition') for r in rules('iam.disableServiceAccountCreation')):
        blockers.append('SERVICE_ACCOUNT_CREATION_FORBIDDEN')
    if any(not r.get('condition') and (r.get('denyAll') is True or
           'asia-south1' in r.get('values',{}).get('deniedValues',[])) for r in rules('gcp.resourceLocations')):
        blockers.append('MUMBAI_CREATION_FORBIDDEN')
    relevant={'roles/secretmanager.secretAccessor','roles/secretmanager.admin','roles/storage.admin',
              'roles/storage.objectAdmin','roles/storage.objectViewer','roles/iam.serviceAccountTokenCreator',
              'roles/iam.workloadIdentityUser','roles/iam.serviceAccountUser'}
    if any(binding.get('role') in relevant and
           set(binding.get('members',[])) & {'allUsers','allAuthenticatedUsers'}
           for label,row in rows.items() if label.startswith('allow_')
           for binding in row.get('value',{}).get('bindings',[])):
        blockers.append('PUBLIC_INHERITED_RELEVANT_ROLE')
    return blockers


def evidence(files,decode,receipt_pin,review_pin):
    path=STATE/('oldx-step05-v2-authority-'+receipt_pin+'.json')
    raw=files['read'](path,3*1024*1024)
    need(sha(raw)==receipt_pin,'AUTHORITY_RECEIPT_PIN')
    receipt=decode(raw)
    need(receipt['schema']=='bajuto.step05.v2.authority.v1' and receipt['checkpoint']==CHECKPOINT
         and receipt['collisionSha256']==COLLISION_SHA and receipt['owner']==OWNER
         and receipt['phase']=='OWNER_REVIEW_REQUIRED' and receipt['cloudWrites']==0
         and receipt['executionApproved'] is False,'AUTHORITY_RECEIPT_SCOPE')
    required={'project','owner_creation_permissions','ancestry', *('constraint_'+x for x in CONSTRAINTS)}
    rows=receipt['results']
    chain=rows.get('ancestry',{}).get('value',[])
    need(isinstance(chain,list) and 1<=len(chain)<=5 and chain[0]==PROJECT,'AUTHORITY_CHAIN')
    required.update(f'{kind}_{i}' for i in range(len(chain)) for kind in ('allow','deny_list'))
    need(required<=rows.keys() and all(row['state']=='COLLECTED' for row in rows.values()),'AUTHORITY_INCOMPLETE')
    deny_names={entry['name'] for i in range(len(chain)) for entry in rows[f'deny_list_{i}']['value'].get('policies',[])}
    actual_denies={row['value']['name'] for key,row in rows.items() if key.startswith('deny_rules_')}
    need(deny_names==actual_denies,'DENY_RULE_COVERAGE')
    need(not known_blockers(rows),'EXPLICIT_POLICY_BLOCKER')
    started,observed=instant(receipt['startedAt']),instant(receipt['completedAt'])
    need(timedelta(0)<=observed-started<=timedelta(minutes=6),'AUTHORITY_COLLECTION_TIME')
    review_raw=files['read'](STATE/'oldx-step05-v2-authority-review.json',32768)
    need(sha(review_raw)==review_pin,'REVIEW_PIN')
    review=decode(review_raw)
    reviewed=instant(review['checkedAt'])
    need(set(review)=={'schema','owner','authoritySha256','checkedAt','sections'}
         and review['schema']=='bajuto.step05.v2.authority.review.v1' and review['owner']==OWNER
         and review['authoritySha256']==receipt_pin and observed<=reviewed<=now()<started+timedelta(hours=2)
         and set(review['sections'])==set(SECTIONS),'OWNER_REVIEW_SCOPE_OR_FRESHNESS')
    for section,entry in review['sections'].items():
        need(set(entry)=={'decision','evidenceSha256'} and entry['decision']=='REVIEWED_NO_BLOCKER'
             and re.fullmatch(HEX,entry['evidenceSha256']),'REVIEW_SECTION')
        raw=files['read'](STATE/('oldx-step05-v2-review-evidence-'+entry['evidenceSha256']+'.json'),65536)
        need(sha(raw)==entry['evidenceSha256'],'SUPPLEMENTAL_EVIDENCE_PIN')
        attestation=decode(raw)
        need(set(attestation)=={'schema','section','project','authoritySha256','reviewer','observedAt','findings','sourceReferences'}
             and attestation['schema']=='bajuto.step05.v2.authority.supplement.v1'
             and attestation['section']==section and attestation['project']==PROJECT
             and attestation['authoritySha256']==receipt_pin
             and isinstance(attestation['reviewer'],str) and bool(attestation['reviewer'].strip())
             and isinstance(attestation['findings'],str) and bool(attestation['findings'].strip())
             and isinstance(attestation['sourceReferences'],list) and bool(attestation['sourceReferences'])
             and all(isinstance(ref,str) and ref.strip() for ref in attestation['sourceReferences'])
             and observed<=instant(attestation['observedAt'])<=reviewed,'SUPPLEMENTAL_EVIDENCE_SCOPE')
    return reviewed,started+timedelta(hours=2)


def read_only(a3v,preflight,helper,files):
    phase='AUTH'
    started=now()
    rows={}
    try:
        api=a3v['HTTP'](helper['access_token']())
        phase='COLLECTION'
        budget=preflight['ReadBudget'](preflight['time'].monotonic,240,120,0)
        collect(api,budget,rows)
        phase='OWNER_REVIEW_REQUIRED'
    except Exception:
        pass
    result={'schema':'bajuto.step05.v2.authority.v1','checkpoint':CHECKPOINT,
            'collisionSha256':COLLISION_SHA,'owner':OWNER,'startedAt':started.isoformat(),'completedAt':now().isoformat(),
            'phase':phase,'results':rows,'knownBlockers':known_blockers(rows),'cloudWrites':0,'executionApproved':False}
    import json
    raw=json.dumps(result,sort_keys=True,separators=(',',':')).encode()
    pin=sha(raw)
    files['save'](STATE/('oldx-step05-v2-authority-'+pin+'.json'),result)
    print('V2_AUTHORITY_PRIVATE_RECEIPT_SHA256='+pin)
    return int(phase!='OWNER_REVIEW_REQUIRED' or bool(result['knownBlockers']) or any(row['state']!='COLLECTED' for row in rows.values()))


def main(args):
    phase='APPROVAL'
    try:
        need(os.geteuid()==0 and (args==[READ] or (len(args)==3 and args[0]==DRAFT
             and re.fullmatch('--authority-sha256='+HEX,args[1])
             and re.fullmatch('--review-sha256='+HEX,args[2]))),'ARGS')
        os.umask(0o077)
        phase='RETAINED_EVIDENCE'
        a3v,preflight,helper,files=load()
        if args==[READ]:
            phase='RECEIPT'
            return read_only(a3v,preflight,helper,files)
        phase='OFFLINE_DRAFT'
        receipt_pin,review_pin=(part.split('=',1)[1] for part in args[1:])
        evidence(files,helper['decode'],receipt_pin,review_pin)
        import secrets
        attempt=secrets.token_hex(16)
        draft={'schema':'bajuto.step05.v2.scaffold.approval.v2','checkpoint':CHECKPOINT,
               'collisionSha256':COLLISION_SHA,'authoritySha256':receipt_pin,'reviewSha256':review_pin,
               'owner':OWNER,'attempt':attempt,'createOnlyApproved':False,'approvedAt':None,'expiresAt':None}
        files['save'](STATE/('oldx-step05-v2-scaffold-draft-'+attempt+'.json'),draft)
        print('V2_SCAFFOLD_PRIVATE_DRAFT_SAVED_PENDING_OWNER_APPROVAL')
        return 0
    except Exception:
        print('V2_AUTHORITY_HOLD_PHASE='+phase,file=sys.stderr)
        return 1


if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
