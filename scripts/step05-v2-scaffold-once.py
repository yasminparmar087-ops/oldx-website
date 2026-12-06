#!/usr/bin/env python3
"""Create-only V2 staging scaffolding, gated by private receipt and separate approval."""
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import re
import runpy
import sys

STATE=Path('/root/.local/state')
APPROVAL='--owner-approved-step05-v2-create-empty-scaffolding'
COLLISION_SHA='4c3c2f73ff71359c71d07c3dca44d7c00ac48924f3231d7282aaaeeddd44be58'
COLLISION_PIN='387e460c8972483d08911d0523bd30d5aeae21db446efebb4a40cbb49ab732a1'
A3V_PIN='8041388ba9ee5467885144905adbf5a8032a4a3c7c608c685bf6c659c95af070'
CHECKPOINT='1e370de8c4ed671ea4c51878fbece64687930d87'
AUTHORITY_PIN='2eedc4a368284974ef056951687bbd8955bf6030be6077a3ad455908b9d8a375'
PROJECT='oldx-staging'
NUMBER='38472235077'
LOCATION='asia-south1'
PERMISSIONS=('secretmanager.secrets.create','iam.serviceAccounts.create','storage.buckets.create')
OWNER='yasminparmar087@gmail.com'
SLOTS=('secret_config','secret_trust','secret_cursor','account_publisher','account_client','activationBucket','fixtureBucket')


def require(ok,label):
    if not ok:
        raise ValueError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pinned(name,expected):
    path=Path(__file__).with_name(name+'.py')
    require(sha(path.read_bytes())==expected,'HELPER_PIN')
    return runpy.run_path(str(path))


def flags(args, approval):
    require(os.geteuid()==0 and len(args)==2 and args[0]==approval and
            re.fullmatch(r'--approval-sha256=[a-f0-9]{64}',args[1]),'APPROVAL')
    return args[1].split('=',1)[1]


def now():
    return datetime.now(timezone.utc)


def instant(value):
    stamp=datetime.fromisoformat(value.replace('Z','+00:00'))
    require(stamp.utcoffset()==timedelta(0),'UTC_TIMESTAMP')
    return stamp


def fresh(record):
    start,end=instant(record['approvedAt']),instant(record['expiresAt'])
    require(start<=now()<end and timedelta(0)<end-start<=timedelta(minutes=20),'APPROVAL_FRESHNESS')


def bind_receipts(collision, discovery, preflight, helper, files):
    # Collision.retained uses its own pinned state path and discovery digest.
    proposals=collision['retained'](discovery,preflight,helper,files)
    path=STATE/('oldx-step05-v2-collision-'+collision['DRAFT_SHA']+'.json')
    raw=files['read'](path,65536)
    require(sha(raw)==COLLISION_SHA,'COLLISION_PIN')
    retained=helper['decode'](raw)
    rows={**{f'api_{api}':'ENABLED' for api in collision['APIS']},
          **{name:'HOLD_NOT_FOUND_OR_HIDDEN' for name in (*SLOTS,'kms_ring','kms_controller','kms_observer','kms_lifecycle')},
          'owner_project_permissions':{p:'REPORTED_EFFECTIVE_AT_PROJECT' for p in collision['CREATE']},
          'future_resource_authority':'HOLD_RECHECK_EXACT_PARENT_AFTER_CREATE'}
    require(retained['schema']=='bajuto.step05.v2.collision.v1' and retained['checkpoint']==collision['CHECKPOINT']
            and retained['draftSha256']==collision['DRAFT_SHA'] and retained['phase']=='REVIEW_REQUIRED'
            and retained['state']=='HOLD' and retained['rows']==rows and type(retained['cloudWrites']) is int
            and retained['cloudWrites']==0 and all(retained[key] is False for key in
                ('productEnabled','productionEnabled','executionApproved')),'COLLISION_SCOPE')
    return proposals


def approval_record(pin,files,decode):
    raw=files['read'](STATE/'oldx-step05-v2-scaffold-approval.json',16384)
    require(sha(raw)==pin,'APPROVAL_PIN')
    value=decode(raw)
    require(set(value)=={'schema','checkpoint','collisionSha256','authoritySha256','reviewSha256','owner',
                         'attempt','approvedAt','expiresAt','createOnlyApproved'}
            and value['schema']=='bajuto.step05.v2.scaffold.approval.v2'
            and value['checkpoint']==CHECKPOINT and value['collisionSha256']==COLLISION_SHA and value['owner']==OWNER
            and re.fullmatch(r'[a-f0-9]{32}',value['attempt'])
            and all(re.fullmatch(r'[a-f0-9]{64}',value[k]) for k in ('authoritySha256','reviewSha256'))
            and value['createOnlyApproved'] is True,'APPROVAL_SCOPE')
    fresh(value)
    return value


def journal(directory,files,bindings):
    directory.mkdir(mode=0o700)
    parent=os.open(directory.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    index=0
    def write(event,**fields):
        nonlocal index
        files['save'](directory/f'{index:03d}-{event}.json',
                      {'event':event,'at':now().isoformat(),**bindings,**fields})
        index+=1
    write('CLAIMED')
    return write


def operations(proposals,attempt):
    label={'oldx-step05-attempt':attempt}
    for purpose in ('config','trust','cursor'):
        name=proposals['secrets'][purpose]['id']
        yield 'secret_'+purpose,'secretmanager.googleapis.com',f'/v1/projects/{PROJECT}/secrets?secretId={name}',{
            'replication':{'userManaged':{'replicas':[{'location':LOCATION}]}},'labels':label},name
    for slot in ('publisher','client'):
        email=proposals[slot]
        yield 'account_'+slot,'iam.googleapis.com',f'/v1/projects/{PROJECT}/serviceAccounts',{
            'accountId':email.split('@',1)[0],'serviceAccount':{
            'displayName':'OLDX Step05 V2 '+slot,'description':'OLDX Step05 empty scaffolding attempt '+attempt}},email
    for slot in ('activationBucket','fixtureBucket'):
        name=proposals[slot]
        yield slot,'storage.googleapis.com',f'/storage/v1/b?project={NUMBER}',{
            'name':name,'location':LOCATION,'storageClass':'STANDARD','labels':label,
            'iamConfiguration':{'uniformBucketLevelAccess':{'enabled':True},'publicAccessPrevention':'enforced'}},name


def ownership(slot,result,name,body):
    if slot.startswith('secret_'):
        require(result.get('name') in {f'projects/{p}/secrets/{name}' for p in (PROJECT,NUMBER)}
                and result.get('labels')==body['labels'] and result.get('replication')==body['replication'],
                'SECRET_ACK_SCOPE')
        instant(result['createTime'])
        return {'name':result['name'],'createTime':result['createTime'],'etag':result['etag']}
    if slot.startswith('account_'):
        require(result.get('email')==name and result.get('projectId')==PROJECT
                and result.get('description')==body['serviceAccount']['description']
                and result.get('disabled',False) is False
                and re.fullmatch(r'[0-9]{21}',str(result.get('uniqueId'))),'ACCOUNT_ACK_SCOPE')
        return {'email':name,'uniqueId':result['uniqueId']}
    policy=result.get('iamConfiguration',{})
    require(result.get('name')==name and str(result.get('projectNumber'))==NUMBER
            and result.get('location','').lower()==LOCATION and result.get('labels')==body['labels']
            and policy.get('uniformBucketLevelAccess',{}).get('enabled') is True
            and policy.get('publicAccessPrevention')=='enforced'
            and str(result.get('metageneration'))=='1','BUCKET_ACK_SCOPE')
    instant(result['timeCreated'])
    return {'name':name,'timeCreated':result['timeCreated'],
            'metageneration':result['metageneration'],'etag':result['etag']}


def main(args):
    phase='APPROVAL'
    write=None
    try:
        approval_pin=flags(args,APPROVAL)
        phase='HELPERS'
        collision=pinned('step05-v2-collision-preflight',COLLISION_PIN)
        a3v=pinned('step05-a3v-managed-stage1-once',A3V_PIN)
        discovery,preflight,helper,files=collision['load']()
        phase='RECEIPTS'
        proposals=bind_receipts(collision,discovery,preflight,helper,files)
        approved=approval_record(approval_pin,files,helper['decode'])
        authority=pinned('step05-v2-scaffold-authority',AUTHORITY_PIN)
        reviewed,expires=authority['evidence'](files,helper['decode'],approved['authoritySha256'],approved['reviewSha256'])
        require(reviewed<=instant(approved['approvedAt']) and instant(approved['expiresAt'])<=expires,
                'APPROVAL_EVIDENCE_FRESHNESS')
        directory=STATE/('oldx-step05-v2-scaffold-'+COLLISION_SHA)
        require(not os.path.lexists(directory),'ONE_SHOT_ALREADY_CLAIMED')
        os.umask(0o077)
        phase='AUTHORITY'
        api=a3v['HTTP'](helper['access_token']())
        status,result=api.json('POST','cloudresourcemanager.googleapis.com',f'/v1/projects/{PROJECT}:testIamPermissions',
                               {'permissions':list(PERMISSIONS)})
        require(status==200 and sorted(result.get('permissions',[]))==sorted(PERMISSIONS),'PARENT_AUTHORITY')
        fresh(approved)
        phase='CLAIM'
        write=journal(directory,files,{'collisionSha256':COLLISION_SHA,'approvalSha256':approval_pin,
                                        'attempt':approved['attempt'],'authoritySha256':approved['authoritySha256'],
                                        'reviewSha256':approved['reviewSha256']})
        for slot,host,path,body,name in operations(proposals,approved['attempt']):
            phase=slot.upper()
            fresh(approved)
            write('CREATE_INTENT',slot=slot,target=name,requestSha256=sha(helper['encode'](body)))
            status,result=api.json('POST',host,path,body)
            write('CREATE_HTTP',slot=slot,status=status)
            require(status in (200,201),'CREATE_UNCERTAIN_OR_REFUSED')
            proof=ownership(slot,result,name,body)
            if not slot.startswith('account_'):
                require(isinstance(proof['etag'],str) and 0<len(proof['etag'])<=256,'ACK_ETAG')
            write('OWNERSHIP',slot=slot,evidence=proof)
        write('SCAFFOLD_COMPLETE',cleanupApproved=False,productEnabled=False,productionEnabled=False)
        print('V2_SCAFFOLD_CREATED_EMPTY_REVIEW_REQUIRED')
        return 0
    except Exception:
        if write is not None:
            try:
                write('HOLD',phase=phase,cleanupApproved=False)
            except Exception:
                pass
        print('V2_SCAFFOLD_HOLD_PHASE='+phase,file=sys.stderr)
        return 1


if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
