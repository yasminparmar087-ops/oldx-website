"""Owner WSL only. Missing-only after 7668508242, one attempt, private write-ahead journal, recovery on re-entry."""
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import random
import runpy
import sys
import time
from decimal import Decimal

HERE = Path(__file__).resolve()
m = runpy.run_path(str(HERE.with_name('step05-mvp-owner-record.py')))
P, N, require, digest = [m[k] for k in ('PROJECT','NUMBER','require','digest')]
PIN = 'e5f399070cdc677583ca0585ebcdbfce2ca11fb79f851f59de85b277619217d0'
BILL = 'https://cloudbilling.googleapis.com/v1/projects/'+P+'/billingInfo'
REG = 'asia-south1'
SU = 'https://serviceusage.googleapis.com/v1/'
IAM = 'https://iam.googleapis.com/v1/projects/'+P+'/serviceAccounts'
NET = 'https://compute.googleapis.com/compute/v1/projects/'+P
LOC = '/v1/projects/'+P+'/locations/'+REG
SEC = 'https://secretmanager.googleapis.com/v1/projects/'+P+'/secrets'
KMS = 'https://cloudkms.googleapis.com'+LOC+'/keyRings'
DB = 'https://firestore.googleapis.com/v1/projects/'+P+'/databases'
AUTH = 'https://identitytoolkit.googleapis.com/v2/projects/'+P
STORE = 'https://storage.googleapis.com/storage/v1/b'
TOOL = 'c7d662822f636cfa90506b83b570a13848e3f9a90eaea8458a986b9b44478573'


def now():
    return dt.datetime.now(dt.timezone.utc)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def window(t):
    require(t+dt.timedelta(days=6) < m['TRIAL_STOP'])
    return [(t+dt.timedelta(minutes=i)).isoformat() for i in (0,30,90,180,240)]


def plan(record, t, rate):
    require(rate.is_finite() and 1 <= rate < 1000 and rate==rate.quantize(Decimal('0.01')))
    a,b,c = [p['scope']['forward'] for p in record['phases'][:3]]
    link = record['linkProposal']
    require(link['forward']['url'] == BILL and link['inverse']['body']=={'billingAccountName':''})
    rows = []
    def add(phase, name, url, body, read=None, method='POST'):
        rows.append(dict(phase=phase,name=name,url=url,body=body,read=read,method=method))
    add(1,'link',BILL,link['forward']['body'],BILL,'PUT')
    add(2,'enable',SU+'projects/'+N+'/services:batchEnable',{'serviceIds':b['missingOnly']})
    for name in b['keylessAccounts']:
        add(2,name,IAM,dict(accountId=name,serviceAccount={}),IAM+'/'+name+'@'+P+'.iam.gserviceaccount.com')
    net = NET+'/global/networks/'+c['vpc']
    add(3,'network',NET+'/global/networks',dict(name=c['vpc'],autoCreateSubnetworks=False),net)
    sub = NET+'/regions/'+REG+'/subnetworks'
    add(3,'subnet',sub,dict(name=c['subnet'],network=net,ipCidrRange=c['proposedCidr'],
                            privateIpGoogleAccess=True),sub+'/'+c['subnet'])
    for bucket in c['emptyBuckets']:
        add(3,bucket,STORE+'?project='+P,dict(name=bucket,location=REG,iamConfiguration=dict(
            uniformBucketLevelAccess=dict(enabled=True),publicAccessPrevention='enforced')),STORE+'/'+bucket)
    for secret in c['emptySecrets']:
        add(3,secret,SEC+'?secretId='+secret,dict(replication=dict(userManaged=dict(
            replicas=[dict(location=REG)]))),SEC+'/'+secret)
    add(3,'database',DB+'?databaseId=(default)',dict(locationId=REG,type='FIRESTORE_NATIVE'),DB+'/(default)')
    ring,key = c['kms'].split('/')[:2]
    add(3,'ring',KMS+'?keyRingId='+ring,{},KMS+'/'+ring)
    keys = KMS+'/'+ring+'/cryptoKeys'
    add(3,'key',keys+'?cryptoKeyId='+key,dict(purpose='ASYMMETRIC_SIGN',versionTemplate=dict(
        algorithm=c['algorithm'],protectionLevel='SOFTWARE')),keys+'/'+key)
    add(3,'auth',AUTH+'/identityPlatform:initializeAuth',{},'https://identitytoolkit.googleapis.com/admin/v2/projects/'+P+'/config')
    return dict(project=P,number=N,actor=record['operator'],receipt=PIN,script=sha(HERE),
                utc=window(t),requests=rows,unlink=link['inverse'],currency='INR',rate=str(rate),
                grossINR=[str((rate*i).quantize(Decimal('0.01'),rounding='ROUND_DOWN')) for i in (6,12,15)],
                recoveryExpiry=(t+dt.timedelta(days=5,hours=5)).isoformat(),
                budget=dict(project=P,period='monthly',excludeCredits=True,actualPercent=[50,100],
                            recipient='owner',limitUSD=12,reserveUSD=3,ceilingUSD=15),
                alert='Step05-'+PIN[:12],recovery='Immediate freeze, reconcile, remove owned alert and unlink. Quarantine empty resources. No deletes or IAM edits.',
                noPaidUpgrade=True,releaseAuthorized=False)


def verify(row, obj):
    name, body = row['name'], row['body']
    if name=='link':
        require(obj.get('billingEnabled') is True and obj.get('billingAccountName')==body['billingAccountName'])
    elif row['url']==IAM:
        require(obj['uniqueId'] and obj['email']==row['read'].split('/')[-1] and not obj.get('disabled'))
    elif name=='network':
        require(obj['autoCreateSubnetworks'] is False and obj['name']==body['name'])
    elif name=='subnet':
        # Compute v1 returns both API hosts. Keep the entire resource path literal.
        expected=body['network']
        require(expected==NET+'/global/networks/oldx-c2-staging-private-vpc')
        require(obj.get('network') in (expected,expected.replace(
            'https://compute.googleapis.com/', 'https://www.googleapis.com/', 1)))
        require(all(obj.get(k)==v for k,v in body.items() if k!='network'))
    elif row['url'].startswith(STORE):
        cfg=obj['iamConfiguration']
        require(str(obj['projectNumber'])==N and obj['location'].lower()==REG and obj['name']==name
                and cfg['uniformBucketLevelAccess']['enabled'] and cfg['publicAccessPrevention']=='enforced')
    elif row['url'].startswith(SEC):
        require(obj['replication']==body['replication'] and obj['name'].endswith('/'+name))
    elif name=='database':
        require(obj['locationId']==REG and obj['type']=='FIRESTORE_NATIVE')
    elif name=='key':
        require(obj['purpose']=='ASYMMETRIC_SIGN' and all(obj['versionTemplate'][k]==v for k,v in body['versionTemplate'].items()))
    elif name=='auth':
        require(not any(v.get('enabled') for v in obj.get('signIn',{}).values() if isinstance(v,dict)))
    else:
        require(name=='ring' and obj['name'].endswith('/'+body.get('name','oldx-c2-h2-signing')))


def save(path, data):
    with path.open('x') as f:
        json.dump(data,f,sort_keys=True,indent=2)
        f.flush()
        os.fsync(f.fileno())


ORIGINAL='f9ed19b4081236b03d4ea45d6917f4036f849c9ec7c5a28de9ced22c4a8e36b3'
IGM='roles/compute.instanceGroupManagerServiceAgent'
GOOGLE='serviceAccount:'+N+'@cloudservices.gserviceaccount.com'
# https://docs.cloud.google.com/iam/docs/service-agents
PAIRS={IGM:GOOGLE,'roles/containerregistry.ServiceAgent':
       'serviceAccount:service-'+N+'@containerregistry.iam.gserviceaccount.com'}
for role,agent in [('pubsub','gcp-sa-pubsub'),('compute','compute-system'),('run','serverless-robot-prod'),
                   ('firestore','gcp-sa-firestore'),('identitytoolkit','gcp-sa-identitytoolkit'),
                   ('cloudkms','gcp-sa-cloudkms')]:
    PAIRS['roles/'+role+'.serviceAgent']='serviceAccount:service-'+N+'@'+agent+'.iam.gserviceaccount.com'


DEFAULT=N+'-compute@developer.gserviceaccount.com'
EDITOR=['roles/editor','serviceAccount:'+DEFAULT]
POLICY_PIN='b0cdd98ab94744e90ab39a518978841a07f95e0a6a674e4ef7d709072aafafb9'
BASE_ROLES=(IGM,'roles/compute.serviceAgent','roles/run.serviceAgent',
            'roles/containerregistry.ServiceAgent','roles/pubsub.serviceAgent')
LAZY={role:member for role,member in PAIRS.items() if role not in BASE_ROLES}
# Recognized for release review only. Never authorized by setup consent.
RELEASE={'roles/'+name+'.serviceAgent':'serviceAccount:service-'+N+'@gcp-sa-'+name+'.iam.gserviceaccount.com'
         for name in ('artifactregistry','cloudbuild')}


def baseline(actor):
    return sorted([['roles/owner','user:'+actor]]+[[role,PAIRS[role]] for role in BASE_ROLES])


def removal(policy,actor):
    require(policy.get('etag') and len(policy['bindings'])>=7)
    target={'role':EDITOR[0],'members':[EDITOR[1]]}
    require(policy['bindings'].count(target)==1)
    cleaned=dict(policy,bindings=[b for b in policy['bindings'] if b!=target])
    pairs=classify(cleaned,actor)
    require(all(pair in pairs for pair in baseline(actor)))
    return dict(policy=cleaned,updateMask='bindings,etag')


def compare_clean(policy,expected,actor):
    pairs=classify(policy,actor)
    require(policy.get('etag') and all(pair in pairs for pair in classify(expected,actor)))
    require(policy.get('auditConfigs',[])==expected.get('auditConfigs',[]))
    return pairs


def classify(policy,actor):
    pairs=[]
    invalid=False
    for binding in policy['bindings']:
        role=binding['role']
        members=binding['members']
        invalid |= 'condition' in binding or not members
        for member in members:
            known=(role=='roles/owner' and member=='user:'+actor) or (role in PAIRS and PAIRS[role]==member)
            invalid |= not known
            print('PRIVATE',role,member,'MATCH' if known and 'condition' not in binding else 'HOLD')
            pairs.append((role,member))
    print('IAM_SUMMARY',len(pairs),'pairs, recognized provider roles',
          sorted(role for role,member in pairs if PAIRS.get(role)==member),
          'unmatched or conditional',invalid)
    require(not invalid and len(set(pairs))==len(pairs) and ('roles/owner','user:'+actor) in pairs)
    return sorted([list(pair) for pair in pairs])


def checkpoint(folder,record):
    used={}
    def read(name):
        path=folder/name
        require(path.is_file() and not path.is_symlink())
        data=path.read_bytes()
        used[name]=hashlib.sha256(data).hexdigest()
        return json.loads(data)
    old=read('consent.json')
    expected=plan(record,dt.datetime.fromisoformat(old['utc'][0]),Decimal(old['rate']))
    expected['script']=ORIGINAL
    require(old==expected)
    approval=read('approval.json')
    require(approval['sha256']==digest(old) and approval['phrase']=='APPROVE 1-3 AND RECOVERY '+digest(old)[:16])
    link,enable,*remaining=old['requests']
    require(read('link.intent')==link and read('enable.intent')==enable)
    verify(link,read('link.verified'))
    require(read('alert.json')['name']==old['alert'])
    op=read('enable.verified')
    require(op.get('done') is True and 'error' not in op and op['name']==read('enable.response')['name'])
    for service in enable['body']['serviceIds']:
        require(read(service+'.state')==dict(state='ENABLED',name='projects/'+N+'/services/'+service))
    require(not any((folder/(r['name']+suffix)).exists() for r in remaining
                    for suffix in ('.intent','.response','.verified')) and not (folder/'completed').exists())
    policy=read('api-agents.json')
    print('Private API policy',used['api-agents.json'],'bindings',len(policy['bindings']))
    require(used['api-agents.json']==POLICY_PIN and len(policy['bindings'])==7)
    pairs=classify(removal(policy,record['operator'])['policy'],record['operator'])
    require(pairs==baseline(record['operator']))
    print('Retained provider pairs',len(pairs)-1,'matched. Effective access remains gated.')
    if not (folder/'unlinked').is_file():
        print('HOLD missing original UNLINK_VERIFIED. Finish original guarded recovery first.')
        raise ValueError()
    require(read('unlink.intent')==old['unlink'])
    result=read('unlinked')
    require(result.get('projectId')==P and not result.get('billingAccountName')
            and result.get('billingEnabled',False) is False)
    return dict(checkpoint=7668045174,audit=policy.get('auditConfigs',[]),prior=digest(old),journal=digest(used),pairs=pairs,
                recovery=used['unlinked'],priorRate=old['rate'])


def continuation(record,t,rate,evidence):
    packet=plan(record,t,rate)
    packet['requests']=[r for r in packet['requests'] if r['name']!='enable']
    packet['alert']='Step05-7668045174'
    packet['retained']=evidence
    packet['permittedLazyAdditions']=LAZY
    packet['excludedUntilReleaseReview']=RELEASE
    return packet


PREVIOUS='75686f842236957ec3e78eca91fe3cc3de923de4aa8e25594d46dff271dfbcb5'
BACKEND_UID='109566566223624478429'
PRESERVE=('oldx-c2-web-mediator','oldx-c2-private-gateway','oldx-c2-product-backend')
REMAIN=('oldx-c2-kms-reader','oldx-step05-v2-client','oldx-step05-v2-publisher')


def account_uid(row,obj):
    verify(row,obj)
    uid=obj['uniqueId']
    require(obj['projectId']==P and isinstance(uid,str) and uid.isascii() and uid.isdigit())
    require(obj['name'] in ('projects/'+P+'/serviceAccounts/'+obj['email'],
                            'projects/'+P+'/serviceAccounts/'+uid))
    return uid


def resume_checkpoint(prior,record):
    original=checkpoint(prior,record)
    folder=prior/'continue-7668045174'
    hashes={}
    def read(path):
        require(path.is_file() and not path.is_symlink())
        data=path.read_bytes()
        hashes[str(path.relative_to(prior))]=hashlib.sha256(data).hexdigest()
        return json.loads(data)
    def get(name):
        return read(folder/name)
    old=get('consent.json')
    retained=old['retained']
    expected=continuation(record,dt.datetime.fromisoformat(old['utc'][0]),Decimal(old['rate']),retained)
    expected['script']=PREVIOUS
    require(old==expected and old['rate']==original['priorRate'])
    approval=get('approval.json')
    require(approval['sha256']==digest(old) and
            approval['phrase']=='APPROVE REMAINDER 7668045174 AND RECOVERY '+digest(old)[:16])
    change=read(prior/'editor.intent')
    require(change['prior']==original and change['script']==PREVIOUS and change['removeOnly']==EDITOR
            and hashes['editor.intent']==retained['correction'])
    require(read(prior/'editor.approval')['sha256']==digest(change))
    clean=read(prior/'editor.verified')
    require(compare_clean(clean,change['request']['policy'],record['operator'])==retained['pairs'])
    require(retained==dict(original,pairs=retained['pairs'],correction=hashes['editor.intent'],
                           readback=digest(clean)))
    for tag in ('before-relink','after-relink'):
        clean=get(tag+'.json')
        require(classify(clean,record['operator'])==baseline(record['operator'])
                and clean.get('auditConfigs',[])==original['audit'])
    link,*rows=old['requests']
    require(get('link.intent')==link and get('alert.json')['name']==old['alert'])
    verify(link,get('link.verified'))
    identities={}
    for row,name in zip(rows[:3],PRESERVE):
        require(row['name']==name and get(name+'.intent')==row)
        uid=account_uid(row,get(name+'.response'))
        if name==PRESERVE[-1]:
            require(uid==BACKEND_UID)
        else:
            require(account_uid(row,get(name+'.verified'))==uid)
        identities[name]=uid
    require(len(set(identities.values()))==3)
    print('BACKEND_UID_MATCH',BACKEND_UID,'three accounts preserved')
    require(not (folder/'completed').exists() and not any(
        (folder/(row['name']+suffix)).exists() for row in rows[3:]
        for suffix in ('.intent','.response','.verified')))
    if not (folder/'unlinked').is_file():
        print('HOLD original continuation needs UNLINK_VERIFIED')
        raise ValueError()
    require(get('unlink.intent')==old['unlink'])
    result=get('unlinked')
    require(result.get('projectId')==P and not result.get('billingAccountName')
            and result.get('billingEnabled',False) is False)
    return dict(retained,checkpoint=7668508242,accounts=identities,previous=digest(old),
                previousJournal=digest(hashes),lastRecovery=hashes['continue-7668045174/unlinked'])


def remainder(record,t,rate,evidence):
    packet=continuation(record,t,rate,evidence)
    require(tuple(r['name'] for r in packet['requests'][1:4])==PRESERVE)
    packet['requests']=packet['requests'][:1]+packet['requests'][4:]
    packet['alert']='Step05-7668508242'
    return packet


class ReadStatus(ValueError):
    def __init__(self,status):
        self.status=status


class Run:
    def __init__(self, session, folder, packet):
        self.session,self.folder,self.packet=session,folder,packet
        self.deadlines=[dt.datetime.fromisoformat(t) for t in packet['utc']]
        self.deadlines.append(dt.datetime.fromisoformat(packet['recoveryExpiry']))
        self.label='preflight'

    def call(self,url,method='GET',body=None,absent=False,timeout=25):
        opts=dict(timeout=timeout,allow_redirects=False)
        if body is not None:
            opts['json']=body
        r=self.session.request(method,url,**opts)
        if absent:
            require(r.status_code==404)
            return
        if r.status_code not in (200,201,204):
            print('HTTP',r.status_code,self.label)
            if method=='GET':
                raise ReadStatus(r.status_code)
            raise ValueError()
        if method=='POST' and url==AUTH+'/identityPlatform:initializeAuth' and not r.content:
            return {}
        return r.json()

    def observe(self,row,url,pending=None,seconds=180):
        # Only after a successful write acknowledgement. Never retry an existence check.
        end=time.monotonic()+seconds
        for i in range(18):
            self.gate(row['phase'])
            remaining=min(end-time.monotonic(),(self.deadlines[row['phase']]-now()).total_seconds()-30)
            require(remaining>0)
            try:
                obj=self.call(url,timeout=min(25,remaining))
                self.gate(row['phase'])
                require(time.monotonic()<end)
                if pending is None or not pending(obj):
                    return obj
            except ReadStatus as error:
                if error.status not in (404,500,502,503,504):
                    raise
            delay=min(2**i+random.random(),32)
            if i==17 or time.monotonic()+delay>=end or now()+dt.timedelta(seconds=delay+30)>=self.deadlines[row['phase']]:
                break
            time.sleep(delay)
        raise TimeoutError('post-create GET deadline')

    def wait(self,row,result):
        name=row['name']
        if name not in ('network','subnet','database'):
            return result
        compute=name!='database'
        op=result['name']
        if compute:
            require(op and '/' not in op and '?' not in op and '#' not in op)
            url=NET+('/global/operations/' if name=='network' else '/regions/'+REG+'/operations/')+op
        else:
            require(op.startswith(('projects/'+P+'/','projects/'+N+'/')) and '/operations/' in op
                    and not any(c in op for c in ('..','?','#')))
            url='https://firestore.googleapis.com/v1/'+op
        def pending(data):
            require(data['name']==op and 'error' not in data and not data.get('httpErrorStatusCode'))
            if compute:
                require(data['status'] in ('PENDING','RUNNING','DONE'))
                return data['status']!='DONE'
            return data.get('done') is not True
        return self.observe(row,url,pending,300) if pending(result) else result

    def confirm(self,row,result):
        name=row['name']
        done=self.wait(row,result)
        if row['url']==IAM:
            uid=account_uid(row,result)
            require(uid not in self.uids)
        obj=self.observe(row,row['read'])
        verify(row,obj)
        if row['url']==IAM:
            require(account_uid(row,obj)==uid)
            self.uids.add(uid)
        elif name in ('network','subnet'):
            require(obj.get('id') and str(done['targetId'])==str(obj['id']))
        elif name=='database':
            expected='projects/'+P+'/databases/(default)'
            require(obj['name'] in (expected,expected.replace(P,N)))
            if done.get('response',{}).get('uid'):
                require(obj['uid']==done['response']['uid'])
        elif name=='auth':
            require(obj['name'] in ('projects/'+P+'/config','projects/'+N+'/config'))
        elif name!='link':
            require(result['name']==obj['name'])
            if row['url'].startswith(STORE):
                require(result['timeCreated']==obj['timeCreated'])
            else:
                prefix='https://secretmanager.googleapis.com/v1/' if row['url'].startswith(SEC) else 'https://cloudkms.googleapis.com/v1/'
                require(prefix+obj['name'] in (row['read'],row['read'].replace(P,N)))
                require(result['createTime']==obj['createTime'])
        return obj

    def gate(self,n):
        require(self.deadlines[0]<=now()<self.deadlines[n]-dt.timedelta(seconds=30))

    def policy(self):
        return self.call(m['CRM']+':getIamPolicy','POST',{'options':{'requestedPolicyVersion':3}})

    def dependencies(self):
        self.label='default-compute-dependencies'
        sa=IAM+'/'+DEFAULT
        local=self.call(sa+':getIamPolicy','POST',{'options':{'requestedPolicyVersion':3}})
        require(not local.get('bindings'))
        keys=self.call(sa+'/keys?keyTypes=USER_MANAGED&fields=keys(name)')
        require(not keys.get('keys'))
        # Project created Dec 13. Include service enablement as a positive visibility control.
        query=dict(resourceNames=['projects/'+P],pageSize=100,
                   filter=('log_id("cloudaudit.googleapis.com/activity") AND timestamp >= "2026-12-01T00:00:00Z" AND ('
                           'protoPayload.serviceName="serviceusage.googleapis.com" OR '
                           'protoPayload.authenticationInfo.principalEmail="'+DEFAULT+'" OR '
                           'protoPayload.serviceName="run.googleapis.com" OR '
                           'protoPayload.serviceName="cloudbuild.googleapis.com" OR '
                           '(protoPayload.serviceName="compute.googleapis.com" AND '
                           'protoPayload.methodName =~ "(?i)(instances|instancegroups|instancetemplates|machineimages|instanceconfigs)") OR '
                           'protoPayload.methodName =~ "(CreateServiceAccountKey|UploadServiceAccountKey)")'))
        enabled=False
        events=[]
        for _ in range(10):
            page=self.call('https://logging.googleapis.com/v2/entries:list','POST',query)
            for entry in page.get('entries',[]):
                payload=entry['protoPayload']
                method=payload['methodName']
                service=payload['serviceName']
                events.append([entry['timestamp'],service,method])
                if (service!='serviceusage.googleapis.com' or
                        payload.get('authenticationInfo',{}).get('principalEmail')==DEFAULT):
                    print('HOLD dependency event',service,method)
                    raise ValueError()
                enabled |= method.endswith('BatchEnableServices') and not payload.get('status',{}).get('code')
            if not page.get('nextPageToken'):
                break
            query['pageToken']=page['nextPageToken']
        else:
            raise ValueError()
        if not enabled:
            print('HOLD no batch visibility in target activity history')
        require(enabled)
        return dict(noDirectDelegates=True,noUserKeys=True,activity=digest(events),checked=now().isoformat())

    def correct(self,evidence):
        actor=self.packet['actor']
        intent=self.folder/'editor.intent'
        self.label='editor-correction'
        if not intent.exists():
            require(input('Targeted dependency reads only before IAM consent. Type CHECK: ')=='CHECK')
            checks=self.dependencies()
            self.label='editor-correction'
            before=self.policy()
            request=removal(before,actor)
            require(before.get('auditConfigs',[])==evidence['audit'])
            start=now().replace(microsecond=0)
            window(start)
            end=start+dt.timedelta(minutes=10)
            change=dict(actor=actor,project=P,number=N,prior=evidence,checks=checks,script=sha(HERE),
                        start=start.isoformat(),expiry=end.isoformat(),url=m['CRM']+':setIamPolicy',
                        removeOnly=EDITOR,request=request,rollback='Freeze. No automatic Editor restoration.')
            print(json.dumps(change,indent=2))
            print('Confirm no default-account workloads, templates, schedules, builders, external dependencies,')
            print('pending work or delegated issuance. Exclusive control through readback. Stop if uncertain.')
            phrase='REMOVE ONLY DEFAULT EDITOR '+digest(change)[:16]
            require(input('Yasmin only. To approve this one removal type '+phrase+' : ')==phrase)
            require(start<=now()<end-dt.timedelta(seconds=30))
            save(intent,change)
            save(self.folder/'editor.approval',dict(phrase=phrase,utc=now().isoformat(),sha256=digest(change)))
            require(start<=now()<end-dt.timedelta(seconds=30))
            result=self.call(change['url'],'POST',request)
            save(self.folder/'editor.response',result)
            compare_clean(result,request['policy'],actor)
        change=json.loads(intent.read_bytes())
        require(change['prior']==evidence and change['actor']==actor and change['script']==sha(HERE))
        approved=json.loads((self.folder/'editor.approval').read_bytes())
        require(approved['sha256']==digest(change) and approved['phrase']=='REMOVE ONLY DEFAULT EDITOR '+digest(change)[:16])
        readback=self.policy()
        pairs=compare_clean(readback,change['request']['policy'],actor)
        verified=self.folder/'editor.verified'
        if verified.exists():
            compare_clean(readback,json.loads(verified.read_bytes()),actor)
        else:
            save(verified,readback)
        print('EDITOR_REMOVAL_VERIFIED',digest(readback),'No default workload authorized.')
        return dict(evidence,pairs=pairs,correction=sha(intent),readback=digest(readback))

    def agents(self,tag):
        self.label=tag
        policy=self.policy()
        save(self.folder/(tag+'.json'),policy)
        pairs=classify(policy,self.packet['actor'])
        retained=self.packet['retained']
        require('correction' in retained and policy.get('auditConfigs',[])==retained['audit'])
        prior=getattr(self,'seen',retained['pairs'])
        require(all(pair in pairs for pair in prior))
        require(all(pair in prior or LAZY.get(pair[0])==pair[1] for pair in pairs))
        self.seen=pairs
        print('Direct pairs matched. Effective isolation remains gated.')

    def execute(self):
        p=self.packet
        evidence=p['retained']
        require(evidence['checkpoint']==7668508242 and set(evidence['accounts'])==set(PRESERVE)
                and evidence['accounts'][PRESERVE[-1]]==BACKEND_UID and evidence['lastRecovery'])
        self.uids=set(evidence['accounts'].values())
        require(len(self.uids)==3 and tuple(r['name'] for r in p['requests'] if r['url']==IAM)==REMAIN
                and len(p['requests'])==15 and not any(r['name'] in PRESERVE for r in p['requests']))
        require('correction' in p['retained'] and not any(row['url'].startswith(SU) or row['name']=='enable'
                                            for row in p['requests']))
        self.gate(1)
        self.agents('before-relink')
        for row in p['requests']:
            name,n=row['name'],row['phase']
            self.label=name
            print('Phase',n,name,flush=True)
            self.gate(n)
            if name=='link':
                before=self.call(BILL)
                require(not before.get('billingAccountName') and not before.get('billingEnabled'))
                save(self.folder/'before.json',before)
            elif name=='network':
                self.agents('before-network')
                require(input('No unexpected access, gross costs below stop, coverage intact? Type VERIFIED: ')=='VERIFIED')
            if name!='link' and row['read']:
                self.call(row['read'],absent=True)
            save(self.folder/(name+'.intent'),row)
            self.gate(n)
            result=self.call(row['url'],row['method'],row['body'])
            save(self.folder/(name+'.response'),result)
            self.label=name+'-readback'
            obj=self.confirm(row,result)
            save(self.folder/(name+'.verified'),obj)
            if name=='link':
                print('Billing console > Budgets & alerts. Create only',p['alert'],'project',P,
                      'monthly INR',p['grossINR'][1],'exclude all credits, actual 50% and 100%, owner email.')
                print('Verify saved scope, thresholds, recipient and manual monitoring. No API enablement.')
                require(input('Type ALERT VERIFIED after readback: ')=='ALERT VERIFIED')
                save(self.folder/'alert.json',dict(name=p['alert'],verified=now().isoformat()))
                self.agents('after-relink')
            if name=='network':
                networks=self.observe(row,NET+'/global/networks')
                require(not networks.get('nextPageToken'))
                for v in networks['items']:
                    require(v['name']==row['body']['name'] or
                            (v['name']=='default' and v.get('autoCreateSubnetworks') is True))
            if name=='key':
                version=self.observe(row,row['read']+'/cryptoKeyVersions/1',
                                     lambda v:v.get('state')=='PENDING_GENERATION')
                require(version['name']==obj['name']+'/cryptoKeyVersions/1'
                        and version['algorithm']==row['body']['versionTemplate']['algorithm']
                        and version['protectionLevel']=='SOFTWARE' and version['state']=='ENABLED')
                save(self.folder/'version.json',version)
        self.label='final-agents'
        self.agents('final-agents')
        self.gate(3)
        print('Setup readbacks recorded. No release authority. Monitor gross cost and residual KMS storage.')
        require(input('Type MONITORED if coverage and cost remain within consent, else recover: ')=='MONITORED')
        self.gate(3)
        save(self.folder/'completed',dict(utc=now().isoformat()))
        print('SETUP_RECORDED',digest(p),digest({f.name:sha(f) for f in self.folder.iterdir() if f.is_file()}),'OFF. Effective isolation and release still gated.')

    def recover(self):
        self.label='recovery'
        print('Recovery UTC expiry',self.packet['recoveryExpiry'])
        print('STOP. No forward retry. Preserve journal.',self.folder)
        if not (self.folder/'link.intent').exists():
            return
        state=self.call(BILL)
        if not state.get('billingAccountName') and not state.get('billingEnabled'):
            print('Unlinked at readback. Reconcile any pending request and alert.')
            return
        verify(self.packet['requests'][0],state)
        print('Reconcile pending writes and costs. Quarantine empty resources, no deletes.')
        print('Remove only the matching new alert if present:',self.packet['alert'])
        require(input('After confirming attempt ownership, settlement, no dependencies and safe unlink type UNLINK: ')=='UNLINK')
        self.gate(5)
        verify(self.packet['requests'][0],self.call(BILL))
        save(self.folder/'unlink.intent',self.packet['unlink'])
        self.gate(5)
        self.call(BILL,'PUT',{'billingAccountName':''})
        result=self.call(BILL)
        require(not result.get('billingAccountName') and not result.get('billingEnabled'))
        save(self.folder/'unlinked',result)
        print('UNLINK_VERIFIED. Reconcile final charges and retained resources separately.')


def main():
    require(sys.stdin.isatty() and sys.stdout.isatty())
    paths=[f for f in Path.home().glob('step05-review-*/owner.json') if not f.is_symlink() and sha(f)==PIN]
    require(len(paths)==1)
    lock=paths[0].open('rb')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    data=lock.read()
    require(hashlib.sha256(data).hexdigest()==PIN)
    record=json.loads(data)
    require(not record['unbound'] and record['phase1Review']=='READY_FOR_PRIVATE_REVIEW')
    prior=paths[0].parent/'setup'
    require(not (prior/'continue-7667839979').exists())
    folder=prior/'continue-7668508242'
    if not folder.exists():
        evidence=resume_checkpoint(prior,record)
    account,session=m['sdk'](sys.argv[1])
    require(account==record['operator'])
    if folder.exists():
        packet=json.loads((folder/'consent.json').read_bytes())
        require(packet['receipt']==PIN and packet['script']==sha(HERE))
        require(packet==remainder(record,dt.datetime.fromisoformat(packet['utc'][0]),
                                     Decimal(packet['rate']),packet['retained']))
        print('Existing attempt. Recovery only. Never run concurrently.')
        require(input('Confirm first process stopped. Type RECOVER: ')=='RECOVER')
        Run(session,folder,packet).recover()
        return
    require(sha(HERE.parent/'gcrane')==TOOL)
    print('Verified local copy tool',HERE.parent/'gcrane')
    print('Confirm Step05-7668045174 alert removed, cumulative charges included, recovery settled, same trial and conversion.')
    print('Check Compute templates and identity attachment, Run deploy/actAs and token paths,')
    print('registry writes, Pub/Sub push/delegation, Firestore export, Auth and KMS controllers.')
    print('Review all printed agent pairs together. No untrusted IAM writers, delegated selectors,')
    print('VM/MIG/template or workload controllers, impersonation, key or token paths.')
    print('Unknowns stop. No acceptance of effective access, no population or runtime access.')
    require(input('If verified for empty setup only, type RECOVERED AND REVIEWED: ')=='RECOVERED AND REVIEWED')
    packet=remainder(record,now().replace(microsecond=0),Decimal(evidence['priorRate']),evidence)
    print(json.dumps(packet,indent=2))
    print('UTC entries = start, P1/P2/P3 deadlines, setup settlement target. Advance on verified success only.')
    print('Yasmin Parmar only. USD 6 alert, 12 manual stop, 15 ceiling including 3 recovery. No paid upgrade.')
    print('Confirm exclusive control, recovery now, no drift, issuer and private runner feasibility,')
    print('manual cost watch through release or recovery, empty persistent Auth/DB/KMS and residual charges,')
    print('Relink after verified unlink. API batch omitted. Only listed lazy agent additions allowed. No runtime authority accepted.')
    print('Any unexpected authority freezes setup for review. No acceptance or automatic IAM correction.')
    print('No workload grants, releases, signing or activation. Immediate recovery through recoveryExpiry, setup settlement by T+240 minutes.')
    print('Console alert only',packet['alert'],'monthly project gross INR',packet['grossINR'][1],
          '50% and 100% actual, no credits, owner email. Remove only this attempt alert on rollback.')
    phrase='APPROVE REMAINDER 7668508242 AND RECOVERY '+digest(packet)[:16]
    require(input('To authorize this exact packet type '+phrase+' : ')==phrase)
    require(now()<dt.datetime.fromisoformat(packet['utc'][0])+dt.timedelta(minutes=10))
    folder.mkdir(mode=0o700)
    save(folder/'consent.json',packet)
    save(folder/'approval.json',dict(phrase=phrase,sha256=digest(packet),utc=now().isoformat()))
    run=Run(session,folder,packet)
    try:
        run.execute()
    except BaseException as exc:
        print('HOLD',run.label,type(exc).__name__)
        run.recover()
        raise SystemExit(1)


if __name__=='__main__':
    os.umask(0o077)
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        sys.exit('HOLD '+type(exc).__name__+'. If linked, stop and reconcile immediately in Billing console. No blind retry.')
