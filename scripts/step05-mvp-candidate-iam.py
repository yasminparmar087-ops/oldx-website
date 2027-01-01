"""Compile exact temporary pilot policy deltas and guarded inverses.

The CLI is offline. Provider methods require an authorized, journaled Session.
Inputs must be independently authenticated current provider observations.
"""
import copy
import json
import re
import runpy
from datetime import datetime,timedelta,timezone
from pathlib import Path

h=runpy.run_path(str(Path(__file__).with_name('step05-mvp-hosted.py')))
a=h['a']
P,N=a['P'],a['N']
PROJECT='projects/'+P
gate,now=h['gate'],h['now']
ROLES={
    'ObjectGet':('storage.objects.get',),
    'ObjectCreate':('storage.objects.create',),
    'SecretRead':('secretmanager.versions.access',),
    'Invoke':('run.routes.invoke',),
    'Sign':('cloudkms.cryptoKeyVersions.useToSign',),
    'KeyRead':('cloudkms.cryptoKeyVersions.get','cloudkms.cryptoKeyVersions.viewPublicKey'),
    'AuthRead':('firebaseauth.users.get',),
    'Database':('datastore.databases.get','datastore.entities.get','datastore.entities.list',
                'datastore.entities.create','datastore.entities.update','datastore.entities.delete')
}
ACTORS={'reader':'oldx-c2-kms-reader','backend':'oldx-c2-product-backend',
        'gateway':'oldx-c2-private-gateway','mediator':'oldx-c2-web-mediator',
        'client':'oldx-step05-v2-client','publisher':'oldx-step05-v2-publisher'}
SERVICES={'reader':'oldx-c2-kms-reader-h2ah','backend':'oldx-c2-backend-h2ah',
          'gateway':'oldx-c2-gateway-h2ah','mediator':'oldx-c2-mediator-h2ah'}

def member(role):
    return 'serviceAccount:'+ACTORS[role]+'@'+P+'.iam.gserviceaccount.com'

def required(plan):
    t=plan['target']
    gate(t['project']==P and t['number']==N and set(t['uids'])==set(ACTORS)
         and len(set(t['uids'].values()))==6 and all(re.fullmatch('[1-9][0-9]{20}',x) for x in t['uids'].values())
         and re.fullmatch('r[a-f0-9]{24}',t['run']),'IAM_TARGET')
    paths={}
    for label,suffix,pattern in [('activation','v2','step05/activation/[a-f0-9]{32}\\.json'),
                                 ('fixture','fixtures','step05/v2/synthetic/[a-f0-9]{32}\\.webp')]:
        gate(re.fullmatch(pattern,t[label]) is not None,'IAM_OBJECT')
        paths[label]='projects/_/buckets/'+P+'-step05-'+suffix+'-'+N+'/objects/'+t[label]
    key=PROJECT+'/locations/asia-south1/keyRings/oldx-c2-h2-signing/cryptoKeys/oldx-c2-attestation-rs256'
    groups=[]
    def add(actor,kind,resource,policy=None,condition=None):
        groups.append(dict(actor=actor,kind=kind,resource=resource,policy=policy or resource,
                           condition=condition))
    for name,obj in paths.items():
        bucket=obj.split('/objects/',1)[0]
        add('publisher','ObjectCreate',obj,bucket,obj)
    for role in SERVICES:
        obj=paths['activation']
        add(role,'ObjectGet',obj,obj.split('/objects/',1)[0],obj)
        for secret in ['config','trust']+(['cursor'] if role=='backend' else []):
            add(role,'SecretRead',PROJECT+'/secrets/oldx-step05-v2-'+secret)
    obj=paths['fixture']
    add('backend','ObjectGet',obj,obj.split('/objects/',1)[0],obj)
    for actor,service in [('client','mediator'),('mediator','gateway'),('gateway','backend'),
                          ('gateway','reader'),('backend','reader'),('mediator','backend'),('reader','backend')]:
        add(actor,'Invoke',PROJECT+'/locations/asia-south1/services/'+SERVICES[service])
    add('gateway','Sign',key)
    add('reader','KeyRead',key)
    edges={(t['uids'][g['actor']],p,g['resource']) for g in groups for p in ROLES[g['kind']]}
    supplied=[tuple(v) for v in plan['rights']]
    gate(len(edges)==len(supplied)==26 and set(supplied)==edges,'IAM_CONTRACT')
    for actor in ('mediator','backend'):
        add(actor,'AuthRead',PROJECT)
    add('backend','Database',PROJECT+'/databases/(default)',PROJECT,PROJECT+'/databases/(default)')
    return groups

def endpoint(resource):
    if resource==PROJECT:
        url=a['CRM']
        return dict(read=url+':getIamPolicy',readMethod='POST',readBody={'options':{'requestedPolicyVersion':3}},
                    write=url+':setIamPolicy',writeMethod='POST')
    if resource.startswith('projects/_/buckets/'):
        name=resource.split('/')[-1]
        url='https://storage.googleapis.com/storage/v1/b/'+name+'/iam'
        return dict(read=url+'?optionsRequestedPolicyVersion=3',readMethod='GET',readBody=None,
                    write=url,writeMethod='PUT')
    if '/secrets/' in resource:
        url='https://secretmanager.googleapis.com/v1/'+resource
    elif '/cryptoKeys/' in resource:
        url='https://cloudkms.googleapis.com/v1/'+resource
    else:
        gate('/services/' in resource,'IAM_ENDPOINT')
        url='https://run.googleapis.com/v2/'+resource
    return dict(read=url+':getIamPolicy?options.requestedPolicyVersion=3',readMethod='GET',readBody=None,
                write=url+':setIamPolicy',writeMethod='POST')

def role_requirements(*,attempt=None,original_packet=False):
    # The immutable build packet uses the unsuffixed permission template.
    gate(attempt is None or (not original_packet and isinstance(attempt,str)
         and re.fullmatch('[0-9a-f]{32}',attempt)),'ROLE_ATTEMPT')
    prefix='Step05Pilot'+(attempt or '')
    return {kind:dict(suggestedRole=('roles/run.servicesInvoker' if kind=='Invoke'
                                    else PROJECT+'/roles/'+prefix+kind),
                       permissions=sorted(perms)) for kind,perms in ROLES.items()}

def validate_roles(definitions):
    gate(set(definitions)==set(ROLES),'IAM_ROLE_COVERAGE')
    names={}
    for kind,obj in definitions.items():
        name=obj['name']
        gate(re.fullmatch(r'roles/[A-Za-z0-9_.]+|'+re.escape(PROJECT)+r'/roles/[A-Za-z0-9_.]+',name)
             and obj.get('deleted',False) is False and obj.get('stage') in ('GA','BETA')
             and sorted(obj['includedPermissions'])==sorted(ROLES[kind]),'IAM_ROLE_DRIFT')
        names[kind]=name
    return names

def normalized(policy):
    # Compare semantically irrelevant member/binding ordering only.
    p=copy.deepcopy(policy)
    p.pop('etag',None)
    p.setdefault('bindings',[])
    for row in p['bindings']:
        row['members']=sorted(row['members'])
    p['bindings'].sort(key=lambda v:json.dumps(v,sort_keys=True))
    return p

def compile_changes(plan,policies,definitions,start,expiry):
    gate(start.tzinfo is not None and expiry.tzinfo is not None
         and start<expiry<=start+timedelta(hours=5)
         and expiry>now(),'IAM_WINDOW')
    begin=start.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')
    end=expiry.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')
    gate(start.microsecond==expiry.microsecond==0,'IAM_WINDOW_PRECISION')
    groups=required(plan)
    names=validate_roles(definitions)
    resources={g['policy'] for g in groups}
    gate(set(policies)==resources,'IAM_POLICY_COVERAGE')
    actors={member(k) for k in ACTORS}
    result={}
    for res in sorted(resources):
        before=copy.deepcopy(policies[res])
        gate(before.get('etag') and before.get('version',1) in (1,3)
             and isinstance(before.get('bindings',[]),list),'IAM_PREIMAGE')
        gate(all(not actors.intersection(b['members']) for b in before.get('bindings',[])),
             'IAM_EXISTING_ACTOR_REVIEW')
        grouped={}
        for g in groups:
            if g['policy']!=res:
                continue
            expr="request.time >= timestamp('"+begin+"') && request.time < timestamp('"+end+"')"
            if g['condition']:
                expr+=' && resource.name == '+json.dumps(g['condition'])
            grouped.setdefault((names[g['kind']],expr,g['kind']),set()).add(member(g['actor']))
        added=[dict(role=name,members=sorted(members),condition=dict(
            title='Step05Pilot_'+plan['target']['run']+'_'+kind,expression=expr))
            for (name,expr,kind),members in sorted(grouped.items())]
        gate(not any(b.get('condition',{}).get('title','').startswith('Step05Pilot_'+plan['target']['run'])
                     for b in before.get('bindings',[])),'IAM_PILOT_COLLISION')
        after=dict(copy.deepcopy(before),version=3,bindings=before.get('bindings',[])+added)
        api=endpoint(res)
        result[res]=dict(api=api,before=before,after=after,added=added,
                         writeBody=after if api['writeMethod']=='PUT' else {'policy':after})
    return result

def verify_postimage(change,observed):
    gate(observed.get('etag') and observed['etag']!=change['before']['etag']
         and normalized(observed)==normalized(change['after']),'IAM_POSTIMAGE_DRIFT')
    return observed['etag']

def inverse(change,postimage,current):
    verify_postimage(change,postimage)
    gate(current.get('etag')==postimage['etag'] and normalized(current)==normalized(postimage),
         'IAM_CONCURRENT_CHANGE')
    # Keep the provider's current ETag, remove only this exact approved delta.
    before=copy.deepcopy(change['before'])
    before['etag']=current['etag']
    before['version']=3
    before.setdefault('bindings',[])
    return before if change['api']['writeMethod']=='PUT' else {'policy':before}


# Integration helpers for a future consent-bound candidate runner.
# The caller must bind the compiled changes, current
# effective-access review, role definitions and recovery scope to fresh consent.
def policy_read(session,change):
    api=change['api']
    return session.call(api['read'],api['readMethod'],api['readBody'])

def same_policy(a,b):
    return a.get('etag')==b.get('etag') and bool(a.get('etag')) and normalized(a)==normalized(b)

def restored_policy(before,after):
    # IAM may omit version or report v1 when no conditional bindings remain.
    x,y=normalized(before),normalized(after)
    if not any('condition' in b for b in x['bindings']+y['bindings']):
        if x.get('version',1) in (1,3) and y.get('version',1) in (1,3):
            x.pop('version',None)
            y.pop('version',None)
    return x==y

def approved_changes(plan,policies,definitions,start,expiry,expected_sha):
    changes=compile_changes(plan,policies,definitions,start,expiry)
    gate(re.fullmatch('[a-f0-9]{64}',expected_sha) is not None
         and h['sha'](h['encode'](changes))==expected_sha,'IAM_APPROVAL_DRIFT')
    return changes

def apply_policies(session,changes,approved_sha,stop):
    gate(h['sha'](h['encode'](changes))==approved_sha,'IAM_APPROVAL_DRIFT')
    gate(now()+timedelta(seconds=45)<stop,'IAM_WRITE_WINDOW')
    for i,(resource,change) in enumerate(sorted(changes.items())):
        label='candidate-iam-%02d'%i
        gate(change['api']==endpoint(resource),'IAM_API_DRIFT')
        gate(not (session.out/(label+'.intent')).exists(),'IAM_NO_REPLAY')
        gate(now()+timedelta(seconds=45)<stop,'IAM_WRITE_WINDOW')
        current=policy_read(session,change)
        gate(same_policy(current,change['before']),'IAM_PREIMAGE_DRIFT')
        api=change['api']
        try:
            returned=session.write(label,api['write'],api['writeMethod'],change['writeBody'])
        except Exception as exc:
            # Never resubmit a timed-out mutation. Only an exact new postimage
            # can establish its outcome. Otherwise leave the intent for recovery.
            if type(exc).__name__ not in ('ReadTimeout','TimeoutError'):raise
            returned=policy_read(session,change)
            verify_postimage(change,returned)
            h['save'](session.out/(label+'.reconciled'),returned)
        verify_postimage(change,returned)
        readback=policy_read(session,change)
        gate(same_policy(returned,readback),'IAM_READBACK_DRIFT')
        h['save'](session.out/(label+'.verified'),readback)

def restore_policies(session,changes,approved_sha,recover_by):
    # Return unresolved resources, never call unverified outcomes PASS.
    # Continue recovery for independent resources even if one is ambiguous.
    gate(h['sha'](h['encode'](changes))==approved_sha,'IAM_APPROVAL_DRIFT')
    unresolved=[]
    for i,(resource,change) in reversed(list(enumerate(sorted(changes.items())))):
        label='candidate-iam-%02d'%i
        path=session.out
        if not (path/(label+'.intent')).exists():
            continue
        try:
            gate(change['api']==endpoint(resource),'IAM_API_DRIFT')
            gate(now()+timedelta(seconds=45)<recover_by,'IAM_RECOVERY_WINDOW')
            api=change['api']
            intent=json.loads((path/(label+'.intent')).read_bytes())
            gate(intent['url']==api['write'] and intent['method']==api['writeMethod']
                 and intent['body']==change['writeBody'],'IAM_INTENT_DRIFT')
            current=policy_read(session,change)
            if (path/(label+'-undo.intent')).exists():
                # No replay of an uncertain inverse. Only verify restoration.
                gate(restored_policy(change['before'],current),'IAM_UNDO_UNRESOLVED')
                if not (path/(label+'.restored')).exists():
                    h['save'](path/(label+'.restored'),current)
                continue
            receipt=path/(label+'.response')
            if not receipt.exists():receipt=path/(label+'.reconciled')
            if not receipt.exists():
                gate(same_policy(change['before'],current),'IAM_WRITE_UNRESOLVED')
                if not (path/(label+'.noeffect')).exists():
                    h['save'](path/(label+'.noeffect'),current)
                continue
            post=json.loads(receipt.read_bytes())
            body=inverse(change,post,current)
            try:returned=session.write(label+'-undo',api['write'],api['writeMethod'],body)
            except Exception as exc:
                if type(exc).__name__ not in ('ReadTimeout','TimeoutError'):raise
                returned=policy_read(session,change)
            gate(restored_policy(change['before'],returned),'IAM_INVERSE_RESPONSE')
            final=policy_read(session,change)
            gate(same_policy(returned,final) and restored_policy(change['before'],final),'IAM_INVERSE_READBACK')
            h['save'](path/(label+'.restored'),final)
        except Exception as exc:
            unresolved.append(dict(resource=resource,reason=str(exc) if re.fullmatch(
                '[A-Z_0-9]{2,64}',str(exc)) else type(exc).__name__))
    return unresolved


def role_create_requests(support, existing, *, attempt=None):
    """Prepare only missing definitions, based on current authenticated inventory.

    support: permission -> explicit normalized provider custom-role support.
    existing: suggested role name -> authenticated Role, or None for confirmed absence.
    No calls here and no inference of absence from a denied read.
    """
    wanted=role_requirements(attempt=attempt)
    gate(set(existing)=={x['suggestedRole'] for x in wanted.values()},'ROLE_INVENTORY')
    result={}
    for kind,row in wanted.items():
        name=row['suggestedRole']
        actual=existing[name]
        if actual is not None:
            gate(attempt is None or kind=='Invoke','ROLE_ID_OCCUPIED')
            gate(actual['name']==name and actual.get('deleted',False) is False
                 and actual.get('stage') in ('GA','BETA')
                 and sorted(actual['includedPermissions'])==row['permissions'],'IAM_ROLE_DRIFT')
            continue
        gate(kind!='Invoke' and all(support.get(p)=='SUPPORTED' for p in row['permissions']),
             'CUSTOM_ROLE_SUPPORT')
        rid=name.rsplit('/',1)[1]
        result[kind]=dict(url='https://iam.googleapis.com/v1/'+PROJECT+'/roles',method='POST',
            body=dict(roleId=rid,role=dict(title=rid,description='Bajuto isolated Step05 pilot',
                includedPermissions=row['permissions'],stage='GA')))
    return result

def probe_job(plan,actor,mode,deadline,objects=None,publication=None):
    """Prepare a single actor-specific Job spec using an existing verified image.

    Same Job ID may only be reused after its previous execution settles and
    ownership/readback is verified. This helper does not create/run/patch Jobs.
    """
    required(plan)
    gate(actor in ACTORS and ((mode=='off-health' and actor!='publisher') or
         (mode=='storage-read' and actor!='client') or
         (mode in ('fixture-create','activation-create') and actor=='publisher') or
         (mode=='denied-create' and actor=='client')), 'PROBE_ACTOR')
    gate(deadline.tzinfo is not None and now()<deadline<=now()+timedelta(minutes=20),'PROBE_WINDOW')
    if mode=='storage-read':
        gate(isinstance(objects,dict) and set(objects)=={'activation','fixture'} and all(
            set(v)=={'generation','sha256'} and re.fullmatch('[1-9][0-9]{0,19}',v['generation'])
            and re.fullmatch('[a-f0-9]{64}',v['sha256']) for v in objects.values()),'PROBE_OBJECTS')
    else:
        gate(objects is None,'PROBE_OBJECTS')
    if mode in ('fixture-create','activation-create'):
        import base64
        gate(isinstance(publication,dict) and set(publication)=={'base64','sha256'} and
             isinstance(publication['base64'],str) and len(publication['base64'])<=43692 and
             re.fullmatch('[a-f0-9]{64}',publication['sha256']),'PROBE_PUBLICATION')
        raw=base64.b64decode(publication['base64'],validate=True)
        gate(0<len(raw)<=32768 and base64.b64encode(raw).decode()==publication['base64'] and
             h['sha'](raw)==publication['sha256'],'PROBE_PUBLICATION_BYTES')
        if mode=='fixture-create':
            gate(publication['sha256']=='22c3689729df208a89f4f7a2a845a8529578b3aba4f4ebda1bc3c9b95088e67c','FIXTURE_PIN')
    else:
        gate(publication is None,'PROBE_PUBLICATION')
    spec=h['corrected'](plan)['privateOff']['reader']['spec']['template']
    container,=spec['spec']['containers']
    image=container['image']
    gate(re.fullmatch(r'asia-south1-docker\.pkg\.dev/'+P+'/'+P+
        r'-images/oldx-c2-kms-reader@sha256:[a-f0-9]{64}',image) is not None,'PROBE_IMAGE')
    network=h['canonical_network'](spec['metadata']['annotations'][h['ANNOTATION']])[0]
    gate(spec['metadata']['annotations']['run.googleapis.com/vpc-access-egress']=='all-traffic','PROBE_EGRESS')
    source=Path(__file__).with_name('step05-mvp-private-probe.mjs').read_text()
    script=source+"\ntry { console.log(JSON.stringify(await probe(JSON.parse(process.argv[1])))); } catch (e) { console.error('PROBE_HOLD '+(/^[A-Z_0-9]+$/.test(e.message)?e.message:'FAILED')); process.exitCode=1; }\n"
    payload=dict(actor=actor,target=plan['target'],mode=mode,deadline=int(deadline.timestamp()*1000),objects=objects,publication=publication)
    jobid='step05-probe-'+plan['target']['run']
    parent=PROJECT+'/locations/asia-south1'
    body=dict(labels={'step05-pilot':plan['target']['run']},
        template=dict(taskCount=1,parallelism=1,template=dict(
            serviceAccount=member(actor).split(':',1)[1],maxRetries=0,timeout='120s',
            vpcAccess=dict(egress='ALL_TRAFFIC',networkInterfaces=[dict(network=network['network'],
                subnetwork=network['subnetwork'])]),
            containers=[dict(image=image,command=['/nodejs/bin/node'],
                args=['--input-type=module','-e',script,'--',json.dumps(payload,separators=(',',':'))],
                resources=dict(limits=dict(cpu='1',memory='512Mi')))])))
    return dict(name=parent+'/jobs/'+jobid,createUrl='https://run.googleapis.com/v2/'+parent+'/jobs?jobId='+jobid,
        body=body,actor=actor,mode=mode,probeSha256=h['sha'](source.encode()),executionAllowed=False)


# Integrate the existing fixed probe specification with the existing journaled
# Session transport. The enclosing candidate runner must establish fresh
# operational approval, verified roles and projected/effective access first.
# No CLI entrypoint or automatic execution.
RUN_V2='https://run.googleapis.com/v2/'
JOB_ROOT=PROJECT+'/locations/asia-south1/jobs/'

def job_name(name):
    gate(isinstance(name,str),'JOB_NAME')
    name=name.replace('projects/'+N+'/',PROJECT+'/',1)
    gate(re.fullmatch(re.escape(JOB_ROOT)+r'step05-probe-r[a-f0-9]{24}',name),'JOB_NAME')
    return name

def task_matches(want,got):
    gate(got.get('serviceAccount')==want['serviceAccount']
         and got.get('maxRetries')==0 and got.get('timeout')==want['timeout']
         and not got.get('volumes'),'JOB_TASK')
    wc,=want['containers']
    gc,=got['containers']
    gate(all(gc.get(k)==wc[k] for k in ('image','command','args'))
         and not gc.get('env') and not gc.get('volumeMounts')
         and gc.get('resources',{}).get('limits')==wc['resources']['limits'],'JOB_CONTAINER')
    wv,gv=want['vpcAccess'],got['vpcAccess']
    gate(gv.get('egress')=='ALL_TRAFFIC' and not gv.get('connector'),'JOB_VPC')
    def network(v):
        row,=v['networkInterfaces']
        gate(not row.get('tags'),'JOB_NETWORK_TAGS')
        return h['canonical_network'](json.dumps({} if not row else
            [{k:row[k] for k in ('network','subnetwork')}]))
    gate(network(wv)==network(gv),'JOB_NETWORK')

def job_readback(request,live,uid=None):
    gate(job_name(live['name'])==job_name(request['name']) and live.get('uid') and
         (uid is None or live['uid']==uid) and live.get('etag') and
         not live.get('deleteTime') and not live.get('reconciling') and
         live.get('generation')==live.get('observedGeneration') and
         live.get('terminalCondition',{}).get('state')=='CONDITION_SUCCEEDED','JOB_DRIFT')
    gate(all(live.get('labels',{}).get(k)==v for k,v in request['body']['labels'].items()),'JOB_LABEL')
    template=live['template']
    gate(template.get('taskCount')==template.get('parallelism')==1,'JOB_COUNT')
    task_matches(request['body']['template']['template'],template['template'])
    return live

def execution_reference(root,ref,full):
    # The Job's latestCreatedExecution can be a local ID. Never resolve a
    # foreign path by suffix: anchor the full name to this exact parent.
    root=job_name(root)
    if not isinstance(full,str) or not isinstance(ref,str):return False
    canonical=full.replace('projects/'+N+'/',PROJECT+'/',1)
    return bool(re.fullmatch(re.escape(root)+r'/executions/[a-z0-9-]+',canonical)) and (
        ref==canonical.rsplit('/',1)[1] or ref.replace('projects/'+N+'/',PROJECT+'/',1)==canonical)

def execution_task(request,execution,job):
    root=job_name(request['name'])
    gate(execution_reference(root,execution['name'],execution['name']) and
         (execution['job']==root.rsplit('/',1)[1] or job_name(execution['job'])==root),'JOB_PARENT')
    task=execution['template']
    if 'vpcAccess' not in task:
        # The Execution projection omits Direct VPC. Require the exact
        # validated Job snapshot that identifies this execution.
        parent=job_readback(request,job)
        gate(execution_reference(root,parent['latestCreatedExecution']['name'],execution['name']),
             'JOB_NETWORK_PARENT')
        task=dict(task,vpcAccess=parent['template']['template']['vpcAccess'])
    task_matches(request['body']['template']['template'],task)

def execution_readback(request,execution,job=None):
    root=job_name(request['name'])
    name=execution['name'].replace('projects/'+N+'/',PROJECT+'/',1)
    gate(re.fullmatch(re.escape(root)+r'/executions/[a-z0-9-]+',name) and
         execution.get('uid') and
         execution.get('taskCount')==execution.get('parallelism')==1 and
         execution.get('completionTime') and not execution.get('reconciling') and
         execution.get('runningCount',0)==0 and execution.get('retriedCount',0)==0
         and execution.get('succeededCount',0)==1 and execution.get('failedCount',0)==0
         and execution.get('cancelledCount',0)==0,'JOB_EXECUTION_HOLD')
    execution_task(request,execution,job)
    return execution

def probe_read(session,until,url,*args):
    # Bound even the transport's internal retries by the probe deadline.
    read=getattr(type(session),'probe_read',None)
    return read(session,until,url,*args) if read else session.call(url,*args)

def poll_operation(session,name,until):
    import time
    reply=probe_read(session,until,RUN_V2+name)
    h['save'](session.out/('job-poll-'+str(time.time_ns())),reply)
    gate(reply['name']==name,'JOB_OPERATION_DRIFT')
    return reply

def job_operation(session,operation,until):
    """Read-only continuation from the original journaled .response."""
    import time
    name=operation['name']
    gate(re.fullmatch(r'projects/(?:'+P+'|'+N+r')/locations/asia-south1/operations/[A-Za-z0-9._-]+',name),
         'JOB_OPERATION_SCOPE')
    delay=3
    while not operation.get('done'):
        remaining=(until-now()).total_seconds()-22
        gate(remaining>0,'JOB_OPERATION_PENDING')
        time.sleep(min(delay,remaining))
        gate(now()+timedelta(seconds=20)<until,'JOB_OPERATION_PENDING')
        operation=poll_operation(session,name,until)
        delay=min(15,delay*2)
    gate('error' not in operation and 'response' in operation,'JOB_OPERATION_FAILED')
    return operation['response']

def job_write(session,label,url,method,body,until):
    gate(re.fullmatch(r'probe-[0-9]{2}-(create|patch|run|cancel|delete)',label)
         and not (session.out/(label+'.intent')).exists(),'JOB_NO_REPLAY')
    gate(now()+timedelta(seconds=30)<until,'JOB_WINDOW')
    return job_operation(session,session.write(label,url,method,body),until)

def run_probe_job(session,request,request_sha,index,until,previous=None,*,started=None):
    """Run one exact approved probe, never repeat a journaled mutation.

    previous is a prior successful owned Job + execution receipt for the same
    Job ID. The enclosing runner must authenticate its origin and hash.
    Returned execution success is NOT a functional/Storage evidence PASS.
    """
    gate(h['sha'](h['encode'](request))==request_sha and type(index)==int and 0<=index<99
         and request.get('executionAllowed') is False,'JOB_APPROVAL_DRIFT')
    name=job_name(request['name'])
    url=RUN_V2+name
    prefix='probe-%02d-'%index
    if previous is None:
        gate(request['createUrl']==RUN_V2+name.rsplit('/',1)[0]+'?jobId='+name.rsplit('/',1)[1],
             'JOB_CREATE_SCOPE')
        try:
            session.call(url)
        except ValueError as exc:
            gate(str(exc)=='CONTROL_HTTP_404','JOB_ABSENCE')
        else:
            raise ValueError('JOB_COLLISION')
        result=job_write(session,prefix+'create',request['createUrl'],'POST',request['body'],until)
        live=job_readback(request,session.call(url),result['uid'])
        gate(not live.get('latestCreatedExecution') and int(live.get('executionCount',0))==0,'JOB_UNEXPECTED_EXECUTION')
    else:
        old=previous['request']
        prior=previous['job']
        execution=execution_readback(old,previous['execution'],previous['job'])
        before=job_readback(old,session.call(url),prior['uid'])
        gate(before['etag']==prior['etag'] and
             execution_reference(name,before.get('latestCreatedExecution',{}).get('name'),execution['name']) and
             before['latestCreatedExecution'].get('completionTime') and
             not before.get('reconciling'),'JOB_PRIOR_PENDING')
        # Read the exact previous execution again before changing identity.
        gate(execution_readback(old,session.call(RUN_V2+execution['name']),before)['uid']==execution['uid'],
             'JOB_EXECUTION_REPLACED')
        body=dict(copy.deepcopy(request['body']),name=name,etag=before['etag'])
        result=job_write(session,prefix+'patch',url+'?allowMissing=false','PATCH',body,until)
        live=job_readback(request,session.call(url),prior['uid'])
        gate(result['uid']==live['uid'] and live['etag']!=before['etag'] and
             live.get('executionCount')==before.get('executionCount') and
             live.get('latestCreatedExecution')==before.get('latestCreatedExecution'),'JOB_PATCH_DRIFT')
    h['save'](session.out/(prefix+'ready'),live)
    # No execution overrides: only the exact read-back Job spec is run.
    gate(now()+timedelta(seconds=30)<until and not (session.out/(prefix+'run.intent')).exists(),'JOB_RUN_WINDOW')
    operation=session.write(prefix+'run',url+':run','POST',dict(etag=live['etag']))
    if started is not None:
        gate(request['mode']=='journey' and request['actor']=='client','CLIENT_JOB')
        started(operation,live)
    # Bind even a failed operation to the provider's exact Execution, when
    # available. A latest execution alone does not prove ownership.
    result=job_operation(session,operation,until)
    ename=result['name']
    gate(re.fullmatch(re.escape(name)+r'/executions/[a-z0-9-]+',
         ename.replace('projects/'+N+'/',PROJECT+'/',1)),'JOB_EXECUTION_SCOPE')
    after=job_readback(request,session.call(url),live['uid'])
    gate(after['generation']==live['generation'] and int(after['executionCount'])==int(live.get('executionCount',0))+1 and
         execution_reference(name,after.get('latestCreatedExecution',{}).get('name'),ename) and
         after['latestCreatedExecution'].get('completionTime'),'JOB_EXECUTION_DRIFT')
    observed=execution_readback(request,session.call(RUN_V2+ename),after)
    gate(observed['uid']==result['uid'] and observed['name']==ename,'JOB_EXECUTION_REPLACED')
    receipt=dict(request=request,job=after,execution=observed,
                 executionSucceeded=True,probeResultsVerified=False)
    h['save'](session.out/(prefix+'settled'),receipt)
    return receipt

def retire_probe_job(session,previous,index,until):
    """Delete only the same owned Job after its known successful execution settled."""
    gate(type(index)==int and 0<=index<99,'JOB_INDEX')
    request=previous['request']
    execution=execution_readback(request,previous['execution'],previous['job'])
    name=job_name(request['name'])
    url=RUN_V2+name
    live=job_readback(request,session.call(url),previous['job']['uid'])
    gate(live['etag']==previous['job']['etag'] and
         execution_reference(name,live.get('latestCreatedExecution',{}).get('name'),execution['name']) and
         live['latestCreatedExecution'].get('completionTime'),'JOB_RETIRE_DRIFT')
    current=execution_readback(request,session.call(RUN_V2+execution['name']),live)
    gate(current['uid']==execution['uid'],'JOB_EXECUTION_REPLACED')
    delete_settled_job(session,live,index,until)

def delete_settled_job(session,live,index,until):
    from urllib.parse import quote
    url=RUN_V2+job_name(live['name'])
    result=job_write(session,'probe-%02d-delete'%index,url+'?etag='+quote(live['etag'],safe=''),
                     'DELETE',None,until)
    gate(result['uid']==live['uid'] and result.get('deleteTime'),'JOB_DELETE_DRIFT')
    try:
        current=session.call(url)
    except ValueError as exc:
        gate(str(exc)=='CONTROL_HTTP_404','JOB_DELETE_UNVERIFIED')
    else:
        gate(current.get('uid')==live['uid'] and current.get('deleteTime'),'JOB_DELETE_UNVERIFIED')
    h['save'](session.out/('probe-%02d-retired'%index),dict(uid=live['uid'],deleted=True))


def probe_cases(target,actor,mode):
    """Exact expected results from the existing fixed probe modes."""
    if mode=='off-health':
        routes={'client':['mediator'],'mediator':['gateway','backend'],
                'gateway':['backend','reader'],'backend':['reader'],'reader':['backend']}
        return {(r,'OFF') for r in routes[actor]}
    base={k:'projects/_/buckets/'+P+'-step05-'+suffix+'-'+N
          for k,suffix in [('activation','v2'),('fixture','fixtures')]}
    obj={k:base[k]+'/objects/'+target[k] for k in base}
    if mode=='fixture-create':
        return {('storage.objects.create',obj['fixture'],'OK')}
    if mode=='activation-create':
        return {('storage.objects.create',obj['activation'],'OK')}
    if mode=='denied-create':
        return {('storage.objects.create',obj['fixture']+'.denial-probe','PERMISSION_DENIED')}
    gate(mode=='storage-read','PROBE_RESULT_MODE')
    rows=set()
    if actor in SERVICES:
        rows.add(('storage.objects.get',obj['activation'],'OK'))
    if actor=='backend':
        rows.add(('storage.objects.get',obj['fixture'],'OK'))
        for k in base:
            rows.add(('storage.objects.get',obj[k]+'.sibling','PERMISSION_DENIED'))
            rows.add(('storage.objects.list',base[k],'PERMISSION_DENIED'))
    if actor=='gateway':
        rows.add(('storage.objects.get',obj['fixture'],'PERMISSION_DENIED'))
    if actor=='publisher':
        rows.add(('storage.objects.get',obj['activation'],'PERMISSION_DENIED'))
    return rows

def probe_log_request(settled):
    request=settled['request']
    execution=execution_readback(request,settled['execution'],settled['job'])
    job=job_name(request['name']).rsplit('/',1)[1]
    name=execution['name'].rsplit('/',1)[1]
    gate(re.fullmatch('[a-z0-9-]+',name) and name.startswith(job+'-'),'PROBE_LOG_NAME')
    log='projects/'+P+'/logs/run.googleapis.com%2Fstdout'
    filt=' AND '.join([
        'resource.type="cloud_run_job"','resource.labels.project_id="'+P+'"',
        'resource.labels.location="asia-south1"','resource.labels.job_name="'+job+'"',
        'labels."run.googleapis.com/execution_name"="'+name+'"','labels."run.googleapis.com/task_index"="0"',
        'labels."run.googleapis.com/task_attempt"="0"','logName="'+log+'"'])
    # Bound the scan to the owned execution. Logging can return empty
    # continuation pages even when the first page has the only row.
    if execution.get('createTime'):
        start=datetime.fromisoformat(execution['createTime'].replace('Z','+00:00'))
        end=datetime.fromisoformat(execution['completionTime'].replace('Z','+00:00'))
        gate(start<=end,'PROBE_LOG_WINDOW')
        filt+=' AND timestamp>="'+(start-timedelta(minutes=1)).isoformat()+'"'
        filt+=' AND timestamp<="'+(end+timedelta(minutes=1)).isoformat()+'"'
    return dict(resourceNames=[PROJECT],filter=filt,pageSize=20,orderBy='timestamp desc')

def verify_probe_log(settled,response):
    request=settled['request']
    execution=execution_readback(request,settled['execution'],settled['job'])
    gate(not response.get('nextPageToken') and len(response.get('entries',[]))==1,'PROBE_LOG_COVERAGE')
    entry=response['entries'][0]
    job=job_name(request['name']).rsplit('/',1)[1]
    name=execution['name'].rsplit('/',1)[1]
    labels=entry['labels']
    gate(entry['resource']['type']=='cloud_run_job' and all(
        entry['resource']['labels'].get(k)==v for k,v in
        {'project_id':P,'location':'asia-south1','job_name':job}.items()) and
        labels.get('run.googleapis.com/execution_name')==name and labels.get('run.googleapis.com/task_index')=='0' and
        labels.get('run.googleapis.com/task_attempt')=='0' and entry['logName']=='projects/'+P+'/logs/run.googleapis.com%2Fstdout'
        and entry.get('insertId'),'PROBE_LOG_IDENTITY')
    task=request['body']['template']['template']
    payload=json.loads(task['containers'][0]['args'][-1])
    actor,mode,target=payload['actor'],payload['mode'],payload['target']
    gate(actor==request['actor'] and mode==request['mode'] and target['project']==P and target['number']==N,
         'PROBE_RESULT_SCOPE')
    gate(bool('jsonPayload' in entry)!=bool('textPayload' in entry),'PROBE_LOG_PAYLOAD')
    result=entry['jsonPayload'] if 'jsonPayload' in entry else json.loads(entry['textPayload'])
    gate(set(result)=={'actor','subject','mode','rows','writeProbesRun','journeyRun','independentObservationRequired'}
         and result['actor']==actor and result['subject']==target['uids'][actor] and result['mode']==mode
         and result['journeyRun'] is False and result['independentObservationRequired'] is True
         and result['writeProbesRun']==(mode in ('fixture-create','activation-create','denied-create')),
         'PROBE_RESULT_IDENTITY')
    wanted=probe_cases(target,actor,mode)
    gate(isinstance(result['rows'],list) and len(result['rows'])==len(wanted) and wanted,'PROBE_RESULT_COVERAGE')
    for row in result['rows']:
        gate(re.fullmatch('[a-f0-9]{64}',row['sha256']),'PROBE_RESULT_HASH')
        if mode=='off-health':
            key=(row['role'],row['state'])
            gate(set(row)=={'role','http','sha256','state','productReady'} and
                 row['http']==200 and row['productReady'] is False,'PROBE_HEALTH')
        else:
            key=(row['permission'],row['resource'],row['outcome'])
            gate(row['http']==(200 if row['outcome']=='OK' else 403),'PROBE_HTTP')
            keys={'permission','resource','outcome','http','sha256'}
            if mode in ('fixture-create','activation-create','denied-create'):
                keys.add('contentSha256')
                gate(re.fullmatch('[a-f0-9]{64}',row['contentSha256']),'PROBE_CREATE_HASH')
                if mode!='denied-create':
                    keys.add('generation')
                    gate(re.fullmatch('[1-9][0-9]{0,19}',row['generation']) and
                         row['contentSha256']==payload['publication']['sha256'],'PROBE_PUBLICATION_RESULT')
            gate(set(row)==keys,'PROBE_RESULT_FIELDS')
        gate(key in wanted,'PROBE_UNEXPECTED_RESULT')
        wanted.remove(key)
    gate(not wanted,'PROBE_RESULT_COVERAGE')
    return dict(execution=execution['name'],executionUid=execution['uid'],actor=actor,mode=mode,
                logSha256=h['sha'](h['encode'](entry)),result=result,
                probeResultsVerified=True,independentStateVerified=False,hostedJourneyVerified=False)

def collect_probe_log(session,settled,index,until,*,recovery=False):
    """Exhaust a bounded exact query without replaying a Job."""
    import time
    gate(type(index)==int and 0<=index<99 and now()+timedelta(seconds=20)<until,'PROBE_LOG_WINDOW')
    label='probe-%02d-log'%index
    gate(not (session.out/(label+'.json')).exists(),'PROBE_LOG_ALREADY_RECORDED')
    query=probe_log_request(settled)
    entries=[]
    seen=set()
    waits=iter((10,20,None))
    for page in range(12):
        gate(now()+timedelta(seconds=20)<until,'PROBE_LOG_WINDOW')
        raw=probe_read(session,until,'https://logging.googleapis.com/v2/entries:list','POST',query)
        h['save'](session.out/(label+('-recovery' if recovery else '')+'-page-%02d'%page),raw)
        gate(isinstance(raw,dict) and isinstance(raw.get('entries',[]),list)
             and 'error' not in raw,'PROBE_LOG_COVERAGE')
        entries.extend(raw.get('entries',[]))
        gate(len(entries)<=1,'PROBE_LOG_COVERAGE')
        token=raw.get('nextPageToken')
        if not token:
            if entries:break
            # A completed task may precede stdout visibility. Only restart
            # a fully exhausted, empty query, sharing the same 12-page cap.
            delay=next(waits)
            gate(delay is not None and page<11,'PROBE_LOG_COVERAGE')
            gate(now()+timedelta(seconds=delay+20)<until,'PROBE_LOG_WINDOW')
            time.sleep(delay)
            query=probe_log_request(settled)
            seen.clear()
            continue
        gate(isinstance(token,str) and token not in seen,'PROBE_LOG_PAGINATION')
        seen.add(token)
        query=dict(query,pageToken=token)
    else:raise ValueError('PROBE_LOG_PAGINATION')
    response=dict(entries=entries)
    receipt=verify_probe_log(settled,response)
    h['save'](session.out/(label+'.json'),response)
    h['save'](session.out/(label+'.verified'),receipt)
    return receipt

def recover_probe_job(session,request,index,until):
    """Settle a failed/pending run. Never infer ownership from the latest Job."""
    gate(type(index)==int and 0<=index<99 and now()<until,'JOB_RECOVERY_SCOPE')
    prefix='probe-%02d-'%index
    def load(suffix):
        return json.loads((session.out/(prefix+suffix)).read_bytes())
    ready=job_readback(request,load('ready'))
    name=job_name(request['name'])
    url=RUN_V2+name
    intent=load('run.intent')
    gate(intent['url']==url+':run' and intent['method']=='POST' and
         intent['body']==dict(etag=ready['etag']),'JOB_RUN_INTENT')
    operation=load('run.response')
    original=operation.get('metadata',{})
    op=operation['name']
    gate(re.fullmatch(r'projects/(?:'+P+'|'+N+r')/locations/asia-south1/operations/[A-Za-z0-9._-]+',op),
         'JOB_OPERATION_SCOPE')
    if not operation.get('done'):
        operation=poll_operation(session,op,until)
    ref=operation.get('response') or operation.get('metadata') or {}
    ename=ref.get('name','')
    gate(re.fullmatch(re.escape(name)+r'/executions/[a-z0-9-]+',
        ename.replace('projects/'+N+'/',PROJECT+'/',1)) and ref.get('uid'),'JOB_UNKNOWN_EXECUTION')
    if original.get('uid'):
        gate(original['uid']==ref['uid'] and original.get('name')==ename,'JOB_EXECUTION_REPLACED')
    def observe():
        live=job_readback(request,session.call(url),ready['uid'])
        gate(live['generation']==ready['generation'] and
             int(live['executionCount'])==int(ready.get('executionCount',0))+1 and
             execution_reference(name,live['latestCreatedExecution']['name'],ename),'JOB_RECOVERY_DRIFT')
        ex=session.call(RUN_V2+ename)
        gate(ex['name']==ename and ex['uid']==ref['uid']
             and ex['taskCount']==ex['parallelism']==1,'JOB_EXECUTION_REPLACED')
        execution_task(request,ex,live)
        return live,ex
    live,ex=observe()
    if not ex.get('completionTime'):
        gate(ex.get('etag') and not operation.get('done'),'JOB_CANCEL_UNCERTAIN')
        job_write(session,prefix+'cancel',RUN_V2+ename+':cancel','POST',dict(etag=ex['etag']),until)
        live,ex=observe()
    gate(ex.get('completionTime') and not ex.get('runningCount') and not ex.get('reconciling')
         and live['latestCreatedExecution'].get('completionTime') and
         sum(ex.get(k,0) for k in ('succeededCount','failedCount','cancelledCount'))==1,'JOB_PENDING')
    h['save'](session.out/(prefix+'recovery'),dict(job=live,execution=ex,acceptance=False))
    delete_settled_job(session,live,index,until)

def digest(value):
    return h['sha'](h['encode'](value))


def retained_routes(archive,expected):
    """Check the actual pin-bound packaged sources, without extracting or running them."""
    import hashlib,tarfile
    gate(archive.resolve()==archive and archive.is_file(),'ARCHIVE_PATH')
    root='functions/staging-marketplace/four-role/'
    missing=[]
    with archive.open('rb') as stream:
        checksum=hashlib.sha256()
        for chunk in iter(lambda:stream.read(1048576),b''):
            checksum.update(chunk)
        gate(checksum.hexdigest()==expected,'ARCHIVE_DRIFT')
        stream.seek(0)
        with tarfile.open(fileobj=stream,mode='r:gz') as tar:
            for role in ('mediator','gateway'):
                def read(name):
                    entry=tar.getmember(role+'/'+name)
                    gate(entry.isfile() and entry.size<=1048576,'ARCHIVE_ENTRY')
                    return tar.extractfile(entry).read()
                prov=json.loads(read('deployment/four-role/source-provenance.json'))
                gate(prov['role']==role,'PROVENANCE_ROLE')
                files={}
                for name in ('bindings.mjs','server.mjs','bootstrap.mjs'):
                    raw=read(root+name)
                    gate(h['sha'](raw)==prov['files'][root+name],'PROVENANCE_DRIFT')
                    files[name]=raw.decode()
                gate('new URL(runtime.routeOrigin).host' in files['server.mjs'] and
                     'return await createFourRoleRuntime(' in files['bootstrap.mjs'],'LISTENER_REVIEW')
                if 'origin:facts.'+role+'.origin,isBound:' in files['bindings.mjs']:
                    missing.append(role)
    return missing


def owner_review(home):
    journal,job,plan,owner,_,_,op=h['x']['prior'](home)
    trial,_=h['retained'](journal,op)
    off=h['completed_off'](journal,op,plan,owner,trial['account'])
    original,=[p for p in job.parent.glob('hosted-HOLD-*.json')
               if not p.is_symlink() and h['sha'](p.read_bytes())==a['c']['HOLD']]
    retained=h['bound'](original,a['c']['HOLD'])
    missing=retained_routes(job/'source.tgz',retained['archive'])
    groups=required(plan)
    gate(sorted(a['c']['access'](plan['target'],{})['rights'])==sorted(plan['rights']),'CONTRACT_DRIFT')
    return dict(status='HOLD',historicalOff=len(off['services']),policies=len({g['policy'] for g in groups}),
                effectiveRequired=len(plan['rights']),missingTaggedOrigin=missing,
                freshAuthorityRequired=True,cloudCalls=0,executionAllowed=False)


REPAIR_ROLES=('mediator','gateway')
RETAINED_ROLES=('reader','backend')


def repair_images(plan,release,subjects):
    """Combine verified new subjects with exactly the retained Reader and Backend."""
    build=release['build']
    gate(release['executionAllowed'] is False and release['pinned']==plan['target']
         and release['targetSha256']==digest(plan['target'])
         and re.fullmatch('[0-9a-f]{40}',release['revision'])
         and release['routeBaseRevision']!=release['revision']
         and set(release['services'])==set(release['proofs'])==set(REPAIR_ROLES)
         and [s['id'] for s in build['steps']]==['v2-build-'+k for k in REPAIR_ROLES]
         and len(build['images'])==len(subjects)==2 and set(build['images'])==set(subjects),'REPAIR_SCOPE')
    images={r:plan['privateOff'][r]['spec']['template']['spec']['containers'][0]['image'] for r in SERVICES}
    for role,tag in zip(REPAIR_ROLES,build['images']):
        repo=images[role].split('@')[0]
        entry=subjects[tag]
        gate(tag==repo+':'+plan['target']['run']+'-route-'+release['revision'][:12] and
             all(re.fullmatch(r'(?!0{64})[a-f0-9]{64}',entry[k]) for k in ('manifest','provenance')),
             'REPAIR_SUBJECT')
        image=repo+'@sha256:'+entry['manifest']
        gate(image!=images[role],'UNREPAIRED_IMAGE')
        images[role]=image
    gate(len({v.split('@')[-1] for v in images.values()})==4,'DUPLICATE_DIGEST')
    return images


def repair_packet(plan,off,prior,release,owner,account):
    gate(release['routeBaseRevision']==prior['revision'] and release['base']==prior['base']
         and release['pinned']==prior['pinned']==plan['target'] and release['targetSha256']==digest(plan['target'])
         and off['receipt']==h['COMPLETED_OFF_PIN'] and off['billingOffAtCompletion'] is True,'REPAIR_BASE')
    selected=release['build']
    tags=selected['images']
    source=selected['source']['storageSource']
    gate(len(tags)==2 and set(release['services'])==set(release['proofs'])==set(REPAIR_ROLES)
         and [s['id'] for s in selected['steps']]==['v2-build-'+k for k in REPAIR_ROLES]
         and all(tag==plan['privateOff'][r]['spec']['template']['spec']['containers'][0]['image'].split('@')[0]+
                 ':'+plan['target']['run']+'-route-'+release['revision'][:12] for r,tag in zip(REPAIR_ROLES,tags))
         and source==dict(bucket=P+'-step05-v2-'+N,object='step05/build/'+release['archiveSha256']+'.tgz',
                          generation='VERIFIED_GENERATION_REQUIRED')
         and selected['serviceAccount']==prior['build']['serviceAccount']
         and selected['options']==prior['build']['options'] and selected['options']['requestedVerifyOption']=='VERIFIED'
         and release['executionAllowed'] is False,'REPAIR_RECIPE')
    baseline={}
    for role,record in off['services'].items():
        baseline[role]=dict(uid=record['uid'],revision=record['revision'],policy=digest(record['policy']),
             image=record['service']['spec']['template']['spec']['containers'][0]['image'])
    gate(set(baseline)==set(SERVICES),'OFF_COVERAGE')
    groups=required(plan)
    policies=sorted({row['policy'] for row in groups})
    gate(len(policies)==11,'POLICY_SCOPE')
    return dict(status='HOLD',executionAllowed=False,product=False,production=False,
        project=P,number=N,region='asia-south1',operator=owner,account=account,
        originalPacket=a['PACK'],retainedOff=off['receipt'],baseline=baseline,
        retainedRoles=list(RETAINED_ROLES),correctedRoles=list(REPAIR_ROLES),
        run=plan['target']['run'],targetSha256=release['targetSha256'],
        release=digest(release),revision=release['revision'],routeBaseRevision=prior['revision'],
        build=selected,archive=release['archiveSha256'],sourcePrecondition='ifGenerationMatch=0',
        grants=groups,policyResources=policies,permissions=plan['rights'],roleDefinitions=role_requirements(original_packet=True),
        essentialControls=plan['additionalChecks'],dns=plan['dnsAlternative'],
        limits=dict(alertsUSD=[6,12],stopUSD=12,reserveUSD=3,ceilingUSD=15,minutes=20,
                    requests=20,plannedRequests=15,signAttempts=6,statusReads=24,users=2,products=1,photos=1),
        cases=plan['journeyChecks']+plan['negativeChecks'],storage=dict(positive=7,denied=7),
        recovery=plan['recovery'],approvalDocument=h['sha']((h['HERE'].parent/'docs/SECURITY_MVP.md').read_bytes()),
        decisions=dict.fromkeys(['freshReadsAndCost','scopedBuildAndRecovery','changedImageAcceptance',
             'iamAndDns','custodyAndCandidate','syntheticDispatch','g8AndUnlink'],'PENDING'),
        approvedStart=None,dispatchFrom=None,dispatchUntil=None,recoverBy=None)


def prepare_repair(home,revision):
    """Compile the next private request. Never call the retired four-image runner."""
    import os,subprocess,tempfile
    gate(re.fullmatch('[0-9a-f]{40}',revision) and os.geteuid()==0,'PRIVATE_OWNER')
    os.umask(0o077)
    journal,job,plan,owner,_,_,op=h['x']['prior'](home)
    trial,_=h['retained'](journal,op)
    off=h['completed_off'](journal,op,plan,owner,trial['account'])
    original,=[p for p in job.parent.glob('hosted-HOLD-*.json')
               if not p.is_symlink() and h['sha'](p.read_bytes())==a['c']['HOLD']]
    prior_pin=h['bound'](original,a['c']['HOLD'])['release']
    local,=[p for p in job.parent.glob('phase4-review-*/release.json')
            if not p.is_symlink() and h['sha'](p.read_bytes())==prior_pin]
    prior=h['bound'](local,prior_pin)
    gate(prior['pinned']==plan['target'] and prior['revision']!=revision,'REPAIR_TARGET')
    env={'PATH':os.environ['PATH']}
    gate(subprocess.check_output(['node','-v'],env=env,timeout=10).strip()==b'v24.22.3','NODE_VERSION')
    dest=home/('step05-route-'+revision)
    if dest.exists():
        gate(dest.resolve()==dest and dest.stat().st_uid==0 and not dest.stat().st_mode&0o077,'PRIVATE_OUTPUT')
        record,=dest.glob('approval-*.json')
        packet=h['bound'](record,record.stem[9:])
        release=json.loads((dest/'release.json').read_bytes())
        gate(release['revision']==revision and packet==repair_packet(plan,off,prior,release,owner,trial['account'])
             and h['sha']((dest/'source.tgz').read_bytes())==packet['archive'],'PACKET_DRIFT')
    else:
        with tempfile.TemporaryDirectory(dir=home,prefix='.step05-route-') as tmp:
            out=Path(tmp)/'private'
            out.mkdir(mode=0o700)
            h['save'](out/'input.json',prior)
            result=subprocess.run(['node','--experimental-vm-modules',str(h['HERE']/'step05-mvp-release.mjs'),
                str(out),revision,'--route-repair'],env=env,timeout=180,capture_output=True)
            gate(result.returncode==0,'TWO_ROLE_PROJECTION')
            release=json.loads((out/'release.json').read_bytes())
            gate(release['revision']==revision and h['sha']((out/'source.tgz').read_bytes())==release['archiveSha256'],
                 'REPAIR_ARCHIVE')
            packet=repair_packet(plan,off,prior,release,owner,trial['account'])
            h['save'](out/('approval-'+digest(packet)+'.json'),packet)
            out.rename(dest)
    return dict(status='AWAITING_OWNER_APPROVAL',packetSha256=digest(packet),archiveSha256=packet['archive'],
                correctedRoles=list(REPAIR_ROLES),retainedRoles=list(RETAINED_ROLES),
                cloudCalls=0,executionAllowed=False)


def candidate_dns(session):
    # The existing conditional DNS decision only permits an authenticated
    # unchanged private network. Never enable a disabled API here.
    queries=a['scope'](session.plan,session.account)
    rows={}
    for key in ('dnsService','vpc','subnet','policies','responsePolicies','managedZones'):
        gate(now()+timedelta(seconds=20)<session.stop,'DNS_WINDOW')
        rows[key]=dict(status=200,value=session.call(**queries[key]))
        gate(not a['assess']({key:rows[key]},session.plan,session.account),'DNS_DRIFT')
    return rows


def candidate_observation(request,live,baseline):
    fact=h['candidate_readback'](request,live,baseline['uid'])
    old,pilot=request['spec']['traffic']
    gate(old==dict(revisionName=baseline['revision'],percent=100) and
         pilot==dict(revisionName=fact['revision'],percent=0,tag=h['PILOT_TAG']),'CANDIDATE_ROUTES')
    return dict(serviceUid=fact['serviceUid'],revision=fact['revision'],readbackSha256=digest(live),
                ingress='internal',invokerIamDisabled=False,oldPercent=100,candidatePercent=0,
                oldRevision=old['revisionName'])


def attach_candidates(session,baselines,versions,approved,observer,images):
    """Apply the approved requests only after all four preimages match."""
    gate(set(baselines)==set(approved)==set(images)==set(SERVICES),'CANDIDATE_COVERAGE')
    requests={}
    for role,name in SERVICES.items():
        live=session.call(h['ROOT']+'/'+name)
        mounts={k:versions[k] for k in (['config','trust','cursor'] if role=='backend' else ['config','trust'])}
        req=h['candidate_request'](session.plan,role,baselines[role],live,mounts,image=images[role])
        gate(req['metadata']['name']==name and digest(req)==approved[role],'CANDIDATE_REQUEST_DRIFT')
        requests[role]=req
    h['save'](session.out/'candidate-dns',candidate_dns(session))
    for role,req in requests.items():
        url=h['ROOT']+'/'+SERVICES[role]
        label='attach-'+role
        gate(now()+timedelta(seconds=45)<session.stop and not (session.out/(label+'.intent')).exists(),
             'CANDIDATE_WINDOW_OR_REPLAY')
        live=session.call(url)
        gate(live['metadata']['resourceVersion']==req['metadata']['resourceVersion'] and
             live['metadata']['uid']==baselines[role]['uid'],'CANDIDATE_PREIMAGE')
        result=session.write(label,url,'PUT',req)
        gate(result['metadata']['uid']==baselines[role]['uid'],'CANDIDATE_REPLACED')
        ready=session.wait_ready(url,baselines[role]['uid'],exclude_revision=baselines[role]['revision'])
        candidate_observation(req,ready,baselines[role])
        h['save'](session.out/(label+'.verified'),ready)
    facts={}
    for role,req in requests.items():
        live=observer.call(h['ROOT']+'/'+SERVICES[role])
        facts[role]=candidate_observation(req,live,baselines[role])
        h['save'](session.out/('observed-'+role),live)
    return facts


def restore_tags(session,baselines,approved,until):
    """Restore only previously verified attachments. Keep ambiguity for reconciliation."""
    unresolved=[]
    for role,name in reversed(list(SERVICES.items())):
        prefix=session.out/('attach-'+role+'.intent')
        if not prefix.exists():
            continue
        try:
            url=h['ROOT']+'/'+name
            intent=json.loads(prefix.read_bytes())
            req=intent['body']
            gate(intent['url']==url and intent['method']=='PUT' and digest(req)==approved[role],'ATTACH_INTENT')
            before=baselines[role]
            previous=json.loads((session.out/('attach-'+role+'.verified')).read_bytes())
            candidate_observation(req,previous,before)
            live=session.call(url)
            label='untag-'+role
            if not (session.out/(label+'.intent')).exists():
                gate(now()+timedelta(seconds=40)<until and
                     previous['metadata']['resourceVersion']==live['metadata']['resourceVersion'],'UNTAG_DRIFT')
                body=h['restore_traffic_request'](req,live,before['uid'])
                session.write(label,url,'PUT',body)
            after=(session.wait_ready(url,before['uid'],before['revision'])
                   if hasattr(session,'wait_ready') else session.call(url))
            expected=copy.deepcopy(req)
            expected['spec']['traffic']=[dict(revisionName=before['revision'],percent=100)]
            h['candidate_readback'](expected,after,before['uid'])
            if not (session.out/(label+'.verified')).exists():
                h['save'](session.out/(label+'.verified'),after)
        except Exception:
            unresolved.append(role)
    return unresolved


def storage_state(observer,resource):
    """Record independent metadata, including versions, without fetching object contents."""
    from urllib.parse import quote
    match=re.fullmatch('projects/_/buckets/('+P+'-step05-(?:fixtures|v2)-'+N+')(?:/objects/(.+))?',resource)
    gate(match,'OBSERVATION_RESOURCE')
    bucket,key=match.groups()
    url='https://storage.googleapis.com/storage/v1/b/'+bucket+'/o'
    if key:
        url+='/'+quote(key,safe='')
        try:
            obj=observer.call(url)
        except ValueError as exc:
            gate(str(exc)=='CONTROL_HTTP_404','OBSERVATION_UNKNOWN')
            return dict(resource=resource,absent=True)
        gate(obj['bucket']==bucket and obj['name']==key and obj.get('etag') and
             re.fullmatch('[1-9][0-9]{0,19}',obj['generation']),'OBSERVATION_DRIFT')
        return obj
    reply=observer.call(url+'?versions=true&maxResults=10&fields=nextPageToken,items(name,generation,metageneration,etag)')
    gate(not reply.get('nextPageToken'),'OBSERVATION_INCOMPLETE')
    return reply


def storage_probe(session,observer,request,pin,index,until,previous=None):
    actor,mode=request['actor'],request['mode']
    payload=json.loads(request['body']['template']['template']['containers'][0]['args'][-1])
    gate(mode!='off-health' and digest(request)==pin and payload['target']==session.plan['target']
         and payload['actor']==actor and payload['mode']==mode,'PROBE_SCOPE')
    cases=probe_cases(session.plan['target'],actor,mode)
    label='probe-%02d-'%index
    before={r:storage_state(observer,r) for _,r,_ in sorted(cases)}
    if mode.endswith('create'):
        gate(all(x.get('absent') is True for x in before.values()),'OBJECT_COLLISION')
    h['save'](session.out/(label+'before'),before)
    settled=run_probe_job(session,request,pin,index,until,previous)
    after={r:storage_state(observer,r) for r in before}
    h['save'](session.out/(label+'after'),after)
    log=collect_probe_log(session,settled,index,until)
    records=[]
    for row in log['result']['rows']:
        resource=row['resource']
        old,new=before[resource],after[resource]
        if row['outcome']=='OK' and mode.endswith('create'):
            gate(new.get('generation')==row['generation'],'OBJECT_GENERATION')
        else:
            gate(old==new,'PROBE_SIDE_EFFECT')
            if row['outcome']=='OK':
                k='fixture' if resource.endswith(session.plan['target']['fixture']) else 'activation'
                obj=payload['objects'][k]
                gate(new.get('generation')==obj['generation'] and row['sha256']==obj['sha256'],'PROBE_CONTENT')
        records.append(dict(subject=log['result']['subject'],permission=row['permission'],resource=resource,
                            outcome=row['outcome'],before=digest(old),after=digest(new),
                            receipt=digest([log['executionUid'],log['logSha256'],row,old,new])))
    return settled,records,log['result']['rows']


def reviewed_access(plan,phase,receipt):
    result=a['c']['access'](plan['target'],{phase:receipt})
    gate(result['results'][phase]['matched']==26 and
         sorted(result['rights'])==sorted(plan['rights']),'EFFECTIVE_RIGHTS')
    return result['results'][phase]


SECRET_API='https://secretmanager.googleapis.com/v1/'
MOUNTS=('config','trust','cursor')


def secret_parent(key):
    gate(key in MOUNTS,'MOUNT')
    return PROJECT+'/secrets/oldx-step05-v2-'+key


def secret_name_matches(name,key,version=''):
    return name in [secret_parent(key).replace(PROJECT,'projects/'+project)+version for project in (P,N)]


def next_mount_versions(session):
    history=getattr(session,'mount_history',{})
    gate(not history or set(history)==set(MOUNTS),'MOUNT_HISTORY')
    for key,row in history.items():
        gate(secret_name_matches(row['name'],key,'/versions/1') and row['state']=='DISABLED'
             and row['etag'],'MOUNT_HISTORY')
    return dict.fromkeys(MOUNTS,'2' if history else '1')


def empty_mounts(session,preimages):
    """Require zero active versions and exactly the authenticated history."""
    expected=next_mount_versions(session)
    gate(set(preimages)==set(MOUNTS),'SECRET_COVERAGE')
    for key in MOUNTS:
        gate(now()+timedelta(seconds=30)<session.stop,'SECRET_WINDOW')
        url=SECRET_API+secret_parent(key)
        secret=session.call(url)
        replicas=secret.get('replication',{}).get('userManaged',{}).get('replicas',[])
        gate(secret_name_matches(secret['name'],key) and secret.get('etag') and digest(secret)==preimages[key]
             and len(replicas)==1 and replicas[0].get('location')=='asia-south1'
             and not secret.get('versionAliases'),'SECRET_DRIFT')
        prior=[] if expected[key]=='1' else [session.mount_history[key]]
        versions=session.call(url+'/versions?pageSize='+str(len(prior)+1))
        gate(versions.get('versions',[])==prior and not versions.get('nextPageToken') and
             versions.get('totalSize',len(prior))==len(prior),'SECRET_OCCUPIED')


def payload_checksum(data):
    crc=0xffffffff
    for byte in data:
        crc^=byte
        for _ in range(8):
            crc=(crc>>1)^(0x82f63b78 if crc&1 else 0)
    return str(crc^0xffffffff)


def publish_mounts(session,preimages,config,trust):
    import secrets,base64
    versions=next_mount_versions(session)
    gate(isinstance(config,bytes) and 0<len(config)<=65536 and re.fullmatch('[a-f0-9]{64}',trust),'MOUNT_SIZE')
    empty_mounts(session,preimages)
    gate(not any((session.out/('mount-'+k+'.intent')).exists() for k in MOUNTS),'MOUNT_NO_REPLAY')
    for key,data in [('cursor',secrets.token_bytes(32)),('trust',trust.encode()),('config',config)]:
        url=SECRET_API+secret_parent(key)
        label='mount-'+key
        gate(now()+timedelta(seconds=30)<session.stop,'MOUNT_WINDOW')
        # Session.write persists its request body. Persist only the digest and
        # ownership preimage here, never the secret, base64 or cursor bytes.
        h['save'](session.out/(label+'.intent'),dict(parent=secret_parent(key),sha256=h['sha'](data),
                    preimage=preimages[key],run=session.plan['target']['run']))
        result=session.call(url+':addVersion','POST',dict(payload=dict(
            data=base64.b64encode(data).decode(),dataCrc32c=payload_checksum(data))))
        gate(secret_name_matches(result['name'],key,'/versions/'+versions[key]) and result.get('etag') and
             result.get('state')=='ENABLED' and result.get('clientSpecifiedPayloadChecksum') is True,
             'MOUNT_WRITE_UNCERTAIN')
        meta={k:result[k] for k in ('name','etag','state')}
        h['save'](session.out/(label+'.response'),meta)
        live=session.call(url+'/versions/'+versions[key])
        gate(all(live.get(k)==v for k,v in meta.items()),'MOUNT_READBACK')
    return versions


def disable_mounts(session,preimages,until):
    """Retire only this run's new versions, retaining evidence on ambiguity."""
    unresolved=[]
    for key in MOUNTS:
        label='mount-'+key
        path=session.out/(label+'.intent')
        if not path.exists():
            continue
        try:
            intent=json.loads(path.read_bytes())
            gate(intent['run']==session.plan['target']['run'] and intent['parent']==secret_parent(key)
                 and intent['preimage']==preimages[key],'MOUNT_INTENT')
            post=json.loads((session.out/(label+'.response')).read_bytes())
            gate(secret_name_matches(post['name'],key,'/versions/'+next_mount_versions(session)[key]) and post['etag']
                 and post['state']=='ENABLED','MOUNT_OWNERSHIP')
            url=SECRET_API+post['name']
            gate(now()+timedelta(seconds=30)<until,'MOUNT_RECOVERY_WINDOW')
            live=session.call(url)
            if not (session.out/(label+'-disable.intent')).exists():
                gate(all(live.get(k)==v for k,v in post.items()),'MOUNT_ETAG')
                session.write(label+'-disable',url+':disable','POST',dict(etag=post['etag']))
                live=session.call(url)
            gate(live.get('name')==post['name'] and live.get('state')=='DISABLED','MOUNT_UNRESOLVED')
        except Exception:
            unresolved.append(key)
    return unresolved


def signed_batch(session,scope,fixture,sign,attach,publish):
    """Exchange only public claims, signatures and verified observations over private pipes."""
    import base64,os,subprocess,select
    target=session.plan['target']
    gate(fixture['object']==target['fixture'] and fixture['bucket']==P+'-step05-fixtures-'+N and
         fixture['sha256']=='22c3689729df208a89f4f7a2a845a8529578b3aba4f4ebda1bc3c9b95088e67c','FIXTURE_DRIFT')
    signed=scope['signing']
    versions=next_mount_versions(session)
    gate(scope.get('mountVersions',versions)==versions,'MOUNT_VERSION_DRIFT')
    facts={}
    for role,name in SERVICES.items():
        origin='https://'+name+'-'+N+'.asia-south1.run.app'
        facts[role]=dict(origin=origin,routeOrigin='https://'+h['PILOT_TAG']+'---'+origin[8:],
            principal=member(role).split(':')[1],uid=target['uids'][role],
            serviceUid=scope['baselines'][role]['uid'],revision=name+'-p-'+target['run'][1:],
            image=scope['images'][role],attachments={k:secret_parent(k)+'/versions/'+versions[k]
                for k in MOUNTS if k!='cursor' or role=='backend'})
    inputs={k:signed[k] for k in ('publicKeys','signerPins','proposal','evidence','sourceRevision','managedPhotoId')}
    if 'repairRevision' in signed:
        inputs['repairRevision']=signed['repairRevision']
    inputs.update(target=target,facts=facts,fixtureGeneration=fixture['generation'],
                  declarationStartsAtMs=int(scope['dispatch'].timestamp()*1000)-300000,
                  startsAtMs=int(scope['dispatch'].timestamp()*1000),expiresAtMs=int(scope['end'].timestamp()*1000))
    cmd=['node','--input-type=module','-e',
         "import {signingExchange} from './step05-mvp-signed-inputs.mjs'; await signingExchange()"]
    with subprocess.Popen(cmd,cwd=h['HERE'],env={'PATH':os.environ['PATH']},stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as child:
        try:
            reply=inputs
            for step in ('controller','attach','observation','publish','lifecycle','lifecycle','complete'):
                gate(now()<session.stop,'SIGNING_EXPIRED')
                child.stdin.write(json.dumps(reply,separators=(',',':')).encode()+b'\n')
                child.stdin.flush()
                gate(select.select([child.stdout],[],[],20)[0],'SIGNING_TIMEOUT')
                buf=child.stdout.readline(262145)
                gate(buf.endswith(b'\n') and len(buf)<=262144,'SIGNING_EXCHANGE')
                msg=json.loads(buf)
                gate(msg['step']==step,'SIGNING_ORDER')
                value=msg['value']
                if step=='complete':
                    child.stdin.close()
                    gate(child.wait(timeout=5)==0,'SIGNING_EXIT')
                    return value
                if step=='attach':
                    gate(value['trust']==signed['signerPins']['controller'],'TRUST_PIN')
                    raw=base64.b64decode(value['config'],validate=True)
                    gate(json.loads(raw)['configuration']['roles']==facts,'ATTACHMENT_DRIFT')
                    reply=attach(publish_mounts(session,scope['mounts'],raw,value['trust']))
                elif step=='publish':
                    reply=publish(value)
                else:
                    raw=base64.b64decode(value,validate=True)
                    reply=base64.b64encode(sign(step,raw)).decode()
        finally:
            if child.poll() is None:
                child.kill()


ROLE_API='https://iam.googleapis.com/v1/'


def reconcile_roles(session,scope):
    names=validate_roles(scope['definitions'])
    existing={}
    attempt=session.role_attempt
    for kind,row in role_requirements(attempt=attempt).items():
        name=row['suggestedRole']
        gate(names[kind]==name and now()+timedelta(seconds=30)<scope['dispatch'],'ROLE_SCOPE')
        try:
            existing[name]=session.call(ROLE_API+name)
        except ValueError as exc:
            gate(str(exc)=='CONTROL_HTTP_404' and kind!='Invoke','ROLE_UNKNOWN')
            existing[name]=None
    requests=role_create_requests(scope['roleSupport'],existing,attempt=attempt)
    gate(digest(requests)==scope['roleChangesHash'],'ROLE_APPROVAL_DRIFT')
    for kind,req in requests.items():
        label='role-'+kind
        gate(not (session.out/(label+'.intent')).exists() and now()+timedelta(seconds=30)<scope['dispatch'],
             'ROLE_WINDOW_OR_REPLAY')
        result=session.write(label,req['url'],req['method'],req['body'])
        name=names[kind]
        gate(result.get('name')==name and result.get('etag'),'ROLE_OUTCOME_UNKNOWN')
        live=session.call(ROLE_API+name)
        gate(live.get('name')==name and live.get('etag')==result['etag'],'ROLE_ETAG')
        existing[name]=live
        h['save'](session.out/(label+'.verified'),live)
    validate_roles({kind:existing[name] for kind,name in names.items()})


def retire_roles(session,until):
    from urllib.parse import quote
    unresolved=[]
    for kind,row in role_requirements(attempt=session.role_attempt).items():
        label='role-'+kind
        path=session.out/(label+'.intent')
        if not path.exists():
            continue
        try:
            name=row['suggestedRole']
            intent=json.loads(path.read_bytes())
            gate(kind!='Invoke' and intent['method']=='POST' and intent['url']==ROLE_API+PROJECT+'/roles'
                 and intent['body']['roleId']==name.split('/')[-1],'ROLE_INTENT')
            response=json.loads((session.out/(label+'.response')).read_bytes())
            gate(response.get('name')==name and response.get('etag') and
                 now()+timedelta(seconds=30)<until,'ROLE_OWNERSHIP')
            url=ROLE_API+name
            live=session.call(url)
            if not (session.out/(label+'-delete.intent')).exists():
                gate(live['name']==name and live['etag']==response['etag'] and not live.get('deleted')
                     and live.get('stage')=='GA' and
                     sorted(live['includedPermissions'])==row['permissions'],'ROLE_DRIFT')
                session.write(label+'-delete',url+'?etag='+quote(live['etag'],safe=''),'DELETE',None)
                live=session.call(url)
            gate(live.get('deleted') is True and live.get('name')==name,'ROLE_DELETE_UNKNOWN')
        except Exception:
            unresolved.append(kind)
    return unresolved


def prepare_billing(session,scope,*,verify_linked=None,claim=None):
    # Reuse the original alert and recipients. Only the exact, newly approved
    # link may be made. No API activation or OFF deployment is implied.
    b=h['b']
    gate(session.account==scope['account'] and scope['link']==dict(billingAccountName=session.account)
         and scope['unlink']==dict(billingAccountName='') and
         not any((session.out/(label+'.intent')).exists() for label in ('link','unlink')),'BILLING_SCOPE')
    session.recover_by=scope['recoverBy']
    acct=session.call(b['BILL']+session.account)
    gate(acct.get('name')==session.account and acct.get('open') is True and
         acct.get('currencyCode','INR')=='INR' and b['off'](session.call(b['LINK'])),'TRIAL_DRIFT')
    session.precheck_recipients()
    gate(b['off'](session.call(b['LINK'])) and now()+timedelta(seconds=60)<scope['dispatch'],'LINK_DRIFT')
    if claim is not None:claim()
    session.write('link',b['LINK'],'PUT',scope['link'])
    h['save'](session.out/'link.verified',session.wait_link(True))
    session.budget_read()
    if verify_linked is not None:
        verify_linked()
    if scope['temporaryDNS']:
        gate(session.state()=='DISABLED' and not (session.out/'dns-enable.intent').exists(),'DNS_PREIMAGE')
        session.change_dns(True)


def prepare_repair_billing(session,scope,owner):
    # No builder or work exists yet. A failed policy read must still unlink
    # even if retiring the local signers fails. Keep later settlement gates intact.
    try:
        prepare_billing(session,scope,verify_linked=owner.verify_linked_policies,claim=owner.claim_after_billing_reads)
    except BaseException:
        try:owner.settle(session,[])
        finally:session.recover(scope)
        raise


def settle_probes(session,jobs,pending,until):
    """Use an owned settled receipt even if log collection failed. Do not rerun Jobs."""
    index=len(jobs)
    prefix='probe-%02d-'%index
    def saved(key):
        return session.out/(prefix+key)
    if saved('retired').exists():
        gate(jobs and json.loads(saved('retired').read_bytes())==
             dict(uid=jobs[-1]['job']['uid'],deleted=True),'JOB_RETIRE_RECEIPT')
        return
    gate(not saved('delete.intent').exists(),'JOB_DELETE_UNKNOWN')
    if pending is not None and saved('run.intent').exists():
        if saved('settled').exists():
            receipt=json.loads(saved('settled').read_bytes())
            gate(receipt['request']==pending,'JOB_RECEIPT_DRIFT')
            retire_probe_job(session,receipt,index,until)
        else:
            recover_probe_job(session,pending,index,until)
        return
    if pending is not None and any(saved(k+'.intent').exists() for k in ('create','patch')):
        gate(saved('ready').exists(),'JOB_WRITE_UNKNOWN')
        ready=job_readback(pending,json.loads(saved('ready').read_bytes()))
        live=job_readback(pending,session.call(RUN_V2+job_name(ready['name'])),ready['uid'])
        gate(live['etag']==ready['etag'] and live.get('executionCount',0)==len(jobs)
             and live.get('latestCreatedExecution')==ready.get('latestCreatedExecution'),'JOB_RECOVERY_DRIFT')
        if jobs:
            prior=jobs[-1]['execution']
            gate(execution_reference(ready['name'],live['latestCreatedExecution']['name'],prior['name']) and
                 live['latestCreatedExecution'].get('completionTime'),'JOB_RECOVERY_PENDING')
        else:
            gate(not live.get('latestCreatedExecution'),'JOB_RECOVERY_PENDING')
        delete_settled_job(session,live,index,until)
        return
    if jobs:
        retire_probe_job(session,jobs[-1],index,until)


def fixture_payload():
    import base64
    path=h['HERE'].parent/'tests/integration/fixtures/step05-synthetic-32x24.webp'
    data=path.read_bytes()
    pin=h['sha'](data)
    gate(pin=='22c3689729df208a89f4f7a2a845a8529578b3aba4f4ebda1bc3c9b95088e67c','FIXTURE_DRIFT')
    return dict(base64=base64.b64encode(data).decode(),sha256=pin)


def delete_generation(session,observer,label,request,url,created,resource,until):
    # A prior intent is always read-only. Only a timeout witnessed here can
    # permit a single conditional continuation in this same cleanup window.
    path=session.out/(label+'.intent')
    send=not path.exists()
    if not send:
        gate(json.loads(path.read_bytes())==request,'OBJECT_DELETE_DRIFT')
    for attempt in range(2):
        timed_out=False
        if send:
            gate(now()+timedelta(seconds=100)<until,'OBJECT_WINDOW')
            gate(storage_state(observer,resource)==created,'OBJECT_DRIFT')
            gate(now()+timedelta(seconds=80)<until,'OBJECT_WINDOW')
            name=label+('-continuation' if attempt else '')
            h['save'](session.out/(name+'.intent'),request)
            try:
                with session.sessions[0].request('DELETE',request['url'],allow_redirects=False,timeout=(5,45)) as r:
                    status=r.status_code
            except Exception as exc:
                timed_out=type(exc).__name__ in ('ReadTimeout','TimeoutError')
                h['save'](session.out/(name+'.transport'),dict(error=type(exc).__name__))
            else:
                h['save'](session.out/(name+'.response'),dict(status=status))
                gate(status==204,'OBJECT_DELETE_UNKNOWN')
        try:
            retained=observer.call(url+'?generation='+created['generation'])
        except ValueError as exc:
            if str(exc)!='CONTROL_HTTP_404':raise
            return
        gate(retained==created,'OBJECT_DRIFT')
        gate(timed_out and attempt==0,'GENERATION_RETAINED')
        h['save'](session.out/(label+'.retained'),retained)


def retire_objects(session,observer,objects,until):
    """Only the two reconciled Publisher generations from this attempt."""
    from urllib.parse import quote
    target=session.plan['target']
    unresolved=[]
    for kind,index in (('activation',1),('fixture',0)):
        prefix='probe-%02d-'%index
        if kind not in objects and not (session.out/(prefix+'run.intent')).exists():continue
        phase='ownership'
        try:
            def load(suffix):
                return json.loads((session.out/(prefix+suffix)).read_bytes())
            (_,resource,_),=probe_cases(target,'publisher',kind+'-create')
            initial=load('before')[resource]
            if kind not in objects and not (session.out/(prefix+'after')).exists() and (session.out/(prefix+'recovery')).exists():
                # A cancelled execution can still have written the object.
                # Only confirmed absence after retirement closes this branch.
                recovered=load('recovery')
                ex=recovered['execution']
                gate(initial==dict(resource=resource,absent=True) and recovered['acceptance'] is False
                     and ex.get('completionTime') and not ex.get('runningCount',0)
                     and load('retired')==dict(uid=recovered['job']['uid'],deleted=True),'OBJECT_SCOPE')
                phase='current'
                gate(storage_state(observer,resource)==initial,'OBJECT_OWNERSHIP')
                h['save'](session.out/('retire-'+kind+'.verified'),
                          dict(resource=resource,absent=True,deleted=False,execution=ex['uid']))
                continue
            created=load('after')[resource]
            if kind not in objects:
                # A successful create may have failed at log collection before
                # the caller could register its generation. Never infer it
                # from object metadata alone.
                settled=load('settled')
                request=settled['request']
                payload=json.loads(request['body']['template']['template']['containers'][0]['args'][-1])
                gate(settled['executionSucceeded'] is True and request['actor']=='publisher'
                     and request['mode']==kind+'-create' and payload['target']==target,'OBJECT_SCOPE')
                if not (session.out/(prefix+'log.json')).exists():
                    collect_probe_log(session,settled,index,until,recovery=True)
                log=verify_probe_log(settled,load('log.json'))
                objects[kind]=dict(generation=log['result']['rows'][0]['generation'],
                                   sha256=payload['publication']['sha256'])
            else:
                log=load('log.verified')
            row,=log['result']['rows']
            generation=objects[kind]['generation']
            gate(initial==dict(resource=resource,absent=True) and log['actor']=='publisher' and
                 log['mode']==kind+'-create' and log['probeResultsVerified'] is True and
                 log['result']['subject']==target['uids']['publisher'] and
                 row['resource']==resource and row['outcome']=='OK' and row['permission']=='storage.objects.create'
                 and row['contentSha256']==objects[kind]['sha256'] and
                 re.fullmatch('[1-9][0-9]{0,19}',generation) and created['generation']==row['generation']==generation,
                 'OBJECT_OWNERSHIP')
            bucket=resource.split('/')[3]
            url='https://storage.googleapis.com/storage/v1/b/'+bucket+'/o/'+quote(target[kind],safe='')
            label='retire-'+kind
            request=dict(url=url+'?generation='+generation+'&ifGenerationMatch='+generation,
                         method='DELETE',etag=created['etag'],execution=log['executionUid'])
            phase='generation'
            delete_generation(session,observer,label,request,url,created,resource,until)
            phase='current'
            gate(storage_state(observer,resource)==initial,'OBJECT_REPLACED')
            result=session.out/(label+'.verified')
            if not result.exists():
                h['save'](result,dict(bucket=bucket,object=target[kind],generation=generation,absent=True))
        except Exception as exc:
            unresolved.append(kind)
            failure=session.out/('retire-'+kind+'.failure')
            if not failure.exists():
                reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Z_0-9]{2,80}',str(exc)) else type(exc).__name__
                h['save'](failure,dict(phase=phase,reason=reason))
    return unresolved


def submit_repair(session,folder,pin,release,start,expiry,monitor):
    """Inside the authenticated builder lease, after vacancy and IAM checks.

    The private packet directory owns one claim across all session journals.
    On any uncertain outcome the lease must reconcile before rollback.
    """
    import time
    from urllib.parse import quote
    gate(re.fullmatch('[a-f0-9]{64}',pin) and folder.resolve()==folder,'REPAIR_PATH')
    packet=h['bound'](folder/('approval-'+pin+'.json'),pin)
    source=folder/'source.tgz'
    gate(source.resolve()==source and source.is_file(),'REPAIR_SOURCE')
    raw=source.read_bytes()
    gate(packet['project']==P and packet['region']=='asia-south1' and packet['number']==N
         and packet['operator']==session.operator and packet['account']==session.account
         and packet['product'] is False and packet['production'] is False
         and h['sha'](raw)==packet['archive'],'REPAIR_BINDING')
    verify=runpy.run_path(str(Path(__file__).with_name('step05-mvp-provenance.py')))['repair_request']
    src=verify(packet,release,'1')['source']['storageSource']
    bucket,key=src['bucket'],quote(src['object'],safe='')
    storage='https://storage.googleapis.com/'
    upload=storage+'upload/storage/v1/b/'+bucket+'/o?uploadType=media&ifGenerationMatch=0&name='+key
    builds='https://cloudbuild.googleapis.com/v1/projects/'+P+'/locations/asia-south1/builds'
    out=session.out
    transport=session.sessions[0]
    def check():
        gate(start<=now()<expiry<=session.stop and not (out/'STOP').exists(),'BUILD_WINDOW')
        a['c']['cost'](monitor(),repair_packet=pin)
        gate(now()<expiry,'BUILD_WINDOW')
    check()
    h['save'](folder/'build.claim',dict(packet=pin,journal=str(out)))
    h['save'](out/'packet.json',packet)
    h['save'](out/'release.json',release)
    with (out/'source.tgz').open('xb') as f:
        f.write(raw)
    h['save'](out/'source.intent',dict(url=upload,sha256=packet['archive']))
    check()
    with transport.request('POST',upload,data=raw,headers={'Content-Type':'application/octet-stream'},
                           allow_redirects=False,timeout=(5,60)) as response:
        gate(response.status_code in (200,201),'UPLOAD_HOLD')
        meta=response.json()
    h['save'](out/'source.response',meta)
    generation=meta['generation']
    request=verify(packet,release,generation)
    gate(meta['bucket']==bucket and meta['name']==src['object'],'UPLOAD_DRIFT')
    url=storage+'storage/v1/b/'+bucket+'/o/'+key+'?alt=media&generation='+generation
    with transport.request('GET',url,allow_redirects=False,timeout=(5,60)) as response:
        gate(response.status_code==200 and response.content==raw,'UPLOAD_READBACK')
    check()
    h['save'](out/'intent.json',dict(packet=pin,request=request,generation=generation,
        grantStart=start.isoformat(),dispatch=now().isoformat(),grantExpiry=expiry.isoformat()))
    gate(now()<expiry,'BUILD_WINDOW')
    op=session.write('submit',builds,'POST',request)
    job=op['metadata']['build']['id']
    gate(re.fullmatch('[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}',job),'BUILD_ID')
    h['save'](out/'accepted.json',dict(id=job,operation=op['name']))
    while True:
        check()
        build=session.call(builds+'/'+job)
        gate(build['id']==job and build['projectId']==P,'BUILD_DRIFT')
        if build['status'] not in ('PENDING','QUEUED','WORKING'):
            break
        time.sleep(10)
    h['save'](out/'build.json',build)
    gate(build['status']=='SUCCESS' and now()<expiry and all(build[k]==request[k]
         for k in ('source','images','serviceAccount','timeout','queueTtl')),'BUILD_HOLD')
    return build


def collect_repair_evidence(session,release,build,base,check):
    """Fetch only the two acknowledged subjects, including indexed children."""
    import os,shutil,subprocess,time
    proof=runpy.run_path(str(Path(__file__).with_name('step05-mvp-provenance.py')))
    rows=build['results']['images']
    tags=release['build']['images']
    gate(len(rows)==len(tags)==2 and sorted(r['name'] for r in rows)==sorted(tags)
         and len({r['digest'] for r in rows})==2 and
         all(re.fullmatch('sha256:[a-f0-9]{64}',r['digest']) for r in rows),'BUILD_SUBJECTS')
    gate(h['sha'](base)==proof['BASE_PINS']['manifest.json'] and
         release['base'].endswith('@sha256:'+h['sha'](base)),'BASE_MANIFEST')
    with (session.out/'base-manifest.json').open('xb') as f:
        f.write(base)
    sdk=Path(shutil.which('gcloud') or Path.home()/'google-cloud-sdk/bin/gcloud').resolve()
    env=dict(PATH=str(sdk.parent)+':/usr/bin:/bin',HOME=str(Path.home()),
        CLOUDSDK_CONFIG=os.environ.get('CLOUDSDK_CONFIG',str(Path.home()/'.config/gcloud')),
        CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK='1',CLOUDSDK_CORE_DISABLE_USAGE_REPORTING='true')
    for item in rows:
        image=item['name'].split(':')[0]
        gate(image in {'asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/'+SERVICES[r]
                       for r in REPAIR_ROLES},'SUBJECT_REPOSITORY')
        folder=session.out/image.split('/')[-1]
        folder.mkdir(mode=0o700)
        def fetch(kind,key):
            check()
            url='https://asia-south1-docker.pkg.dev/v2/'+image.split('/',1)[1]+'/manifests/'+key
            with session.sessions[0].get(url,allow_redirects=False,timeout=(5,30)) as response:
                gate(response.status_code==200 and 'sha256:'+h['sha'](response.content)==key,'MANIFEST_READ')
                data=response.content
            with (folder/(kind+'.json')).open('xb') as f:
                f.write(data)
            return data
        proof['platform_manifest'](fetch('manifest',item['digest']),fetch)
        ref=image+'@'+item['digest']
        deadline=time.monotonic()+90
        while True:
            check()
            result=subprocess.run([str(sdk),'--quiet','--account='+session.operator,'--project='+P,
                'artifacts','docker','images','describe',ref,'--show-provenance','--format=json'],
                env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=75,check=True)
            selected=proof['invocation_bundle'](json.loads(result.stdout),build['id'])
            if selected['provenance_summary']['provenance']:
                break
            gate(time.monotonic()<deadline,'PROVENANCE_PENDING')
            time.sleep(5)
        with (folder/'provenance.json').open('xb') as f:
            f.write(result.stdout)


def window_packet(packet,pin,cost,retained):
    # Keep the original hash and all resource, quota and alert bindings.
    if not a['c']['amended'](cost,pin):return packet
    gate(retained and retained.get('spendingApproval')==a['c']['SPENDING_PIN']
         and digest(packet)==pin,'SPENDING_SCOPE')
    return dict(packet,limits=dict(packet['limits'],**a['c']['SPENDING_LIMITS']))

def relay_decision(session,packet,pin,proposal,subnet):
    # Compile the one immutable decision before invoking the owner's authority boundary.
    from decimal import Decimal
    relay=runpy.run_path(str(Path(__file__).with_name('step05-mvp-relay.py')))
    bind=runpy.run_path(str(Path(__file__).with_name('step05-mvp-owner-channel.py')))['bound_channel']
    gate(proposal['target']==session.plan['target'] and proposal['operator']==session.operator
         and proposal['account']==session.account and proposal['limits']==packet['limits']
         and subnet['name']=='oldx-c2-staging-asia-south1' and subnet['privateIpGoogleAccess'] is True
         and subnet['ipCidrRange']==proposal['subnetCIDR']
         and relay['same_resource'](subnet['network'],relay['NET']),'RELAY_TARGET')
    spec=relay['plan'](session.plan['target'],session.operator,proposal)
    window={k:relay['stamp'](proposal[k]) for k in ('start','buildExpiry','dispatch','end','recoverBy')}
    gate(proposal['start']<proposal['buildExpiry'] and proposal['recoverBy']-proposal['start']<=timedelta(hours=5)
         and now()<proposal['buildExpiry'],'RELAY_AUTHORITY_WINDOW')
    a['c']['cost'](proposal['cost'],repair_packet=pin)
    gate(0<Decimal(str(proposal['cost']['relayGrossAndRemainingUSD']))<=Decimal(spec['capUSD']),'RELAY_COST')
    checked=dict(proposal,relayHash=digest(spec))
    decision=dict(packet=pin,resources=spec,window=window,channel=bind(checked,packet,pin),
                  limits=packet['limits'],recovery=digest(packet['recovery']),executionAllowed=False)
    if 'integration' in proposal:
        decision['integration']=copy.deepcopy(proposal['integration'])
    return decision


def live_batch(session,observer,owner,folder,pin,*,proposal=None):
    """Use the same authenticated owner and billing session through G8."""
    required_methods=('authorize_repair verify_linked_policies builder_lease cost accept_changed_images '
                      'admit effective approved_probe sign before_dispatch verify_durable_results '
                      'settle retire_candidates_and_data settlement').split()
    gate(observer is not session and callable(getattr(observer,'call',None)) and
         all(callable(getattr(owner,key,None)) for key in required_methods),'OWNER_INTEGRATION')
    gate(re.fullmatch('[a-f0-9]{64}',pin) and folder.resolve()==folder,'REPAIR_PATH')
    packet=h['bound'](folder/('approval-'+pin+'.json'),pin)
    path=folder/'release.json'
    gate(path.resolve()==path,'RELEASE_PATH')
    release=json.loads(path.read_bytes())
    gate(digest(release)==packet['release'] and h['sha']((folder/'source.tgz').read_bytes())==packet['archive'],
         'RELEASE_DRIFT')
    retained=proposal.get('retainedBuild') if proposal else None
    gate((folder/'build.claim').exists()==(retained is not None) and packet['operator']==session.operator
         and packet['account']==session.account and packet['targetSha256']==digest(session.plan['target'])
         and packet['revision']=='09bb0f9fb857fdc5fc10cceb86e6a14578968db0','REPAIR_DRIFT')
    verify_host=runpy.run_path(str(Path(__file__).with_name('step05-mvp-build.py')))['verify_host']
    journal,job,_,_,_,_,prior_pin=h['x']['prior'](folder.parent)
    prev=journal/'session-7781233562'
    closure_path,=prev.glob('closure-'+h['f']['PIN']+'*.json')
    closure=h['bound'](closure_path,closure_path.stem[8:])
    gate(closure['prior']==prior_pin and closure['billingOff'] and closure['temporaryDnsRestored'],'SESSION')
    report=h['bound'](prev/'provider-readback.json',closure['files']['provider-readback.json'])
    gate(report['gaps']==[],'PROVIDER_GAPS')
    subnet=h['bound'](prev/'subnet.json',report['records']['subnet'])['value']
    proof_api=runpy.run_path(str(Path(__file__).with_name('step05-mvp-provenance.py')))
    base=proof_api['pinned'](job/'base-manifest.json',proof_api['BASE_PINS']['manifest.json'])
    # The offline packet alone never supplies execution authority.
    packet=window_packet(packet,pin,proposal['cost'],retained)
    decision=relay_decision(session,packet,pin,proposal,subnet)
    consent_pin=h['save'](session.out/'repair-scope.json',decision)
    scope=owner.authorize_repair(packet,pin,copy.deepcopy(decision),consent_pin)
    gate(scope['decisionHash']==consent_pin and
         relay_decision(session,packet,pin,scope,subnet)==decision,'REPAIR_SCOPE_DRIFT')
    gate(scope['repairPacket']==pin and scope['account']==packet['account']
         and scope['operator']==packet['operator'] and scope['limits']==packet['limits']
         and scope['start']<=now()<scope['buildExpiry']<=scope['dispatch']
         <scope['end']<=scope['recoverBy']<=scope['start']+timedelta(hours=5)
         and scope['end']-scope['dispatch']<=timedelta(minutes=20),'REPAIR_AUTHORITY')
    bind=runpy.run_path(str(Path(__file__).with_name('step05-mvp-owner-channel.py')))['bound_channel']
    channel_pin=bind(scope,packet,pin)
    a['c']['cost'](scope['cost'],repair_packet=pin)
    # Admission reads the secret preimages through the independent observer.
    # Its deadline must be installed before Owner.admit calls empty_mounts.
    session.stop=observer.stop=scope['end']
    session.recover_by=observer.recover_by=scope['recoverBy']
    prepare_repair_billing(session,scope,owner)
    handoff=False
    try:
        if retained is None:
            with owner.builder_lease(session,packet,scope):
                build=submit_repair(session,folder,pin,release,scope['start'],scope['buildExpiry'],owner.cost)
                def check():
                    gate(now()<scope['buildExpiry'] and not (session.out/'STOP').exists(),'BUILD_WINDOW')
                    a['c']['cost'](owner.cost(),repair_packet=pin)
                collect_repair_evidence(session,release,build,base,check)
            proof=verify_host(session.out,repair_pin=pin)
            gate(proof['job']==build['id'] and proof['packet']==pin,'G2_BINDING')
        else:
            gate(scope['integration']['retainedBuild']==retained and scope['builder'] is None,'REUSE_SCOPE')
            proof=owner.retained_proof(retained)
            gate(proof['packet']==pin and proof['job']==retained['job'],'G2_BINDING')
        images=repair_images(session.plan,release,proof['subjects'])
        gate(owner.accept_changed_images(proof,images) is True,'G2_SECURITY_HOLD')
        h['save'](session.out/'repair-accepted',dict(packet=pin,images=images,job=proof['job']))
        admitted=owner.admit(session.plan)
        gate(admitted['decisionHash']==consent_pin and bind(admitted,packet,pin)==channel_pin and all(admitted[k]==scope[k] for k in ('start','dispatch','end','recoverBy','account',
             'temporaryDNS','link','unlink','repairPacket')) and admitted['images']==images
             and admitted['verifiedSubjects']==proof['subjects'] and admitted['repairRelease']==release,
             'ADMISSION_DRIFT')
        def transfer():
            nonlocal handoff
            handoff=True
        return candidate_batch(session,observer,owner,linked=(admitted,transfer))
    finally:
        if not handoff:
            try:owner.settle(session,[])
            finally:session.recover(scope)


def record_failure(session,phase,exc):
    # Persist each failure before another exception can mask it. Never
    # journal arbitrary exception text (it may contain authentication data).
    reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Z_0-9]{2,80}',str(exc)) else type(exc).__name__
    tb=exc.__traceback__
    while tb and tb.tb_next:tb=tb.tb_next
    h['save'](session.out/(phase+'-failure.json'),dict(reason=reason,utc=now().isoformat(),
        function=tb.tb_frame.f_code.co_name if tb else None,line=tb.tb_lineno if tb else None))


def candidate_batch(session,observer,owner,*,linked=None):
    """One in-process sequence for an authenticated owner integration.

    owner is the trusted private boundary for authority, provider evidence,
    signer contexts, client sessions and recovery. No JSON flag, prior journal
    or CLI argument constructs it. A new release must first satisfy G2.
    """
    plan=session.plan
    target=plan['target']
    required(plan)
    scope=owner.admit(plan) if linked is None else linked[0]
    gate(scope['packet']==digest(plan) and scope['project']==P and scope['run']==target['run']
         and scope['start']<=now()<scope['dispatch']<scope['end']<=scope['recoverBy']
         and scope['end']-scope['dispatch']<=timedelta(minutes=20)
         and scope['recoverBy']-scope['start']<=timedelta(hours=5),'CANDIDATE_AUTHORITY')
    a['c']['cost'](scope['cost'],repair_packet=scope.get('repairPacket') if linked else None)
    gate(type(scope['temporaryDNS']) is bool and session.account==scope['account'],'OPERATION_SCOPE')
    session.stop=scope['end']
    baselines=scope['baselines']
    gate(set(baselines)==set(SERVICES),'OFF_COVERAGE')
    release=scope['repairRelease']
    gate(scope['images']==repair_images(plan,release,scope['verifiedSubjects'])
         and scope['signing']['sourceRevision']==release['routeBaseRevision']
         and scope['signing']['repairRevision']==release['revision'],'IMAGE_COVERAGE')
    for role,image in scope['images'].items():
        off=plan['privateOff'][role]['spec']['template']['spec']['containers'][0]['image']
        gate(re.fullmatch(re.escape(off.split('@')[0])+r'@sha256:[a-f0-9]{64}',image),'CANDIDATE_IMAGE')
    fixture_bytes=fixture_payload()
    reviewed_access(plan,'projected',owner.effective('projected'))
    changes=approved_changes(plan,scope['policies'],scope['definitions'],scope['start'],
                             scope['end'],scope['iamHash'])
    h['save'](session.out/'candidate.claim',dict(packet=scope['packet'],iam=scope['iamHash']))
    jobs=[]
    records=[]
    objects={}
    pending=None
    channel=relay=None
    def register(request,client):
        nonlocal channel,pending
        channel,pending=client,request
    def probe(actor,mode,publication=None):
        nonlocal pending
        deadline=min(session.stop,now()+timedelta(minutes=20))
        req=probe_job(plan,actor,mode,deadline,objects if mode=='storage-read' else None,publication)
        index=len(jobs)
        pin=owner.approved_probe(index,req)
        pending=req
        settled,rows,raw=storage_probe(session,observer,req,pin,index,deadline,jobs[-1] if jobs else None)
        jobs.append(settled)
        pending=None
        records.extend(rows)
        if publication is not None:
            kind=mode.split('-')[0]
            objects[kind]=dict(generation=raw[0]['generation'],sha256=publication['sha256'])
            return dict(bucket=P+'-step05-'+('v2' if kind=='activation' else 'fixtures')+'-'+N,
                        object=target[kind],**objects[kind])
    observed={}
    def attach(versions):
        gate(set(objects)=={'fixture'} and not observed,'ATTACH_SEQUENCE')
        observed.update(attach_candidates(session,baselines,versions,scope['requests'],observer,scope['images']))
        return copy.deepcopy(observed)
    def publish(publication):
        gate(set(objects)=={'fixture'} and set(observed)==set(SERVICES),'PUBLICATION_SEQUENCE')
        return probe('publisher','activation-create',publication)
    try:
        if linked is None:
            prepare_billing(session,scope)
        else:
            linked[1]()
            gate(session.linked(session.call(h['b']['LINK'])),'BILLING_DRIFT')
        h['save'](session.out/'pregrant-dns',candidate_dns(session))
        reconcile_roles(session,scope)
        apply_policies(session,changes,scope['iamHash'],scope['dispatch'])
        readback=owner.effective('readback')
        result=reviewed_access(plan,'readback',readback)
        fixture=probe('publisher','fixture-create',fixture_bytes)
        if linked is not None:
            owner.wait_signing()
        signed=signed_batch(session,scope,fixture,owner.sign,attach,publish)
        gate(all(signed['configuration']['roles'][role]['image']==image for role,image in scope['images'].items())
             and set(objects)=={'fixture','activation'} and signed['lifecycle']['runId']==target['run'] and
             signed['lifecycle']['startsAtMs']==int(scope['dispatch'].timestamp()*1000) and
             signed['lifecycle']['expiresAtMs']==int(scope['end'].timestamp()*1000) and
             signed['lifecycle']['activation']['generation']==objects['activation']['generation'] and
             signed['lifecycle']['activation']['sha256']==objects['activation']['sha256'],'ACTIVATION_DRIFT')
        accepted=json.loads((session.out/'repair-accepted').read_bytes())
        gate(accepted['packet']==scope['repairPacket'] and accepted['images']==scope['images'],'REPAIR_ADMISSION')
        probe('client','denied-create')
        for actor in (*SERVICES,'publisher'):
            probe(actor,'storage-read')
        observations=dict(targetSha256=result['targetSha256'],readbackSha256=readback['hash'],results=records)
        evidence=dict(readback=readback,storage=dict(observations=observations,hash=digest(observations)))
        verified=a['c']['access'](target,evidence)['results']['storage']
        h['save'](session.out/'verified-storage',verified)
        # The bridge accepts only one job and its listener is time limited.
        # Finish all storage probes before starting its approved lease.
        relay_type=runpy.run_path(str(Path(__file__).with_name('step05-mvp-relay.py')))['Relay']
        relay=relay_type(globals(),session,scope,owner)
        relay.start()
        owner.before_dispatch(signed,verified)
        gate(scope['dispatch']<=now()<scope['end'],'DISPATCH_WINDOW')
        dispatch=runpy.run_path(str(Path(__file__).with_name('step05-mvp-owner-channel.py')))['dispatch']
        journey=dispatch(globals(),session,owner,scope,signed,jobs,register,relay)
        expected='guest revoked wrong-role malformed save replay cross-owner publish list detail edit withdraw quota stop stopped'.split()
        gate([row['label'] for row in journey]==expected and
             [row['status'] for row in journey]==[403,403,403,403,200,409,403,200,200,200,200,200,409,200,409]
             and now()<scope['end'],'JOURNEY_COVERAGE')
        owner.verify_durable_results(journey)
    except BaseException as exc:
        record_failure(session,'execution',exc)
        raise
    finally:
        # Inverse writes have their own deadline and must remain possible after STOP.
        try:
            if linked is not None:session.arm_cleanup_deadline(scope['recoverBy'])
            recover_candidates(session,observer,owner,scope,linked,relay,jobs,pending,channel,
                               baselines,objects,changes)
        except BaseException as exc:
            record_failure(session,'candidate-recovery',exc)
            raise
        finally:
            try:session.recover(scope)
            except BaseException as exc:
                record_failure(session,'service-recovery',exc)
                raise
    a['c']['verify_close'](plan,owner.settlement(),spending=scope['cost'].get('spendingApproval'))
    return dict(status='REVIEW_REQUIRED',executionAllowed=False)


def recover_candidates(session,observer,owner,scope,linked,relay,jobs,pending,channel,
                       baselines,objects,changes):
    if linked is not None:session.forward_guard=None
    session.stop=observer.stop=scope['recoverBy']
    # Settle failed/pending jobs and unknown writes before dependent cleanup.
    relay_hold=False
    if relay:
        try:
            relay.close()
        except Exception:
            relay_hold=True
    settle_probes(session,jobs,pending,scope['recoverBy'])
    owner.settle(session,jobs)
    user_hold=False
    if channel:
        try:
            channel.retire()
        except Exception:
            user_hold=True
    unresolved=restore_tags(session,baselines,scope['requests'],scope['recoverBy'])
    gate(not unresolved,'UNRESOLVED_TRAFFIC')
    retirement_error=None
    try:owner.retire_candidates_and_data(session)
    except Exception as exc:retirement_error=exc
    object_deadline=scope['recoverBy']-timedelta(minutes=20) if linked is not None else scope['recoverBy']
    generations=retire_objects(session,observer,objects,object_deadline)
    mounts=disable_mounts(session,scope.get('mounts',{}),scope['recoverBy'])
    policies=restore_policies(session,changes,scope['iamHash'],scope['recoverBy'])
    roles=retire_roles(session,scope['recoverBy']) if not policies else ['IAM_UNRESOLVED']
    if generations or mounts or policies or roles or retirement_error or user_hold or relay_hold:
        h['save'](session.out/'unresolved-recovery.json',dict(
            generations=generations,mounts=mounts,policies=policies,roles=roles,
            retirement=bool(retirement_error),users=user_hold,relay=relay_hold))
    if linked is not None and not policies and not roles:owner.revocation()
    gate(not generations and not mounts and not policies and not roles,'UNRESOLVED_RECOVERY')
    if retirement_error:raise retirement_error
    gate(not user_hold,'USER_RECOVERY_HOLD')
    gate(not relay_hold,'RELAY_RECOVERY_HOLD')


if __name__=='__main__':
    import sys
    if len(sys.argv)==3 and sys.argv[1]=='--prepare-repair':
        try:
            print(json.dumps(prepare_repair(Path.home(),sys.argv[2])))
        except Exception as exc:
            label=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Z_0-9]{2,64}',str(exc)) else 'PRIVATE_INPUT_UNAVAILABLE'
            sys.exit('HOLD '+label+' (offline, no Cloud calls)')
        sys.exit(0)
    if sys.argv[1:]!=['--review']:
        sys.exit('Offline preparation only. No live authority.')
    try:
        print(json.dumps(owner_review(Path.home())))
    except Exception as exc:
        label=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Z_0-9]{2,64}',str(exc)) else 'PRIVATE_INPUT_UNAVAILABLE'
        sys.exit('HOLD '+label+' (offline, no Cloud calls)')
    sys.exit(2)
