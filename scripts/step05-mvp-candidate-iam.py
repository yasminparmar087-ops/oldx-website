"""Compile exact temporary pilot policy deltas and guarded inverses.

No SDK, credentials, provider calls, role creation or execution authority.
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

def role_requirements():
    # A preexisting role with exactly these permissions may be reused.
    # Custom-role availability and support require current provider verification.
    return {kind:dict(suggestedRole=('roles/run.servicesInvoker' if kind=='Invoke'
                                    else PROJECT+'/roles/Step05Pilot'+kind),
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
# No standalone CLI; the caller must bind the compiled changes, current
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
        returned=session.write(label,api['write'],api['writeMethod'],change['writeBody'])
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
            if not (path/(label+'.response')).exists():
                gate(same_policy(change['before'],current),'IAM_WRITE_UNRESOLVED')
                if not (path/(label+'.noeffect')).exists():
                    h['save'](path/(label+'.noeffect'),current)
                continue
            post=json.loads((path/(label+'.response')).read_bytes())
            body=inverse(change,post,current)
            returned=session.write(label+'-undo',api['write'],api['writeMethod'],body)
            gate(restored_policy(change['before'],returned),'IAM_INVERSE_RESPONSE')
            final=policy_read(session,change)
            gate(same_policy(returned,final) and restored_policy(change['before'],final),'IAM_INVERSE_READBACK')
            h['save'](path/(label+'.restored'),final)
        except Exception as exc:
            unresolved.append(dict(resource=resource,reason=str(exc) if re.fullmatch(
                '[A-Z_0-9]{2,64}',str(exc)) else type(exc).__name__))
    return unresolved


def role_create_requests(support, existing):
    """Prepare only missing definitions, based on current authenticated inventory.

    support: permission -> explicit normalized provider custom-role support.
    existing: suggested role name -> authenticated Role, or None for confirmed absence.
    No calls here and no inference of absence from a denied read.
    """
    wanted=role_requirements()
    gate(set(existing)=={x['suggestedRole'] for x in wanted.values()},'ROLE_INVENTORY')
    result={}
    for kind,row in wanted.items():
        name=row['suggestedRole']
        actual=existing[name]
        if actual is not None:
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

def execution_readback(request,execution):
    root=job_name(request['name'])
    name=execution['name'].replace('projects/'+N+'/',PROJECT+'/',1)
    gate(re.fullmatch(re.escape(root)+r'/executions/[a-z0-9-]+',name) and
         job_name(execution['job'])==root and execution.get('uid') and
         execution.get('taskCount')==execution.get('parallelism')==1 and
         execution.get('completionTime') and not execution.get('reconciling') and
         execution.get('runningCount',0)==0 and execution.get('retriedCount',0)==0
         and execution.get('succeededCount',0)==1 and execution.get('failedCount',0)==0
         and execution.get('cancelledCount',0)==0,'JOB_EXECUTION_HOLD')
    task_matches(request['body']['template']['template'],execution['template'])
    return execution

def job_operation(session,operation,until):
    import time
    name=operation['name']
    gate(re.fullmatch(r'projects/(?:'+P+'|'+N+r')/locations/asia-south1/operations/[A-Za-z0-9._-]+',name),
         'JOB_OPERATION_SCOPE')
    for i in range(60):
        if operation.get('done'):
            gate('error' not in operation and 'response' in operation,'JOB_OPERATION_FAILED')
            return operation['response']
        gate(now()+timedelta(seconds=25)<until,'JOB_OPERATION_PENDING')
        time.sleep(3)
        operation=session.call(RUN_V2+name)
        gate(operation['name']==name,'JOB_OPERATION_DRIFT')
    raise ValueError('JOB_OPERATION_PENDING')

def job_write(session,label,url,method,body,until):
    gate(re.fullmatch(r'probe-[0-9]{2}-(create|patch|run|delete)',label)
         and not (session.out/(label+'.intent')).exists(),'JOB_NO_REPLAY')
    gate(now()+timedelta(seconds=30)<until,'JOB_WINDOW')
    return job_operation(session,session.write(label,url,method,body),until)

def run_probe_job(session,request,request_sha,index,until,previous=None):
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
        execution=execution_readback(old,previous['execution'])
        before=job_readback(old,session.call(url),prior['uid'])
        gate(before['etag']==prior['etag'] and
             before.get('latestCreatedExecution',{}).get('name')==execution['name'] and
             before['latestCreatedExecution'].get('completionTime') and
             not before.get('reconciling'),'JOB_PRIOR_PENDING')
        # Read the exact previous execution again before changing identity.
        execution_readback(old,session.call(RUN_V2+execution['name']))
        body=dict(copy.deepcopy(request['body']),name=name,etag=before['etag'])
        result=job_write(session,prefix+'patch',url+'?allowMissing=false','PATCH',body,until)
        live=job_readback(request,session.call(url),prior['uid'])
        gate(result['uid']==live['uid'] and live['etag']!=before['etag'],'JOB_PATCH_DRIFT')
    h['save'](session.out/(prefix+'ready'),live)
    # No execution overrides: only the exact read-back Job spec is run.
    result=job_write(session,prefix+'run',url+':run','POST',dict(etag=live['etag']),until)
    ename=result['name']
    gate(re.fullmatch(re.escape(name)+r'/executions/[a-z0-9-]+',
         ename.replace('projects/'+N+'/',PROJECT+'/',1)),'JOB_EXECUTION_SCOPE')
    observed=execution_readback(request,session.call(RUN_V2+ename))
    gate(observed['uid']==result['uid'],'JOB_EXECUTION_REPLACED')
    after=job_readback(request,session.call(url),live['uid'])
    gate(after.get('latestCreatedExecution',{}).get('name')==ename and
         after['latestCreatedExecution'].get('completionTime'),'JOB_EXECUTION_DRIFT')
    receipt=dict(request=request,job=after,execution=observed,
                 executionSucceeded=True,probeResultsVerified=False)
    h['save'](session.out/(prefix+'settled'),receipt)
    return receipt

def retire_probe_job(session,previous,index,until):
    """Delete only the same owned Job after its known successful execution settled."""
    from urllib.parse import quote
    gate(type(index)==int and 0<=index<99,'JOB_INDEX')
    request=previous['request']
    execution=execution_readback(request,previous['execution'])
    name=job_name(request['name'])
    url=RUN_V2+name
    live=job_readback(request,session.call(url),previous['job']['uid'])
    gate(live['etag']==previous['job']['etag'] and
         live.get('latestCreatedExecution',{}).get('name')==execution['name'] and
         live['latestCreatedExecution'].get('completionTime'),'JOB_RETIRE_DRIFT')
    execution_readback(request,session.call(RUN_V2+execution['name']))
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
    execution=execution_readback(request,settled['execution'])
    job=job_name(request['name']).rsplit('/',1)[1]
    name=execution['name'].rsplit('/',1)[1]
    gate(re.fullmatch('[a-z0-9-]+',name) and name.startswith(job+'-'),'PROBE_LOG_NAME')
    log='projects/'+P+'/logs/run.googleapis.com%2Fstdout'
    filt=' AND '.join([
        'resource.type="cloud_run_job"','resource.labels.project_id="'+P+'"',
        'resource.labels.location="asia-south1"','resource.labels.job_name="'+job+'"',
        'labels.execution_name="'+name+'"','labels.task_index="0"',
        'labels.task_attempt="0"','logName="'+log+'"'])
    return dict(resourceNames=[PROJECT],filter=filt,pageSize=20,orderBy='timestamp desc')

def verify_probe_log(settled,response):
    request=settled['request']
    execution=execution_readback(request,settled['execution'])
    gate(not response.get('nextPageToken') and len(response.get('entries',[]))==1,'PROBE_LOG_COVERAGE')
    entry=response['entries'][0]
    job=job_name(request['name']).rsplit('/',1)[1]
    name=execution['name'].rsplit('/',1)[1]
    labels=entry['labels']
    gate(entry['resource']['type']=='cloud_run_job' and all(
        entry['resource']['labels'].get(k)==v for k,v in
        {'project_id':P,'location':'asia-south1','job_name':job}.items()) and
        labels.get('execution_name')==name and labels.get('task_index')=='0' and
        labels.get('task_attempt')=='0' and entry['logName']=='projects/'+P+'/logs/run.googleapis.com%2Fstdout'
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

def collect_probe_log(session,settled,index,until):
    """One scoped Logging read; no replay of a Job on delayed logs."""
    gate(type(index)==int and 0<=index<99 and now()+timedelta(seconds=20)<until,'PROBE_LOG_WINDOW')
    label='probe-%02d-log'%index
    gate(not (session.out/(label+'.json')).exists(),'PROBE_LOG_ALREADY_RECORDED')
    response=session.call('https://logging.googleapis.com/v2/entries:list','POST',probe_log_request(settled))
    receipt=verify_probe_log(settled,response)
    h['save'](session.out/(label+'.json'),response)
    h['save'](session.out/(label+'.verified'),receipt)
    return receipt
