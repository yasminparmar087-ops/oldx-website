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
    return {kind:dict(suggestedRole=PROJECT+'/roles/Step05Pilot'+kind,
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
