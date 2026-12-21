#!/usr/bin/python3 -IB
"""Owner WSL. One synthetic build, no deployment. A consumed attempt can only recover."""
from collections import Counter
from copy import copy,deepcopy
from datetime import datetime,timedelta
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import random
from email.utils import parsedate_to_datetime
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

HERE=Path(__file__).resolve()
m=runpy.run_path(str(HERE.with_name('step05-mvp-build-preflight.py')))
p=m['packet']
b,sdk,proof=m['b'],m['sdk'],m['proof']
need,now,save,read,digest,sha=[m[k] for k in ('need','now','save','read','digest','sha')]
P,N,SA,REPO,BUCKET=[p[k] for k in ('P','N','SA','REPO','BUCKET')]
AR='https://artifactregistry.googleapis.com/v1/'+p['LOCATION']+'/repositories/'+REPO
IAM='https://iam.googleapis.com/v1/'+p['PROJECT']
ACCOUNT=IAM+'/serviceAccounts/'+SA
STORAGE=b['STORE']+'/'+BUCKET
BUILD='https://cloudbuild.googleapis.com/v1/'+p['LOCATION']+'/builds'
CRM=sdk['CRM']
TOOLS=Path.home()/'step05-setup-7667499077/scripts/gcrane'
NAME='build-7674783913'
MIN=timedelta(minutes=1)
ENDSTATES={'SUCCESS','FAILURE','INTERNAL_ERROR','TIMEOUT','CANCELLED','EXPIRED'}
instant=lambda s:datetime.fromisoformat(s.replace('Z','+00:00'))


PRIOR_SCRIPT='9ee4be0b15c66192d2ebc83aceff50b170e899bd098d389f901139fb03c7df20'
OPERATION='operations/acf.p2-888378486197-f93e35dd-3962-4521-8376-18ce46aca550'
SERVICE='cloudbuild.googleapis.com'
AR_ROOT='https://artifactregistry.googleapis.com/v1/'
RECOVERY_LIMIT=instant('2026-12-13T20:47:06Z')
LOCATIONS={p['LOCATION'],'projects/'+N+'/locations/asia-south1'}


SETTLED_SCRIPT='053b1be4db87d04fc352424b5c9f070cf29d2a698c171a0539d4dfc4dfdb6f51'
OBSERVATION='1fa8e8f1a239d8e5ad4a4b203fcbffed4cb2f3f3227c931dd25d304c6ca329a5'
COPY_LIMIT=instant('2026-12-13T23:14:58.767520Z')
REGISTRY_HOST='asia-south1-docker.pkg.dev'


COPY_SCRIPT='f098537f9efecf6088578f241fff6f44e7e784ae4b6748a0e03eef0546ec3a1b'
COPY_RECEIPT='62e5c7d58795f075af18358ffa52ce49d139fdd2c9ec46d845f5814fa95802d2'
AR_METHODS=('google.devtools.artifactregistry.v1.ArtifactRegistry.SetIamPolicy','google.iam.v1.IAMPolicy.SetIamPolicy')
AR_NAMES=tuple(sorted(loc+'/repositories/'+REPO for loc in LOCATIONS))


class BillingDisabled(ValueError):
    """Only raised for a recognized provider billing failure on a read."""
    def __init__(self,endpoint):
        super().__init__('BILLING_DISABLED')
        self.endpoint=endpoint


def endpoint_label(method,url):
    from urllib.parse import urlsplit
    target=urlsplit(url)
    # Only expose service and operation, never paths, principals, query strings or bodies.
    path=target.path
    operation=next((name for name in ('getIamPolicy','setIamPolicy','disable','enable','undelete',
        'cancel','list') if path.endswith(':'+name)),None)
    if not operation:
        operation=next((name for name in ('dockerImages','repositories','locations','triggers','builds',
            'defaultServiceAccount','keys','serviceAccounts','roles','services','jobs','billingInfo','buckets')
            if name in path.split('/')),'resource')
    return method+' '+str(target.hostname)+'/'+operation


def provider_error(response,method,url,*,vacancy_url=None):
    from urllib.parse import urlsplit
    try:
        error=response.json()['error']
        if not isinstance(error,dict):
            error={}
    except (ValueError,TypeError,KeyError):
        error={}
    label=endpoint_label(method,url)
    if response.status_code==403 and method=='GET' and url==vacancy_url:
        message='The billing account for the owning project is disabled in state absent'
        errors=error.get('errors')
        if (error.get('code')==403 and error.get('message')==message and
            isinstance(errors,list) and len(errors)==1 and isinstance(errors[0],dict) and
            errors[0].get('reason')=='accountDisabled' and errors[0].get('message',message)==message
            and not error.get('details')):
            print('PROVIDER_ERROR',label,403,'accountDisabled','OWNING_PROJECT_BILLING_ABSENT',flush=True)
            return BillingDisabled(label+' accountDisabled')
    details=error.get('details')
    info=[d for d in details if isinstance(d,dict) and d.get('@type')=='type.googleapis.com/google.rpc.ErrorInfo'] if isinstance(details,list) else []
    if response.status_code==429:
        for item in info[:2]:
            meta=item.get('metadata')
            if isinstance(meta,dict):
                safe={k:v for k,v in meta.items() if k in ('quota_metric','quota_limit','service','consumer')
                      and isinstance(v,str) and re.fullmatch('[A-Za-z0-9_./:-]{1,160}',v)}
                print('QUOTA_INFO',json.dumps(safe,sort_keys=True),flush=True)
    reasons=[d.get('reason') for d in info]
    codes=[v for v in reasons if isinstance(v,str) and re.fullmatch('[A-Z0-9_]{1,80}',v)]
    status=error.get('status')
    if not isinstance(status,str) or not re.fullmatch('[A-Z0-9_]{1,80}',status):
        status='UNKNOWN'
    print('PROVIDER_ERROR',label,response.status_code,status,','.join(codes) or 'NO_ERROR_INFO',flush=True)
    read_only=method=='GET' or (method=='POST' and url.endswith((':getIamPolicy','/entries:list')))
    if (read_only and response.status_code==403 and error.get('code',403)==403 and
        status=='PERMISSION_DENIED' and reasons==['BILLING_DISABLED'] and info[0].get('domain')=='googleapis.com'):
        metadata=info[0].get('metadata',{})
        if (isinstance(metadata,dict) and metadata.get('consumer') in (None,'projects/'+P,'projects/'+N)
            and metadata.get('service') in (None,urlsplit(url).hostname)):
            return BillingDisabled(label)
    if url==CRM+':setIamPolicy':
        try:
            print('PROJECT_IAM_ERROR',json.dumps(safe_status(error)),flush=True)
        except (ValueError,KeyError,TypeError,AttributeError):
            pass
    return ValueError('HTTP_'+str(response.status_code))


def safe_status(status):
    def clean(value):
        text=re.sub(r'[^ -~]',' ',str(value))
        text=re.sub(r'(?i)(?:bearer|token|signature|password|secret|authorization)\s*[:= ]\s*\S+','[redacted]',text)
        text=re.sub(r'https?://\S+|[\w.+-]+@[\w.-]+|[A-Za-z0-9_+/=-]{32,}|[0-9]{10,}','[redacted]',text)
        return text[:480]
    details=[d for d in (status.get('details') or []) if isinstance(d,dict)]
    return dict(code=status.get('code'),message=clean(status.get('message','')),
                reasons=[clean(d['reason']) for d in details if d.get('reason')][:4],
                fields=[(clean(v.get('field','')),clean(v.get('description',''))) for d in details
                        for v in d.get('fieldViolations',[]) if isinstance(v,dict)][:4])


UNCHANGED_RECEIPT='796db990200f936cd2cdfec26723439f51317889f8d129653dd40ced6ef08565'
IMAGE_PERMS=['artifactregistry.repositories.downloadArtifacts','artifactregistry.repositories.uploadArtifacts']
CREATORS={'artifactregistry.repositories.create','artifactregistry.repositories.createOnPush'}


def lease_rows(doc):
    rows=deepcopy(doc['grants'])
    need(len(rows)==3 and rows[2]['write']==CRM+':setIamPolicy' and rows[2]['method']=='POST'
         and rows[2]['read']==CRM+':getIamPolicy' and rows[1]['read']==AR+':getIamPolicy','PROJECT_TARGET')
    for i,(name,perms) in enumerate([('Step05SourceGet',['storage.objects.get']),
                                    ('Step05ImageIO',IMAGE_PERMS),('Step05BuildLog',['logging.logEntries.create'])]):
        binding=rows[i]['addOnly']
        need(binding['role']==p['PROJECT']+'/roles/'+name and binding['members']==[p['MEMBER']]
             and binding['condition']['title']==name and
             sorted(doc['setup'][3+i]['body']['role']['includedPermissions'])==perms,'ROLE_BOUNDARY')
    # Keep the repository GET exclusively for unchanged-policy evidence.
    rows[1].update(write=rows[2]['write'],method='POST',combinedWith=2,
                   reverse='Remove both project additions in one guarded inverse')
    return rows


def paired_policy(before,rows):
    image,log=[row['addOnly'] for row in rows[1:]]
    for row,name in ((image,'Step05ImageIO'),(log,'Step05BuildLog')):
        need(row['role']==p['PROJECT']+'/roles/'+name and row['members']==[p['MEMBER']]
             and row['condition']['title']==name and rows[1]['write']==rows[2]['write']==CRM+':setIamPolicy',
             'PROJECT_LEASE_SCOPE')
    expr=image['condition']['expression']
    need(expr==log['condition']['expression'],'LEASE_MISMATCH')
    match=re.fullmatch(r'request\.time >= timestamp\("([0-9T:-]+Z)"\) && request\.time < timestamp\("([0-9T:-]+Z)"\)',expr)
    need(match and 0<(instant(match[2])-instant(match[1])).total_seconds()<=6600,'TIME_ONLY')
    need(not any(row['role'] in (image['role'],log['role']) for row in before['bindings']),'ROLE_ALREADY_BOUND')
    desired=p['policy_change'](before,log)
    desired['bindings'].append(image)
    return desired


def lease_project_gate(doc,live,agents):
    image=doc['grants'][1]['addOnly']
    need(live['bindings'].count(image)==1,'IMAGE_LEASE_DRIFT')
    without=dict(live,bindings=[b for b in live['bindings'] if b!=image])
    m['project_gate'](doc,without,agents,True)


PROVIDER_CREATORS={
    'roles/cloudbuild.serviceAgent':(b['RELEASE']['roles/cloudbuild.serviceAgent'],
                                     'artifactregistry.repositories.createOnPush'),
    'roles/run.serviceAgent':(b['PAIRS']['roles/run.serviceAgent'],'artifactregistry.repositories.create')
}


def creator_gate(project,roles,operator):
    # This is a positive inventory of residual powers. Absence of a usable selector
    # is checked separately. Never infer that either provider lacks permission.
    creators={}
    for binding in project['bindings']:
        role=binding['role']
        powers=CREATORS.intersection(roles[role])
        if not powers:
            continue
        if role=='roles/owner':
            need(binding==dict(role=role,members=['user:'+operator]),'OTHER_REPOSITORY_CREATOR')
            continue
        member,permission=PROVIDER_CREATORS.get(role,(None,None))
        need(powers=={permission} and binding==dict(role=role,members=[member]) and
             role not in creators,'OTHER_REPOSITORY_CREATOR')
        creators[role]=dict(member=member,permission=permission,expanded=digest(sorted(roles[role])))
    need(set(creators)==set(PROVIDER_CREATORS),'CREATOR_BASELINE_CHANGED')
    return creators


def build_destinations(doc,release):
    # Reconstruct the reviewed build scripts. The gcr.io Docker worker is a
    # digest-pinned input. Only Cloud Build's four explicit images may be pushed.
    build=release['build']
    need(build==doc['oneBuild']['body'] and build['serviceAccount']==p['PROJECT']+'/serviceAccounts/'+SA and
         set(build)=={'source','serviceAccount','images','steps','timeout','queueTtl','options'} and
         len(build['steps'])==len(set(build['images']))==len(build['images'])==4,'BUILD_DESTINATIONS')
    template=HERE.parents[1]/'deployment/four-role/v2-four-role-private-off-build.request.json'
    need(sha(template)=='71f90d95348c3a8602ecafc015fadd5c7c269965c21953ed787a170619987434','WORKER_TEMPLATE')
    old={s['id']:s for s in read(template)['steps']}
    for role,tag,step in zip(('mediator','gateway','backend','reader'),build['images'],build['steps']):
        need(re.fullmatch(re.escape(p['REGISTRY'])+r'/[a-z0-9-]+:r[a-f0-9]{24}-off',tag),'FOREIGN_PUSH')
        prior=old['v2-build-'+role]
        pin=release['proofs'][role]['inventory']
        need(re.fullmatch('[a-f0-9]{64}',pin),'CONTEXT_PIN')
        verify="cd /workspace/"+role+"\necho '"+pin+"  SHA256SUMS' | sha256sum -c -\nsha256sum --quiet -c SHA256SUMS\n"
        script=re.sub('^image=.*$',verify+"image='"+tag+"'",prior['script'],count=1,flags=re.M)
        script=script.replace('/v2-role-proof/'+role,'/workspace/'+role,1)
        need(step==dict(prior,script=script),'UNREVIEWED_BUILD_STEP')
    return digest(build)


def unchanged(before,live):
    need(before.get('etag') and before==live and not before.get('bindings'),'REPOSITORY_POLICY_DRIFT')


def redirect(url,location):
    from urllib.parse import urljoin,urlsplit
    need(location and not re.search(r'[\x00-\x20\\]',location),'UNEXPECTED_REDIRECT')
    link=urljoin(url,location)
    target=urlsplit(link)
    need(target.scheme=='https' and target.netloc in (REGISTRY_HOST,'storage.googleapis.com')
         and not target.fragment and (urlsplit(url).netloc==REGISTRY_HOST or
         target.netloc=='storage.googleapis.com'),'UNEXPECTED_REDIRECT')
    return link,target.netloc==REGISTRY_HOST


def guarded(action,cleanup):
    try:
        result=action()
    except BaseException as primary:
        print('PRIMARY_FAILURE',reason(primary),flush=True)
        try:
            cleanup()
        except BaseException as secondary:
            print('RECOVERY_HOLD',reason(secondary),flush=True)
        raise
    cleanup()
    return result


def observation(private):
    def match(path):
        if path.is_symlink() or not path.is_file():
            return False
        info=path.stat()
        return (info.st_uid==os.getuid() and info.st_size<=1048576 and
                not info.st_mode & 0o022 and sha(path)==OBSERVATION)
    for root in [private,*Path.home().glob('step05-*')]:
        if root.is_symlink():
            continue
        for path in ([root] if root.is_file() else root.rglob('*')):
            if match(path):
                return path
    path=Path(input('Absolute path to existing private observation: ')).expanduser()
    need(path.is_absolute() and match(path),'OBSERVATION_PIN')
    return path


def descriptors(raw,observed):
    need(proof['sha'](raw)==p['BASE'] and proof['sha'](observed)==OBSERVATION,'COPY_PIN')
    manifest=json.loads(raw)
    items=[manifest['config'],*manifest['layers']]
    need(len(items)==3,'BLOB_COUNT')
    # The owner diagnostic is hash pinned, not a new independent blob measurement.
    text=observed.decode('utf-8')
    cursor=0
    for item in items:
        h=item['digest']
        need(re.fullmatch('sha256:[0-9a-f]{64}',h) and type(item['size']) is int and item['size']>0,'BLOB_DESCRIPTOR')
        pos=text.find(h[7:],cursor)
        need(pos>=cursor and re.search(r'(?<![0-9])'+str(item['size'])+r'(?![0-9])',text),'OBSERVATION_DESCRIPTOR')
        cursor=pos+64
    return [dict(digest=i['digest'],size=i['size']) for i in items]


def operation_url(base,name):
    # Service Usage and Artifact Registry have different resource templates.
    need(isinstance(name,str) and base in (b['SU'],AR_ROOT),'OP_ENDPOINT')
    parent,_,leaf=name.rpartition('/')
    allowed={'operations'} if base==b['SU'] else {loc+'/operations' for loc in LOCATIONS}
    need(parent in allowed and leaf not in ('.','..') and
         re.fullmatch(r'[a-zA-Z0-9._~:@+-]{1,512}',leaf),'OP_NAME')
    return base+'/'.join(quote(segment,safe='') for segment in name.split('/'))


def api_result(op,state):
    need(op['name']==OPERATION and op.get('done') is True and 'error' not in op
         and not op.get('response',{}).get('failures'),'API_OPERATION')
    need(state['name']=='projects/'+N+'/services/'+SERVICE and state['state']=='ENABLED','API_STATE')


def default_builder(obj):
    need(obj.get('name') in {loc+'/defaultServiceAccount' for loc in LOCATIONS},'DEFAULT_LOCATION')
    # This is a fallback selector, never an authorized submitter or execution identity.
    email=obj.get('serviceAccountEmail','')
    for prefix in ('projects/'+P+'/serviceAccounts/','projects/'+N+'/serviceAccounts/'):
        if email.startswith(prefix):
            email=email[len(prefix):]
            break
    need(email in ('',b['DEFAULT'],N+'@cloudbuild.gserviceaccount.com'),'DEFAULT_ACCOUNT')
    return email


def deadlines(start,doc):
    # The existing audit authority must be handed over before it ends.
    need(start<m['RECOVER'],'AUDIT_HANDOFF_EXPIRED')
    end=start+180*MIN
    recovery=start+300*MIN
    need(recovery<min(instant(doc['expiry']),instant(doc['risk']['exclusiveEnd']),sdk['TRIAL_STOP']),
         'EVIDENCE_OR_RECOVERY_EXPIRES')
    return end,recovery


def grant_plan(doc,start,end):
    start=start.replace(microsecond=0)
    expiry=min(start+110*MIN,end)
    need(expiry-start>=100*MIN,'INSUFFICIENT_GRANT_LIFETIME')
    stamp=lambda t:t.isoformat().replace('+00:00','Z')
    rows=deepcopy(doc['grants'])
    for row in rows:
        binding=row['addOnly']
        cond=binding['condition']
        suffix=cond['expression'].split(' && resource.name',1)
        cond['expression']='request.time >= timestamp("'+stamp(start)+'") && request.time < timestamp("'+stamp(expiry)+'")'
        if len(suffix)==2:
            cond['expression']+=' && resource.name'+suffix[1]
        need(binding['members']==[p['MEMBER']],'BUILDER_ONLY')
    return dict(doc,grants=rows),start,expiry


def executable(root):
    return root/'bin/gcloud'


def verify_host(directory=None,*,repair_pin=None):
    # Run only the pinned offline verifier as an unprivileged user, without the SDK environment.
    user=pwd.getpwnam('bajuto-dev') if os.getuid()==0 else pwd.getpwuid(os.getuid())
    with tempfile.TemporaryDirectory(prefix='step05-proof-',dir='/var/tmp') as tmp:
        root=Path(tmp)
        script=root/'scripts'
        script.mkdir()
        for f in ('step05-mvp-provenance.py','step05-a3v-managed-provenance.py','step05-a4c-four-signed-provenance.py'):
            shutil.copyfile(HERE.with_name(f),script/f)
        key=Path('deployment/four-role/a3v-google-hosted-worker-v1.pem')
        (root/key.parent).mkdir(parents=True)
        shutil.copyfile(HERE.parents[1]/key,root/key)
        cmd=['/usr/bin/python3','-IB']
        if directory is None:
            cmd+=['-c',"import runpy;runpy.run_path('scripts/step05-mvp-provenance.py')['load']()"]
        else:
            items=['packet.json','source.tgz','intent.json','approval.json','accepted.json',
                   'build.json','base-manifest.json']
            if repair_pin is not None:
                need(re.fullmatch('[a-f0-9]{64}',repair_pin),'REPAIR_PIN')
                items[items.index('approval.json')]='release.json'
            for item in read(directory/'build.json')['results']['images']:
                base=item['name'].rsplit('/',1)[1].split(':')[0]
                need(re.fullmatch('[a-z0-9-]+',base),'IMAGE_NAME')
                items.extend([base+'/manifest.json',base+'/provenance.json'])
                for child in ('platform.json','attestation.json'):
                    if (directory/base/child).exists():
                        items.append(base+'/'+child)
            for f in items:
                (root/'input'/f).parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(directory/f,root/'input'/f)
            cmd+=['scripts/step05-mvp-provenance.py']
            cmd+=['children','input'] if repair_pin is None else ['route-repair','input',repair_pin]
        for f in [root,*root.rglob('*')]:
            if os.getuid()==0:
                os.chown(f,0,user.pw_gid)
            f.chmod(0o750 if f.is_dir() else 0o440)
        opts=dict(user=user.pw_uid,group=user.pw_gid,extra_groups=[]) if os.getuid()==0 else {}
        result=subprocess.run(cmd,cwd=root,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL,
                              capture_output=True,timeout=90,**opts)
        need(result.returncode==0,'PROVIDER_ROOT_OR_EVIDENCE')
        if directory is not None:
            return json.loads(result.stdout)


LEGACY='serviceAccount:'+N+'@cloudbuild.gserviceaccount.com'
LEGACY_ROW=dict(role='roles/cloudbuild.builds.builder',members=[LEGACY])


def legacy_change(doc,before):
    policy=deepcopy(before)
    need(policy['bindings'].count(LEGACY_ROW)==1 and
         sum(len(row['members']) for row in policy['bindings'])==11,'LEGACY_DELTA')
    policy['bindings'].remove(LEGACY_ROW)
    m['project_gate'](doc,policy,['roles/cloudbuild.serviceAgent'])
    return dict(policy=policy,updateMask='bindings,etag')


def normalized(policy):
    value=deepcopy(policy)
    for row in value.get('bindings',[]):
        row['members'].sort()
    value['bindings']=sorted(value.get('bindings',[]),key=digest)
    return value


def write_bytes(path,data):
    with path.open('xb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


# Only after exact role AND same-project principal matching. Never subtract
# these powers from the graph. No customer-managed identity inherits this trust.
POLICY_WRITE='resourcemanager.projects.setIamPolicy'
SUBMIT='cloudbuild.builds.create'
CRITICAL={POLICY_WRITE,SUBMIT,'iam.serviceAccountKeys.create','iam.serviceAccountKeys.upload',
          'iam.serviceAccounts.setIamPolicy'}
PROVIDER_PATHS={m['phase']['v']['MANAGEMENT'][0]:{POLICY_WRITE},
                'roles/run.serviceAgent':{SUBMIT},'roles/cloudbuild.serviceAgent':{SUBMIT}}


def exclusion(operator,subjects,policies,roles,grants):
    """Upper bound on authority. Count conditional allows even when inactive.
    No deny, PAB, expiry, audit silence or owner assertion is needed for exclusion.
    Only the exact Google service identities from the reviewed project are roots.
    """
    owner='user:'+operator
    builder=p['MEMBER']
    trusted={**b['PAIRS'],**b['RELEASE']}
    if roles.get(AGENT_ROLE)==AGENT_POWERS:
        trusted[AGENT_ROLE]=AGENT
    for role,member in (m['phase']['v']['MANAGEMENT'],m['phase']['v']['a']['RULES']):
        trusted[role]=member
    old={'serviceAccount:'+email for email in subjects}
    need(len(old)==8 and old.isdisjoint({owner,builder,*trusted.values()}),'IDENTITY_COLLISION')
    old.add(LEGACY)
    rights={}
    reviewed={}
    aliases={'projectOwner:'+P:{owner},'projectEditor:'+P:set(),'projectViewer:'+P:set()}
    # Exact project_gate already excludes editors, viewers, groups and federated grants.
    for resource,policy in policies.items():
        for row in policy.get('bindings',[]):
            role=row['role']
            permissions=roles[role]
            need(permissions and row['members'],'EMPTY_ROLE')
            for member in row['members']:
                if resource=='project' and member!=owner:
                    powers=CRITICAL.intersection(permissions)
                    if powers:
                        need(member==trusted.get(role) and 'condition' not in row and
                             powers<=PROVIDER_PATHS.get(role,set()),'OTHER_SUBMITTER')
                        reviewed[member]=dict(role=role,powers=sorted(powers))
                if member in old:
                    # Include the entire binding, even a conditional or nominally
                    # read-only one, in the reachable set before deciding.
                    rights.setdefault(member,{}).setdefault(resource,set()).update(permissions)
                    continue
                if member==builder:
                    allowed=grants.get(resource)
                    need(row in allowed if isinstance(allowed,list) else row==allowed,'BUILDER_ESCAPE')
                elif resource=='project':
                    need('condition' not in row and
                         (member==owner if role=='roles/owner' else member==trusted.get(role)),'UNKNOWN_CONTROLLER')
                else:
                    need(resource=='source' and member in aliases and 'condition' not in row and
                         role in {'roles/storage.legacy'+v for v in
                                  ('BucketOwner','BucketReader','ObjectOwner','ObjectReader')},'RESOURCE_CONTROLLER')
                for principal in aliases.get(member,{member}):
                    rights.setdefault(principal,{}).setdefault(resource,set()).update(permissions)
    # Overapproximate every mint, key, delegation, policy and workload selector as
    # control of all local accounts. Google-managed agents are external identities,
    # never targets of this project's SA roles. No opaque principal may enter.
    target=old|{builder}
    graph={}
    for principal,by_scope in rights.items():
        project=by_scope.get('project',set())
        control=sorted(q for q in project if q.startswith(('iam.serviceAccounts.','iam.serviceAccountKeys.',
            'iam.roles.','cloudbuild.','run.','compute.instances.','pubsub.','serviceusage.services.'))
            or q.endswith('.setIamPolicy'))
        # Even a single service permission may be a selector. Assume all
        # reviewed agents can be selected from any project-level grant.
        reachable=(target|set(trusted.values())) if project else set()
        graph[principal]=dict(selectors=control,targets=sorted(reachable & (target|set(rights))),
                              scopes={k:sorted(v) for k,v in by_scope.items()})
    need({'iam.serviceAccounts.actAs','cloudbuild.builds.create'}<=rights.get(owner,{}).get('project',set()),
         'OWNER_SELECTOR')
    if 'repository' in policies:
        agent=b['RELEASE']['roles/cloudbuild.serviceAgent']
        need('iam.serviceAccounts.getAccessToken' in rights.get(agent,{}).get('project',set()),
             'BUILD_AGENT_TOKEN_PATH')
    reached=set(old)
    while True:
        more={t for who in reached for t in graph.get(who,{}).get('targets',[])}-reached
        if not more:
            break
        reached.update(more)
    need(reached==old and reached.isdisjoint(rights),'INDIRECT_AUTHORITY')
    return dict(graph=graph,reviewedProviderPaths=reviewed,excluded=sorted(old),potentiallyLive=True)


class Runner:
    replacement=False
    propagating=False
    billing_off_verified=False
    link_visible=False
    paired=False
    role_prefix='role'
    builder_action='builder'

    def __init__(self,session,root,private,old,doc,release,folder):
        self.s=session
        self.root=root
        self.private=private
        self.old=old
        self.doc=doc
        self.release=release
        self.out=folder
        self.consent=folder/"consent.json"
        self.stage='initial'
        self.actors=[]
        self.roles={}
        self.access=None
        self.identities={}
        self.end=self.recover_by=None
        self.expiry=None
        self.forward=True
        self.pending=set()
        self.clock=(now(),time.monotonic())
        self.src=release['build']['source']['storageSource']
        self.object=STORAGE+'/o/'+quote(self.src['object'],safe='')
        self.grants=doc['grants']

    def clock_delta(self,t):
        shift=(t-self.clock[0]).total_seconds()-(time.monotonic()-self.clock[1])
        if abs(shift)>=30:
            print('CLOCK_SHIFT stage',self.stage,'utc',t.isoformat(),'wall_minus_monotonic_s',f'{shift:+.6f}',flush=True)
            raise ValueError('CLOCK_SHIFT')
        return shift

    def clock_preflight(self,stage):
        # Bracket each Windows reading with WSL UTC. Never rebase the lease clock.
        self.stage=stage
        samples=[]
        for i in range(2):
            if i:
                time.sleep(5)
            begin=time.monotonic()
            left=now()
            host=subprocess.run(['/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe',
                '-NoProfile','-NonInteractive','-Command','[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()'],
                stdin=subprocess.DEVNULL,capture_output=True,timeout=8)
            right=now()
            elapsed=time.monotonic()-begin
            drift=self.clock_delta(right)
            need(host.returncode==0 and re.fullmatch(rb'[0-9]{13}',host.stdout.strip()),'WINDOWS_UTC_UNAVAILABLE')
            offset=int(host.stdout.strip())/1000-(left.timestamp()+right.timestamp())/2
            print('CLOCK_SAMPLE',stage,'host_minus_wsl_s',f'{offset:+.3f}','uncertainty_s',round(elapsed/2,3),
                  'wall_minus_monotonic_s',f'{drift:+.6f}',flush=True)
            need(elapsed<=4 and abs(offset)+elapsed/2<5 and abs(drift)<2,'CLOCK_UNSTABLE')
            samples.append((drift,offset,elapsed))
        a,b=samples
        need(abs(b[0]-a[0])<0.5 and abs(b[1]-a[1])<1+(a[2]+b[2])/2,'CLOCK_UNSTABLE')
        return samples

    def check(self,margin=0):
        t=now()
        if self.forward:
            if hasattr(self,'archive'):
                need(not (self.archive/'STOP').exists(),'MANUAL_STOP')
            need(not (self.out/'STOP').exists(),'MANUAL_STOP')
            self.clock_delta(t)
            if self.end:
                need(t+timedelta(seconds=margin)<self.end,'RUN_EXPIRED')
        else:
            need(t+timedelta(seconds=margin)<self.recover_by,'RECOVERY_EXPIRED')

    def api(self,url,body=None,*,method=None,absent=False,raw=False):
        need(not getattr(self,'clock_preview',False),'LOCAL_ONLY')
        self.check(30)
        method=method or ('GET' if body is None else 'POST')
        if self.replacement and self.forward and url.startswith(AR_ROOT):
            need(self.link_visible,'REGISTRY_BEFORE_RELINK')
        if self.propagating or getattr(self,'checking_unlinked',False):
            need(method=='GET' or (method=='POST' and url.endswith((':getIamPolicy','/entries:list'))),
                 'ADMISSION_READ_ONLY')
        need(not (url.startswith(AR_ROOT) and ':setIamPolicy' in url),'REPOSITORY_WRITE_FORBIDDEN')
        retryable=(method=='GET' and body is None) or (method=='POST' and (
            url in (CRM+':getIamPolicy','https://logging.googleapis.com/v2/entries:list') or
            (url.startswith(b['IAM']+'/') and url.endswith(':getIamPolicy') and '?' not in url)))
        crm=retryable and url in (CRM,CRM+':getIamPolicy') and getattr(self,'crm_session',None) is not None
        retries=0
        quota_end=None
        kwargs={'allow_redirects':False,'timeout':25}
        if raw and '/manifests/' in url:
            kwargs['headers']={'Accept':', '.join(proof[k] for k in ('OCI_INDEX','OCI_MANIFEST','DOCKER_MANIFEST'))}
        if isinstance(body,bytes):
            kwargs.update(data=body,headers={'Content-Type':'application/gzip'})
        elif body is not None:
            kwargs['json']=body
        while True:
            try:
                if crm:
                    delay=getattr(self,'next_crm',0)-time.monotonic()
                    if delay>0:
                        self.check(30+delay)
                        time.sleep(delay)
                        self.check(30)
                    self.next_crm=time.monotonic()+3
                r=(self.crm_session if crm else self.s).request(method,url,**kwargs)
            except Exception as error:
                print('PROVIDER_ERROR',endpoint_label(method,url),type(error).__name__,flush=True)
                raise
            if absent and r.status_code==404:
                return 404
            if r.status_code in (200,201,204):
                if absent:
                    print('PROVIDER_ERROR',endpoint_label(method,url),'NOT_PROVEN_ABSENT',flush=True)
                    raise ValueError('NOT_PROVEN_ABSENT')
                break
            vacancy_url=None
            if (self.paired and self.forward and absent and method=='GET' and body is None and
                self.billing_off_verified and (getattr(self,'checking_unlinked',False) or
                                              (self.propagating and self.link_visible))):
                vacancy_url=self.source_probe_url()
            error=provider_error(r,method,url,vacancy_url=vacancy_url)
            if r.status_code==429:
                phase='recovery' if not self.forward else 'postlink' if self.propagating else (
                    'prelink' if getattr(self,'checking_unlinked',False) else self.stage)
                print('QUOTA_429',phase,self.stage,endpoint_label(method,url),'attempt',retries+1,flush=True)
                if not retryable or retries>=5:
                    raise error
                if quota_end is None:
                    quota_end=min(time.monotonic()+150,getattr(self,'poll_limit',float('inf')))
                    if self.forward and self.expiry and self.stage=='build':
                        quota_end=min(quota_end,time.monotonic()+(self.expiry-now()-2*MIN).total_seconds())
                    if self.propagating:
                        quota_end=min(quota_end,self.propagation_limit)
                hint=r.headers.get('Retry-After')
                delay=(6 if crm else 3)*2**retries+random.uniform(0,1)
                if hint:
                    try:
                        seconds=int(hint) if hint.isdigit() else (parsedate_to_datetime(hint)-now()).total_seconds()
                        delay=max(delay,seconds)
                    except (TypeError,ValueError,OverflowError):
                        raise error
                margin=125*60 if self.propagating else 30
                if time.monotonic()+delay+25>=quota_end:
                    print('QUOTA_BUDGET_EXHAUSTED',phase,flush=True)
                    raise error
                self.check(margin+delay)
                retries+=1
                print('QUOTA_READ_RETRY',retries,'delay_seconds',round(delay,2),flush=True)
                time.sleep(delay)
                self.check(margin)
                if time.monotonic()+25>=quota_end:
                    raise error
                continue
            if not (isinstance(error,BillingDisabled) and self.propagating and self.forward
                    and self.link_visible and retryable and url!=b['BILL']):
                raise error
            self.propagation_wait()
            state=self.api(b['BILL'])
            need(state.get('projectId')==P and state.get('billingEnabled') is True and
                 state.get('billingAccountName')==self.old['requests'][0]['body']['billingAccountName'],
                 'BILLING_LINK_CHANGED')
            self.check(125*60)
            need(time.monotonic()+25<self.propagation_limit,'BILLING_PROPAGATION_TIMEOUT')
            print('BILLING_RECHECK_VERIFIED',endpoint_label(method,url),flush=True)
        if raw:
            return r.content
        try:
            return r.json() if r.content else {}
        except ValueError:
            print('PROVIDER_ERROR',endpoint_label(method,url),'INVALID_JSON',flush=True)
            raise

    def propagation_wait(self):
        delay=min(30,2**(self.propagation_count+1))
        need(self.propagation_count<8 and time.monotonic()+delay<self.propagation_limit,
             'BILLING_PROPAGATION_TIMEOUT')
        self.check(125*60+delay)
        self.propagation_count+=1
        print('Billing propagation read retry',self.propagation_count,'in',delay,'seconds',flush=True)
        time.sleep(delay)
        self.check(125*60)

    def billing_readback(self,link):
        while True:
            state=self.api(b['BILL'])
            if not self.paired:
                break
            need(state.get('projectId')==P,'BILLING_PROJECT_CHANGED')
            if state.get('billingEnabled') is True:
                break
            need(state.get('billingEnabled',False) is False and
                 state.get('billingAccountName') in (None,'',link['body']['billingAccountName']),
                 'BILLING_ACCOUNT_CHANGED')
            self.propagation_wait()
        b['verify'](link,state)
        self.link_visible=True
        return state

    def once(self,name,url,body,method='POST'):
        self.stage=name
        self.check(60)
        save(self.out/(name+'.intent'),dict(url=url,method=method,utc=now().isoformat(),
            body={'sha256':proof['sha'](body)} if isinstance(body,bytes) else body))
        response=self.api(url,body,method=method)
        save(self.out/(name+'.response'),response)
        return response

    def poll(self,fn,ok,seconds=120):
        limit=time.monotonic()+seconds
        delay=1
        while True:
            try:
                previous=getattr(self,'poll_limit',float('inf'))
                self.poll_limit=min(previous,limit)
                try:
                    value=fn()
                finally:
                    self.poll_limit=previous
                if ok(value):
                    return value
            except ValueError as error:
                if str(error) not in ('HTTP_404','HTTP_500','HTTP_502','HTTP_503','HTTP_504'):
                    raise
            need(time.monotonic()+delay<limit,'READBACK_TIMEOUT')
            time.sleep(delay)
            delay=min(10,delay*2)

    def wait_op(self,op,base):
        name=op['name']
        url=operation_url(base,name)
        def done(value):
            need(value.get('name')==name and type(value.get('done',False)) is bool,'OP_IDENTITY')
            return value.get('done',False)
        if not done(op):
            op=self.poll(lambda:self.api(url),done,240)
        need('error' not in op,'PROVIDER_OPERATION')
        return op

    def project(self,logs=False,allow_agents=True):
        live=self.api(CRM+':getIamPolicy',m['POLICY'])
        defaults={'serviceAccount:'+b['DEFAULT'],'serviceAccount:'+N+'@cloudbuild.gserviceaccount.com'}
        need(not any(defaults.intersection(row['members']) for row in live.get('bindings',[])),
             'DEFAULT_BUILDER_GRANT')
        actors=sorted({r['role'] for r in live.get('bindings',[]) if r['role'] in b['RELEASE']})
        need(set(self.actors)<=set(actors) and (allow_agents or not actors),'AGENT_DRIFT')
        if logs and self.paired:
            lease_project_gate(self.doc,live,actors)
        else:
            m['project_gate'](self.doc,live,actors,logs)
        self.actors=actors
        return live

    def policy(self,index):
        row=self.grants[index]
        if index==0:
            return self.api(row['read'])
        if index==1:
            return self.api(row['read']+'?options.requestedPolicyVersion=3')
        return self.api(row['read'],m['POLICY'])

    def set_policy(self,index,policy,undo=False):
        row=self.grants[index]
        body={k:policy[k] for k in ('version','etag','bindings')} if index==0 else dict(policy=policy)
        need(index in (0,2),'REPOSITORY_WRITE_FORBIDDEN')
        if index==2:
            body['updateMask']='bindings,etag'
        label=('undo' if undo else 'grant')+str(index)
        response=self.once(label,row['write'],body,row['method'])
        need(response.get('etag') and response['etag']!=policy['etag'],'UNCHANGED_ETAG')
        expected=dict(policy,etag=response['etag'])
        if undo and not any('condition' in r for r in policy['bindings']):
            # A server may return v1 after removal of the last conditional binding.
            need(response.get('version',1) in (1,3),'VERSION')
            expected['version']=response.get('version',1)
        def equal(obj):
            return normalized(dict(obj,version=obj.get('version',1)))==normalized(expected)
        need(equal(response),'POLICY_RESPONSE')
        live=self.poll(lambda:self.policy(index),equal)
        save(self.out/(label+'.verified'),live)
        return live

    def control(self,selectors=True):
        self.stage='controller'
        project=self.api(sdk['CRM'])
        need(project['projectNumber']==N and project['projectId']==P and not project.get('parent')
             and project['lifecycleState']=='ACTIVE','PROJECT_PARENT')
        if getattr(self,'checking_unlinked',False):
            self.unlinked()
        else:
            b['verify'](self.old['requests'][0],self.api(b['BILL']))
        # Only post-receipt changes and newly enabled service selectors matter.
        names=(*b['PRESERVE'],*b['REMAIN'])
        emails=[n+'@'+P+'.iam.gserviceaccount.com' for n in names]+[m['AGENT'],b['DEFAULT']]
        local_hashes={}
        for email in emails:
            local=self.api(b['IAM']+'/'+email+':getIamPolicy',m['POLICY'])
            need(not local.get('bindings'),'NEW_DELEGATION')
            local_hashes[email]=digest(local)
        need(len(set(emails))==8,'ACCOUNT_SCOPE')
        self.controllers=dict(parent=digest(project),locals=local_hashes,selectors={})
        if not getattr(self,'checking_unlinked',False):
            self.controller_activity(emails)
        if not selectors:
            return
        self.selectors()
        if self.paired:
            self.controllers['providerSelectors']=self.provider_selectors()

    def controller_activity(self,emails):
        # Detect new use or delegation since the verified audit change. Log silence
        # cannot establish expiry. Exclusion relies on exact policy and selector guards.
        audit=self.private.glob('build-preflight-*/audit-7674283661/enable/intent.json')
        intent,=audit
        since=instant(read(intent)['utc']).isoformat().replace('+00:00','Z')
        if self.replacement:
            # The preceding build and its controls are bound to the authenticated G8 receipt.
            since=self.selector_since
        callers=' OR '.join('"'+a+'"' for a in emails+[SA,LEGACY.split(':')[1]])
        query=dict(resourceNames=['projects/'+P],pageSize=1,filter=(
            'timestamp >= "'+since+'" AND (protoPayload.authenticationInfo.principalEmail=('+callers+') OR '
            'protoPayload.authenticationInfo.serviceAccountDelegationInfo:* OR '
            'protoPayload.methodName =~ "(GenerateAccessToken|GenerateIdToken|SignBlob|SignJwt|CreateServiceAccountKey|'
            'UploadServiceAccountKey|CreateWorkloadIdentityPool|CreateWorkforcePool|instances.insert|CreateService$|'
            'UpdateService$|RunJob$|CreateBuild$|CreateBuildTrigger$)")'))
        events=self.api('https://logging.googleapis.com/v2/entries:list',query)
        need(not events.get('entries') and not events.get('nextPageToken'),'NEW_CONTROLLER_ACTIVITY')
        self.controllers['audit']=digest(events)

    def selectors(self):
        for location in ['global','asia-south1']:
            host='https://cloudbuild.googleapis.com/v1/projects/'+P+'/locations/'+location
            for collection,field in [('triggers','triggers'),('builds','builds')]:
                result=self.api(host+'/'+collection)
                self.controllers['selectors'][location+'/'+collection]=digest(result)
                rows=result.get(field,[])
                if getattr(self,'after_cancel',False) and field=='builds':
                    jobs={row['id']:row for row in rows}
                    expected={FAILED_JOB,CANCELLED}
                    if getattr(self,'after_clock',False):
                        expected.add(CLOCK_JOB)
                    need(len(jobs)==len(rows) and (set(jobs)==expected or
                         (location=='global' and not rows)),'UNEXPECTED_BUILD_HISTORY')
                    if jobs:
                        self.check_history(jobs[FAILED_JOB],jobs[CANCELLED])
                        if CLOCK_JOB in jobs:
                            self.third_history(jobs[CLOCK_JOB])
                elif self.replacement and field=='builds' and rows:
                    need(len(rows)==1 and failed_subjects(self.failed_request,rows[0],self.release['base'])==self.subjects,
                         'UNEXPECTED_BUILD_HISTORY')
                else:
                    need(not rows,'COMPETING_BUILD_OR_TRIGGER')
                need(not result.get('nextPageToken'),'COMPETING_BUILD_OR_TRIGGER')

    def builder(self,created):
        identity=self.api(ACCOUNT)
        local=self.api(ACCOUNT+':getIamPolicy',m['POLICY'])
        keys=self.api(ACCOUNT+'/keys?keyTypes=USER_MANAGED&fields=keys(name)')
        m['builder_gate'](self.doc,identity,created,local,keys,
                          {g['read']:g['addOnly'] for g in self.grants})
        self.controllers['builder']=digest([identity,local,keys])
        need(identity['uniqueId'] not in self.release['pinned']['uids'].values(),'UID_REUSE')

    def require_role(self,code,name,expected,live,**checks):
        actual=live.get('includedPermissions')
        failed=[key for key,ok in checks.items() if not ok]
        if not isinstance(actual,list) or not all(isinstance(q,str) for q in actual):
            print(code,name,'INVALID_PERMISSIONS',failed,flush=True)
            raise ValueError(code)
        if failed or sorted(expected)!=sorted(actual):
            print(code,name,json.dumps(dict(failed=failed,
                  added=sorted((Counter(actual)-Counter(expected)).elements()),
                  removed=sorted((Counter(expected)-Counter(actual)).elements()))),flush=True)
            raise ValueError(code)

    def role_read(self,role):
        try:
            obj=self.api('https://iam.googleapis.com/v1/'+role)
            raw=obj.get('includedPermissions') if isinstance(obj,dict) else None
            need(isinstance(raw,list) and raw and obj.get('name')==role and not obj.get('deleted')
                 and all(isinstance(q,str) and q and '*' not in q for q in raw),'ROLE_UNKNOWN')
            return raw
        except Exception as error:
            print('ROLE_READ_HOLD',role,reason(error),flush=True)
            raise

    def role_effects(self,policies,role,permissions):
        # Counterfactual against retained definitions only. Never use for admission.
        candidate={**self.roles,role:permissions}
        effects={}
        for key,check in (
            ('creators',lambda:creator_gate(policies['project'],candidate,self.doc['operator'])),
            ('controllersAndExclusion',lambda:exclusion(self.doc['operator'],self.controllers['locals'],
                                                       policies,candidate,{}))):
            try:
                result=check()
                effects[key]=dict(hash=digest(result))
                if key=='controllersAndExclusion':
                    effects[key].update(paths=digest(result['reviewedProviderPaths']),excluded=len(result['excluded']))
            except (ValueError,KeyError) as error:
                effects[key]=dict(hold=reason(error))
        return effects

    def role_mismatch(self,policies,role,raw,review):
        baseline=self.roles[role]
        folder=Path(tempfile.mkdtemp(prefix='role-change-',dir=self.private))
        retry=(review is not None and not review and self.paired and self.billing_off_verified
               and getattr(self,'checking_unlinked',False) and not self.propagating)
        def sample(index,current):
            ordered=sorted(current)
            counts=Counter(current)
            original=Counter(baseline)
            entry=dict(role=role,index=index,utc=now().isoformat(),baseline=digest(baseline),
                       baselineCount=len(baseline),current=digest(ordered),rawHash=digest(current),
                       currentCount=len(current),matches=ordered==baseline,
                       added=sorted(set(current)-set(baseline)),removed=sorted(set(baseline)-set(current)),
                       duplicateChanges={q:[original[q],counts[q]] for q in original.keys()|counts.keys()
                                         if original[q]!=counts[q] and max(original[q],counts[q])>1},
                       orderOnly=ordered==sorted(baseline) and ordered!=baseline,
                       orderChanges=[[i,q,current[i]] for i,q in enumerate(ordered) if q!=current[i]])
            save(folder/str(index),entry)
            print('ROLE_SAMPLE',folder.name,json.dumps(entry,sort_keys=True),flush=True)
            if review is not None and not entry['matches']:
                effects=self.role_effects(policies,role,ordered)
                save(folder/('effects-'+str(index)),effects)
                print('ROLE_BASELINE_PROJECTION',json.dumps(effects,sort_keys=True),flush=True)
            return entry
        samples=[sample(0,raw)]
        if retry:
            for index in (1,2):
                try:
                    current=self.role_read(role)
                except Exception as error:
                    save(folder/'error.json',dict(index=index,role=role,error=reason(error)))
                    raise
                samples.append(sample(index,current))
        transient=retry and all(row['matches'] for row in samples[1:])
        result=dict(role=role,receipt=folder.name,samples=digest(samples),
                    outcome='TRANSIENT_ROLE_MISMATCH' if transient else 'ROLE_CHANGED')
        save(folder/'result.json',result)
        print(result['outcome'],role,folder.name,flush=True)
        need(transient,'ROLE_CHANGED')
        review.append(result)

    def expand_roles(self,policies,label,granted,*,review=None):
        # Expand each predefined role once per attempt, and refresh at dispatch.
        expanded={}
        names={row['role'] for obj in policies.values() for row in obj.get('bindings',[])}
        if label=='initial':
            names.update(b['RELEASE'])
        for role in sorted(names):
            if role not in self.roles or granted or label in ('legacy','enabled'):
                need(re.fullmatch('roles/[A-Za-z0-9_.]+',role) or
                     role in {g['addOnly']['role'] for g in self.grants},'ROLE_SCOPE')
                raw=self.role_read(role)
                perms=sorted(raw)
                if role in self.roles and self.roles[role]!=perms:
                    self.role_mismatch(policies,role,raw,review if label=='enabled' and not granted else None)
                elif role not in self.roles:
                    self.roles[role]=perms
            expanded[role]=self.roles[role]
        return expanded

    def roster(self,label,created):
        old=self.controllers['locals']
        # Scope the identity list to this project and fail on any extra local intermediary.
        def accounts():
            return self.api(b['IAM']+'?pageSize=100&fields=nextPageToken,accounts(email,uniqueId,projectId)')
        def listed(obj):
            # Retry only the exact pre-create roster during builder propagation.
            rows=obj['accounts']
            return (obj.get('nextPageToken') or len(rows)!=8 or
                    {row['email']:row['uniqueId'] for row in rows}!=self.identities)
        roster=self.poll(accounts,listed,90) if label=='copy' else accounts()
        rows=roster['accounts']
        ids={row['email']:row['uniqueId'] for row in rows}
        need(not roster.get('nextPageToken') and len(rows)==len(set(ids.values()))==len(ids)
             and all(row['projectId']==P and re.fullmatch('[1-9][0-9]{20}',row['uniqueId']) for row in rows)
             and set(ids)==set(old)|({SA} if created else set()),'UNKNOWN_INTERMEDIARY')
        need(self.identities.items()<=ids.items(),'SUBJECT_REPLACED')
        self.identities=ids
        names=(*b['PRESERVE'],*b['REMAIN'])
        for k,n in zip(('mediator','gateway','backend','reader','client','publisher'),names):
            need(ids[n+'@'+P+'.iam.gserviceaccount.com']==self.release['pinned']['uids'][k],'SUBJECT_UID')
        return ids

    def source_configuration(self):
        cfg=self.api(STORAGE+'?fields=iamConfiguration')['iamConfiguration']
        need(cfg['uniformBucketLevelAccess']['enabled'] is True and
             cfg['publicAccessPrevention']=='enforced','ACL_OR_PUBLIC_PATH')
        return cfg

    def admit(self,label,project,created=None,granted=False):
        self.stage='access-'+label
        need((label=='legacy' and created is None and not granted) or
             (self.forward and label in ('initial','enabled','copy','upload','grant','dispatch')),'ACCESS_STAGE')
        old=self.controllers['locals']
        ids=self.roster(label,created)
        if created:
            need(ids[SA]==created['uniqueId'] and self.controllers.get('builder') and
                 len(self.controllers['selectors'])==4,'INCOMPLETE_CONTROLLER')
        cfg=self.source_configuration()
        policies=dict(project=project)
        for i,name in enumerate(('source','repository') if created else ('source',)):
            live=self.policy(i)
            before=read(self.out/('before'+str(i))) if created else live
            changed=granted and not (self.paired and i==1)
            m['resource_gate'](self.doc,name,before,live,changed)
            if changed:
                need(normalized(live)==normalized(read(self.out/('grant'+str(i)+'.verified'))),'GRANT_DRIFT')
            policies[name]=live
        expanded=self.expand_roles(policies,label,granted)
        additions={}
        if granted:
            for i,name in enumerate(('source','repository','project')):
                binding=self.grants[i]['addOnly']
                self.require_role('CUSTOM_ROLE_DRIFT',binding['role'],
                                  self.doc['setup'][3+i]['body']['role']['includedPermissions'],
                                  dict(includedPermissions=expanded[binding['role']]))
                additions[name]=binding
        if self.paired:
            creators=creator_gate(project,expanded,self.doc['operator'])
            if granted:
                additions['project']=[additions.pop('repository'),additions['project']]
        result=exclusion(self.doc['operator'],old,policies,expanded,additions)
        if self.paired:
            need(self.controllers.get('providerSelectors') and
                 self.controllers['providerSelectors']['build']==build_destinations(self.doc,self.release) and
                 all(result['reviewedProviderPaths'].get(v['member'],{}).get('role')==k
                     for k,v in creators.items()),'CREATOR_PATH_UNVERIFIED')
            result['creatorBoundary']=creators
        if label=='initial':
            baseline=b['baseline'](self.doc['operator'])+[m['phase']['v']['MANAGEMENT'],
                m['phase']['v']['a']['RULES'],['roles/firestore.serviceAgent',b['PAIRS']['roles/firestore.serviceAgent']]]
            actual=sorted([row['role'],who] for row in project['bindings'] for who in row['members'])
            need(actual==sorted(baseline),'BASELINE_PAIRS')
            # Simulate both known agent additions without representing them as live.
            projected=deepcopy(policies)
            projected['project']['bindings'].extend(dict(role=k,members=[v]) for k,v in b['RELEASE'].items())
            projected['repository']={}
            result['releaseProjection']=exclusion(self.doc['operator'],old,projected,expanded,{})
        record=dict(result,step=label,previous=self.access,controls=self.controllers,ids=ids,storage=cfg,
                    policyHashes={k:digest(v) for k,v in policies.items()},roles=expanded,
                    consent=None if label=='initial' else sha(self.consent),audit=m['AUDIT_RECEIPT'],utc=now().isoformat())
        path=self.out/('access-'+label+'.json')
        save(path,record)
        self.access=sha(path)
        return self.access

    def setup(self):
        need(self.forward and self.consent==self.out/'handoff.json','MISSING_HANDOFF')
        steps=self.doc['setup']
        need(self.scope['apis']==[] and self.scope['enable'] is None and
             self.scope['apiReceipt']==sha(self.out/'apis.verified'),'NO_API_REPLAY')
        op=self.once('repo',steps[1]['url'],steps[1]['body'])
        completed=self.wait_op(op,AR_ROOT)
        target=p['LOCATION']+'/repositories/'+REPO
        need(completed.get('response',{}).get('name',target) in
             {loc+'/repositories/'+REPO for loc in LOCATIONS},'REPO_OPERATION_TARGET')
        save(self.out/'repo.operation',completed)
        repo=self.poll(lambda:self.api(AR),lambda x:x.get('name') in {loc+'/repositories/'+REPO for loc in LOCATIONS})
        need(repo['format']=='DOCKER' and repo['dockerConfig']['immutableTags'] is True
             and repo.get('vulnerabilityScanningConfig',{}).get('enablementState')!='SCANNING_ACTIVE','REPO_STATE')
        save(self.out/'repo.verified',repo)
        created=self.once('builder',steps[2]['url'],steps[2]['body'])
        self.poll(lambda:self.api(ACCOUNT),lambda x:x.get('uniqueId')==created.get('uniqueId'))
        self.builder(created)
        for i,row in enumerate(steps[3:]):
            body=row['body']
            role=self.once('role'+str(i),row['url'],body)
            expected=p['PROJECT']+'/roles/'+body['roleId']
            need(role['name']==expected and role.get('etag'),'ROLE_ID')
            live=self.poll(lambda:self.api('https://iam.googleapis.com/v1/'+expected),lambda r:r.get('etag')==role['etag'])
            need(not live.get('deleted') and sorted(live['includedPermissions'])==sorted(body['role']['includedPermissions'])
                 and live['stage']=='GA','ROLE_PERMISSIONS')
        project=self.project()
        for i,k in enumerate(('source','repository')):
            initial=self.policy(i)
            m['resource_gate'](self.doc,k,initial,initial,False)
            save(self.out/('before'+str(i)),initial)
        self.admit('copy',project,created)
        return created

    def registry(self,image,suffix):
        self.check(45)
        need(image.startswith(p['REGISTRY']+'/') and re.fullmatch(r'[a-z0-9-]+',image.split('/')[-1]),'REGISTRY')
        url='https://asia-south1-docker.pkg.dev/v2/'+image.split('/',1)[1]+'/'+suffix
        if suffix.startswith('manifests/sha256:'):
            need(re.fullmatch('manifests/sha256:[0-9a-f]{64}',suffix),'REGISTRY_DIGEST')
            return self.api(url,raw=True)
        headers={'Accept':'application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'}
        from requests import Session
        with Session() as plain:
            plain.trust_env=False
            authenticated=True
            for hop in range(4):
                self.check(45)
                client=self.s if authenticated else plain
                r=client.get(url,headers=headers,allow_redirects=False,timeout=40)
                if r.status_code==200:
                    return r.content
                need(hop<3 and r.status_code in (302,307) and suffix.startswith('blobs/'),'REGISTRY_READ')
                url,authenticated=redirect(r.url,r.headers.get('Location'))
        raise ValueError('REGISTRY_READ')

    def inventory(self,expected):
        def complete(result):
            images=result.get('dockerImages',[])
            uris={i['uri'] for i in images}
            need(not result.get('nextPageToken') and len(images)==len(uris) and uris<=expected,'IMAGE_SET')
            return uris==expected
        self.poll(lambda:self.api(AR+'/dockerImages?pageSize=20'),complete,60)

    def transfer(self):
        self.stage='copy'
        self.verify_roles()
        self.inventory(set())
        self.check(300)
        need(sha(TOOLS)==b['TOOL'],'COPY_PIN')
        cmd=self.doc['copy']
        save(self.out/'copy.intent',dict(argv=cmd,utc=now().isoformat()))
        with tempfile.TemporaryDirectory() as tmp:
            save(Path(tmp)/'config.json',{'credHelpers':{'asia-south1-docker.pkg.dev':'gcloud'}})
            env=self.environment()
            env['DOCKER_CONFIG']=tmp
            subprocess.run([str(TOOLS),*cmd[1:]],env=env,check=True,timeout=240,
                           stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        image,tag=cmd[3].split(':')
        raw=self.registry(image,'manifests/'+tag)
        need(proof['sha'](raw)==p['BASE'],'BASE_DIGEST')
        write_bytes(self.out/'base-manifest.json',raw)
        manifest=json.loads(raw)
        for item in [manifest['config'],*manifest['layers']]:
            digest_id=item['digest']
            need(re.fullmatch('sha256:[a-f0-9]{64}',digest_id),'BLOB_ID')
            blob=self.registry(image,'blobs/'+digest_id)
            need(len(blob)==item['size'] and 'sha256:'+proof['sha'](blob)==digest_id,'BASE_BLOB')
            if item==manifest['config']:
                cfg=json.loads(blob)
                need(cfg['os']=='linux' and cfg['architecture']=='amd64','PLATFORM')
        self.inventory({self.release['base']})
        save(self.out/'copy.verified',dict(base=self.release['base'],layers=len(manifest['layers'])))

    def verify_roles(self):
        for i,row in enumerate(self.doc['setup'][3:]):
            role=read(self.out/(self.role_prefix+str(i)+'.response'))
            want=row['body']['role']
            live=self.api('https://iam.googleapis.com/v1/'+role['name'])
            self.require_role('ROLE_DRIFT',role['name'],want['includedPermissions'],live,
                              etag=live.get('etag')==role['etag'],active=not live.get('deleted'))

    def environment(self):
        return dict(PATH=str(self.root/'bin')+':/usr/bin:/bin',HOME=str(Path.home()),
                    CLOUDSDK_CONFIG=os.environ.get('CLOUDSDK_CONFIG',str(Path.home()/'.config/gcloud')),
                    CLOUDSDK_CORE_ACCOUNT=self.doc['operator'],CLOUDSDK_CORE_PROJECT=P,
                    CLOUDSDK_CORE_DISABLE_PROMPTS='1',CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK='1',
                    CLOUDSDK_CORE_DISABLE_USAGE_REPORTING='true')

    def upload(self):
        data=(self.out/'source.tgz').read_bytes()
        need(proof['sha'](data)==self.doc['source'],'SOURCE_DRIFT')
        meta=self.once('source',self.doc['upload']['url'],data)
        generation=meta['generation']
        need(meta['bucket']==BUCKET and meta['name']==self.src['object']
             and re.fullmatch('[1-9][0-9]{0,18}',generation),'SOURCE_RESPONSE')
        raw=self.api(self.object+'?alt=media&generation='+generation,raw=True)
        return p['build_request'](self.release,generation,raw),generation

    def grant(self,index):
        need(index in (0,2),'REPOSITORY_WRITE_FORBIDDEN')
        if index==2 and self.paired:
            self.isolation('grant')
            before=self.project()
            need(normalized(before)==normalized(read(self.out/'project.preimage')),'PROJECT_PREIMAGE_DRIFT')
            save(self.out/'before2',before)
            live=self.set_policy(2,paired_policy(before,self.grants))
            lease_project_gate(self.doc,live,self.actors)
            return
        if index==2:
            before=self.project()
            save(self.out/'before2',before)
        else:
            before=read(self.out/('before'+str(index)))
            need(normalized(self.policy(index))==normalized(before),'POLICY_CHANGED')
        change=p['policy_change'](before,self.grants[index]['addOnly'])
        live=self.set_policy(index,change)
        if index!=2:
            m['resource_gate'](self.doc,('source','repository')[index],before,live,True)
        else:
            m['project_gate'](self.doc,live,self.actors,True)

    def submit(self,request,generation,created):
        self.stage='dispatch'
        need(self.forward,'RECOVERY_ONLY')
        self.control()
        self.builder(created)
        self.verify_roles()
        # Evaluate the acknowledged grant, then enforce fresh equality after all dispatch probes.
        project=read(self.out/'grant2.verified')
        if not self.paired:
            need(normalized(self.project(logs=True))==normalized(project),'GRANT_DRIFT')
        prior=self.access
        final=self.admit('dispatch',project,created,True)
        if self.replacement:
            self.require_build_apis(project)
        self.inventory({self.release['base']})
        if self.paired:
            self.isolation('dispatch')
            if getattr(self,'after_clock',False):
                self.clock_preflight('pre-dispatch')
            need(normalized(self.project(logs=True))==normalized(project),'PROJECT_DRIFT')
        self.check(120*60)
        dispatch=now()
        need(dispatch+95*MIN<self.expiry,'LEASE_TOO_SHORT')
        approval=read(self.out/'approval.json')
        need(approval['scope']['access']==prior and final==sha(self.out/'access-dispatch.json'),'ACCESS_CHAIN')
        need(approval['scope']['ownerConsent']==sha(self.consent) and approval['scope']['request']==request and approval['scope']['generation']==generation,'REQUEST_CHANGED')
        save(self.out/'intent.json',dict(request=request,requestHash=digest(request),generation=generation,dispatch=dispatch.isoformat(),
             packet=proof['PACKET'],access=final,approval=sha(self.out/'approval.json'),
             grantStart=self.start.isoformat(),grantExpiry=self.expiry.isoformat()))
        # No HTTP retries for the build POST. A missing acknowledgment blocks resubmission.
        response=self.once('submit',BUILD,request)
        job=response['metadata']['build']['id']
        need(not self.replacement or job not in (FAILED_JOB,CANCELLED,CLOCK_JOB),'FAILED_JOB_REPLAY')
        need(re.fullmatch(
            '[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}',job),'BUILD_ID')
        save(self.out/'accepted.json',dict(id=job,operation=response['name']))
        self.stage='build'
        print('Single build acknowledged. Keep monitoring. Ctrl-C or STOP file cancels.',flush=True)
        def terminal():
            if self.paired and time.monotonic()>=self.next_check:
                try:
                    self.isolation('monitor')
                    if getattr(self,'after_cancel',False):
                        self.agent_permissions()
                    need(normalized(self.project(logs=True))==normalized(project),'PROJECT_DRIFT')
                except ValueError as error:
                    raise ValueError('LEASE_MONITOR_'+reason(error)) from error
            need(now()+2*MIN<self.expiry,'LEASE_LIMIT')
            result=self.api(BUILD+'/'+job)
            need(result['id']==job and result['projectId']==P,'WRONG_JOB')
            return result
        result=self.poll(terminal,lambda r:r['status'] in ENDSTATES,5500)
        save(self.out/'build.json',result)
        need(result['status']=='SUCCESS','BUILD_TERMINAL')
        need(len(result['results']['images'])==4,'IMAGE_COUNT')
        return result

    def evidence(self,result):
        self.stage='provider-verification'
        subjects=result['results']['images']
        need(sorted(i['name'] for i in subjects)==sorted(self.release['build']['images']),'IMAGE_NAMES')
        expected={self.release['base']}
        for item in subjects:
            self.check(120)
            image=item['name'].split(':')[0]
            ref=image+'@'+item['digest']
            expected.add(ref)
            need(re.fullmatch('sha256:[0-9a-f]{64}',item['digest']),'CHILD_ID')
            folder=self.out/image.split('/')[-1]
            folder.mkdir()
            if getattr(self,'cancel_mode',False):
                self.manifest_tree(ref,folder)
            else:
                raw=self.registry(image,'manifests/'+item['digest'])
                need('sha256:'+proof['sha'](raw)==item['digest'],'CHILD_DIGEST')
                write_bytes(folder/'manifest.json',raw)
            def bundle():
                r=subprocess.run([str(executable(self.root)),'--quiet','--account='+self.doc['operator'],
                    '--project='+P,'artifacts','docker','images','describe',ref,'--show-provenance','--format=json'],
                    env=self.environment(),capture_output=True,stdin=subprocess.DEVNULL,timeout=75)
                need(r.returncode==0,'PROVENANCE_READ')
                return r.stdout
            def ready(data):
                entries=json.loads(data)
                if self.replacement:
                    entries=proof['invocation_bundle'](entries,result['id'])
                return bool((entries.get('provenance_summary') or {}).get('provenance'))
            raw=self.poll(bundle,ready,90)
            write_bytes(folder/'provenance.json',raw)
        self.inventory(expected)
        receipt=verify_host(self.out)
        need(receipt['job']==result['id'] and receipt['packet']==proof['PACKET'] and
             receipt['archive']==self.doc['source'] and len(receipt['subjects'])==4,'PROVIDER_RECEIPT')
        save(self.out/'provider.json',receipt)

    def start_build(self):
        self.stage='admission'
        need(self.forward,'RECOVERY_ONLY')
        need(self.paired,'RETIRED_BUILD_PATH')
        self.check(120*60)
        need(self.access==self.scope['delta']==sha(self.out/'release-delta.json') and
             self.consent==self.out/'handoff.json' and read(self.consent)['scope']==self.scope,'ADMISSION_CHANGED')
        created=self.setup()
        self.transfer()
        self.finish_build(created)

    def finish_build(self,created):
        self.control()
        self.builder(created)
        self.admit('upload',self.project(),created)
        request,generation=self.upload()
        if self.replacement:
            need(generation!=self.generation,'SOURCE_GENERATION_REUSED')
        self.builder(created)
        self.admit('grant',self.project(),created)
        self.doc,self.start,self.expiry=grant_plan(self.doc,now(),self.end)
        self.grants=self.doc['grants']
        self.check(125*60)
        # The one authorization binds only verified provider substitutions and this timing rule.
        scope=dict(packet=proof['PACKET'],request=request,generation=generation,
                   access=self.access,ownerConsent=sha(self.consent),grantStart=self.start.isoformat(),
                   grantExpiry=self.expiry.isoformat(),grants=self.grants,uid=created['uniqueId'])
        consent=read(self.consent)
        phrase='APPROVE PROJECT IMAGEIO AND RECOVER ' if self.paired else 'CONTINUE AND RECOVER '
        need(consent['scope']==self.scope and consent['phrase']==phrase+digest(self.scope)[:20],
             'CONSENT_DRIFT')
        if hasattr(self,'renewal'):
            need(consent['scope']['risk']==self.renewal,'RISK_DRIFT')
            scope['baseDecision']=self.renewal
            if self.replacement:
                scope['replacement']=CLOCK_JOB if getattr(self,'after_clock',False) else (
                    CANCELLED if getattr(self,'after_cancel',False) else proof['CLOSURE'])
        save(self.out/'approval.json',dict(scope=scope))
        need(self.paired,'RETIRED_BUILD_PATH')
        for i in (0,2):
            self.grant(i)
        # Allow propagation, then recheck all readbacks and selectors before claiming intent.
        time.sleep(120)
        result=self.submit(request,generation,created)
        self.revoke()
        if self.paired:
            self.isolation('after-revoke')
            self.project()
        self.evidence(result)

    def cleanup_part(self,label,fn):
        try:
            self.check(60)
            fn()
        except (Exception,KeyboardInterrupt):
            print('Recovery requires reconciliation:',label,flush=True)
            self.pending.add(label)

    def undo(self,i):
        key='grant'+str(i)
        undo='undo'+str(i)
        if not (self.out/(key+'.intent')).exists() or (self.out/(undo+'.verified')).exists():
            return
        original=read(self.out/('before'+str(i)))
        live=self.policy(i)
        approval=read(self.out/'approval.json')['scope']
        if not self.forward:
            original_scope=read(self.consent)['scope']
            leased,begin,expiry=grant_plan(original_scope,instant(approval['grantStart']),self.end)
            need(approval['ownerConsent']==sha(self.consent) and
                 instant(original_scope['start'])<=begin and expiry==instant(approval['grantExpiry'])
                 and approval['grants']==leased['grants'],'RECOVERY_GRANT_SCOPE')
        grant=approval['grants'][i]
        need(grant['addOnly']['members']==[p['MEMBER']],'UNDO_MEMBER')
        desired=(paired_policy(original,approval['grants']) if self.paired and i==2 else
                 p['policy_change'](original,grant['addOnly']))
        if not (self.out/(key+'.response')).exists():
            raise ValueError('UNACKNOWLEDGED_GRANT')
        post=read(self.out/(key+'.response'))
        need(post.get('etag') and post['etag']!=original['etag'] and
             normalized(post)==normalized(dict(desired,etag=post['etag'])),'UNKNOWN_POSTIMAGE')
        if (self.out/(undo+'.intent')).exists():
            need(live['etag']!=post['etag'] and normalized(dict(live,etag=original['etag'],version=3))==
                 normalized(dict(original,version=3)),'RECONCILE_UNDO')
            save(self.out/(undo+'.verified'),live)
            return
        need(normalized(post)==normalized(live),'UNDO_ETAG_DRIFT')
        self.set_policy(i,dict(original,etag=live['etag'],version=3,bindings=original.get('bindings',[])),True)

    def revoke(self):
        for i in ((2,0) if self.paired else (2,1,0)):
            self.cleanup_part('revoke'+str(i),lambda:self.undo(i))
        if self.forward:
            need(not self.pending,'REVOKE_PENDING')

    def settle(self):
        if not (self.out/'submit.intent').exists():
            return
        ack=read(self.out/'accepted.json')
        job=ack['id']
        need(re.fullmatch('[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}',job),'JOB')
        url=BUILD+'/'+job
        def fetch():
            value=self.api(url)
            need(value['id']==job and value['projectId']==P and value['serviceAccount']==self.doc['oneBuild']['body']['serviceAccount']
                 and value['images']==self.doc['oneBuild']['body']['images']
                 and value['source']==read(self.out/'intent.json')['request']['source'],'UNOWNED_JOB')
            return value
        value=fetch()
        if value['status'] not in ENDSTATES:
            if not (self.out/'cancel.intent').exists():
                self.once('cancel',url+':cancel',{})
            value=self.poll(fetch,lambda v:v['status'] in ENDSTATES,180)
        if not (self.out/'settled.json').exists():
            save(self.out/'settled.json',dict(id=job,status=value['status'],utc=now().isoformat()))

    def retire_builder(self):
        if not (self.out/(self.builder_action+'.intent')).exists():
            return
        created=read(self.out/'builder.response')
        current=self.api(ACCOUNT)
        need(created['uniqueId']==current['uniqueId'] and created['email']==current['email']==SA,'BUILDER_DRIFT')
        if not current.get('disabled'):
            self.once('disable',b['IAM']+'/'+created['uniqueId']+':disable',{})
        self.poll(lambda:self.api(ACCOUNT),lambda x:x.get('disabled') and x['uniqueId']==created['uniqueId'])

    def retire_role(self,i):
        key=self.role_prefix+str(i)
        if not (self.out/(key+'.intent')).exists():
            return
        role=read(self.out/(key+'.response'))
        name=p['PROJECT']+'/roles/'+self.doc['setup'][3+i]['body']['roleId']
        need(role['name']==name and role.get('etag'),'ROLE_NAME')
        url='https://iam.googleapis.com/v1/'+name
        live=self.api(url)
        if live.get('deleted') and (self.out/(key+'-delete.intent')).exists():
            return
        need(live['etag']==role['etag'] and not live.get('deleted'),'ROLE_DRIFT')
        result=self.once(key+'-delete',url+'?etag='+quote(role['etag'],safe=''),None,'DELETE')
        need(result.get('deleted') and result.get('name')==name,'ROLE_RECONCILE')

    def remove_source(self):
        if not (self.out/'source.intent').exists():
            return
        meta=read(self.out/'source.response')
        gen=meta['generation']
        need(meta['bucket']==BUCKET and meta['name']==self.src['object']
             and re.fullmatch('[1-9][0-9]{0,18}',gen),'SOURCE_OWNER')
        url=self.object+'?generation='+gen
        if not (self.out/'delete-source.intent').exists():
            self.once('delete-source',url+'&ifGenerationMatch='+gen,None,'DELETE')
        self.api(url,absent=True)

    def outputs(self):
        if (self.out/'provider.json').exists():
            return  # inventory verified against all four provider subjects after revocation
        images=self.api(AR+'/dockerImages?pageSize=20')
        if not (self.out/'quarantine.json').exists():
            save(self.out/'quarantine.json',images)
        need(not images.get('nextPageToken') and
             [i['uri'] for i in images.get('dockerImages',[])]==[self.release['base']],
             'UNVERIFIED_OUTPUTS')

    def recover(self):
        self.forward=False
        self.pending=set()
        self.cleanup_part('build',self.settle)
        self.revoke()
        self.cleanup_part('disable-builder',self.retire_builder)
        if (self.out/'submit.intent').exists():
            self.cleanup_part('final-project',self.project)
            self.cleanup_part('output-set',self.outputs)
        if 'build' not in self.pending:
            self.cleanup_part('source',self.remove_source)
        for i in range(3):
            if 'revoke'+str(2 if self.paired and i==1 else i) not in self.pending:
                self.cleanup_part('role'+str(i),lambda:self.retire_role(i))
        for key in ('apis','repo','copy'):
            if (self.out/(key+'.intent')).exists() and not (self.out/(key+'.verified')).exists():
                self.pending.add(key)
        if self.pending:
            print('G8_PENDING',sorted(self.pending),'No forward retry or automatic unlink.')
            raise ValueError('RECOVERY_PENDING')
        if not (self.out/'cleanup.json').exists():
            save(self.out/'cleanup.json',dict(utc=now().isoformat(),quarantine=['repository','images','apis','disabled builder'],
                                            audit='retained under explicit handoff',deployment=False))
        self.close_billing()

    def close_billing(self):
        print('G8 resource settlement recorded. Quarantine retained images, API dependencies and disabled identity.')
        print('Reconcile gross charges, pending activity, dependencies and original alert',self.old['alert'])
        print('Keep monitoring through settlement. Recovery deadline',self.recover_by.isoformat())
        # Reuse guarded recovery only. No alert deletion or automatic unlink on uncertain state.
        setup=getattr(self,'billing',self.private/'setup/continue-7668508242')
        if (setup/'unlink.intent').exists():
            state=self.api(b['BILL'])
            need(not state.get('billingEnabled') and not state.get('billingAccountName'),'UNLINK_UNRESOLVED')
            if not (setup/'unlinked').exists():
                save(setup/'unlinked',state)
        else:
            class Recovery(b['Run']):
                def gate(inner,n):
                    self.check(90)
                def call(inner,url,method='GET',body=None):
                    need(url==b['BILL'] and ((method=='GET' and body is None) or
                         (method=='PUT' and body=={'billingAccountName':''})),'RECOVERY_BILLING_ONLY')
                    return self.api(url,body,method=method)
            recovery=Recovery(self.s,setup,self.old)
            recovery.packet=dict(self.old,recoveryExpiry=self.recover_by.isoformat())
            recovery.recover()
        need((setup/'unlinked').exists(),'UNLINK_PENDING')
        if not (self.out/'closed.json').exists():
            save(self.out/'closed.json',dict(utc=now().isoformat(),unlink=sha(setup/'unlinked'),
                buildVerified=(self.out/'provider.json').exists(),executionAllowed=False))
        print('G8_UNLINK_VERIFIED',sha(self.out/'closed.json'),'Final cost review still required.')

    def readiness(self):
        self.stage='readiness'
        project=self.project(allow_agents=False)
        missing=[]
        for name in self.doc['setup'][0]['body']['serviceIds']:
            service=self.api(b['SU']+'projects/'+N+'/services/'+name+'?fields=state')
            need(service['state'] in ('ENABLED','DISABLED'),'API_STATE')
            if service['state']=='DISABLED':
                missing.append(name)
        self.control(selectors='cloudbuild.googleapis.com' not in missing)
        self.admit('initial',project)
        print('INITIAL_ADMISSION_PASS baseline=9 projected=11 excluded=9 receipt',self.access,flush=True)
        return missing

    def exact_scope(self,missing,cost,anchor):
        self.end,self.recover_by=deadlines(anchor,self.doc)
        # Reconstruct the original consent with its historical verifier pin.
        self.scope=dict(actor=self.doc['operator'],project=P,number=N,packet=proof['PACKET'],
            script=sha(HERE),preflight=sha(m['HERE']),verifier='6f91985a233191b2de5798d4da0f927293678d6d55d48b450e3106b9130b4738',
            audit=m['AUDIT_RECEIPT'],controllers=m['CONTROLLERS'],risk=p['RISK'],apis=missing,cost=cost,
            start=anchor.isoformat(),end=self.end.isoformat(),recover=self.recover_by.isoformat(),
            enable=dict(url=self.doc['setup'][0]['url'],body=dict(serviceIds=missing)) if missing else None,
            permittedAgents=b['RELEASE'],inverseBilling=self.doc['inverseBilling'],
            archive=self.doc['source'],setup=self.doc['setup'][1:],copy=self.doc['copy'],upload=self.doc['upload'],
            grants=self.doc['grants'],replaceTimesOnly='from first grant preparation to min(+110min,end)',
            build=self.doc['oneBuild'],generation='only generation-zero create response after SHA256 readback',
            inverses=['cancel owned build','remove exact grants by ETag','disable owned UID','retire owned roles',
                      'delete owned generation','quarantine immutable outputs','settle and guard unlink'],
            auditHandoff='retain verified logging through G8 and quarantine, no restoration under stale ETag',
            initialAdmission=sha(self.out/'access-initial.json'),
            decisions=[7673827500,7674752215,7674783913,7675016848,7675135833],maxSubmissions=1,deployment=False)
        return self.scope

    def resume_recovery(self,actor):
        self.forward=False
        saved=read(self.consent)
        scope=saved['scope']
        start=instant(scope['start'])
        need(scope==read(self.out/'scope.json') and scope['actor']==actor and
             saved['phrase']=='BUILD AND RECOVER '+digest(scope)[:20] and
             start<=instant(saved['utc'])<m['RECOVER'] and
             scope['apis']==[a for a in self.doc['setup'][0]['body']['serviceIds'] if a in scope['apis']]
             and m['costs'](*scope['cost']) and scope==self.exact_scope(scope['apis'],scope['cost'],start),
             'RECOVERY_AUTHORITY')
        if (self.out/'legacy.intent').exists() and not (self.out/'legacy.verified').exists():
            # Unlink is independent of IAM success. Require explicit reconciliation,
            # never infer that a lost IAM acknowledgement means no write occurred.
            print('IAM unresolved. Do not retry. Reconcile the intent, settlement and dependencies first.')
            need(input('After resolving pending writes type IAM SETTLED: ')=='IAM SETTLED','IAM_PENDING')
        self.check(60)
        need(input('Type RECOVER for only the authorized remaining inverses: ')=='RECOVER','NO_RECOVERY_CONFIRMATION')
        self.recover()

    def authorize(self,missing,cost):
        need(self.access and self.access==sha(self.out/'access-initial.json'),'INITIAL_ADMISSION_REQUIRED')
        self.exact_scope(missing,cost,now().replace(microsecond=0))
        save(self.out/'scope.json',self.scope)
        print('Inspect scope.json before consenting. Historical grant timestamps are replaced by the relative rule.')
        print('Private exact scope',self.out/'scope.json',digest(self.scope))
        print('Approve missing APIs',missing,'one Mumbai repository, fresh keyless builder and three custom roles.')
        print('Verified base transfer, exact source upload, temporary grants max 110 minutes, one private four-role build.')
        print('Accept ONLY unchanged base 40 findings including 10 High, two unattributed base actions, shared control.')
        print('All eight historical identities are treated as credentialed. Technical exclusion is mandatory.')
        print('Google-managed residual authority: Firebase Management can change project IAM.')
        print('Run and Cloud Build agents can submit builds. Review exact paths in access-initial.json.')
        print('Confirm sole owner custody. Stop for any known external delegation or exposed bearer material.')
        print('Hand off audit recovery NOW: retain logging and costs through settlement and quarantine. No stale inverse.')
        print('Confirm current risk validity, alerts and continuous monitoring. Stop on any uncertainty or new finding.')
        print('Gross INR rate/spent/forecast/reserve',cost,'trial only, USD12 stop / 3 reserve / 15 ceiling.')
        print('Authorize the listed G8 inverses on success or failure. No runtime, signing, deployment or activation.')
        print('UTC end',self.end.isoformat(),'recover by',self.recover_by.isoformat())
        phrase='BUILD AND RECOVER '+digest(self.scope)[:20]
        need(input('Yasmin only, type '+phrase+' to authorize or Enter to stop: ')==phrase,'NO_CONSENT')
        need(now()<m['RECOVER'] and now()+125*MIN<self.end,'HANDOFF_OR_TIME')
        # A human can spend arbitrary time reading the scope. Recheck the
        # project ETag and receipt before consuming consent or permitting writes.
        need(self.access==sha(self.out/'access-initial.json') and
             digest(self.project(allow_agents=False))==read(self.out/'access-initial.json')['policyHashes']['project'],
             'ADMISSION_CHANGED')
        self.check()
        need(now()<m['RECOVER'] and now()+125*MIN<self.end,'HANDOFF_OR_TIME')
        save(self.out/'consent.json',dict(scope=self.scope,phrase=phrase,utc=now().isoformat()))


    def original(self,archived=False):
        self.forward=False
        self.stage='original-journal'
        saved=read(self.out/'consent.json')
        scope=saved['scope']
        start=instant(scope['start'])
        expected=self.exact_scope([SERVICE],scope['cost'],start)
        expected['script']=PRIOR_SCRIPT
        need(scope==expected==read(self.out/'scope.json') and
             saved['phrase']=='BUILD AND RECOVER '+digest(scope)[:20] and
             start<=instant(saved['utc'])<min(m['RECOVER'],self.end) and
             m['costs'](*scope['cost']) and self.recover_by==RECOVERY_LIMIT,'ORIGINAL_CONSENT')
        if not archived:
            self.check(60)
        initial=read(self.out/'access-initial.json')
        need(initial['step']=='initial' and initial['consent'] is None and
             initial['audit']==m['AUDIT_RECEIPT'] and len(initial['excluded'])==8 and
             len(initial['graph'])==9 and len(initial['releaseProjection']['graph'])==11 and
             sha(self.out/'packet.json')==proof['PACKET'] and sha(self.out/'source.tgz')==scope['archive'],
             'ORIGINAL_ADMISSION')
        self.controllers=initial['controls']
        self.identities=initial['ids']
        self.roles=initial['roles']
        self.access=scope['initialAdmission']
        self.prior=scope
        return saved

    def reconcile_api(self,saved):
        self.stage='api-reconciliation'
        intent=read(self.out/'apis.intent')
        ack=read(self.out/'apis.response')
        need(intent==dict(self.prior['enable'],method='POST',utc=intent['utc']) and
             instant(saved['utc'])<=instant(intent['utc'])<self.end and
             ack['name']==OPERATION and 'error' not in ack,'API_OWNERSHIP')
        bindings={k:sha(self.out/k) for k in ('apis.intent','apis.response','consent.json')}
        path=self.out/'apis.verified'
        if path.exists():
            receipt=read(path)
            need(receipt['bindings']==bindings,'API_RECEIPT')
            api_result(receipt['operation'],receipt['service'])
        else:
            op=self.api(operation_url(b['SU'],ack['name']))
            state=self.api(b['SU']+'projects/'+N+'/services/'+SERVICE+'?fields=name,state')
            api_result(op,state)
            save(path,dict(bindings=bindings,operation=op,service=state,utc=now().isoformat()))
        print('API_RECONCILED',sha(path),'No API enablement requested.')

    def paused(self):
        setup=self.private/'setup/continue-7668508242'
        allowed={'apis.intent','apis.response','apis.verified','scope.json','consent.json','packet.json',
                 'source.tgz','access-initial.json','cleanup.json','legacy-transfer.json','legacy-scope.json'}
        need(all(f.name in allowed and f.is_file() and not f.is_symlink() for f in self.out.iterdir()),
             'NOT_PAUSED')
        need(not any((setup/name).exists() for name in ('unlink.intent','unlinked')) and
             not any((self.out/name).exists() for name in ('STOP','closed.json','handoff.json','intent.json')) and
             {f.name for f in self.out.glob('*.intent')}=={'apis.intent'},'NOT_PAUSED')
        path=self.out/'cleanup.json'
        cleanup=read(path)
        need(cleanup==dict(utc=cleanup['utc'],quarantine=['repository','images','apis','disabled builder'],
             audit='retained under explicit handoff',deployment=False) and
             instant(self.prior['start'])<=instant(cleanup['utc'])<=now(),'CLEANUP_SCOPE')
        return {name:sha(self.out/name) for name in ('cleanup.json','apis.verified','consent.json')}

    def legacy_check(self):
        self.control()
        return self.default_selectors()

    def default_selectors(self):
        defaults={}
        for loc in ('global','asia-south1'):
            base='projects/'+P+'/locations/'+loc
            obj=self.api('https://cloudbuild.googleapis.com/v1/'+base+'/defaultServiceAccount')
            need(obj.get('name') in (base+'/defaultServiceAccount',
                 'projects/'+N+'/locations/'+loc+'/defaultServiceAccount'),'DEFAULT_LOCATION')
            defaults[loc]=default_builder(dict(obj,name=p['LOCATION']+'/defaultServiceAccount'))
        need(self.doc['oneBuild']['body']['serviceAccount']==p['PROJECT']+'/serviceAccounts/'+SA,
             'BUILD_SELECTOR')
        if self.paired:
            self.controllers['defaults']=defaults
        return defaults

    def correct_legacy(self):
        # Independent owner operation. Never borrow build consent or move its deadlines.
        if not hasattr(self,'billing'):
            self.forward=False
        self.check(600)
        journal=self.paused()
        need(not any(self.out.glob('legacy*')),'CORRECTION_ALREADY_STARTED')
        phrase='RETAIN FOR IAM '+digest(journal)[:20]
        print('Retain billing, audit and alert through guarded recovery only until',self.recover_by)
        print('Confirm sole custody, active alert, cost limits and monitoring. No build or extension.')
        need(input('Owner type '+phrase+' to transfer recovery and check dependencies: ')==phrase,'NO_TRANSFER')
        save(self.out/'legacy-transfer.json',dict(journal=journal,phrase=phrase,utc=now().isoformat()))
        defaults=self.legacy_check()
        before=self.api(CRM+':getIamPolicy',m['POLICY'])
        body=legacy_change(self.doc,before)
        scope=dict(journal=journal,script=sha(HERE),actor=self.doc['operator'],defaults=defaults,
                   url=CRM+':setIamPolicy',body=body,expires=self.recover_by.isoformat(),checkpoint=7675545530)
        save(self.out/'legacy-scope.json',scope)
        print('Review legacy-scope.json in',self.out,'Defaults',defaults,'ETag',before['etag'])
        print('Remove only',LEGACY_ROW,'permanently. Preserve service agent and audit. No automatic restore.')
        print('Confirm no builds, triggers or dependencies anywhere including outside global and Mumbai.')
        phrase='REMOVE LEGACY BUILDER '+digest(scope)[:20]
        need(input('Owner type '+phrase+' or Enter to stop: ')==phrase,'NO_IAM_CONSENT')
        need(defaults==self.legacy_check() and self.paused()==journal and
             read(self.out/'legacy-scope.json')==scope and
             self.api(CRM+':getIamPolicy',m['POLICY'])==before,'CORRECTION_DRIFT')
        self.check(125*60 if hasattr(self,'billing') else 480)
        save(self.out/'legacy-consent.json',dict(scope=digest(scope),phrase=phrase,utc=now().isoformat()))
        post=self.once('legacy',scope['url'],body)
        need(post.get('etag') and post['etag']!=before['etag'] and
             normalized(post)==normalized(dict(body['policy'],etag=post['etag'])),'CORRECTION_RESPONSE')
        for delay in (0,120):
            if delay:
                time.sleep(delay)
            need(normalized(self.project())==normalized(post),'REGRANT_OR_DRIFT')
            save(self.out/('legacy-read-'+str(delay)),dict(policy=digest(post),utc=now().isoformat()))
        need(self.legacy_check()==defaults,'SELECTOR_DRIFT')
        self.consent=self.out/'legacy-consent.json'
        self.admit('legacy',self.project())
        need(normalized(self.project())==normalized(post),'REGRANT_OR_DRIFT')
        save(self.out/'legacy.verified',dict(scope=digest(scope),access=self.access,utc=now().isoformat()))
        print('Legacy excluded in reviewed scopes. No regrant observed at sampled reads. Recovery still required.')

    def delta(self):
        self.stage='release-delta'
        allowed={'apis.intent','apis.response','apis.verified','scope.json','consent.json','packet.json',
                 'source.tgz','access-initial.json','release-delta.json'}
        if hasattr(self,'billing'):
            allowed.update({'billing','access-enabled.json','legacy-transfer.json','legacy-scope.json',
                            'legacy-consent.json','legacy.intent','legacy.response','legacy-read-0','legacy-read-120',
                            'access-legacy.json','legacy.verified'})
        need(all(f.name in allowed or re.fullmatch('unconsumed-delta-[0-9]+[.]json',f.name)
                 for f in self.out.iterdir()),'JOURNAL_CHANGED')
        self.check(125*60)
        need(sha(TOOLS)==b['TOOL'] and not TOOLS.is_symlink() and executable(self.root).is_file()
             and (self.root/'bin/docker-credential-gcloud').is_file(),'TOOLCHAIN')
        b['verify'](self.old['requests'][0],self.api(b['BILL']))
        project=self.project()
        need('roles/cloudbuild.serviceAgent' in self.actors,'BUILD_AGENT_TOKEN_PATH')
        # Only refresh the new provider roles against the approved full projection.
        for role in self.actors:
            obj=self.api('https://iam.googleapis.com/v1/'+role)
            self.require_role('RELEASE_ROLE_DRIFT',role,self.roles[role],obj,
                              identity=obj.get('name')==role,active=not obj.get('deleted'))
        self.selectors()
        default=self.api(BUILD.rsplit('/',1)[0]+'/defaultServiceAccount')
        fallback=default_builder(default)
        need(self.doc['oneBuild']['body']['serviceAccount']==p['PROJECT']+'/serviceAccounts/'+SA and
             fallback!=SA,'BUILD_SELECTOR')
        for url in [AR,ACCOUNT]+[IAM+'/roles/'+row['body']['roleId'] for row in self.doc['setup'][3:]]:
            self.api(url,absent=True)
        record=dict(previous=self.access,apiReceipt=sha(self.out/'apis.verified'),policy=digest(project),
                    agents=self.actors,default=default,selectors=self.controllers['selectors'],
                    explicitBuilder=SA,utc=now().isoformat())
        path=self.out/'release-delta.json'
        if path.exists():
            path.rename(self.out/('unconsumed-delta-'+str(time.time_ns())+'.json'))
        save(path,record)
        self.access=sha(path)
        print('RELEASE_DELTA_PASS',self.actors,'fallback',fallback or 'none','unused. Explicit builder required.')

    def continuation(self,cost):
        need(len(cost)==4 and m['costs'](*cost),'COST_STOP')
        return dict(self.prior,script=sha(HERE),cost=cost,apis=[],enable=None,
                    decisions=self.prior['decisions']+[7675363611],
                    priorConsent=sha(self.out/'consent.json'),apiReceipt=sha(self.out/'apis.verified'),
                    delta=sha(self.out/'release-delta.json'),
                    handoff='Retain existing billing, alert and audit through guarded settlement. No extension.')

    def continue_once(self):
        self.stage='handoff'
        print('Current Free Trial only. Monitor USD12 stop, USD3 reserve, USD15 ceiling. No upgrade.')
        cost=input('INR rate, gross spend, remaining forecast, cleanup reserve or Enter for recovery: ').split()
        if not cost:
            return False
        scope=self.continuation(cost)
        print('Original scope minus enablement. Review release-delta.json and apis.verified in',self.out)
        print('Verify the original budget alert is active, no paid upgrade, and monitor through settlement.')
        print('Confirm sole custody, unchanged risk validity and no conflicting activity. Stop if uncertain.')
        print('Accept unchanged base risk and agent powers. Retain billing, alert and audit under G8.')
        print('Only repository, builder, three roles, pinned copy/upload, three expiring grants and one four-role build.')
        print('Active end',self.end.isoformat(),'recovery expiry',self.recover_by.isoformat())
        print('Preserve all inverses. No deployment or signing. Monitor costs. Ctrl-C or STOP file for recovery.')
        phrase='CONTINUE AND RECOVER '+digest(scope)[:20]
        if input('Yasmin only, type '+phrase+' or Enter for recovery: ')!=phrase:
            return False
        self.check(125*60)
        need(self.access==scope['delta'] and scope==self.continuation(cost) and
             digest(self.project())==read(self.out/'release-delta.json')['policy'],'HANDOFF_DRIFT')
        self.check(125*60)
        need(not (self.out/'submit.intent').exists() and not (self.out/'repo.intent').exists(),'ATTEMPT_CHANGED')
        save(self.out/'handoff.json',dict(scope=scope,phrase=phrase,utc=now().isoformat()))
        self.scope=scope
        self.consent=self.out/'handoff.json'
        return True

    def recovery_only(self):
        self.forward=False
        handoff=self.out/'handoff.json'
        if not handoff.exists():
            need({f.name for f in self.out.glob('*.intent')}-{'legacy.intent'}==(set() if hasattr(self,'billing') else {'apis.intent'}) and
                 not (self.out/'intent.json').exists(),'UNOWNED_ATTEMPT')
        else:
            saved=read(handoff)
            scope=saved['scope']
            need(scope==self.continuation(scope['cost']) and
                 saved['phrase']=='CONTINUE AND RECOVER '+digest(scope)[:20] and
                 instant(self.prior['start'])<=instant(saved['utc'])<self.end,'HANDOFF_AUTHORITY')
            self.scope=scope
            self.consent=handoff
        if (self.out/'legacy.intent').exists() and not (self.out/'legacy.verified').exists():
            # Unlink is independent of IAM success. Require explicit reconciliation,
            # never infer that a lost IAM acknowledgement means no write occurred.
            print('IAM unresolved. Do not retry. Reconcile the intent, settlement and dependencies first.')
            need(input('After resolving pending writes type IAM SETTLED: ')=='IAM SETTLED','IAM_PENDING')
        self.check(60)
        need(input('Type RECOVER for guarded remaining recovery only: ')=='RECOVER','NO_RECOVERY_CONFIRMATION')
        self.recover()


class SettledRunner(Runner):
    """New authority and recovery journal, never reopen the settled operation."""
    def history(self):
        parent=self.out
        setup=self.private/'setup/continue-7668508242'
        b['verify'](self.old['requests'][0],read(setup/'link.verified'))
        closed=read(parent/'closed.json')
        state=read(setup/'unlinked')
        need(read(setup/'unlink.intent')==self.old['unlink'] and
             closed==dict(utc=closed['utc'],unlink=sha(setup/'unlinked'),buildVerified=False,executionAllowed=False)
             and instant(self.prior['start'])<=instant(closed['utc'])<=min(now(),RECOVERY_LIMIT)
             and state.get('projectId')==P and not state.get('billingEnabled') and not state.get('billingAccountName')
             and read(parent/'cleanup.json')['deployment'] is False,'UNSETTLED_HISTORY')
        intents={f.name for f in parent.glob('*.intent')}
        need(intents in ({'apis.intent'},{'apis.intent','legacy.intent'}) and
             ('legacy.intent' not in intents or (parent/'legacy.verified').is_file()) and
             not any((parent/f).exists() for f in ('handoff.json','intent.json','STOP','accepted.json','provider.json')),
             'NOT_MISSING_ONLY')
        return {f.name:sha(f) for f in [setup/'link.verified',setup/'unlinked',setup/'unlink.intent',parent/'closed.json',
                parent/'cleanup.json',parent/'consent.json',parent/'apis.verified',parent/'access-initial.json']}

    def authority(self,anchor,cost):
        link=self.old['requests'][0]
        need(link['name']=='link' and link['url']==b['BILL'] and link['method']=='PUT' and
             set(link['body'])=={'billingAccountName'} and link['body']['billingAccountName'] and
             len(cost)==4 and m['costs'](*cost),'LINK_OR_COST')
        # Keep the full recovery reserve. Unused preparation slack need not fit.
        risk=self.doc['risk']
        if hasattr(self,'renewal'):
            proof['validate_renewal'](self.renewal,anchor)
            risk=self.renewal
        limit=min(instant(self.doc['expiry']),instant(risk['exclusiveEnd']),sdk['TRIAL_STOP'])
        self.recover_by=min(anchor+300*MIN,limit-timedelta(seconds=1))
        self.end=self.recover_by-120*MIN
        need(anchor+125*MIN<self.end and self.doc['risk']==p['RISK'],'RISK_OR_RECOVERY_LIMIT')
        return dict(history=self.history_hashes,actor=self.doc['operator'],packet=proof['PACKET'],
                    script=sha(HERE),risk=risk,start=anchor.isoformat(),end=self.end.isoformat(),
                    recover=self.recover_by.isoformat(),link=link,unlink=self.old['unlink'],cost=cost,
                    alert=self.old['alert'],checkpoint=7678635500 if 'prelink' in self.history_hashes else 7677479676,
                    build=False,iam=False)

    def unlinked(self):
        self.billing_off_verified=False
        state=self.api(b['BILL'])
        need(state.get('projectId')==P and not state.get('billingEnabled') and
             not state.get('billingAccountName'),'BILLING_CHANGED')
        self.billing_off_verified=True

    def paused(self):
        # The parent is closed. Bind correction only to the new monitored link.
        self.check(480)
        need(not any((self.billing/f).exists() for f in ('unlink.intent','unlinked')) and
             not any((self.out/f).exists() for f in ('STOP','closed.json','handoff.json','cleanup.json','intent.json'))
             and not list(self.out.glob('*.intent')),'NOT_PAUSED')
        return {f:sha(self.billing/f) for f in ('authority.json','link.verified','alert.json')}

    def restart(self):
        parent=self.out
        self.history_hashes=self.history()
        self.restart_billing(parent,self.private/(NAME+'-7677479676'))

    def restart_billing(self,parent,directory):
        self.out=directory
        self.billing=self.out/'billing'
        self.consent=self.out/'consent.json'
        need(not self.out.is_symlink() and not self.billing.is_symlink(),'JOURNAL_PATH')
        if (self.out/'closed.json').exists():
            print('Continuation closed. No replay.')
            return
        auth=self.billing/'authority.json'
        if (self.billing/'link.intent').exists():
            if self.paired:
                self.history_hashes['prelink']=digest(read(self.billing/'prelink.json'))
            saved=read(auth)
            scope=saved['scope']
            need(scope==self.authority(instant(scope['start']),scope['cost']) and
                 saved['phrase']=='RELINK AND RECOVER '+digest(scope)[:20] and
                 read(self.billing/'link.intent')==scope['link'],'LINK_AUTHORITY')
            self.bind_restart(scope)
            self.recovery_only()
            return
        self.forward=True
        self.end=None
        self.stage='prelink'
        self.unlinked()
        before=self.api(CRM+':getIamPolicy',m['POLICY'])
        if self.paired:
            agents=sorted({row['role'] for row in before['bindings'] if row['role'] in b['RELEASE']})
            need('roles/cloudbuild.serviceAgent' in agents,'AGENT_DRIFT')
            m['project_gate'](self.doc,before,agents)
            prelink=self.prelink_admission(before)
            self.history_hashes['prelink']=digest(prelink)
            print('PRELINK_INDEPENDENT_CHECKS_VERIFIED',self.history_hashes['prelink'])
            for finding in prelink.get('roleReview',[]):
                print('TRANSIENT_ROLE_MISMATCH',finding,'Both rechecks matched. Historical drift remains possible.')
            print('Pending provider reads',prelink['pending'],'Full live admission required after relink.')
            print('Provider powers remain. Cloud Build can create on push. Cloud Run can create repositories.')
            print('No Run deployment, source deploy, trigger, other push or provider action is authorized.')
            print('Monitoring detects drift and cannot prevent creation. Decline if this residual is unacceptable.')
            if getattr(self,'pending_renewal',False):
                self.renewal=self.approve_base()
        elif LEGACY_ROW in before.get('bindings',[]):
            legacy_change(self.doc,before)
        else:
            m['project_gate'](self.doc,before,['roles/cloudbuild.serviceAgent'])
        print('Confirm prior charges settled, alert reconciled, same Free Trial, no upgrade, sole custody.')
        print('Review current risk evidence',getattr(self,'renewal',p['RISK']),'Stop on new findings. USD12 stop, USD3 reserve, USD15 ceiling.')
        cost=input('Current INR rate, cumulative gross spend, remaining forecast and cleanup reserve: ').split()
        scope=self.authority(now(),cost)
        self.out.mkdir(exist_ok=True)
        self.billing.mkdir(exist_ok=True)
        need(all(f==self.billing for f in self.out.iterdir()) and not any(self.billing.iterdir()),'JOURNAL_CHANGED')
        print('Private billing link and recovery only. No IAM or build consent.',scope)
        print('Confirm no outstanding billing requests, provider changes or outstanding dependencies.')
        phrase='RELINK AND RECOVER '+digest(scope)[:20]
        need(input('Owner confirms current evidence and monitoring. Type '+phrase+': ')==phrase,'NO_RELINK')
        if getattr(self,'after_clock',False):
            self.clock_preflight('pre-billing')
        self.check(125*60)
        self.unlinked()
        need(self.api(CRM+':getIamPolicy',m['POLICY'])==before,'PRELINK_POLICY_DRIFT')
        for name in ('packet.json','source.tgz','consent.json','apis.verified'):
            write_bytes(self.out/name,(parent/name).read_bytes())
        if self.paired:
            need(digest(prelink)==scope['history']['prelink'],'PRELINK_CHANGED')
            save(self.billing/'prelink.json',prelink)
        save(auth,dict(scope=scope,phrase=phrase,utc=now().isoformat()))
        self.bind_restart(scope)
        save(self.billing/'link.intent',scope['link'])
        def execute():
            response=self.api(b['BILL'],scope['link']['body'],method='PUT')
            save(self.billing/'link.response',response)
            if self.paired:
                self.propagation_limit=time.monotonic()+180
                self.propagation_count=0
                self.propagating=True
            live=self.billing_readback(scope['link'])
            save(self.billing/'link.verified',live)
            print('Verify only the matching project alert',scope['alert'],'monthly gross INR',self.old['grossINR'][1],
                  '50% and 100% actual, no credits, owner email. Restore only if missing. Monitor manually.')
            need(input('Type ALERT VERIFIED after readback: ')=='ALERT VERIFIED','ALERT')
            save(self.billing/'alert.json',dict(name=scope['alert'],utc=now().isoformat()))
            self.check(125*60)
            state=self.api(b['SU']+'projects/'+N+'/services/'+SERVICE+'?fields=name,state')
            api_result(read(self.out/'apis.verified')['operation'],state)
            if self.paired:
                self.remaining_build()
                return
            live=self.api(CRM+':getIamPolicy',m['POLICY'])
            if LEGACY_ROW in live['bindings']:
                legacy_change(self.doc,live)
                self.correct_legacy()
                self.forward=True
                self.consent=self.out/'consent.json'
            else:
                self.legacy_check()
                self.admit('enabled',self.project())
            self.delta()
            if self.continue_once():
                self.start_build()
                print('PROVIDER_SIGNED_BUILD',sha(self.out/'provider.json'))
        def cleanup():
            self.propagating=False
            self.forward=False
            if (self.out/'legacy.intent').exists() and not (self.out/'legacy.verified').exists():
                raise ValueError('IAM_PENDING')
            self.recover()
        guarded(execute,cleanup)

    def bind_restart(self,scope):
        self.prior=dict(self.prior,start=scope['start'],end=scope['end'],recover=scope['recover'],
                        restart=sha(self.billing/'authority.json'),decisions=self.prior['decisions']+[7677479676])
        self.actors=['roles/cloudbuild.serviceAgent']


class CopyRunner(SettledRunner):
    """Authenticate the fbb51aa journal without ever entering its forward path."""
    role_prefix='restore'
    builder_action='enable-builder'

    def authenticate_copy(self):
        self.history_hashes=self.history()
        parent=self.out
        self.out=self.private/(NAME+'-7677479676')
        self.billing=self.out/'billing'
        need(self.out.is_dir() and not self.out.is_symlink() and not self.billing.is_symlink(),'COPY_PATH')
        for name in ('packet.json','source.tgz','consent.json','apis.verified'):
            need(sha(parent/name)==sha(self.out/name),'HISTORICAL_INPUT')
        saved=read(self.billing/'authority.json')
        scope=saved['scope']
        expected=self.authority(instant(scope['start']),scope['cost'])
        need(scope==dict(expected,script=SETTLED_SCRIPT) and self.recover_by==COPY_LIMIT and
             saved['phrase']=='RELINK AND RECOVER '+digest(scope)[:20] and
             read(self.billing/'link.intent')==scope['link'] and
             read(self.billing/'alert.json')['name']==scope['alert'],'COPY_AUTHORITY')
        b['verify'](scope['link'],read(self.billing/'link.verified'))
        self.bind_restart(scope)
        saved=read(self.out/'handoff.json')
        scope=saved['scope']
        need(scope==dict(self.continuation(scope['cost']),script=SETTLED_SCRIPT) and
             saved['phrase']=='CONTINUE AND RECOVER '+digest(scope)[:20] and
             instant(scope['start'])<=instant(saved['utc'])<self.end,'COPY_HANDOFF')
        if not self.paired:
            self.check(90)
        self.prior=scope
        self.archive=self.out
        self.next=self.archive/'remaining-7677859460'
        need(not self.next.is_symlink(),'JOURNAL_PATH')
        allowed={'legacy','builder','disable','repo','copy',*[f'role{i}{s}' for i in range(3) for s in ('','-delete')]}
        need({f.stem for f in self.out.glob('*.intent')}==allowed and
             not any((self.out/k).exists() for k in ('copy.verified','intent.json','accepted.json','provider.json')),
             'ATTEMPT_CHANGED')
        intent=read(self.out/'copy.intent')
        need(intent==dict(argv=self.doc['copy'],utc=intent['utc']) and
             instant(saved['utc'])<=instant(intent['utc'])<self.end,'COPY_INTENT')
        self.created=read(self.out/'builder.response')
        self.uid=self.created['uniqueId']
        need(re.fullmatch('[1-9][0-9]{20}',self.uid) and self.created['email']==SA and
             self.created['projectId']==P and read(self.out/'access-copy.json')['ids'][SA]==self.uid,'BUILDER_RECEIPT')
        self.saved_roles=[]
        for i,step in enumerate(self.doc['setup'][1:]):
            key=['repo','builder','role0','role1','role2'][i]
            self.intent(key,step['url'],step['body'])
        self.intent('disable',b['IAM']+'/'+self.uid+':disable',{})
        need(read(self.out/'disable.response')=={},'DISABLE_RESPONSE')
        for i in range(3):
            key='role'+str(i)
            role=read(self.out/(key+'.response'))
            self.role_shape(i,role,False)
            self.intent(key+'-delete','https://iam.googleapis.com/v1/'+role['name']+'?etag='+quote(role['etag'],safe=''),None,'DELETE')
            deleted=read(self.out/(key+'-delete.response'))
            self.role_shape(i,deleted,True)
            self.saved_roles.append(deleted)

    def intent(self,key,url,body,method='POST'):
        item=read(self.archive/(key+'.intent'))
        need(item==dict(url=url,method=method,body=body,utc=item['utc']) and
             instant(self.prior['start'])<=instant(item['utc'])<self.recover_by,'INTENT_CHANGED')

    def role_shape(self,i,role,deleted):
        step=self.doc['setup'][3+i]['body']
        name=p['PROJECT']+'/roles/'+step['roleId']
        self.require_role('ROLE_SHAPE',name,step['role']['includedPermissions'],role,
                          identity=role.get('name')==name,etag=bool(role.get('etag')),
                          deletion=role.get('deleted',False) is deleted,stage=role.get('stage')=='GA')

    def retired(self):
        identity=self.api(ACCOUNT)
        need(identity['uniqueId']==self.uid and identity['email']==SA and identity['projectId']==P and
             identity.get('disabled') is True,'DISABLE_UNSETTLED')
        for i,role in enumerate(self.saved_roles):
            current=self.api('https://iam.googleapis.com/v1/'+role['name'])
            self.role_shape(i,current,True)
            self.require_role('RETIREMENT_DRIFT',role['name'],role['includedPermissions'],current,
                              etag=current['etag']==role['etag'])

    def destination(self):
        repo=read(self.archive/'repo.verified')
        live=self.api(AR)
        need(live['name']==repo['name'] and live['name'] in {loc+'/repositories/'+REPO for loc in LOCATIONS}
             and live['createTime']==repo['createTime'] and live['format']=='DOCKER' and
             live['dockerConfig']['immutableTags'] is True,'REPOSITORY_CHANGED')
        image,tag=self.doc['copy'][3].split(':')
        need(image+'@sha256:'+p['BASE']==self.release['base'] and tag=='base-'+p['BASE'][:12],'DESTINATION')
        if self.replacement:
            expected,_=self.expanded_inventory(self.subjects)
            need(inventory_tags(self.list_images())==expected,'QUARANTINE_INVENTORY_DRIFT')
            return
        images=self.api(AR+'/dockerImages?pageSize=20')
        rows=images.get('dockerImages',[])
        need(not images.get('nextPageToken') and len(rows)==1 and rows[0]['uri']==self.release['base']
             and rows[0].get('tags')==[tag],'DESTINATION_INVENTORY')

    def reconcile_copy(self):
        self.destination()
        self.retired()
        path=observation(self.private)
        items=descriptors((self.archive/'base-manifest.json').read_bytes(),path.read_bytes())
        record=dict(observation=OBSERVATION,manifest=p['BASE'],descriptors=items,owner=self.doc['operator'],
                    destination=self.doc['copy'][3],base=self.release['base'],uid=self.uid,
                    retired=[digest(role) for role in self.saved_roles],checkpoint=7677859460,
                    evidence='Subsequent owner observation, not original copy completion or independent verification',
                    inputs={k:sha(self.archive/k) for k in ('handoff.json','copy.intent','repo.verified',
                            'builder.response','disable.response','access-copy.json','legacy.verified')})
        receipt=self.archive/'copy.reconciled.json'
        if receipt.exists():
            need(read(receipt)['record']==record,'RECONCILIATION_DRIFT')
        else:
            print('Confirm custody of original diagnostic, all three hashes/sizes and linux/amd64.',OBSERVATION)
            need(input('Type OWNER OBSERVATION VERIFIED: ')=='OWNER OBSERVATION VERIFIED','CUSTODY')
            save(receipt,dict(record=record,utc=now().isoformat()))
        print('COPY_RECONCILED',sha(receipt),'Builder disabled. Three roles retired. Repository and base retained.')

    def remaining_scope(self,cost):
        need(len(cost)==4 and m['costs'](*cost),'COST_STOP')
        return dict(self.prior,script=sha(HERE),cost=cost,copy=None,setup=[],checkpoint=7677859460,
                    reconciled=sha(self.archive/'copy.reconciled.json'),previous=sha(self.archive/'handoff.json'),
                    enableBuilder=b['IAM']+'/'+self.uid+':enable',
                    restore=[dict(url='https://iam.googleapis.com/v1/'+role['name']+':undelete',
                                  body=dict(etag=role['etag'])) for role in self.saved_roles],
                    handoff='Transfer existing billing, alert, audit and G8 recovery without extension')

    def resume_copy(self):
        self.authenticate_copy()
        if any((folder/'closed.json').exists() for folder in (self.archive,self.next)):
            print('Already closed. No replay.')
            return
        if (self.next/'handoff.json').exists():
            self.out=self.next
            self.consent=self.out/'handoff.json'
            saved=read(self.consent)
            scope=saved['scope']
            need(scope==self.remaining_scope(scope['cost']) and
                 saved['phrase']=='CONTINUE AND RECOVER '+digest(scope)[:20] and
                 instant(self.prior['start'])<=instant(saved['utc'])<self.end,'TRANSFER_AUTHORITY')
            self.scope=scope
            need(read(self.out/'builder.response')==self.created,'RECOVERY_UID')
            need(input('Type RECOVER for remaining guarded cleanup only: ')=='RECOVER','RECOVERY_ONLY')
            self.recover()
            return
        if (self.billing/'unlink.intent').exists():
            need((self.archive/'copy.reconciled.json').is_file(),'UNRECONCILED')
            self.close_billing()
            return
        need(not (self.billing/'unlinked').exists(),'UNLINK_DRIFT')
        need(input('Owner type RECONCILE for receipt and live readbacks only: ')=='RECONCILE','NO_READBACK')
        self.reconcile_copy()
        print('Recovery deadline',self.recover_by.isoformat(),'No new build authority yet.')
        if (now()+125*MIN>=self.end or (self.archive/'STOP').exists() or self.next.exists() or
            (self.archive/'cleanup.json').exists() or
            input('Type REVIEW to consider exact remaining build work, Enter for guarded settlement: ')!='REVIEW'):
            self.close_billing()
            return
        self.forward=True
        self.check(125*60)
        self.next.mkdir()
        self.out=self.next
        for name in ('source.tgz','packet.json','base-manifest.json','before0','before1','builder.response'):
            write_bytes(self.out/name,(self.archive/name).read_bytes())
        self.consent=self.archive/'handoff.json'
        self.pre_restore()
        print('Confirm current risk',p['RISK'],'sole custody, alert active, no upgrade, no other use or credentials.')
        print('USD12 stop, USD3 reserve, USD15 ceiling. Original end',self.end,'recovery by',self.recover_by)
        cost=input('INR rate, cumulative spend, forecast, reserve or Enter for settlement: ').split()
        if not cost:
            self.out=self.archive
            self.forward=False
            self.close_billing()
            return
        scope=self.remaining_scope(cost)
        save(self.out/'review.json',scope)
        print('Review',self.out/'review.json','Transfer recovery. Undelete three exact roles, enable owned UID,')
        print('upload pinned source once, three expiring grants, one four-role build and guarded recovery. No deployment.')
        phrase='CONTINUE AND RECOVER '+digest(scope)[:20]
        if input('Owner type '+phrase+' or Enter for guarded settlement: ')!=phrase:
            self.out=self.archive
            self.forward=False
            self.close_billing()
            return
        self.check(125*60)
        need(not (self.archive/'STOP').exists() and read(self.out/'review.json')==self.remaining_scope(cost)==scope,'DRIFT')
        self.scope=scope
        self.consent=self.out/'handoff.json'
        save(self.consent,dict(scope=scope,phrase=phrase,utc=now().isoformat()))
        guarded(self.restore_build,self.recover)

    def pre_restore(self):
        self.retired()
        self.legacy_check()
        self.builder_inputs()
        project=self.project()
        self.admit('copy' if self.consent==self.out/'handoff.json' else 'enabled',project,self.created)
        return project

    def builder_inputs(self):
        inputs=self.archive if getattr(self,'checking_unlinked',False) else self.out
        need(sha(inputs/'source.tgz')==self.doc['source'] and sha(self.out/'base-manifest.json')==p['BASE']
             and sha(inputs/'packet.json')==proof['PACKET'],'RETAINED_INPUT')
        local=self.api(ACCOUNT+':getIamPolicy',m['POLICY'])
        keys=self.api(ACCOUNT+'/keys?keyTypes=USER_MANAGED&fields=keys(name)')
        need(not local.get('bindings') and not keys.get('keys') and not keys.get('nextPageToken'),'BUILDER_CONTROLLER')
        self.controllers['builder']=digest([self.uid,local,keys])
        self.access=sha(self.archive/'copy.reconciled.json')
        for i,g in enumerate(self.grants):
            need(g['addOnly']['role']==self.saved_roles[i]['name'],'ROLE_TARGET')

    def restore_build(self):
        self.check(125*60)
        need(not (self.billing/'unlink.intent').exists() and not (self.billing/'unlinked').exists(),'BILLING_CHANGED')
        self.destination()
        project=self.pre_restore()
        if self.replacement:
            self.require_build_apis(project)
        if self.paired:
            self.isolation('restore')
            self.check(125*60)
            self.propagating=False
        for i,step in enumerate(self.scope['restore']):
            role=self.once('restore'+str(i),step['url'],step['body'])
            self.role_shape(i,role,False)
            self.poll(lambda:self.api(step['url'].split(':undelete')[0]),lambda x:x==role)
        self.verify_roles()
        self.check(125*60)
        self.once('enable-builder',self.scope['enableBuilder'],{})
        self.poll(lambda:self.api(ACCOUNT),lambda a:a['uniqueId']==self.uid and not a.get('disabled'))
        self.finish_build(self.created)


class GrantRecovery(CopyRunner):
    """7678124405. Only the acknowledged restore1 inverse and guarded unlink."""
    def authenticate_grant(self):
        self.authenticate_copy()
        self.out=self.next
        self.consent=self.out/'handoff.json'
        saved=read(self.consent)
        scope=saved['scope']
        need(sha(self.archive/'copy.reconciled.json')==COPY_RECEIPT and
             scope==dict(self.remaining_scope(scope['cost']),script=COPY_SCRIPT) and
             saved['phrase']=='CONTINUE AND RECOVER '+digest(scope)[:20] and
             instant(self.prior['start'])<=instant(saved['utc'])<self.end and not self.forward,'GRANT_AUTHORITY')
        self.scope=scope
        expected={'restore0','restore1','restore2','enable-builder','source','grant0','grant1',
                  'undo0','disable','delete-source','restore0-delete','restore2-delete'}
        intents={f.stem for f in self.out.glob('*.intent')}
        need(intents in (expected,expected|{'restore1-delete'}) and
             not any((self.out/key).exists() for key in ('grant1.response','grant1.verified','undo1.verified',
                 'intent.json','accepted.json','provider.json','grant2.response','submit.response')),'ATTEMPT_CHANGED')
        for key in ('before0','before1','builder.response','packet.json','source.tgz','base-manifest.json'):
            need(sha(self.out/key)==sha(self.archive/key),'RETAINED_INPUT')
        approval=read(self.out/'approval.json')['scope']
        leased,begin,expiry=grant_plan(scope,instant(approval['grantStart']),self.end)
        self.grants=leased['grants']
        generation=approval['generation']
        request=p['build_request'](self.release,generation,(self.out/'source.tgz').read_bytes())
        need(approval==dict(packet=proof['PACKET'],request=request,generation=generation,
             access=sha(self.out/'access-grant.json'),ownerConsent=sha(self.consent),grantStart=begin.isoformat(),
             grantExpiry=expiry.isoformat(),grants=self.grants,uid=self.uid) and
             instant(saved['utc'])<=begin<expiry,'APPROVAL_DRIFT')
        self.before=read(self.out/'before1')
        access=read(self.out/'access-grant.json')
        need(access['policyHashes']['repository']==digest(self.before) and access['consent']==sha(self.consent)
             and access['ids'][SA]==self.uid and access['step']=='grant','ACCESS_DRIFT')
        row=self.grants[1]
        self.failed=self.check_intent('grant1',AR+':setIamPolicy','POST',
                dict(policy=p['policy_change'](self.before,row['addOnly'])))
        need(row['read']==AR+':getIamPolicy' and row['write']==self.failed['url'] and row['method']=='POST'
             and begin<=instant(self.failed['utc'])<expiry,'GRANT1_TARGET')
        self.check_intent('source',scope['upload']['url'],'POST',dict(sha256=self.doc['source']))
        meta=read(self.out/'source.response')
        need(meta['generation']==generation and meta['bucket']==BUCKET and meta['name']==self.src['object'],'SOURCE_OWNER')
        self.generation_url=self.object+'?generation='+generation
        self.check_intent('delete-source',self.generation_url+'&ifGenerationMatch='+generation,'DELETE',None)
        need(read(self.out/'delete-source.response')=={},'SOURCE_DELETE')
        self.check_intent('enable-builder',scope['enableBuilder'],'POST',{})
        self.check_intent('disable',b['IAM']+'/'+self.uid+':disable','POST',{})
        need(read(self.out/'disable.response')=={} and read(self.out/'enable-builder.response')=={},'BUILDER_STATE')
        self.restored=[]
        for i,step in enumerate(scope['restore']):
            key='restore'+str(i)
            self.check_intent(key,step['url'],'POST',step['body'])
            role=read(self.out/(key+'.response'))
            self.role_shape(i,role,False)
            self.restored.append(role)

    def check_intent(self,key,url,method,body):
        item=read(self.out/(key+'.intent'))
        need(item==dict(url=url,method=method,body=body,utc=item['utc']) and
             instant(read(self.consent)['utc'])<=instant(item['utc'])<self.recover_by,'INTENT_DRIFT')
        return item

    def audit(self):
        start=instant(self.failed['utc'])-timedelta(seconds=30)
        end=instant(read(self.out/'undo0.intent')['utc'])+timedelta(seconds=30)
        need(start+MIN<=end<=start+3*MIN,'AUDIT_WINDOW')
        terms=['logName="projects/'+P+'/logs/cloudaudit.googleapis.com%2Factivity"',
               'timestamp >= "'+start.isoformat()+'"','timestamp <= "'+end.isoformat()+'"',
               'protoPayload.serviceName="artifactregistry.googleapis.com"',
               'protoPayload.methodName=("'+'" OR "'.join(AR_METHODS)+'")',
               '(protoPayload.resourceName=("'+'" OR "'.join(AR_NAMES)+'") OR '
               'protoPayload.request.resource=("'+'" OR "'.join(AR_NAMES)+'"))']
        query=dict(resourceNames=['projects/'+P],pageSize=5,filter=' AND '.join(terms))
        try:
            result=self.api('https://logging.googleapis.com/v2/entries:list',query)
        except (ValueError,TimeoutError,OSError) as exc:
            print('AUDIT_UNAVAILABLE',reason(exc))
            return None
        rows=result.get('entries',[])
        need(not result.get('nextPageToken') and len(rows)<=1,'AMBIGUOUS_REPOSITORY_ACTIVITY')
        if not rows:
            print('AUDIT_STATUS_NOT_FOUND')
            return None
        entry=rows[0]
        payload=entry['protoPayload']
        status=payload.get('status',{})
        auth=payload['authenticationInfo']
        resources={v for v in (payload.get('resourceName'),payload.get('request',{}).get('resource')) if v}
        need(bool(resources) and resources<=set(AR_NAMES) and payload['methodName'] in AR_METHODS and
             payload['serviceName']=='artifactregistry.googleapis.com' and
             auth.get('principalEmail')==self.doc['operator'] and not auth.get('serviceAccountDelegationInfo')
             and start<=instant(entry['timestamp'])<=end and status.get('code') in (3,9,11,400),'AUDIT_CONFLICT')
        evidence=dict(entry=digest(entry),query=digest(query),utc=entry['timestamp'],status=safe_status(status))
        print('GRANT1_AUDIT',json.dumps(evidence['status']))
        path=self.out/'grant1.audit.json'
        if path.exists():
            need(read(path)==evidence,'AUDIT_CHANGED')
        else:
            save(path,evidence)
        return sha(path)

    def source_settled(self):
        original=read(self.out/'before0')
        post=read(self.out/'grant0.verified')
        undo=read(self.out/'undo0.verified')
        row=self.grants[0]
        desired=p['policy_change'](original,row['addOnly'])
        self.check_intent('grant0',row['write'],row['method'],{k:desired[k] for k in ('version','etag','bindings')})
        self.check_intent('undo0',row['write'],row['method'],dict(version=3,etag=post['etag'],
                          bindings=original.get('bindings',[])))
        def norm(obj):
            return normalized(dict(obj,version=3))
        need(post['etag']!=original['etag'] and undo['etag']!=post['etag'] and
             norm(post)==norm(dict(desired,etag=post['etag']))==norm(read(self.out/'grant0.response')) and
             norm(undo)==norm(dict(original,etag=undo['etag'],bindings=original.get('bindings',[])))==
             norm(read(self.out/'undo0.response'))==norm(self.policy(0)),'SOURCE_REVOKE_DRIFT')
        self.api(self.generation_url,absent=True)
        identity=self.api(ACCOUNT)
        need(identity['uniqueId']==self.uid and identity['email']==SA and identity['projectId']==P and
             identity.get('disabled') is True,'DISABLE_UNSETTLED')

    def check_role(self,i):
        role=self.restored[i]
        key='restore'+str(i)+'-delete'
        url='https://iam.googleapis.com/v1/'+role['name']
        current=self.api(url)
        if not (self.out/(key+'.intent')).exists():
            need(i==1 and current==role,'ACTIVE_ROLE_DRIFT')
            return False
        self.check_intent(key,url+'?etag='+quote(role['etag'],safe=''),'DELETE',None)
        self.role_shape(i,current,True)
        response=self.out/(key+'.response')
        if response.exists():
            need(read(response)==current,'DELETE_RESPONSE_DRIFT')
        else:
            need(i==1 and current['etag']!=role['etag'],'DELETE_UNRESOLVED')
        return True

    def reconcile_grant(self):
        self.authenticate_grant()
        if (self.out/'closed.json').exists():
            print('G8 already recorded. No replay.')
            return
        if (self.billing/'unlink.intent').exists():
            need((self.out/'cleanup.json').is_file() and (self.out/'grant1.unchanged.json').is_file(),'UNLINK_DRIFT')
            self.close_billing()
            return
        need(input('Type VERIFY for grant1 audit and settlement readbacks only: ')=='VERIFY','NO_VERIFICATION')
        unchanged(self.before,self.policy(1))
        audit=self.audit()
        self.source_settled()
        self.check_role(0)
        self.check_role(2)
        retired=self.check_role(1)
        self.selectors()
        self.project()
        unchanged(self.before,self.policy(1))
        record=dict(checkpoint=7678124405,policy=digest(self.before),intent=sha(self.out/'grant1.intent'),
                    consent=sha(self.consent),approval=sha(self.out/'approval.json'),result='UNCHANGED_INCLUDING_ETAG')
        path=self.out/'grant1.unchanged.json'
        if path.exists():
            need(read(path)['record']==record,'RECONCILIATION_DRIFT')
        else:
            if not audit:
                print('Audit status unavailable. Exact HTTP 400 cause unknown. Confirm terminal failure and no pending writes.')
                need(input('Owner type HTTP 400 SETTLED: ')=='HTTP 400 SETTLED','UNRESOLVED_WRITE')
            save(path,dict(record=record,audit=audit,utc=now().isoformat()))
        print('GRANT1_UNCHANGED',sha(path),'No grant or undo replay. Recovery expires',self.recover_by.isoformat())
        if not retired:
            print('Only retire',self.restored[1]['name'],'ETag',self.restored[1]['etag'])
            need(input('Confirm no dependencies or pending writes. Type RETIRE IMAGE ROLE: ')=='RETIRE IMAGE ROLE',
                 'NO_RETIREMENT')
            self.check(180)
            unchanged(self.before,self.policy(1))
            need(read(self.out/'restore1.response')==self.restored[1] and
                 not (self.out/'restore1-delete.intent').exists(),'RETIREMENT_CHANGED')
            self.retire_role(1)
            need(self.check_role(1),'RETIREMENT_PENDING')
        unchanged(self.before,self.policy(1))
        path=self.out/'cleanup.json'
        if not path.exists():
            save(path,dict(utc=now().isoformat(),reconciliation=sha(self.out/'grant1.unchanged.json'),
                           quarantine=['repository','images','apis','disabled builder'],
                           audit='retained under explicit handoff',deployment=False))
        self.close_billing()


class ProjectLease(GrantRecovery):
    """Only the settled 7678124405 attempt can feed this one-shot continuation."""
    paired=True

    def settled_inputs(self):
        # Cover the original API activation onward, including earlier regions.
        self.selector_since=self.prior['start']
        self.authenticate_grant()
        self.previous=self.out
        need((self.previous/'closed.json').is_file() and (self.billing/'unlinked').is_file(),
             'FINISH_GUARDED_UNLINK_FIRST')
        closed=read(self.previous/'closed.json')
        state=read(self.billing/'unlinked')
        evidence=read(self.previous/'grant1.unchanged.json')
        audit=read(self.previous/'grant1.audit.json')
        need(sha(self.previous/'grant1.unchanged.json')==UNCHANGED_RECEIPT and
             evidence['audit']==sha(self.previous/'grant1.audit.json') and
             audit['status']['code']==3 and "Can't set conditional policy on this resource" in audit['status']['message']
             and evidence['record']['intent']==sha(self.previous/'grant1.intent')
             and evidence['record']['policy']==digest(self.before)
             and read(self.previous/'cleanup.json')['reconciliation']==UNCHANGED_RECEIPT,'GRANT1_HISTORY')
        need(read(self.billing/'unlink.intent')==self.old['unlink'] and
             state.get('projectId')==P and not state.get('billingEnabled') and not state.get('billingAccountName')
             and closed==dict(utc=closed['utc'],unlink=sha(self.billing/'unlinked'),buildVerified=False,executionAllowed=False)
             and instant(evidence['utc'])<=instant(closed['utc'])<=min(now(),COPY_LIMIT),'PRIOR_SETTLEMENT')
        self.saved_roles=[]
        for i,role in enumerate(self.restored):
            key='restore'+str(i)+'-delete'
            self.check_intent(key,'https://iam.googleapis.com/v1/'+role['name']+'?etag='+quote(role['etag'],safe=''),
                              'DELETE',None)
            retired=read(self.previous/(key+'.response'))
            self.role_shape(i,retired,True)
            self.saved_roles.append(retired)
        # Undo changed the bucket ETag. Only the authenticated prior inverse is eligible.
        original=read(self.previous/'before0')
        source=read(self.previous/'undo0.verified')
        need(digest(original)==self.doc['sourcePolicyPin'] and source.get('etag') and
             source==read(self.previous/'undo0.response') and
             normalized(dict(source,version=3,etag=original['etag']))==normalized(dict(original,version=3)),
             'BUCKET_INVERSE')
        self.grants=lease_rows(self.doc)
        self.doc=dict(self.doc,sourcePolicyPin=digest(source),grants=self.grants)
        self.history_hashes=dict(self.history_hashes,closedGrant=sha(self.previous/'closed.json'),
                unchanged=UNCHANGED_RECEIPT,sourcePolicy=digest(source),priorConsent=sha(self.consent),
                roles=digest(self.saved_roles),repository=sha(self.archive/'repo.verified'),uid=self.uid)
        self.prior=dict(self.scope,grants=self.grants,checkpoint=7678288722,priorConsent=sha(self.consent),
                        decisions=self.scope['decisions']+[7677859460,7678124405,7678288722])
        self.actors=['roles/cloudbuild.serviceAgent']

    def closed_relink(self,folder,key,script,*,consumed=False):
        billing=folder/'billing'
        forbidden=('approval.json','intent.json','accepted.json','build.json','provider.json','STOP')
        if not consumed:
            forbidden+=('handoff.json','review.json')
        need(not folder.is_symlink() and not billing.is_symlink() and (folder/'closed.json').is_file()
             and not list(folder.glob('*.intent')) and not any((folder/name).exists() for name in forbidden),
             'PRIOR_RELINK_NOT_SETTLED')
        saved=read(billing/'authority.json')
        scope=saved['scope']
        if hasattr(self,'renewal'):
            need(self.renewal==scope['risk'],'PRIOR_RISK_DRIFT')
        self.renewal=scope['risk']
        anchor=instant(scope['start'])
        history=dict(self.history_hashes,prelink=digest(read(billing/'prelink.json')))
        expected=self.authority(anchor,scope['cost'])
        need(scope==dict(expected,history=history,checkpoint=7678635500,
                         script=script)
             and saved['phrase']=='RELINK AND RECOVER '+digest(scope)[:20]
             and read(billing/'link.intent')==scope['link'] and read(billing/'alert.json')['name']==scope['alert']
             and read(billing/'unlink.intent')==self.old['unlink'],'PRIOR_RELINK_AUTHORITY')
        b['verify'](scope['link'],read(billing/'link.verified'))
        state=read(billing/'unlinked')
        closed=read(folder/'closed.json')
        cleanup=read(folder/'cleanup.json')
        need(state.get('projectId')==P and not state.get('billingEnabled') and not state.get('billingAccountName')
             and cleanup['deployment'] is False and anchor<=instant(saved['utc'])<=instant(cleanup['utc'])
             <=instant(closed['utc'])<=min(now(),self.recover_by)
             and closed==dict(utc=closed['utc'],unlink=sha(billing/'unlinked'),buildVerified=False,executionAllowed=False),
             'PRIOR_RELINK_CLOSURE')
        pins=('billing/authority.json','billing/unlinked','cleanup.json','closed.json')
        if consumed:
            need(all((folder/name).is_file() for name in ('review.json','handoff.json')),'CONSUMED_HANDOFF_MISSING')
            prior=copy(self)
            prior.out,prior.billing,prior.history_hashes=folder,billing,history
            prior.bind_restart(scope)
            handoff=read(folder/'handoff.json')
            review=read(folder/'review.json')
            need(handoff['scope']==review==dict(prior.lease_scope(review['cost']),script=script)
                 and handoff['phrase']=='APPROVE PROJECT IMAGEIO AND RECOVER '+digest(review)[:20]
                 and instant(saved['utc'])<=instant(handoff['utc'])<self.end
                 and instant(handoff['utc'])<=instant(cleanup['utc'])
                 and read(folder/'builder.response')==self.created,'CONSUMED_HANDOFF_DRIFT')
            pins+=('review.json','handoff.json')
            print('CONSUMED_HANDOFF_VERIFIED',sha(folder/'handoff.json'))
        self.history_hashes[key]={name:sha(folder/name) for name in pins}
        print('CLOSED_RELINK_VERIFIED',sha(folder/'closed.json'))

    def run_lease(self,after_quota=False,after_location=False,after_billing=False):
        need(sha(Path(proof['__file__']))=='9f4af03737b81124c4acfd81f500bb2cfc893cc03a775583a26adb28edbe8fa5',
             'RENEWAL_VERIFIER')
        self.settled_inputs()
        directory=self.private/(NAME+'-7678288722')
        if after_quota or after_location or after_billing:
            self.closed_relink(directory,'closedRelink',
                               '1f68c25c0ce4759b9f92e599b2f97529802391bf14dff3487a20a340fe6c102a')
            directory=self.private/(NAME+'-7700080273')
            if after_location or after_billing:
                self.closed_relink(directory,'closedQuota',
                                   '423b621efbad2d89a301ab0ab5b37e27897c8da1f6fb265b78afe5d08f9819e9')
                directory=self.private/(NAME+'-7700576980')
            if after_billing:
                self.closed_relink(directory,'closedLocation',
                                   '12f015641e80f7d916af1ebd6525436cba59eadfe3a4f517f7edd143d3e8cdda',consumed=True)
                directory=self.private/(NAME+'-7701108471')
            if not (directory/'billing/link.intent').exists() and not (directory/'closed.json').exists():
                proof['validate_renewal'](self.renewal,now())
                print('BASE_DECISION_REUSED',digest(self.renewal),self.renewal['exclusiveEnd'])
        elif (directory/'billing/link.intent').exists():
            self.renewal=read(directory/'billing/authority.json')['scope']['risk']
        else:
            self.pending_renewal=True
        self.restart_billing(self.archive,directory)

    def approve_base(self):
        risk=proof['RENEWAL']
        need(self.doc['risk']==p['RISK'] and p['BASE']==risk['base'],'BASE_RISK_SCOPE')
        need(instant(risk['built'])<=now()<instant(risk['exclusiveEnd']),'STALE_BASE_EVIDENCE')
        phrase=proof['renewal_phrase']()
        print('Review unchanged base only for one empty synthetic build.',risk,flush=True)
        print('Retain startup, native code, allocator, locale, loader and mount restrictions.')
        print('Two historical unattributed actions and five PAB unknowns remain. No child risk approval.')
        print('No billing, IAM, deployment, activation or build consent from this decision.')
        need(input('Owner accepts only this exact base risk. Type '+phrase+': ')==phrase,'NO_RISK_APPROVAL')
        decision=dict(risk,phrase=phrase,approved=now().isoformat())
        proof['validate_renewal'](decision,now())
        return decision

    def provider_selectors(self,submitted=False):
        run={}
        for group,kind in [('serving.knative.dev','services'),('run.googleapis.com','jobs')]:
            url='https://run.googleapis.com/apis/'+group+'/v1/namespaces/'+P+'/'+kind
            result=self.api(url)
            need(isinstance(result,dict) and not result.get('items') and not result.get('unreachable')
                 and not result.get('metadata',{}).get('continue') and not result.get('nextPageToken'),
                 'RUN_SELECTOR_OR_PARTIAL')
            run[kind]=digest(result)
        # Project-wide Admin Activity also covers regional operations outside
        # the pinned global/Mumbai Cloud Build selector reads and Run worker pools.
        activity='protoPayload.serviceName="run.googleapis.com" OR (protoPayload.serviceName="cloudbuild.googleapis.com"'
        if submitted:
            activity+=' AND protoPayload.methodName =~ "(Trigger|Connection|WorkerPool|Repository)"'
        activity+=')'
        query=dict(resourceNames=[p['PROJECT']],pageSize=1,filter=(
            'logName="projects/'+P+'/logs/cloudaudit.googleapis.com%2Factivity" AND '
            'timestamp >= "'+self.selector_since+'" AND ('+activity+')'))
        events=self.api('https://logging.googleapis.com/v2/entries:list',query)
        need(not events.get('entries') and not events.get('nextPageToken'),'PROVIDER_SELECTOR_ACTIVITY')
        return dict(run=run,activity=digest(events),build=build_destinations(self.doc,self.release))

    def prelink_admission(self,project):
        prior_out,prior_consent=self.out,self.consent
        self.checking_unlinked=True
        pending={}
        checked=[]
        def probe(key,fn):
            try:
                value=fn()
            except BillingDisabled as error:
                pending[key]=error.endpoint
                return None
            checked.append(key)
            return value
        try:
            with tempfile.TemporaryDirectory(dir=self.private) as folder:
                self.out=Path(folder)
                self.consent=self.previous/'handoff.json'
                self.retained_files()
                recipe=build_destinations(self.doc,self.release)
                self.control(False)
                self.retired()
                self.builder_inputs()
                ids=self.roster('enabled',self.created)
                need(ids[SA]==self.uid,'BUILDER_DRIFT')
                # Validate the authenticated project boundary before probing metered resources.
                policies=dict(project=project)
                review=[]
                roles=self.expand_roles(policies,'enabled',False,review=review)
                creators=creator_gate(project,roles,self.doc['operator'])
                project_access=exclusion(self.doc['operator'],self.controllers['locals'],policies,roles,{})
                need(all(project_access['reviewedProviderPaths'].get(v['member'],{}).get('role')==k
                         for k,v in creators.items()),'CREATOR_PATH_UNVERIFIED')
                probe('controllerAudit',lambda:self.controller_activity(list(self.controllers['locals'])))
                probe('buildSelectors',self.selectors)
                probe('defaultSelectors',self.default_selectors)
                provider=probe('runAndActivity',self.provider_selectors)
                probe('sourceConfiguration',self.source_configuration)
                def source_policy():
                    live=self.policy(0)
                    m['resource_gate'](self.doc,'source',read(self.out/'before0'),live,False)
                    return digest(live)
                source=probe('sourcePolicy',source_policy)
                probe('sourceVacancy',self.source_vacancy)
                if self.replacement:
                    pending.update(dict.fromkeys(('repositoryAndBase','repositoryPolicy','allLocationsAndActivity'),
                                                 'REQUIRES_VERIFIED_BILLING'))
                else:
                    probe('repositoryAndBase',self.destination)
                    probe('repositoryPolicy',lambda:unchanged(self.before,self.policy(1)))
                    probe('allLocationsAndActivity',lambda:self.isolation('review'))
                inventory=None
                if 'allLocationsAndActivity' not in pending:
                    inventory=read(self.out/'isolation-review.json')['inventory']
                need(self.project()==project,'PRELINK_POLICY_DRIFT')
                self.unlinked()
                return dict(checkpoint=7679067258,roleReview=review,creators=creators,project=digest(project),recipe=recipe,
                    selectors=self.controllers,provider=provider,excluded=project_access['excluded'],
                    roles=digest(roles),inventory=inventory,source=source,uid=self.uid,
                    prior=sha(self.previous/'closed.json'),billingEnabled=False,checked=checked,
                    pending=pending,fullAdmission=False)
        finally:
            self.out,self.consent=prior_out,prior_consent
            self.checking_unlinked=False

    def source_probe_url(self):
        name='step05/build/'+self.doc['source']+'.tgz'
        expected=STORAGE+'/o/'+quote(name,safe='')
        need(re.fullmatch('[a-f0-9]{64}',self.doc['source']) and self.object==expected and
             self.src['bucket']==BUCKET and self.src['object']==name,'SOURCE_TARGET')
        return expected+'?fields=generation'

    def source_vacancy(self):
        # The old generation is settled. Fail before restoring roles if another
        # live object would conflict with the retained generation-zero upload.
        need('ifGenerationMatch=0' in self.doc['upload']['url'],'SOURCE_PRECONDITION')
        status=self.api(self.source_probe_url(),absent=True)
        need(status==404,'SOURCE_VACANCY_UNVERIFIED')
        return status

    def verify_linked(self):
        prelink=read(self.billing/'prelink.json')
        need(digest(prelink)==self.history_hashes['prelink'] and prelink['fullAdmission'] is False
             and prelink['uid']==self.uid and prelink['recipe']==build_destinations(self.doc,self.release),
             'PRELINK_BINDING')
        self.destination()
        project=self.pre_restore()
        if self.replacement:
            self.require_build_apis(project)
        vacancy=self.source_vacancy()
        self.isolation('review')
        access=read(self.out/'access-enabled.json')
        inventory=read(self.out/'isolation-review.json')['inventory']
        project_roles={row['role']:access['roles'][row['role']] for row in project['bindings']}
        need(digest(project_roles)==prelink['roles'] and
             access['policyHashes']['project']==digest(project)==prelink['project'] and
             access['creatorBoundary']==prelink['creators'] and access['excluded']==prelink['excluded'] and
             access['ids'][SA]==self.uid and access['controls']['providerSelectors']['build']==prelink['recipe']
             and (prelink['inventory'] is None or inventory==prelink['inventory']),'POSTLINK_DRIFT')
        self.check(125*60)
        b['verify'](self.old['requests'][0],self.api(b['BILL']))
        save(self.out/'project.preimage',project)
        path=self.out/'linked-admission.json'
        save(path,dict(prelink=digest(prelink),resolved=sorted(prelink['pending']),utc=now().isoformat(),
            sourceVacancyHTTP=vacancy,sourceSha256=self.doc['source'],
            access=sha(self.out/'access-enabled.json'),isolation=sha(self.out/'isolation-review.json'),
            billing=sha(self.billing/'link.verified'),retries=self.propagation_count,executionAllowed=False))
        print('LINKED_ADMISSION_VERIFIED',sha(path),'No IAM or build consent consumed.')

    def all_repositories(self):
        root=AR_ROOT+p['PROJECT']+'/locations'
        locations=set()
        page=''
        seen=set()
        while True:
            need(page not in seen and len(seen)<20,'LOCATION_PAGINATION')
            seen.add(page)
            response=self.api(root+'?pageSize=100'+('&pageToken='+quote(page,safe='') if page else ''))
            need(not response.get('unreachable') and response.get('locations'),'INCOMPLETE_LOCATIONS')
            for entry in response['locations']:
                loc=entry['locationId']
                need(re.fullmatch('[a-z0-9-]+',loc) and loc not in locations,'AMBIGUOUS_LOCATION')
                locations.add(loc)
            page=response.get('nextPageToken')
            if not page:
                break
        need({'asia-south1','us','europe','asia'}<=locations,'LOCATION_COVERAGE')
        found=[]
        for loc in sorted(locations):
            result=self.api(root+'/'+loc+'/repositories?pageSize=2')
            need(not result.get('nextPageToken') and not result.get('unreachable'),'REPOSITORY_COVERAGE')
            for repo in result.get('repositories',[]):
                need(not found and loc=='asia-south1' and repo['name'] in AR_NAMES and
                     repo['format']=='DOCKER' and repo['dockerConfig']['immutableTags'] is True and
                     repo['createTime']==read(self.archive/'repo.verified')['createTime'],'OTHER_REPOSITORY')
                found.append([repo['name'],repo['createTime']])
        need(len(found)==1,'MISSING_REPOSITORY')
        return dict(locations=sorted(locations),only=found[0])

    def isolation(self,label):
        inventory=self.all_repositories()
        if label in ('monitor','after-revoke'):
            self.provider_selectors(submitted=True)
        unchanged(self.before,self.policy(1))
        path=self.out/'isolation-review.json'
        if label!='review':
            need(inventory==read(path)['inventory'],'REPOSITORY_SET_CHANGED')
        # Detect creation even if a short-lived repository disappeared between samples.
        since=self.failed['utc']
        query=dict(resourceNames=[p['PROJECT']],pageSize=1,filter=(
            'timestamp >= "'+since+'" AND protoPayload.serviceName="artifactregistry.googleapis.com" '
            'AND protoPayload.methodName =~ "(CreateRepository|DeleteRepository|CreateOnPush)"'))
        events=self.api('https://logging.googleapis.com/v2/entries:list',query)
        need(not events.get('entries') and not events.get('nextPageToken'),'REPOSITORY_ACTIVITY')
        if label=='monitor':
            label+='-'+str(time.time_ns())
        save(self.out/('isolation-'+label+'.json'),dict(inventory=inventory,utc=now().isoformat(),
             policy=digest(self.before),events=digest(events)))
        self.next_check=time.monotonic()+120

    def lease_scope(self,cost):
        base=self.remaining_scope(cost)
        if hasattr(self,'renewal'):
            base.update(risk=self.renewal,verifier=sha(Path(proof['__file__'])) if self.replacement else
                        'fc209d67a8666d4038bec2143b7d6fe55ffedf7b19d1ecd4e5c40e6cbcb074d0')
        return dict(base,checkpoint=7678635500,previous=sha(self.previous/'handoff.json'),
            linkedAdmission=sha(self.out/'linked-admission.json'),
            history=self.history_hashes,projectPolicy=sha(self.out/'project.preimage'),
            isolation=sha(self.out/'isolation-review.json'),access=sha(self.out/'access-enabled.json'),
            providerResidual='Cloud Build createOnPush and Cloud Run direct create retained only on exact Google agents. No concurrent provider use. Monitoring is not prevention.',
            projectWide=True,projectPermissions=IMAGE_PERMS,repositoryIamWrites=False,
            projectChange='One ETag-bound ImageIO and BuildLog pair, request.time only, same automatic expiry',
            freeze='Sole owner, no concurrent creation, workloads, IAM or delegation through recovery',
            recovery='Remove both exact project bindings together against acknowledged ETag. Retain repository and base.',
            handoff='Fresh billing and recovery only for this isolated project lease')

    def retained_files(self):
        for name in ('base-manifest.json','before1','builder.response'):
            write_bytes(self.out/name,(self.archive/name).read_bytes())
        write_bytes(self.out/'before0',(self.previous/'undo0.verified').read_bytes())

    def remaining_build(self):
        self.retained_files()
        self.verify_linked()
        print('Accept residual provider authority only if safe. Run retains direct create and Build retains createOnPush.')
        print('No Run/source deploys, triggers, other builds or pushes. Monitoring cannot prevent creation.')
        print('Project-wide temporary Step05ImageIO on',P,'for UID',self.uid,IMAGE_PERMS)
        print('Applies to every repository including any newly created during the lease. Only',REPO,'observed.')
        print('Confirm sole control and freeze repository creation, unrelated workloads, IAM and delegation through recovery.')
        print('One project write also adds BuildLog. Separate source GET stays object-bound. Maximum 110 minutes.')
        print('Restore three retired roles, enable existing keyless UID, one new source generation and one four-role build.')
        print('No API enablement, repository creation, image copy, deployment or base rebuild. Review current risk',getattr(self,'renewal',p['RISK']))
        print('Monitor alert, USD12 stop, USD3 reserve, USD15 ceiling. Active end',self.end,'recover by',self.recover_by)
        cost=input('INR rate, cumulative gross, forecast, reserve or Enter for recovery: ').split()
        if not cost:
            return
        scope=self.lease_scope(cost)
        save(self.out/'review.json',scope)
        print('Review exact requests, roles, time rule, evidence and inverses in',self.out/'review.json')
        phrase='APPROVE PROJECT IMAGEIO AND RECOVER '+digest(scope)[:20]
        if input('Owner only. Type '+phrase+' or Enter for recovery: ')!=phrase:
            return
        self.check(125*60)
        # Bound post-consent reads separately from human review time. Keep the shared retry count.
        self.propagation_limit=time.monotonic()+180
        need(scope==read(self.out/'review.json')==self.lease_scope(cost) and
             normalized(self.project())==normalized(read(self.out/'project.preimage')),'LEASE_SCOPE_DRIFT')
        self.scope=scope
        self.consent=self.out/'handoff.json'
        save(self.consent,dict(scope=scope,phrase=phrase,utc=now().isoformat()))
        self.restore_build()
        print('PROVIDER_SIGNED_BUILD',sha(self.out/'provider.json'))

    def recovery_only(self):
        self.forward=False
        self.check(90)
        self.consent=self.out/'handoff.json'
        if self.consent.exists():
            saved=read(self.consent)
            scope=saved['scope']
            need(scope==self.lease_scope(scope['cost']) and
                 saved['phrase']=='APPROVE PROJECT IMAGEIO AND RECOVER '+digest(scope)[:20] and
                 instant(scope['start'])<=instant(saved['utc'])<self.end and
                 read(self.out/'builder.response')==self.created,'LEASE_RECOVERY_SCOPE')
            self.scope=scope
        else:
            need(not list(self.out.glob('*.intent')),'UNOWNED_INTENT')
        need(input('Type RECOVER for owned recovery only: ')=='RECOVER','RECOVERY_ONLY')
        if self.replacement and (self.billing/'unlink.intent').exists():
            need((self.out/'cleanup.json').is_file() and read(self.billing/'unlink.intent')==self.old['unlink'],
                 'UNLINK_RECONCILE')
            return self.close_billing()
        self.recover()


FAILED_JOB='53ef108e-21de-4ad3-a4d7-eb999f5d39ca'
FAILED_SCRIPT='8d9288153a4d1337e31bfbc094349c1871b53675b78fab0d7f7ccd95f2c08228'
ANALYSIS='containeranalysis.googleapis.com'


CLOCK_JOB=proof['CLOCK_JOB']
CLOCK_CLOSURE='0e65ffdd34dd135e2ddc27730180f27d3d8fffc2857d7e070e6937af64a66fc1'
CLOCK_SCRIPT='3be77d973ac9fa9cc37cd187f5ca8b8cc898f812b1e2c0df09f26a5c2ddc882f'
CLOCK_VERIFIER='190f9b0d4f7be19784ea77e209292e07c9610298ca7337608eab96bcbba5b85c'
CANCELLED=proof['CANCELLED_JOB']
CANCEL_SCRIPT='bd2ee95e3e229e303baf7709a3e9310e47ed0235f429bd9c6260c60e7e8d51b4'
CANCEL_VERIFIER='333a9ae3f5d53a94e372bf9a01ebb0b856fa9f20a998722920af0507e18ae67d'
AGENT_ROLE='roles/containeranalysis.ServiceAgent'
AGENT='serviceAccount:service-'+N+'@container-analysis.iam.gserviceaccount.com'
AGENT_ROW=dict(role=AGENT_ROLE,members=[AGENT])
# https://docs.cloud.google.com/iam/docs/roles-permissions/containeranalysis
AGENT_POWERS=sorted(group+'.'+action for group,actions in {
    'artifactregistry.attachments':'get list',
    'artifactregistry.dockerimages':'get list',
    'artifactregistry.files':'download get list',
    'artifactregistry.locations':'get list',
    'artifactregistry.mavenartifacts':'get list',
    'artifactregistry.npmpackages':'get list',
    'artifactregistry.packages':'get list',
    'artifactregistry.projectconfigs':'get',
    'artifactregistry.projectsettings':'get',
    'artifactregistry.pythonpackages':'get list',
    'artifactregistry.repositories':'downloadArtifacts exportArtifacts get list listEffectiveTags listTagBindings readViaVirtualRepository',
    'artifactregistry.rules':'get list',
    'artifactregistry.tags':'get list',
    'artifactregistry.versions':'get list',
    'containeranalysis.notes':'list',
    'containeranalysis.occurrences':'create delete get list update',
    'pubsub.messageTransforms':'validate',
    'pubsub.schemas':'attach commit create delete get getIamPolicy list listRevisions rollback validate',
    'pubsub.snapshots':'create delete get list listEffectiveTags listTagBindings seek update',
    'pubsub.subscriptions':'consume create delete get list listEffectiveTags listTagBindings update',
    'pubsub.topics':'attachSubscription create delete detachSubscription get list listEffectiveTags listTagBindings publish update updateTag',
    'resourcemanager.projects':'get list',
    'serviceusage.catalogs':'listMembers',
    'serviceusage.consumerpolicy':'analyze get',
    'serviceusage.effectivepolicy':'get',
    'serviceusage.groups':'list listExpandedMembers listMembers',
    'serviceusage.quotas':'get',
    'serviceusage.services':'get list listApis listDependentServices',
    'serviceusage.values':'test',
    'storage.objects':'get list',
}.items() for action in actions.split())


def owned_inverse(before,post,live,grants):
    expected=paired_policy(before,grants)
    need(post.get('etag') and post['etag']!=before['etag'] and
         normalized(post)==normalized(dict(expected,etag=post['etag'])),'UNKNOWN_POSTIMAGE')
    need(live.get('etag') and live.get('version')==3,'INVERSE_V3_ETAG_REQUIRED')
    desired=deepcopy(live)
    for grant in grants[1:]:
        row=grant['addOnly']
        need(desired['bindings'].count(row)==1,'OWNED_BINDING_MISSING_OR_DUPLICATE')
        desired['bindings'].remove(row)
    return desired


def targeted_inverse(before,post,live,grants):
    desired=owned_inverse(before,post,live,grants)
    need(not any(row['role']==AGENT_ROLE or AGENT in row['members'] for row in before['bindings'])
         and live.get('etag') and live['etag'] not in (post['etag'],before['etag'])
         and normalized(live)==normalized(dict(post,etag=live['etag'],bindings=post['bindings']+[AGENT_ROW])),
         'UNEXPECTED_PROVIDER_DELTA')
    return desired


def failed_subjects(request,build,base,cancelled=False):
    need(build['id']==(CANCELLED if cancelled else FAILED_JOB) and build['projectId']==P
         and build['status']==('CANCELLED' if cancelled else 'FAILURE')
         and request['options']['requestedVerifyOption']=='VERIFIED'
         and all(build[k]==request[k] for k in ('source','images','serviceAccount','timeout','queueTtl'))
         and all(build['options'].get(k)==v for k,v in request['options'].items()),'FAILED_BUILD_IDENTITY')
    need(len(build['steps'])==len(request['steps'])==4 and all(
         live['status']=='SUCCESS' and all(live.get(k)==v for k,v in step.items())
         for live,step in zip(build['steps'],request['steps'])),'FAILED_BUILD_STEPS')
    rows=build.get('results',{}).get('images',[])
    need(len(rows)==len(set(request['images']))==4 and
         sorted(row['name'] for row in rows)==sorted(request['images']) and
         len({row['digest'] for row in rows})==4,'FAILED_BUILD_SUBJECTS')
    expected={base:['base-'+p['BASE'][:12]]}
    for row in rows:
        image,tag=row['name'].rsplit(':',1)
        need((cancelled or tag=='r6eb5e71f2c915ddaf3c913c3-off') and re.fullmatch('sha256:[0-9a-f]{64}',row['digest'])
             and row['digest']!='sha256:'+p['BASE'],'FAILED_IMAGE_ID')
        expected[image+'@'+row['digest']]=[tag]
    return expected


def exact_inventory(result,expected):
    rows=result.get('dockerImages',[])
    need(not result.get('nextPageToken') and not result.get('unreachable') and
         len(rows)==len(expected)==5 and {i['uri']:i.get('tags',[]) for i in rows}==expected,
         'QUARANTINE_INVENTORY_DRIFT')


class FailedOutputs(ProjectLease):
    # Reuse the historical chain up to the last directory. Never enter restart_billing's forward path.
    def authenticate_job(self,directory,cancelled=False,third=False):
        script=CANCEL_SCRIPT if cancelled else FAILED_SCRIPT
        job=CANCELLED if cancelled else FAILED_JOB
        checkpoint='7703082663' if cancelled else '7701108471'
        deadline='2026-12-14T20:46:01.907287Z' if cancelled else '2026-12-14T18:59:22.402082Z'
        if third:
            script,job,checkpoint=CLOCK_SCRIPT,CLOCK_JOB,'7705574357'
        self.forward=False
        self.out=directory
        self.billing=directory/'billing'
        self.consent=directory/'handoff.json'
        load=lambda name:read(directory/name)
        need(directory==self.private/(NAME+'-'+checkpoint) and not directory.is_symlink()
             and not self.billing.is_symlink() and not (directory/'provider.json').exists(),'FAILED_ATTEMPT')
        self.history_hashes['prelink']=digest(load('billing/prelink.json'))
        auth=load('billing/authority.json')
        scope=auth['scope']
        need(scope==dict(self.authority(instant(scope['start']),scope['cost']),script=script)
             and (third or self.recover_by==instant(deadline))
             and auth['phrase']=='RELINK AND RECOVER '+digest(scope)[:20]
             and load('billing/link.intent')==scope['link'] and load('billing/alert.json')['name']==scope['alert'],
             'FAILED_LINK_AUTHORITY')
        b['verify'](scope['link'],load('billing/link.verified'))
        self.bind_restart(scope)
        handoff=read(self.consent)
        review=handoff['scope']
        expected=dict(self.lease_scope(review['cost']),script=script)
        if cancelled:
            expected['verifier']=CLOCK_VERIFIER if third else CANCEL_VERIFIER
        need(review==load('review.json')==expected
             and handoff['phrase']=='APPROVE PROJECT IMAGEIO AND RECOVER '+digest(review)[:20]
             and instant(scope['start'])<=instant(auth['utc'])<=instant(handoff['utc'])<self.end
             and load('builder.response')==self.created,'FAILED_BUILD_HANDOFF')
        intent=load('intent.json')
        generation=intent['generation']
        request=p['build_request'](self.release,generation,(directory/'source.tgz').read_bytes())
        build_destinations(self.doc,self.release)
        approval=load('approval.json')['scope']
        leased,begin,expiry=grant_plan(review,instant(intent['grantStart']),self.end)
        need(sha(directory/'packet.json')==intent['packet']==proof['PACKET'] and
             intent['request']==request and intent['requestHash']==digest(request)
             and intent['approval']==sha(directory/'approval.json') and intent['access']==sha(directory/'access-dispatch.json')
             and instant(intent['grantExpiry'])==expiry and approval==dict(packet=proof['PACKET'],request=request,
                 generation=generation,access=sha(directory/'access-grant.json'),ownerConsent=sha(self.consent),
                 grantStart=begin.isoformat(),grantExpiry=expiry.isoformat(),grants=leased['grants'],
                 uid=self.uid,baseDecision=self.renewal,**({'replacement':CANCELLED if third else proof['CLOSURE']} if cancelled else {})),'FAILED_DISPATCH')
        submitted=load('submit.intent')
        response=load('submit.response')
        settled=load('settled.json')
        need(submitted==dict(method='POST',url=BUILD,body=request,utc=submitted['utc'])
             and load('accepted.json')==dict(id=job,operation=response['name'])
             and response['metadata']['build']['id']==settled['id']==job
             and settled['status']==('CANCELLED' if cancelled else 'FAILURE')
             and instant(handoff['utc'])<=begin<=instant(intent['dispatch'])<=instant(submitted['utc'])<expiry
             and instant(settled['utc'])<=min(now(),self.recover_by),'FAILED_SETTLEMENT')
        self.generation=generation
        if third:
            need(instant(settled['utc'])==instant('2026-12-14T18:37:11.028529Z'),'CLOCK_SETTLEMENT')
            self.third_request=request
            return
        if cancelled:
            need(expiry==instant('2026-12-14T17:43:17Z'),'CANCELLED_LEASE')
            self.cancel_request=request
            self.cancel_grants=leased['grants']
            return
        self.failed_request=request

    def restart_billing(self,parent,directory):
        self.authenticate_job(directory)
        request=self.failed_request
        load=lambda name:read(directory/name)
        build=load('build.json')
        settled=load('settled.json')
        need(instant(build['createTime'])<=instant(build['startTime'])<=instant(build['finishTime'])
             <=instant(settled['utc'])<=min(now(),self.recover_by),'FAILED_SETTLEMENT')
        self.subjects=failed_subjects(request,build,self.release['base'])
        print('FAILED_JOB_BOUND',FAILED_JOB,'status=FAILURE steps=4 images=4')
        exact_inventory(load('quarantine.json'),self.subjects)
        self.failure_pins={name:sha(directory/name) for name in ('handoff.json','approval.json','intent.json',
            'accepted.json','build.json','settled.json','quarantine.json','undo0.verified','undo2.verified')}
        if self.prepare:
            return self.prepare_verified()
        if (directory/'closed.json').exists():
            print('Already closed. No replay.')
            return
        self.check(90)
        print('RECOVERY_ONLY',FAILED_JOB,'FAILURE. No release. Deadline',self.recover_by.isoformat())
        need(input('Type RECOVER for readbacks and guarded unlink only: ')=='RECOVER','RECOVERY_ONLY')
        if not (self.billing/'unlink.intent').exists():
            self.verify_failed_state()
        else:
            need(load('billing/unlink.intent')==self.old['unlink'],'UNLINK_INTENT')
        self.verify_quarantine()
        self.close_billing()

    def verify_quarantine(self):
        receipt=read(self.out/'cleanup.json')
        need(receipt['failedJob']==FAILED_JOB and receipt['pins']==self.failure_pins
             and receipt['quarantine']==self.subjects and receipt['deployment'] is False
             and receipt['releaseAccepted'] is False and instant(receipt['utc'])<=min(now(),self.recover_by),
             'QUARANTINE_RECEIPT')

    def verify_failed_state(self):
        load=lambda name:read(self.out/name)
        live=self.api(BUILD+'/'+FAILED_JOB)
        need(failed_subjects(self.failed_request,live,self.release['base'])==self.subjects and
             live['finishTime']==load('build.json')['finishTime'],'FAILED_RESULT_DRIFT')
        exact_inventory(self.api(AR+'/dockerImages?pageSize=20'),self.subjects)
        print('QUARANTINE_MATCH images=5 accepted=0')
        for i in (0,2):
            before=load('before'+str(i))
            undo=load('undo'+str(i)+'.verified')
            policy=self.project() if i==2 else self.policy(i)
            need(normalized(policy)==normalized(undo) and undo.get('etag') and
                 normalized(dict(undo,version=3,etag=before['etag']))==normalized(dict(before,version=3)),
                 'FAILED_REVOKE_DRIFT')
        self.saved_roles=[load('restore'+str(i)+'-delete.response') for i in range(3)]
        self.retired()
        meta=load('source.response')
        need(meta['generation']==self.generation and meta['bucket']==BUCKET and meta['name']==self.src['object'],
             'FAILED_SOURCE_OWNER')
        self.api(self.object+'?generation='+self.generation,absent=True)
        self.source_vacancy()
        print('G8_READBACK_VERIFIED revocations=2 disabled=1 retired=3 source=absent')
        if not (self.out/'cleanup.json').exists():
            save(self.out/'cleanup.json',dict(failedJob=FAILED_JOB,pins=self.failure_pins,quarantine=self.subjects,
                 deployment=False,releaseAccepted=False,utc=now().isoformat()))


    def prerequisites(self,project=None):
        states={}
        for name in (SERVICE,'artifactregistry.googleapis.com',ANALYSIS):
            path='projects/'+N+'/services/'+name
            row=self.api(b['SU']+path+'?fields=name,state')
            need(row.get('name')==path and row.get('state') in ('ENABLED','DISABLED'),'SERVICE_STATE')
            states[name]=row['state']
        print('BUILD_API_STATES',states,flush=True)
        need(all(v=='ENABLED' for k,v in states.items() if k!=ANALYSIS),'OTHER_BUILD_API_DISABLED')
        if project is None:
            project=self.project()
        role='roles/cloudbuild.serviceAgent'
        # The immediately preceding enabled/dispatch admission already expanded both live roles.
        admitted=getattr(self,'after_clock',False) and self.stage in ('access-enabled','access-dispatch')
        permissions=self.roles[role] if admitted else self.role_read(role)
        need(dict(role=role,members=[b['RELEASE'][role]]) in project['bindings']
             and 'serviceusage.services.use' in permissions,'BUILD_AGENT_USE')
        if getattr(self,'after_cancel',False):
            for name,member in {**b['RELEASE'],AGENT_ROLE:AGENT}.items():
                need([row for row in project['bindings'] if row['role']==name]==
                     [dict(role=name,members=[member])],'BUILD_AGENT_'+name.split('/')[1].upper())
            if admitted:
                need(self.roles[AGENT_ROLE]==AGENT_POWERS,'AGENT_PERMISSION_DRIFT')
            else:
                self.agent_permissions()
        return states,digest(normalized(project))

    def require_build_apis(self,project):
        states,_=self.prerequisites(project)
        need(states[ANALYSIS]=='ENABLED','ANALYSIS_DISABLED')

    def prepare_verified(self):
        # Verify the closed predecessor before any new authority or recovery re-entry.
        self.verify_quarantine()
        closed=read(self.out/'closed.json')
        state=read(self.billing/'unlinked')
        need(closed==dict(utc=closed['utc'],unlink=sha(self.billing/'unlinked'),buildVerified=False,executionAllowed=False)
             and read(self.billing/'unlink.intent')==self.old['unlink'] and state.get('projectId')==P
             and not state.get('billingEnabled') and not state.get('billingAccountName')
             and instant(read(self.out/'cleanup.json')['utc'])<=instant(closed['utc'])<=min(now(),self.recover_by),
             'FAILED_G8_REQUIRED')
        closure=sha(self.out/'closed.json')
        need(closure==proof['CLOSURE'],'G8_CLOSURE_PIN')
        self.previous=self.out
        target=self.private/(NAME+'-7703082663')
        need(not target.is_symlink() and not (target/'billing').is_symlink(),'JOURNAL_PATH')
        if getattr(self,'cancel_mode',False):
            need((target/'billing/link.intent').is_file(),'CANCELLED_JOURNAL_REQUIRED')
            return self.continue_verified(target,read(target/'billing/authority.json')['scope']['risk'])
        if (target/'closed.json').exists():
            print('Replacement closed. No replay.')
            return
        if (target/'billing/link.intent').exists():
            return self.continue_verified(target,read(target/'billing/authority.json')['scope']['risk'])
        proof['validate_renewal'](self.renewal,now())
        self.out=self.private/(NAME+'-7702503445-prerequisites')
        need(not self.out.is_symlink(),'JOURNAL_PATH')
        self.out.mkdir(exist_ok=True)
        self.forward=True
        self.end=min(instant(self.renewal['exclusiveEnd']),instant(self.doc['expiry']),sdk['TRIAL_STOP'])
        self.unlinked()
        need(input('Confirm final prior charges settled, no pending work and alert reconciled. Type SETTLED: ')=='SETTLED',
             'FINAL_COST_REVIEW')
        states,policy=self.prerequisites()
        action=b['SU']+'projects/'+N+'/services/'+ANALYSIS+':enable'
        intent=self.out/'analysis.intent'
        if intent.exists():
            saved=read(self.out/'analysis-consent.json')
            sent=read(intent)
            need(sent==dict(url=action,method='POST',body={},utc=sent['utc'])
                 and saved['scope']==dict(closure=closure,policy=policy,action=action,operator=self.doc['operator'])
                 and saved['phrase']=='ENABLE CONTAINER ANALYSIS '+digest(saved['scope'])[:20]
                 and states[ANALYSIS]=='ENABLED','ANALYSIS_RECONCILE_NO_REPLAY')
        elif states[ANALYSIS]=='DISABLED':
            scope=dict(closure=closure,policy=policy,action=action,operator=self.doc['operator'])
            print('Only enable',action,'No scanning, billing change, IAM change or build. Confirm prior costs settled.')
            phrase='ENABLE CONTAINER ANALYSIS '+digest(scope)[:20]
            need(input('Owner only. Type '+phrase+': ')==phrase,'NO_ANALYSIS_CONSENT')
            self.unlinked()
            need(self.prerequisites()==(states,policy),'PREREQUISITE_DRIFT')
            save(self.out/'analysis-consent.json',dict(scope=scope,phrase=phrase,utc=now().isoformat()))
            op=self.once('analysis',action,{})
            result=self.wait_op(op,b['SU'])
            save(self.out/'analysis.verified',result)
            states,after=self.prerequisites()
            need(policy==after and states[ANALYSIS]=='ENABLED','ANALYSIS_AGENT_OR_STATE_DRIFT')
        self.unlinked()
        if not getattr(self,'execute_verified',False):
            print('PREREQUISITES_VERIFIED. No relink or build requested.')
            return
        self.continue_verified(target)

    def continue_verified(self,target,resume=None):
        # Reconstruct only from the pinned predecessor, including on recovery-only entry.
        old=self.previous
        self.replacement=True
        build=proof['replacement_request'](self.release['build'])
        self.release=dict(self.release,build=build)
        source=read(old/'undo0.verified')
        original=read(old/'before0')
        need(digest(original)==self.doc['sourcePolicyPin'] and source.get('etag') and
             normalized(dict(source,version=3,etag=original['etag']))==normalized(dict(original,version=3)),
             'SOURCE_INVERSE_DRIFT')
        self.saved_roles=[read(old/('restore'+str(i)+'-delete.response')) for i in range(3)]
        for i,role in enumerate(self.saved_roles):
            self.role_shape(i,role,True)
        self.doc=dict(self.doc,sourcePolicyPin=digest(source),oneBuild=dict(self.doc['oneBuild'],body=build))
        recipe=build_destinations(self.doc,self.release)
        self.history_hashes=dict(previousHistory=digest(self.history_hashes),closedFailedBuild=proof['CLOSURE'],
            cleanup=sha(old/'cleanup.json'),sourcePolicy=digest(source),roles=digest(self.saved_roles),
            quarantine=digest(self.subjects),recipe=recipe)
        self.prior=dict(self.prior,build=self.doc['oneBuild'],priorConsent=sha(old/'handoff.json'),
                        decisions=self.prior['decisions']+[7703082663])
        self.selector_since=read(old/'closed.json')['utc']
        if resume is None:
            self.pending_renewal=True
            print('Fresh 41-finding consent applies only to this replacement. Original build remains quarantined.')
            print('VERIFIED_REPLACEMENT',recipe,build['images'])
        else:
            self.renewal=resume
            need(instant(resume['approved'])>=instant(self.selector_since),'STALE_BUILD_DECISION')
        if getattr(self,'cancel_mode',False):
            return self.cancelled(target)
        ProjectLease.restart_billing(self,self.archive,target)

    def agent_permissions(self):
        self.require_role('AGENT_PERMISSION_DRIFT',AGENT_ROLE,AGENT_POWERS,
                          dict(includedPermissions=self.role_read(AGENT_ROLE)))

    def provider_audit(self):
        manager='service-agent-manager@system.gserviceaccount.com'
        start=instant(read(self.out/'grant2.intent')['utc'])
        end=instant(read(self.out/'settled.json')['utc'])
        need(start<=end,'AGENT_AUDIT_WINDOW')
        stamp=lambda t:t.isoformat().replace('+00:00','Z')
        margin=timedelta(seconds=30)
        query=dict(resourceNames=[p['PROJECT']],pageSize=100,filter=(
            'logName="projects/'+P+'/logs/cloudaudit.googleapis.com%2Factivity" AND '
            'timestamp >= "'+stamp(start-margin)+'" AND timestamp <= "'+stamp(end+margin)+'"'))
        matches=[]
        failed=[]
        tokens=set()
        total=owned=unrelated=0
        resources={prefix+'projects/'+key for key in (P,N)
                   for prefix in ('','//cloudresourcemanager.googleapis.com/')}
        confirmed=instant('2026-12-14T16:01:46.858967Z')
        seen=set()
        problems=[]
        def classify(event):
            nonlocal owned,unrelated
            when=instant(event['timestamp'])
            if not start<=when<=end:
                return
            payload=event['protoPayload']
            deltas=[payload.get(field,{}).get('policyDelta',{}) for field in ('serviceData','metadata')]
            project=payload.get('resourceName') in resources
            if not project or payload.get('methodName','').split('.')[-1]!='SetIamPolicy':
                need(not (project and any(deltas)),'AGENT_AUDIT_PROJECT_METHOD')
                unrelated+=1
                return
            key=event.get('insertId') or digest(event)
            need(key not in seen,'AGENT_AUDIT_DUPLICATE')
            seen.add(key)
            auth=payload.get('authenticationInfo',{})
            status=payload.get('status',{}).get('code',0)
            need(payload.get('serviceName')=='cloudresourcemanager.googleapis.com','AGENT_AUDIT_SERVICE')
            need(not auth.get('serviceAccountDelegationInfo'),'AGENT_AUDIT_DELEGATION')
            if status==3:
                need(auth.get('principalEmail')==manager and when<confirmed,'AGENT_AUDIT_FAILED_ORIGIN')
                need(not any(d.get('bindingDeltas') or d.get('auditConfigDeltas') for d in deltas),
                     'AGENT_AUDIT_FAILED_DELTA')
                failed.append(event)
                print('AGENT_FAILED_NO_REPORTED_DELTA',event['timestamp'],digest(event),flush=True)
                return
            need(status==0,'AGENT_AUDIT_STATUS')
            need(not any(d.get('auditConfigDeltas') for d in deltas),'AGENT_AUDIT_CONFIG_CHANGED')
            changes=[d.get('bindingDeltas',[]) for d in deltas if d]
            need(len(changes)==1 and changes[0],'AGENT_AUDIT_MISSING_OR_AMBIGUOUS_DELTA')
            if changes[0]==[dict(action='ADD',role=AGENT_ROLE,member=AGENT)]:
                need(auth.get('principalEmail')==manager,'AGENT_AUDIT_ORIGIN')
                need(when==confirmed,'AGENT_AUDIT_TIMESTAMP')
                matches.append(event)
                return
            expected=[dict(action='ADD',role=g['role'],member=p['MEMBER'],condition=g['condition'])
                      for g in (row['addOnly'] for row in self.cancel_grants[1:])]
            need(not owned and when<confirmed and auth.get('principalEmail')==self.doc['operator'] and
                 sorted(changes[0],key=digest)==sorted(expected,key=digest),'AGENT_AUDIT_DELTA')
            owned+=1

        for page in range(1,11):
            data=self.api('https://logging.googleapis.com/v2/entries:list',query)
            entries=data.get('entries',[])
            total+=len(entries)
            for event in entries:
                try:
                    classify(event)
                except (ValueError,KeyError,TypeError,AttributeError) as error:
                    problems.append((event.get('timestamp') if isinstance(event,dict) else None,reason(error)))
            token=data.get('nextPageToken')
            if not token:
                break
            need(isinstance(token,str) and token not in tokens,'AGENT_AUDIT_INCOMPLETE')
            tokens.add(token)
            query=dict(query,pageToken=token)
        else:
            raise ValueError('AGENT_AUDIT_INCOMPLETE')
        print('AGENT_AUDIT pages',page,'events',total,'unrelated',unrelated,'owned',owned,
              'failed',len(failed),'matching',len(matches),'rejected',problems,flush=True)
        if problems:
            raise ValueError(problems[0][1])
        need(len(matches)==1,'AGENT_AUDIT_COUNT')
        need(owned==1,'AGENT_AUDIT_OWNED_COUNT')
        event=matches[0]
        need(failed and all(item['protoPayload']['methodName']==event['protoPayload']['methodName']
                            for item in failed),'AGENT_AUDIT_SEQUENCE')
        records=[dict(event=digest(item),utc=item['timestamp'],status=3,reportedChanges=0) for item in failed]
        return dict(event=digest(event),manager=manager,utc=event['timestamp'],permissions=digest(AGENT_POWERS),
                    failedCount=len(records),failed=sorted(records,key=lambda row:(instant(row['utc']),row['event'])))

    def check_history(self,failed,cancelled):
        base=self.release['base']
        prior=failed_subjects(self.failed_request,failed,base)
        failed_subjects(self.cancel_request,cancelled,base,True)
        need(combined_inventory(prior,self.cancel_request['images'],cancelled['results']['images'])==getattr(self,'second_roots',self.subjects),
             'QUARANTINE_HISTORY')

    def cancel_inverse(self,before,post):
        self.stage='owned-pair'
        path=self.out/'pair-consent.json'
        intent=self.out/'undo2.intent'
        live=self.policy(2)
        if intent.exists():
            saved=read(path if path.exists() else self.out/'analysis-recovery.json')
            desired=owned_inverse(before,post,saved['policy'],self.cancel_grants)
            scope=saved.get('audit',desired)
            need(saved['phrase']=='REMOVE PAIR '+digest([saved['policy'],scope])[:20],'RECOVERY_AUTHORITY')
            self.check_intent('undo2',CRM+':setIamPolicy','POST',dict(policy=desired,updateMask='bindings,etag'))
            need(live.get('etag') and live['etag']!=desired['etag'] and live.get('version',1) in (1,3) and
                 normalized(dict(live,etag=desired['etag'],version=3))==normalized(desired),'UNDO2_UNRESOLVED')
            verified=self.out/'undo2.verified'
            if not verified.exists():
                save(verified,live)
            need(normalized(read(verified))==normalized(live),'UNDO2_READBACK_DRIFT')
            return saved['policy']
        desired=owned_inverse(before,post,live,self.cancel_grants)
        print('Project',P,'remove only',[g['addOnly'] for g in self.cancel_grants[1:]])
        print('Preserve all other bindings and audit configuration. Agent attribution pending.')
        phrase='REMOVE PAIR '+digest([live,desired])[:20]
        need(input('Owner only. Type '+phrase+': ')==phrase,'NO_INVERSE_CONSENT')
        need(normalized(self.policy(2))==normalized(live),'RECOVERY_ETAG_DRIFT')
        record=dict(policy=live,phrase=phrase)
        if not path.exists():
            save(path,record)
        need(read(path)==record,'RECOVERY_SCOPE_DRIFT')
        self.set_policy(2,desired,True)
        return live

    def recover_pair(self,before,post):
        live=self.cancel_inverse(before,post)
        print('PAIR_REMOVED_VERIFIED removed=2 agent_attribution=pending',flush=True)
        self.stage='post-revocation-policy'
        targeted_inverse(before,post,live,self.cancel_grants)
        return live

    def cancelled(self,target):
        self.authenticate_job(target,True)
        load=lambda name:read(target/name)
        closed=target/'closed.json'
        if self.after_recovery:
            need(closed.exists() and (self.billing/'unlink.intent').exists(),'CANCELLED_G8_REQUIRED')
        elif closed.exists():
            print('Already closed. No replay.',sha(closed))
            return
        before=load('before2')
        post=load('grant2.verified')
        need(normalized(before)==normalized(load('project.preimage')) and
             normalized(post)==normalized(load('grant2.response')),'GRANT_RECEIPT')
        agents=sorted(row['role'] for row in before['bindings'] if row['role'] in b['RELEASE'])
        m['project_gate'](self.doc,before,agents)
        if not (self.billing/'unlink.intent').exists():
            self.check(90)
            print('CANCELLED recovery only',CANCELLED,'deadline',self.recover_by.isoformat())
            need(input('Type RECOVER for owned recovery only: ')=='RECOVER','RECOVERY_ONLY')
            self.stage='recovery-receipts'
            need((target/'undo2.intent').is_file() and (target/'undo2.verified').is_file(),'PAIR_RECEIPTS_REQUIRED')
            self.saved_roles=[]
            for i in range(3):
                key='restore'+str(i)
                need((target/(key+'-delete.response')).is_file(),'RETIREMENT_RECEIPT_'+str(i))
                self.role_shape(i,load(key+'.response'),False)
                retired=load(key+'-delete.response')
                self.role_shape(i,retired,True)
                self.saved_roles.append(retired)
            self.stage='cancelled-settlement'
            job=self.api(BUILD+'/'+CANCELLED)
            need(job['id']==CANCELLED and job['projectId']==P and job['status']=='CANCELLED'
                 and instant(job['finishTime'])<=instant(load('settled.json')['utc']),'CANCELLED_SETTLEMENT')
            live=self.recover_pair(before,post)
            self.stage='builder-source'
            identity=self.api(ACCOUNT)
            need(identity['uniqueId']==self.uid and identity['email']==SA and identity['projectId']==P and
                 identity.get('disabled') is True,'DISABLE_UNSETTLED')
            source=load('undo0.verified')
            original=load('before0')
            need(digest(original)==self.doc['sourcePolicyPin'] and normalized(self.policy(0))==normalized(source)
                 and normalized(dict(source,version=3,etag=original['etag']))==normalized(dict(original,version=3)),
                 'SOURCE_INVERSE_DRIFT')
            meta=load('source.response')
            need(meta['generation']==self.generation and meta['bucket']==BUCKET and meta['name']==self.src['object'],
                 'SOURCE_OWNER')
            self.api(self.object+'?generation='+self.generation,absent=True)
            self.source_vacancy()
            print('CANCELLED_SETTLED disabled=1 source=absent')
            self.stage='retire-roles'
            need(normalized(self.policy(2))==normalized(load('undo2.verified')),'PROJECT_INVERSE_DRIFT')
            self.retired()
            print('RETIREMENT_READBACK_VERIFIED roles=3 IAM_writes=0')
            self.stage='provider-audit'
            receipt=target/'analysis-recovery.json'
            if receipt.exists():
                saved=read(receipt)
                audit=saved['audit']
                need(saved['policy']==live and saved['inverse']==sha(target/'undo2.verified')
                     and audit['manager']=='service-agent-manager@system.gserviceaccount.com'
                     and instant(audit['utc'])==instant('2026-12-14T16:01:46.858967Z')
                     and audit['permissions']==digest(AGENT_POWERS)
                     and audit['failedCount']==len(audit['failed'])>0,'AGENT_RECEIPT_DRIFT')
                print('AGENT_AUDIT_REUSED',sha(receipt))
            else:
                audit=self.provider_audit()
            self.stage='agent-permissions'
            self.agent_permissions()
            if not receipt.exists():
                save(receipt,dict(policy=live,audit=audit,inverse=sha(target/'undo2.verified')))
        baseline=deepcopy(self.doc['buildPolicy'])
        baseline['bindings'].append(AGENT_ROW)
        self.doc=dict(self.doc,buildPolicy=baseline,priorPolicy=digest(baseline))
        self.roles[AGENT_ROLE]=AGENT_POWERS
        if not (self.billing/'unlink.intent').exists():
            self.stage='final-policy'
            need(normalized(self.project())==normalized(load('undo2.verified')),'FINAL_POLICY_DRIFT')
            print('IAM_RECOVERED removed=2 retired=3 agent_and_audit=preserved',flush=True)
        self.subjects=inventory_tags(load('quarantine.json'))
        if not (self.billing/'unlink.intent').exists():
            self.stage='quarantine-history'
            self.check_history(read(self.previous/'build.json'),job)
            self.stage='oci-reconciliation'
            self.reconcile_inventory()
            if not (target/'cleanup.json').exists():
                save(target/'cleanup.json',dict(utc=now().isoformat(),job=CANCELLED,quarantine=self.subjects,inventory=sha(target/'inventory-reconciled.json'),
                    audit=sha(target/'analysis-recovery.json'),inverse=sha(target/'undo2.verified'),
                    roles=digest(self.saved_roles),releaseAccepted=False,deployment=False))
            print('G8_READBACK_VERIFIED removed=2 retired=3 disabled=1 source=absent accepted=0')
        self.stage='g8-closure'
        cleanup=load('cleanup.json')
        self.saved_roles=[load('restore'+str(i)+'-delete.response') for i in range(3)]
        need(cleanup==dict(utc=cleanup['utc'],job=CANCELLED,quarantine=self.subjects,inventory=sha(target/'inventory-reconciled.json'),
             audit=sha(target/'analysis-recovery.json'),inverse=sha(target/'undo2.verified'),
             roles=digest(self.saved_roles),releaseAccepted=False,deployment=False)
             and instant(load('settled.json')['utc'])<=instant(cleanup['utc'])<=min(now(),self.recover_by),
             'CANCELLED_CLEANUP')
        if (self.billing/'unlink.intent').exists():
            need(load('billing/unlink.intent')==self.old['unlink'],'UNLINK_INTENT')
        if not self.after_recovery:
            return self.close_billing()
        state=load('billing/unlinked')
        receipt=read(closed)
        need(receipt==dict(utc=receipt['utc'],unlink=sha(self.billing/'unlinked'),buildVerified=False,executionAllowed=False)
             and state['projectId']==P and not state.get('billingEnabled') and not state.get('billingAccountName')
             and instant(cleanup['utc'])<=instant(receipt['utc'])<=min(now(),self.recover_by),'CANCELLED_G8')
        self.after_cancel=True
        self.selector_since=receipt['utc']
        self.previous=target
        build=proof['replacement_request'](self.release['build'],True)
        self.release=dict(self.release,build=build)
        self.doc=dict(self.doc,sourcePolicyPin=digest(load('undo0.verified')),oneBuild=dict(self.doc['oneBuild'],body=build))
        self.history_hashes=dict(previousHistory=digest(self.history_hashes),cancelled=sha(closed),
            cleanup=sha(target/'cleanup.json'),recipe=build_destinations(self.doc,self.release))
        self.prior=dict(self.prior,build=self.doc['oneBuild'],priorConsent=sha(self.consent),
                        decisions=self.prior['decisions']+[7705574357])
        fresh=self.private/(NAME+'-7705574357')
        if (fresh/'billing/link.intent').exists():
            self.renewal=read(fresh/'billing/authority.json')['scope']['risk']
            need(instant(self.renewal['approved'])>=instant(self.selector_since),'STALE_BUILD_DECISION')
        else:
            self.pending_renewal=True  # The evidence survives, the one-build consent was consumed.
            proof['validate_renewal'](self.renewal,now())
            print('VERIFIED_BUILD',build['images'],'Retain reviewed Analysis agent and quarantined images.')
        if getattr(self,'after_clock',False):
            return self.clock_continuation(fresh)
        ProjectLease.restart_billing(self,self.archive,fresh)

    def third_history(self,job):
        request=self.third_request
        need(job['id']==CLOCK_JOB and job['projectId']==P and job['status']=='CANCELLED'
             and all(job[k]==request[k] for k in ('source','serviceAccount','images'))
             and instant(job['finishTime'])<=instant(self.third_settled),'CLOCK_JOB_DRIFT')
        rows=job.get('results',{}).get('images',[])
        need(combined_inventory(self.second_roots,request['images'],rows)==self.subjects,'CLOCK_OUTPUT_DRIFT')

    def clock_continuation(self,directory):
        self.stage='third-history'
        need((directory/'billing/link.intent').is_file() and not (directory/'build.json').exists()
             and sha(directory/'closed.json')==CLOCK_CLOSURE,'CLOCK_CLOSURE_PIN')
        self.authenticate_job(directory,True,third=True)
        load=lambda name:read(directory/name)
        closed=load('closed.json')
        state=load('billing/unlinked')
        cleanup=load('cleanup.json')
        self.third_settled=load('settled.json')['utc']
        need(closed==dict(utc=closed['utc'],unlink=sha(self.billing/'unlinked'),buildVerified=False,executionAllowed=False)
             and load('billing/unlink.intent')==self.old['unlink'] and state['projectId']==P
             and not state.get('billingEnabled') and not state.get('billingAccountName')
             and cleanup['deployment'] is False and instant(self.third_settled)<=instant(cleanup['utc'])
             <=instant(closed['utc'])<=min(now(),self.recover_by),'CLOCK_G8')
        for i in (0,2):
            before=load('before'+str(i))
            undo=load('undo'+str(i)+'.verified')
            need(undo.get('etag') and normalized(dict(undo,etag=before['etag'],version=3))==
                 normalized(dict(before,version=3)),'CLOCK_INVERSE')
        need(digest(load('before0'))==self.doc['sourcePolicyPin'] and
             normalized(load('before2'))==normalized(load('project.preimage')),'CLOCK_PREIMAGE')
        self.saved_roles=[load('restore'+str(i)+'-delete.response') for i in range(3)]
        for i,role in enumerate(self.saved_roles):
            self.role_shape(i,role,True)
        self.attachment_prior=self.previous
        self.second_roots=self.subjects
        self.third_inventory=inventory_tags(load('quarantine.json'))
        prior=read(self.previous/'inventory-reconciled.json')['inventory']
        need(all(ref in self.third_inventory and set(tags)<=set(self.third_inventory[ref])
                 for ref,tags in prior.items()),'CLOCK_QUARANTINE_LOSS')
        self.subjects={ref:tags for ref,tags in self.third_inventory.items() if tags}
        added=[dict(name=ref.split('@')[0]+':'+tag,digest=ref.split('@')[1])
               for ref,tags in self.subjects.items() for tag in tags if tag not in prior.get(ref,[])]
        need(combined_inventory(self.second_roots,self.third_request['images'],added)==self.subjects,
             'CLOCK_QUARANTINE_TAGS')
        self.previous=directory
        self.selector_since=closed['utc']
        build=proof['replacement_request'](self.release['build'],True,True)
        self.release=dict(self.release,build=build)
        self.doc=dict(self.doc,sourcePolicyPin=digest(load('undo0.verified')),oneBuild=dict(self.doc['oneBuild'],body=build))
        recipe=build_destinations(self.doc,self.release)
        self.history_hashes=dict(previousHistory=digest(self.history_hashes),third=CLOCK_CLOSURE,
            cleanup=sha(directory/'cleanup.json'),quarantine=digest(self.third_inventory),recipe=recipe,crmReadQuota=P,
            roles=digest(self.saved_roles),sourcePolicy=self.doc['sourcePolicyPin'])
        self.prior=dict(self.prior,build=self.doc['oneBuild'],priorConsent=sha(self.consent),
                        decisions=self.prior['decisions']+[7710136757])
        print('THREE_CLOSED_ATTEMPTS',CLOCK_JOB,CLOCK_CLOSURE,'retained',len(self.third_inventory),'recipe',recipe)
        fresh=self.private/(NAME+'-7710136757')
        if self.clock_preview:
            self.clock_preflight('local-preview')
            print('LOCAL_PREVIEW_ONLY cloudCalls=0 billing=OFF_at_closure riskExpiry',self.renewal['exclusiveEnd'],
                  'Pending final costs, owner approval, current provider history and inventory.')
            return
        if (fresh/'billing/link.intent').exists():
            self.renewal=read(fresh/'billing/authority.json')['scope']['risk']
            need(instant(self.renewal['approved'])>=instant(self.selector_since),'STALE_BUILD_DECISION')
            return ProjectLease.restart_billing(self,self.archive,fresh)
        self.clock_preflight('before-admission')
        proof['validate_renewal'](self.renewal,now())
        self.pending_renewal=True
        print('Confirm prior final costs settled. Use only',P,'for CRM read quota in this session.')
        phrase='APPROVE VERIFIED CONTINUATION AND CRM QUOTA '+recipe[:20]
        need(input('Owner only. Type '+phrase+': ')==phrase,'NO_CONTINUATION_CONSENT')
        from google.auth.transport.requests import AuthorizedSession
        credentials=self.s.credentials.with_quota_project(P)
        need(credentials.quota_project_id==P,'QUOTA_PROJECT')
        with AuthorizedSession(credentials,max_refresh_attempts=0) as session:
            session.trust_env=False
            self.crm_session=session
            return ProjectLease.restart_billing(self,self.archive,fresh)

    def list_images(self,collection='dockerImages'):
        rows=[]
        seen=set()
        url=AR+'/'+collection+'?pageSize=20'
        for _ in range(10):
            page=self.api(url)
            need(not page.get('unreachable'),'INCOMPLETE_IMAGE_LIST')
            rows.extend(page.get(collection,[]))
            token=page.get('nextPageToken')
            if not token:
                return {collection:rows}
            need(token not in seen,'INCOMPLETE_IMAGE_LIST')
            seen.add(token)
            url=AR+'/'+collection+'?pageSize=20&pageToken='+quote(token,safe='')
        raise ValueError('INCOMPLETE_IMAGE_LIST')

    def manifest_bytes(self,image,key):
        cache=self.__dict__.setdefault('manifest_cache',{})
        uri=image+'@'+key
        if uri not in cache:
            raw=self.registry(image,'manifests/'+key)
            need('sha256:'+proof['sha'](raw)==key,'MANIFEST_DIGEST')
            cache[uri]=raw
        return cache[uri]

    def manifest_tree(self,ref,folder=None):
        image,root=ref.split('@')
        def fetch(kind,key):
            raw=self.manifest_bytes(image,key)
            if folder:
                write_bytes(folder/(kind+'.json'),raw)
            return raw
        try:
            _,children=proof['platform_manifest'](fetch('manifest',root),fetch)
        except (KeyError,TypeError,ValueError) as error:
            print('MANIFEST_HOLD',ref,reason(error))
            raise ValueError('MANIFEST_GRAPH') from error
        return {kind:image+'@'+key for kind,key in children.items()}

    # Build request order is authenticated by build_destinations. Checkpoint 7708739205.
    cancel_pins=('e58c0c3412de334d917aa9599e1e51ad2b21b1fe4ef21c7dd3ff62f746ec1a49',
              'e54aea2169e8820f2fe4af4799ce3bb3e41ad33a75cb35430e10db02dfb945ce',
              '0ed37e393338bf8a1475028e4298b30af2beeb05b84ebca5837d4f59ab0c5db1',
              '190ac20e0fa4af5e2abda58c4522adaee807878dc6bf7507f5177106824f02bd')

    def attachment_inventory(self,expected,roots):
        cancelled={name.split(':')[0]+'@sha256:'+pin:name.split(':')[1]
                   for name,pin in zip(self.cancel_request['images'],self.cancel_pins)}
        need(len(cancelled)==4 and all(tag in self.subjects.get(ref,[]) for ref,tag in cancelled.items()),
             'CANCELLED_TARGET_DRIFT')
        previous=getattr(self,'second_roots',self.subjects)
        targets=set(cancelled)|{ref for ref,tags in roots.items() if tags!=previous.get(ref)}
        prefix=r'projects/(?:'+P+'|'+N+')/locations/asia-south1/repositories/'+REPO
        def version(value):
            match=re.fullmatch(prefix+r'/packages/([a-z0-9-]+)/versions/sha256(?::|%3[Aa])([0-9a-f]{64})',value)
            need(match,'ATTACHMENT_VERSION_SCOPE')
            return p['REGISTRY']+'/'+match[1]+'@sha256:'+match[2]
        names=set()
        links={}
        counts=Counter()
        for row in self.list_images('attachments')['attachments']:
            name=row.get('name','')
            identity=re.fullmatch(prefix+r'/attachments/([^/]+)',name)
            need(identity and identity[1] not in names,'ATTACHMENT_IDENTITY')
            names.add(identity[1])
            need(row.get('attachmentNamespace')=='cloudbuild.googleapis.com','ATTACHMENT_NAMESPACE')
            need(row.get('type')=='application/vnd.in-toto.provenance+dsse','ATTACHMENT_TYPE')
            target=version(row.get('target',''))
            ref=version(row.get('ociVersionName',''))
            image,key=ref.split('@')
            need(target in targets and target.split('@')[0]==image,'ATTACHMENT_TARGET')
            need(ref not in expected,'ATTACHMENT_COLLISION')
            raw=self.manifest_bytes(image,key)
            manifest=json.loads(raw)
            need(manifest.get('schemaVersion')==2 and manifest.get('mediaType') in
                 (proof['OCI_MANIFEST'],proof['DOCKER_MANIFEST']),'ATTACHMENT_MANIFEST')
            need(manifest.get('artifactType',row['type'])==row['type'],'ATTACHMENT_ARTIFACT_TYPE')
            if 'subject' in manifest:
                subject=manifest['subject']
                root=self.manifest_cache[target]
                need(subject.get('digest')==target.split('@')[1] and
                     subject.get('size',len(root))==len(root) and
                     subject.get('mediaType',json.loads(root)['mediaType'])==json.loads(root)['mediaType'],
                     'ATTACHMENT_SUBJECT')
            links[ref]=dict(name=name,target=target,metadata=digest(row),subject='subject' in manifest)
            expected[ref]=[]
            counts[target]+=1
        if getattr(self,'after_cancel',False):
            prior=read(getattr(self,'attachment_prior',self.previous)/'inventory-reconciled.json')['attachments']
            need(all(links.get(ref)==link for ref,link in prior.items()),'PRIOR_ATTACHMENT_DRIFT')
        else:
            need(all(counts[ref]==2 for ref in cancelled),'CANCELLED_ATTACHMENTS_INCOMPLETE')
        print('ATTACHMENTS_VERIFIED count',len(links),'targets',len(counts),'quarantine only')
        return links

    def expanded_inventory(self,roots):
        if not getattr(self,'cancel_mode',False):
            return roots,{}
        expected=dict(roots)
        graph={}
        for ref in sorted(set(roots)-{self.release['base']}):
            children=self.manifest_tree(ref)
            if children:
                graph[ref]=children
                for child in children.values():
                    need(child not in roots,'CHILD_ROOT_COLLISION')
                    expected[child]=[]
        self.attachments=self.attachment_inventory(expected,roots)
        need(getattr(self,'third_inventory',{}).keys()<=expected.keys(),'CLOCK_INVENTORY_LOSS')
        return expected,graph

    def reconcile_inventory(self):
        expected,graph=self.expanded_inventory(self.subjects)
        actual=inventory_tags(self.list_images())
        if actual!=expected:
            print('OUTPUT_DRIFT extra',sorted(actual.keys()-expected.keys()),'missing',sorted(expected.keys()-actual.keys()),
                  'changedTags',sorted(k for k in actual.keys() & expected.keys() if actual[k]!=expected[k]))
            raise ValueError('CANCELLED_OUTPUT_DRIFT')
        record=dict(job=CANCELLED,original=sha(self.out/'quarantine.json'),inventory=actual,
                    children=graph,attachments=self.attachments,releaseAccepted=False)
        path=self.out/'inventory-reconciled.json'
        if not path.exists():
            save(path,record)
        need(read(path)==record,'INVENTORY_RECEIPT_DRIFT')
        for ref,children in graph.items():
            print('OCI_RELATION',ref,'platform',children['platform'],'attestation',children['attestation'])
        print('QUARANTINE_VERIFIED roots',len(self.subjects),'children',len(actual)-len(self.subjects)-len(self.attachments),'attachments',len(self.attachments),'receipt',sha(path))

    def inventory(self,expected):
        if not self.replacement:
            return super().inventory(expected)
        rows=[] if expected=={self.release['base']} else read(self.out/'build.json')['results']['images']
        wanted=combined_inventory(self.subjects,self.release['build']['images'],rows)
        need(set(wanted)==set(self.subjects)|expected,'OUTPUT_REFERENCE_DRIFT')
        roots=wanted
        def complete(result):
            wanted,current=result
            need(all(k in wanted and set(tags)<=set(wanted[k]) for k,tags in current.items()),
                 'UNEXPECTED_IMAGE_OR_TAG')
            return current==wanted
        def snapshot():
            wanted,_=self.expanded_inventory(roots)
            return wanted,inventory_tags(self.list_images())
        self.poll(snapshot,complete,60)

    def outputs(self):
        if not self.replacement:
            return super().outputs()
        ack=read(self.out/'accepted.json')
        settled=read(self.out/'settled.json')
        need(ack['id']==settled['id']!=FAILED_JOB and (not getattr(self,'after_cancel',False) or ack['id']!=CANCELLED)
             and (not getattr(self,'after_clock',False) or ack['id']!=CLOCK_JOB)
             and settled['status'] in ENDSTATES,'OUTPUT_JOB')
        live=self.api(BUILD+'/'+ack['id'])
        intent=read(self.out/'intent.json')
        request=p['build_request'](self.release,intent['generation'],(self.out/'source.tgz').read_bytes())
        need(intent['request']==request and live['id']==ack['id'] and live['projectId']==P and
             live['status']==settled['status'] and all(live[k]==request[k] for k in
                ('images','source','serviceAccount')),'OUTPUT_OWNERSHIP')
        rows=live.get('results',{}).get('images',[])
        wanted=combined_inventory(self.subjects,request['images'],rows)
        wanted,_=self.expanded_inventory(wanted)
        listing=self.list_images()
        need(inventory_tags(listing)==wanted,'RECOVERY_INVENTORY_DRIFT')
        if (self.out/'provider.json').exists():
            need(live['status']=='SUCCESS' and len(rows)==4 and
                 read(self.out/'provider.json')['job']==ack['id'] and
                 rows==read(self.out/'build.json')['results']['images'],'PROVIDER_OUTPUT_DRIFT')
        elif not (self.out/'quarantine.json').exists():
            save(self.out/'quarantine.json',listing)
        print('OUTPUTS_RECONCILED',len(wanted),'prior tags remain quarantined')


def inventory_tags(result):
    rows=result.get('dockerImages',[])
    tags={row['uri']:sorted(row.get('tags',[])) for row in rows}
    need(not result.get('nextPageToken') and not result.get('unreachable') and len(rows)==len(tags),
         'INCOMPLETE_IMAGE_LIST')
    return tags


def combined_inventory(prior,names,rows):
    expected=deepcopy(prior)
    seen=set()
    for row in rows:
        name=row['name']
        need(name in names and name not in seen and re.fullmatch('sha256:[0-9a-f]{64}',row['digest'])
             and row['digest']!='sha256:'+p['BASE'],'OUTPUT_SUBJECT')
        seen.add(name)
        image,tag=name.rsplit(':',1)
        tags=expected.setdefault(image+'@'+row['digest'],[])
        need(tag not in tags,'OUTPUT_TAG_COLLISION')
        tags.append(tag)
        tags.sort()
    return expected


def main():
    os.umask(0o077)
    correct=sys.argv[2:]==['--correct-legacy']
    reconcile=sys.argv[2:]==['--reconcile-copy']
    grant_recovery=sys.argv[2:]==['--recover-grant1']
    after_quota=sys.argv[2:]==['--after-429']
    after_location=sys.argv[2:]==['--after-location']
    preview=sys.argv[1:]==['--prepare-after-clock']
    clock_mode=preview or sys.argv[2:]==['--after-clock']
    cancel=clock_mode or sys.argv[2:] in (['--recover-cancelled'],['--after-cancelled'])
    failed=cancel or sys.argv[2:] in (['--recover-outputs'],['--prepare-verified'],['--verified-build'])
    after_billing=failed or sys.argv[2:]==['--after-billing']
    project_lease=after_billing or after_location or after_quota or sys.argv[2:]==['--project-imageio']
    settled=project_lease or grant_recovery or reconcile or sys.argv[2:]==['--after-unlink']
    need((len(sys.argv)==2 or correct or settled) and sys.stdin.isatty() and sys.stdout.isatty(),'OWNER_TERMINAL')
    root=HERE.parent if preview else Path(sys.argv[1]).resolve(strict=True)
    private,old,doc,release=m['existing'](Path.home(),recovering=True)
    out=private/NAME
    need(out.is_dir() and not out.is_symlink(),'ORIGINAL_JOURNAL_REQUIRED')
    runner=(FailedOutputs if failed else ProjectLease if project_lease else GrantRecovery if grant_recovery else CopyRunner if reconcile else SettledRunner if settled else Runner)(None,root,private,old,doc,release,out)
    if failed:
        runner.cancel_mode=cancel
        runner.after_clock=clock_mode
        runner.clock_preview=preview
        runner.after_recovery=clock_mode or sys.argv[2:]==['--after-cancelled']
        runner.prepare=sys.argv[2:] != ['--recover-outputs']
        runner.execute_verified=sys.argv[2:]==['--verified-build']
    with (private/'owner.json').open('rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if settled:
            need((out/'closed.json').is_file() and (out/'apis.verified').is_file(),'GUARDED_UNLINK_REQUIRED')
        elif (out/'closed.json').exists():
            print('G8 already recorded. No replay.',sha(out/'closed.json'))
            return
        saved=runner.original(archived=settled)
        if preview:
            runner.reconcile_api(saved)
            return runner.run_lease(after_billing=True)
        actor,session=sdk['sdk'](sys.argv[1])
        need(actor==doc['operator'],'OWNER')
        runner.s=session
        with session:
            runner.reconcile_api(saved)
            if project_lease:
                try:
                    runner.run_lease(after_quota,after_location,after_billing)
                except (Exception,KeyboardInterrupt) as error:
                    if cancel:
                        print('RECOVERY_HOLD stage',runner.stage,'reason',reason(error),
                              'undoIntent',(runner.out/'undo2.intent').exists(),
                              'undoVerified',(runner.out/'undo2.verified').exists(),flush=True)
                    raise
                return
            if grant_recovery:
                runner.reconcile_grant()
                return
            if reconcile:
                runner.resume_copy()
                return
            if settled:
                runner.restart()
                return
            if correct:
                runner.correct_legacy()
                print('Build window unchanged. Proceed only with guarded settlement.')
                runner.recovery_only()
                return
            setup=private/'setup/continue-7668508242'
            if any((out/name).exists() for name in ('handoff.json','cleanup.json','STOP')) or any(
                    (setup/name).exists() for name in ('unlink.intent','unlinked')):
                runner.recovery_only()
                return
            try:
                runner.forward=True
                runner.delta()
                proceed=runner.continue_once()
            except (Exception,KeyboardInterrupt) as exc:
                print('HOLD',runner.stage,reason(exc),'No forward retry.')
                runner.recovery_only()
                return
            if not proceed:
                runner.recovery_only()
                return
            def execute():
                runner.start_build()
                print('PROVIDER_SIGNED_BUILD',sha(out/'provider.json'),'G2 scans and attachment remain gated.')
            guarded(execute,runner.recover)
            need((out/'provider.json').exists(),'BUILD_NOT_VERIFIED')


def reason(exc):
    return str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Z_0-9]{3,80}',str(exc)) else type(exc).__name__


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        sys.exit('HOLD '+reason(exc)+' Preserve journal. After consent re-enter for recovery only.')
