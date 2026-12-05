#!/usr/bin/env python3
"""A3X: exact private OFF service-scoped Invoker batch; no other cloud writes."""
import copy,hashlib,json,os,pathlib,re,sys,time,urllib.request
P=pathlib.Path('/root/.local/state')
OUT=P/'oldx-a3x-invoker-batch-20261205'
PRIOR=P/'oldx-a3w-api-recovery-20261205'
ROOT='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/'
RECOVERY='38a7db6a0388b227b20dc2b0a85353c6a35a65ef/scripts/step05-a3w-api-recovery-once.py'
RECOVERY_PIN='2003243ee32700985a00fb6a58aef4c317c4e8d9372e116c9b6e0153c49acb1c'
APPROVAL='--owner-approved-six-private-invoker-grants-and-rollback'
PROJECT='oldx-staging'; NUMBER='38472235077'; REGION='asia-south1'
LOC='projects/'+PROJECT+'/locations/'+REGION
NUMLOC='projects/'+NUMBER+'/locations/'+REGION
REGISTRY='asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/'
ROLES={
 'mediator':('oldx-c2-web-mediator','100779414920484819274','oldx-c2-mediator-h2ah','oldx-c2-mediator-h2ah','11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0'),
 'gateway':('oldx-c2-private-gateway','107238619872767759560','oldx-c2-gateway-h2ah','oldx-c2-gateway-h2ah','5f145c0589407ffc321ef2f39026d7dd4067d5b04bd140bbc36096c7950babe3'),
 'backend':('oldx-c2-product-backend','106984791114720194680','oldx-c2-backend-h2ah','oldx-c2-backend-h2ah','86dbc6eb814cce9ecd31780767026aefcc89c712efe50182cac9c27d6707f5ea'),
 'reader':('oldx-c2-kms-reader','107336955065718475994','oldx-c2-kms-reader-h2ah','oldx-c2-kms-reader','d0a60f94215234070eae1240fefe8f743492c5398e4a329695e7c0127bb3de7e')}
TARGETS={'gateway':('mediator',),'backend':('gateway','mediator','reader'),'reader':('gateway','backend')}
ROLE='roles/run.invoker'
def need(ok,label):
    if not ok: raise ValueError(label)
def email(r): return ROLES[r][0]+'@'+PROJECT+'.iam.gserviceaccount.com'
def member(r): return 'serviceAccount:'+email(r)
def service(r): return LOC+'/services/'+ROLES[r][2]
def path(r): return '/v2/'+service(r)
def image(r): return REGISTRY+ROLES[r][3]+'@sha256:'+ROLES[r][4]
def policy_path(r): return path(r)+':getIamPolicy?options.requestedPolicyVersion=3'
def snapshot(r,d):
    need(d.get('name') in (service(r),service(r).replace(LOC,NUMLOC,1)) and isinstance(d.get('uid'),str) and bool(d['uid']),'SERVICE_IDENTITY')
    need(d.get('ingress')=='INGRESS_TRAFFIC_INTERNAL_ONLY' and all(d.get(k,False) is False for k in ('invokerIamDisabled','defaultUriDisabled','reconciling','iapEnabled')) and not d.get('deleteTime'),'PRIVATE_OFF_DRIFT')
    rev=d.get('latestReadyRevision'); need(isinstance(rev,str) and bool(rev) and d.get('latestCreatedRevision')==rev and str(d.get('generation'))==str(d.get('observedGeneration')) and d.get('generation') is not None,'SERVICE_NOT_READY')
    def short(v): return v.rsplit('/',1)[-1] if isinstance(v,str) else None
    need(short(rev).startswith(ROLES[r][2]+'-') and (r!='gateway' or short(rev)=='oldx-c2-gateway-h2ah-a3v-20261205'),'REVISION_DRIFT')
    ready=d.get('terminalCondition',{}); ts=d.get('trafficStatuses',[])
    need(ready.get('type')=='Ready' and ready.get('state')=='CONDITION_SUCCEEDED' and len(ts)==1 and short(ts[0].get('revision'))==short(rev) and ts[0].get('percent')==100 and not ts[0].get('tag'),'TRAFFIC_DRIFT')
    t=d['template']; cs=t.get('containers',[]); need(t.get('serviceAccount')==email(r) and not t.get('volumes') and len(cs)==1,'SERVICE_ACCOUNT_OR_MOUNT_DRIFT')
    c=cs[0]; need(c.get('image')==image(r) and c.get('env')==[{'name':'OLDX_H2AH_ENABLED','value':'false'}] and not c.get('volumeMounts') and c.get('command')==['/nodejs/bin/node'] and c.get('args')==['functions/staging-marketplace/four-role/'+r+'.mjs'],'IMAGE_OR_OFF_DRIFT')
    need(c.get('ports') in ([{'containerPort':8080}],[{'containerPort':8080,'name':'http1'}]),'PORT_DRIFT')
    probe=c.get('startupProbe',{}).get('httpGet',{}); need(probe.get('path')==('/health' if r=='gateway' else '/healthz') and probe.get('port')==8080,'PROBE_DRIFT')
    need(d.get('scaling',{}).get('maxInstanceCount')==1 and d.get('scaling',{}).get('minInstanceCount',0)==0 and t.get('maxInstanceRequestConcurrency')==1,'SCALING_DRIFT')
    need(c.get('resources',{}).get('limits',{}).get('cpu') in ('1','1000m') and c.get('resources',{}).get('limits',{}).get('memory')==('1Gi' if r=='backend' else '512Mi'),'RESOURCE_DRIFT')
    v=t.get('vpcAccess',{}); ni=v.get('networkInterfaces',[]); net='oldx-c2-staging-private-vpc'; sub='oldx-c2-staging-asia-south1'
    need(v.get('egress')=='ALL_TRAFFIC' and not v.get('connector') and len(ni)==1 and ni[0].get('network') in (net,'projects/'+PROJECT+'/global/networks/'+net) and ni[0].get('subnetwork') in (sub,LOC+'/subnetworks/'+sub),'VPC_DRIFT')
    return (d['uid'],str(d['generation']),short(rev),d.get('uri'),t,d.get('scaling'),ts)
def plan(p,callers,policy_contents):
    policy_contents(p)
    allowed={member(r) for r in callers}
    # The prior evidence is no direct public members, not permission to replace other grants.
    # Fail closed on any unexpected direct binding instead of changing it.
    bindings=p.get('bindings',[])
    need(len(bindings)<=1 and all(x['role']==ROLE and 'condition' not in x and set(x['members'])<=allowed for x in bindings),'UNEXPECTED_DIRECT_BINDING')
    existing=set(bindings[0]['members']) if bindings else set()
    need(not existing,'EXISTING_INVOKER_RECONCILE_FIRST')
    q=copy.deepcopy(p); q['bindings']=[{'role':ROLE,'members':sorted(allowed)}]
    return q
def explanations(d):
    return { 'allow':d.get('allowPolicyExplanation',{}).get('allowAccessState'),
      'deny':d.get('denyPolicyExplanation',{}).get('denyAccessState'),
      'pab':d.get('pabPolicyExplanation',{}).get('principalAccessBoundaryAccessState')}
def explain_ok(s):
    return s['allow']=='ALLOW_ACCESS_STATE_NOT_GRANTED' and s['deny']=='DENY_ACCESS_STATE_NOT_DENIED' and s['pab'] in ('PAB_ACCESS_STATE_ALLOWED','PAB_ACCESS_STATE_NOT_ENFORCED')
def load(url,pin):
    raw=urllib.request.urlopen(url,timeout=20).read(65537)
    need(0<len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==pin,'SOURCE_PIN')
    n={'__name__':'_verified'}; exec(compile(raw,'verified','exec'),n); return n
def main():
    need(os.geteuid()==0 and not sys.flags.optimize and sys.argv[1:]==[APPROVAL],'ROOT_EXACT_APPROVAL')
    os.umask(0o077); os.chdir('/')
    need(not os.path.lexists(OUT),'ONE_SHOT_ALREADY_EXISTS')
    r=load(ROOT+RECOVERY,RECOVERY_PIN); a=r['load'](r['URL']+r['A3W'],r['PIN']); b=r['load'](a['BASE'],a['BASEPIN']); read=a['read']; save=a['save']; pc=b['policy_contents']; same=b['same_policy']
    need(hashlib.sha256(read(a['RELEASE'],16384)).hexdigest()==a['PIN'],'RELEASE_PIN')
    for i,edge in enumerate(a['EDGES'],1):
        x=json.loads(read(PRIOR/('edge-'+str(i)+'.json'),262144)); need(x['edge']=='->'.join(edge) and x['state']=='CANNOT_ACCESS','PRIOR_DENIED_RECEIPT')
    # Synthetic guard checks use actual policy normalization helper.
    p={'etag':'original','version':1}; q=plan(p,('mediator',),pc)
    need(q['bindings']==[{'role':ROLE,'members':[member('mediator')]}] and p=={'etag':'original','version':1},'SELFTEST_PLAN')
    for bad in ({'etag':'x','bindings':[{'role':ROLE,'members':['allUsers']}]},{'etag':'x','bindings':[{'role':ROLE,'members':[member('backend')]}]},{'etag':'x','bindings':[{'role':ROLE,'members':[member('mediator')]}]}):
        try: plan(bad,('mediator',),pc)
        except (ValueError,b['Stop']): continue
        raise ValueError('SELFTEST_REJECTION')
    need(explain_ok({'allow':'ALLOW_ACCESS_STATE_NOT_GRANTED','deny':'DENY_ACCESS_STATE_NOT_DENIED','pab':'PAB_ACCESS_STATE_NOT_ENFORCED'}) and not explain_ok({'allow':'ALLOW_ACCESS_STATE_NOT_GRANTED','deny':'DENY_ACCESS_STATE_DENIED','pab':'PAB_ACCESS_STATE_NOT_ENFORCED'}),'SELFTEST_DENY')
    print('A3X_LOCAL_GUARDS=PASS',flush=True)
    token=b['access_token']()
    def call(m,h,p,d=None): return r['transport'](token,m,h,p,d)
    def get(h,p):
        code,d=call('GET',h,p); need(code==200,'READ_HTTP_'+str(code)); return d
    def getp(role): return get('run.googleapis.com',policy_path(role))
    OUT.mkdir(mode=0o700); save(OUT/'intent.json',{'targets':TARGETS,'project':PROJECT,'region':REGION,'maxGrantWrites':3,'maxRollbackWrites':3})
    print('A3X_ONE_SHOT=CONSUMED',flush=True)
    snaps={}; originals={}; desired={}
    for role in ROLES:
        sa=get('iam.googleapis.com','/v1/projects/'+PROJECT+'/serviceAccounts/'+email(role)+'?fields=email,uniqueId,disabled,projectId')
        need(sa.get('email')==email(role) and sa.get('uniqueId')==ROLES[role][1] and sa.get('projectId')==PROJECT and sa.get('disabled',False) is False,'SA_IDENTITY_DRIFT')
        d=get('run.googleapis.com',path(role)); snaps[role]=snapshot(role,d); save(OUT/(role+'-service-before.json'),d)
    for role,callers in TARGETS.items():
        originals[role]=getp(role); desired[role]=plan(originals[role],callers,pc); save(OUT/(role+'-policy-before.json'),originals[role])
    # These six prewrite queries request NEW allow/deny/PAB explanations, absent from the prior receipt.
    for i,edge in enumerate(a['EDGES'],1):
        req=a['request'](*edge)
        url='/v3beta/iam:troubleshoot?fields=overallAccessState,accessTuple,allowPolicyExplanation(allowAccessState),denyPolicyExplanation(denyAccessState),pabPolicyExplanation(principalAccessBoundaryAccessState)'
        code,d=call('POST',a['IAM_HOST'],url,{'accessTuple':req})
        s=explanations(d); state=a['state'](code,d,req); save(OUT/('pre-explain-'+str(i)+'.json'),{'edge':edge,'state':state,'explanation':s})
        print('A3X_PRE_'+edge[0].upper()+'_TO_'+edge[1].upper()+'='+state+' '+json.dumps(s,sort_keys=True),flush=True)
        need(state=='CANNOT_ACCESS' and explain_ok(s),'DENY_PAB_OR_ALLOW_UNVERIFIED')
    print('A3X_PREFLIGHT=PASS',flush=True)
    owned={}; ambiguous=False
    def setp(role,p,label):
        save(OUT/(role+'-'+label+'-intent.json'),p)
        code,d=call('POST','run.googleapis.com',path(role)+':setIamPolicy',{'policy':p,'updateMask':'bindings,etag'})
        save(OUT/(role+'-'+label+'-response.json'),{'http':code,'response':d})
        return code,d
    try:
        for role in TARGETS:
            need(snapshot(role,get('run.googleapis.com',path(role)))==snaps[role],'SERVICE_CHANGED_BEFORE_GRANT')
            need(same(getp(role),originals[role],etag=True),'POLICY_CHANGED_BEFORE_GRANT')
            ambiguous=True
            code,d=setp(role,desired[role],'grant')
            if code!=200:
                # A conclusive non-write requires unchanged policy readback, not HTTP alone.
                if code in (400,403,409,412) and same(getp(role),originals[role],etag=True): ambiguous=False
                raise ValueError('GRANT_HTTP_'+str(code))
            need(same(d,desired[role],etag=False) and d['etag']!=originals[role]['etag'],'GRANT_ACK_UNVERIFIED')
            owned[role]=d; ambiguous=False
            need(same(getp(role),d,etag=True),'GRANT_READBACK_DRIFT')
            print('A3X_'+role.upper()+'_GRANT=VERIFIED',flush=True)
        # IAM propagation can be delayed. No writes or repeated access probes during this interval.
        print('A3X_PROPAGATION_WINDOW=480_SECONDS',flush=True)
        time.sleep(480)
        for role in TARGETS:
            need(snapshot(role,get('run.googleapis.com',path(role)))==snaps[role] and same(getp(role),owned[role],etag=True),'POST_GRANT_DRIFT')
        states=[]
        for i,edge in enumerate(a['EDGES'],1):
            req=a['request'](*edge); code,d=call('POST',a['IAM_HOST'],a['IAM_PATH'],{'accessTuple':req}); result=a['state'](code,d,req); states.append(result)
            save(OUT/('post-edge-'+str(i)+'.json'),{'edge':edge,'result':result,'http':code})
            print('A3X_POST_'+edge[0].upper()+'_TO_'+edge[1].upper()+'='+result,flush=True)
        need(states==['CAN_ACCESS']*6,'EFFECTIVE_ACCESS_NOT_ALL_VERIFIED')
        save(OUT/'summary.json',{'result':'PASS_SIX_EFFECTIVE_INVOKERS','policyWrites':3,'effectiveEdges':6,'productEnabled':False,'productionEnabled':False,'networkVerified':False})
        print('A3X_RESULT=PASS_SIX_EFFECTIVE_INVOKERS; PRODUCT=OFF; PRODUCTION=OFF',flush=True)
    except (Exception,KeyboardInterrupt):
        if ambiguous:
            print('A3X_ROLLBACK=HOLD_AMBIGUOUS_WRITE_RECONCILE_READONLY',flush=True); raise
        for role in reversed(list(owned)):
            try:
                current=getp(role)
                need(snapshot(role,get('run.googleapis.com',path(role)))==snaps[role] and same(current,owned[role],etag=True),'ROLLBACK_DRIFT')
                restore=copy.deepcopy(originals[role]); restore['etag']=current['etag']; restore.setdefault('bindings',[])
                code,d=setp(role,restore,'rollback'); need(code==200 and same(d,originals[role],etag=False) and same(getp(role),d,etag=True),'ROLLBACK_UNVERIFIED')
                print('A3X_'+role.upper()+'_ROLLBACK=VERIFIED',flush=True)
            except (Exception,KeyboardInterrupt):
                print('A3X_ROLLBACK=HOLD_RECONCILE_READONLY',flush=True); raise
        print('A3X_ROLLBACK=VERIFIED_KNOWN_ADDITIONS_ONLY' if owned else 'A3X_ROLLBACK=NOT_REQUIRED',flush=True); raise
if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e); print('A3X_STOP='+(s if re.fullmatch('[A-Z][A-Z0-9_]{2,100}',s) else 'LOCAL_OR_API_UNCERTAIN')+'; NO_AUTO_RETRY',flush=True); sys.exit(1)
