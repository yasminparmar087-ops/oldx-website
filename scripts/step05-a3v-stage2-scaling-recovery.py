#!/usr/bin/env python3
"""One owner-approved private OFF Gateway deployment, with guarded traffic rollback."""
import copy,hashlib,json,os,pathlib,re,stat,sys,time,urllib.request
P=pathlib.Path('/root/.local/state')
OUT=P/'oldx-a3v-stage2-deploy-20261205'
SCAN=P/'oldx-a3v-oci-cache-recovery-20261205'
SIGNED=P/'oldx-a3v-recipe-continuation-20261205'
PRIOR=P/'oldx-a3v-post-build-verification-20261205'
RELEASE=pathlib.Path('/root/.oldx-step05-a3v-gateway-release-accepted-20261203.json')
G='sha256:5f145c0589407ffc321ef2f39026d7dd4067d5b04bd140bbc36096c7950babe3'
REV='oldx-c2-gateway-h2ah-a3v-20261205'
SRC='b1168587a1e939f60b17de9ba5624e369b539676'
SERVER='7db09aa62047abde517bac858a6d072ef70195948848d82e4d24d7fbc74b131d'
SBOM='a02786bc9715c001bad9f25d84e6551b48a9b3dc1655d1c6df47d23399be7349'
SCANHASH='2c69607ef05c2d4f624a7a975ab1189b4cb0409fcf28f3d455e0495e81148cc9'
BASELINE='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/6b7aa7f6835d73a31a9cf1568302631bfa1e9748/scripts/step05-post-a3o-private-off-health-once.py'
BASEPIN='ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b'
LATEST=[{'type':'TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST','percent':100}]
MASK='template.containers,template.revision,traffic'
APPROVAL='--owner-approved-stage2-private-off-and-traffic-rollback'
def need(ok,label):
    if not ok: raise ValueError(label)
def h(data): return hashlib.sha256(data).hexdigest()
def read(path,limit=262144):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno()); need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=limit,'PRIVATE_EVIDENCE')
        data=f.read(limit+1); need(len(data)==st.st_size,'EVIDENCE_SIZE'); return data
def save(path,obj):
    b=json.dumps(obj,sort_keys=True,separators=(',',':')).encode()
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f: f.write(b); f.flush(); os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
    return h(b)
def scaling_ok(old):
    service=old.get('scaling')
    revision=old['template'].get('scaling')
    # The actual service has an explicit service-wide max of one; revision scaling is omitted.
    if not isinstance(service,dict) or set(service)-{'minInstanceCount','maxInstanceCount','scalingMode','manualInstanceCount'}:
        return False
    if not (type(service.get('maxInstanceCount')) is int and service['maxInstanceCount']==1
            and type(service.get('minInstanceCount',0)) is int and service.get('minInstanceCount',0)==0
            and service.get('scalingMode','AUTOMATIC') in ('AUTOMATIC','SCALING_MODE_UNSPECIFIED')
            and type(service.get('manualInstanceCount',0)) is int and service.get('manualInstanceCount',0)==0):
        return False
    if revision is not None:
        if not isinstance(revision,dict) or set(revision)-{'minInstanceCount','maxInstanceCount'}:
            return False
        if not (type(revision.get('minInstanceCount',0)) is int and revision.get('minInstanceCount',0)==0
                and ('maxInstanceCount' not in revision or (type(revision['maxInstanceCount']) is int and revision['maxInstanceCount']==1))):
            return False
    return type(old['template'].get('maxInstanceRequestConcurrency')) is int and old['template']['maxInstanceRequestConcurrency']==1
def plan(old,newimage,oldrev):
    need(isinstance(old.get('etag'),str) and bool(old['etag']),'ETAG_MISSING')
    t=old['template']; cs=t['containers']; need(len(cs)==1,'CONTAINER_COUNT')
    c=copy.deepcopy(cs[0]); probe=c['startupProbe']['httpGet']
    need(probe.get('path')=='/healthz' and probe.get('port')==8080,'OLD_STARTUP_PROBE')
    need(scaling_ok(old),'SCALING_DRIFT')
    need(old.get('scaling',{}).get('minInstanceCount',0)==0 and c.get('resources',{}).get('limits',{}).get('cpu') in ('1','1000m') and c.get('resources',{}).get('limits',{}).get('memory')=='512Mi','RESOURCE_DRIFT')
    traffic=old.get('traffic',[])
    if traffic:
        need(len(traffic)==1 and not traffic[0].get('tag') and traffic[0].get('percent')==100 and ((traffic[0].get('type')=='TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST' and not traffic[0].get('revision')) or (traffic[0].get('type')=='TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION' and traffic[0].get('revision')==oldrev)),'OLD_TRAFFIC_DRIFT')
    c['image']=newimage; probe['path']='/health'
    return {'name':old['name'],'etag':old['etag'],'template':{'containers':[c],'revision':REV},'traffic':copy.deepcopy(LATEST)}
def same_template(before,after,body):
    expected=copy.deepcopy(before['template']); expected['containers']=body['template']['containers']; expected.pop('revision',None)
    actual=copy.deepcopy(after['template']); actual.pop('revision',None)
    return expected==actual
def service_settings(s):
    return {k:s.get(k) for k in ('description','labels','annotations','ingress','launchStage','binaryAuthorization','scaling','invokerIamDisabled','defaultUriDisabled','iapEnabled','multiRegionSettings','customAudiences','buildConfig','sshEnabled')}
def selftest():
    old={'name':'x','etag':'e','scaling':{'maxInstanceCount':1},'template':{'scaling':{'maxInstanceCount':1},'maxInstanceRequestConcurrency':1,'containers':[{'image':'old','resources':{'limits':{'cpu':'1','memory':'512Mi'}},'startupProbe':{'httpGet':{'path':'/healthz','port':8080}},'env':[{'name':'OLDX_H2AH_ENABLED','value':'false'}]}]}}
    snap=copy.deepcopy(old); b=plan(old,'new','oldrev')
    need(old==snap and b['etag']=='e' and b['traffic']==LATEST and b['template']['containers'][0]['image']=='new' and b['template']['containers'][0]['startupProbe']['httpGet']['path']=='/health','SELFTEST_PLAN')
    a=copy.deepcopy(old); a['template'].update(b['template']); need(same_template(old,a,b),'SELFTEST_TEMPLATE'); a['template']['maxInstanceRequestConcurrency']=2; need(not same_template(old,a,b),'SELFTEST_DRIFT')
    for mutate in (lambda v:v.pop('etag'),lambda v:v['template']['scaling'].update(maxInstanceCount=2),lambda v:v['template']['containers'][0]['startupProbe']['httpGet'].update(path='/bad'),lambda v:v.update(traffic=[{'percent':100,'tag':'public'}])):
        v=copy.deepcopy(old); mutate(v)
        try: plan(v,'new','oldrev')
        except ValueError: continue
        raise ValueError('SELFTEST_REJECTION')
    actual=copy.deepcopy(old); actual['template'].pop('scaling')
    need(plan(actual,'new','oldrev')['template']['containers'][0]['image']=='new','SELFTEST_OBSERVED_SCALING')
    need('scaling' not in plan(actual,'new','oldrev')['template'],'SELFTEST_SCALING_UNCHANGED')
    for mutate in (lambda v:v.pop('scaling'),lambda v:v['scaling'].update(maxInstanceCount=2),lambda v:v['scaling'].update(scalingMode='MANUAL'),lambda v:v['scaling'].update(minInstanceCount=1),lambda v:v['template'].update(maxInstanceRequestConcurrency=2),lambda v:v['scaling'].update(maxInstanceCount=True)):
        v=copy.deepcopy(actual); mutate(v)
        try: plan(v,'new','oldrev')
        except ValueError: continue
        raise ValueError('SELFTEST_SCALING_REJECTION')
    print('A3V_STAGE2_SELFTEST=PASS_SCALING_AND_PLAN',flush=True)
def execute():
    selftest()
    need(os.geteuid()==0 and sys.argv[1:]==[APPROVAL] and not sys.flags.optimize,'OWNER_APPROVAL_REQUIRED')
    os.umask(0o077); os.chdir('/')
    need(not os.path.lexists(OUT) and not os.path.lexists(RELEASE),'ONE_SHOT_OR_RELEASE_EXISTS')
    sb=read(SCAN/'gateway.syft.json',64*1024*1024); gr=read(SCAN/'gateway.grype.json',64*1024*1024)
    need(h(sb)==SBOM and h(gr)==SCANHASH,'SCAN_HASH_MISMATCH')
    report=json.loads(read(SCAN/'sanitized-report.json')); summary=json.loads(read(SCAN/'scan-summary.json'))
    need(report['phase']=='COMPLETE' and report['exit_code']==0 and report['reason']=='SECURITY_DISPOSITION_PENDING' and summary['digest']==G and summary['sbomSha256']==SBOM and summary['grypeSha256']==SCANHASH,'SCAN_RECEIPT_MISMATCH')
    receipt=json.loads(read(SIGNED/'signed-provenance-verified.json'))
    need(receipt['digest']==G and receipt['job']=='9ef5610a-d0ee-4588-a778-fa0d1c7a3456' and receipt['manifestSha256']==G[7:] and receipt['envelopeSha256']==h(read(PRIOR/'provenance.json',8*1024*1024)) and h(read(PRIOR/'manifest.json'))==G[7:],'SIGNED_RECEIPT_MISMATCH')
    data=urllib.request.urlopen(BASELINE,timeout=20).read(65537); need(len(data)<=65536 and h(data)==BASEPIN,'BASELINE_PIN')
    b={'__name__':'_stage2_baseline'}; exec(compile(data,'baseline','exec'),b)
    oldinv=b['read_inventory'](b['A3I_RECEIPT'])
    api=b['Transport'](b['access_token']()); host=b['RUN_HOST']; path=b['SERVICE_PATH']; policy_path=b['POLICY_PATH']
    def get(p):
        code,x=api('GET',host,p,None,15); need(code==200,'READ_FAILED_HTTP_'+str(code)); return x
    old=get(path); b['gateway_snapshot'](old,oldinv); policy=get(policy_path); b['policy_contents'](policy)
    image=b['IMAGE'].rsplit(':',1)[0]+':'+G[7:]; body=plan(old,image,oldinv[2])
    # New revision name is fixed and must not already exist.
    code,_=api('GET',host,path+'/revisions/'+REV,None,15); need(code==404,'REVISION_NAME_OCCUPIED_OR_UNKNOWN')
    print('A3V_STAGE2_SCALING=SERVICE_MAX1_MIN0_CONCURRENCY1',flush=True)
    print('A3V_STAGE2_PREFLIGHT=PASS',flush=True)
    OUT.mkdir(mode=0o700)
    save(OUT/'before.json',old); save(OUT/'direct-policy-before.json',policy); save(OUT/'request.json',body)
    def patch(mask,request,label):
        save(OUT/(label+'-intent.json'),request)
        code,op=api('PATCH',host,path+'?updateMask='+mask+'&allowMissing=false',request,30)
        need(code==200,'PATCH_HTTP_'+str(code)+'_NO_RETRY')
        save(OUT/(label+'-operation.json'),op); name=b['operation_name'](op['name'])
        print(label.upper()+'_OPERATION_ACCEPTED',flush=True)
        deadline=time.monotonic()+240
        while op.get('done') is not True:
            need(time.monotonic()<deadline,'OPERATION_PENDING_NO_RETRY')
            time.sleep(5); op=get('/v2/'+name)
            need(op.get('name')==name,'OPERATION_ID_DRIFT')
        save(OUT/(label+'-terminal.json'),op)
        need(('error' in op) != ('response' in op),'OPERATION_TERMINAL_UNKNOWN')
        return 'error' not in op
    ok=patch(MASK,body,'deploy')
    after=get(path); save(OUT/'after.json',after); afterpolicy=get(policy_path); save(OUT/'direct-policy-after.json',afterpolicy)
    need(b['same_policy'](policy,afterpolicy,etag=True),'IAM_CHANGED_NO_MUTATION')
    if not ok:
        # Cloud Run normally retains old serving traffic on failed reconciliation.
        # Only restore traffic if exact service, candidate template and stable identity are proven.
        need(after.get('uid')==oldinv[0] and after.get('uri','').removesuffix('/')==oldinv[3] and after.get('reconciling',False) is False and service_settings(old)==service_settings(after),'FAILED_DEPLOY_STATE_UNKNOWN')
        traffic=after.get('trafficStatuses',[])
        if len(traffic)==1 and b['scoped_revision'](traffic[0].get('revision'))==oldinv[2] and traffic[0].get('percent')==100 and not traffic[0].get('tag'):
            print('A3V_ROLLBACK=NOT_NEEDED_OLD_REVISION_SERVING',flush=True); return 1
        need(same_template(old,after,body) and after.get('etag') and b['scoped_revision'](after.get('latestCreatedRevision'))==REV,'ROLLBACK_STATE_UNVERIFIED')
        prior=get(path+'/revisions/'+oldinv[2]); need(b['scoped_revision'](prior.get('name'))==oldinv[2] and prior.get('containers')==old['template']['containers'] and prior.get('serviceAccount')==old['template']['serviceAccount'] and any(x.get('type')=='Ready' and x.get('state')=='CONDITION_SUCCEEDED' for x in prior.get('conditions',[])),'ROLLBACK_REVISION_UNVERIFIED')
        rb={'name':old['name'],'etag':after['etag'],'traffic':[{'type':'TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION','revision':oldinv[2],'percent':100}]}
        need(patch('traffic',rb,'rollback'),'ROLLBACK_OPERATION_FAILED')
        final=get(path); save(OUT/'rollback-after.json',final)
        ts=final.get('trafficStatuses',[])
        need(final.get('uid')==oldinv[0] and final.get('reconciling',False) is False and service_settings(old)==service_settings(final) and len(ts)==1 and b['scoped_revision'](ts[0].get('revision'))==oldinv[2] and ts[0].get('percent')==100 and not ts[0].get('tag') and b['same_policy'](policy,get(policy_path),etag=True),'ROLLBACK_VERIFY_FAILED')
        print('A3V_ROLLBACK=PASS_OLD_REVISION_SERVING',flush=True); return 1
    newinv=b['gateway_identity'](after.get('uid'),after.get('generation'),after.get('latestReadyRevision'),after.get('uri'))
    need(newinv[0]==oldinv[0] and int(newinv[1])>int(oldinv[1]) and newinv[2]==REV and newinv[3]==oldinv[3],'NEW_REVISION_IDENTITY')
    b['IMAGE']=image; b['gateway_snapshot'](after,newinv)
    need(same_template(old,after,body) and service_settings(old)==service_settings(after),'POST_DEPLOY_CONFIG_DRIFT')
    rel={'schema':'oldx.step05.a3v.gateway-release-accepted.v1','project':b['PROJECT'],'region':b['REGION'],'gatewayName':b['SERVICE_NAME'],'image':image,'sourceCommit':SRC,'serverSha256':SERVER,'platform':'linux/amd64','startupPath':'/health','securityDisposition':'OWNER_ACCEPTED_EXACT_DIGEST','provenance':'INDEPENDENTLY_VERIFIED_EXACT_DIGEST','deployment':'OWNER_VERIFIED_PRIVATE_OFF','securityEvidenceSha256':SCANHASH,'provenanceEvidenceSha256':receipt['envelopeSha256'],'uid':newinv[0],'generation':newinv[1],'readyRevision':newinv[2]}
    pin=save(RELEASE,rel); save(OUT/'release-receipt-pin.json',{'sha256':pin})
    print('A3V_STAGE2=PASS_PRIVATE_OFF_READY',flush=True); print('A3V_RELEASE_RECEIPT_SHA256='+pin,flush=True); return 0
if __name__=='__main__':
    try: rc=execute()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e); print('A3V_STAGE2_STOP='+ (s if re.fullmatch('[A-Z][A-Z0-9_]{2,100}',s) else 'EVIDENCE_OR_API_UNAVAILABLE')+'; NO_AUTO_RETRY',flush=True); rc=1
    print('PRODUCT=OFF PRODUCTION=OFF; STAGE3_NOT_RUN',flush=True); sys.exit(rc)
