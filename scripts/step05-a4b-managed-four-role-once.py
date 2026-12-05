#!/usr/bin/env python3
"""A4B: exactly one managed four-role build after saved context and scoped permission checks."""
import hashlib,json,os,pathlib,re,subprocess,sys,time,urllib.parse,urllib.request
P=pathlib.Path('/root/.local/state')
OUT=P/'oldx-a4b-managed-four-once-20261205'
CONTEXT=P/'oldx-a4b-context-preflight-20261205/context-pins.json'
INV=P/'oldx-a3x-invoker-batch-20261205/summary.json'
ROOT='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/'
REQ=ROOT+'00261f1e65fcc161ca43af870e41015978b26fa1/deployment/four-role/a4b-four-role-remediation-build.request.json'
REQPIN='c9a03b10a368f5db33ee64a33d831c7dbd295c6efc76bf97b101ccb2b8abc8f4'
REC=ROOT+'38a7db6a0388b227b20dc2b0a85353c6a35a65ef/scripts/step05-a3w-api-recovery-once.py'
RECPIN='2003243ee32700985a00fb6a58aef4c317c4e8d9372e116c9b6e0153c49acb1c'
SRC='f696ca0ed451da2b2341fa91f4052d03e95167ae'
PROJECT='oldx-staging'
REGION='asia-south1'
SA='oldx-step04-build@oldx-staging.iam.gserviceaccount.com'
BUILDER='projects/oldx-staging/serviceAccounts/'+SA
REPO='projects/oldx-staging/locations/asia-south1/repositories/oldx-staging-images'
BUILD_PATH='/v1/projects/oldx-staging/locations/asia-south1/builds'
TAG='a4b-f696ca0-websocket-remediation-once'
NAMES={'mediator':'oldx-c2-mediator-h2ah','backend':'oldx-c2-backend-h2ah','reader':'oldx-c2-kms-reader','gateway':'oldx-c2-gateway-h2ah'}
IMAGES=['asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/'+n+':'+TAG for n in NAMES.values()]
PINS={'mediator':('188ca862db0f39b99be7fd44c17b78bd11c578dac61da4c3e8254bbcc57b97e3','5631fd2b1279ffcf83f17ccb7ee73d627cfc2abce4182179b2953a09a1c39bd2',170),
'backend':('7779446cfbbb4fefec1ff7f3365dd187b9145b942daa1b0b04ac28c3fd413912','d8f4076a0617097c2bf4704a2e7f1e907b01d4fae424a0c981f38e2eef7d7914',181),
'reader':('5c5bf9d7920badf5beb10b272d54280eabbba987ad5d34debf34f0de773b9655','39a47f3cd7d5d91a0b0b448fa746604fec9e7fbe37872ba8c4c2b8cb1695a01d',0),
'gateway':('bb1dad5a836bf55dde61c77226ffc46fae09d700e172a32fd554d064a154e41b','3c9b715cceaa8d7b6c8f1ba08c4434ab47cca2569762541524c6914223e56cfd',0)}
APPROVAL='--owner-approved-one-managed-four-role-build'
def need(ok,label):
    if not ok: raise ValueError(label)
def fetch(url,pin):
    raw=urllib.request.urlopen(url,timeout=20).read(65537)
    need(0<len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==pin,'SOURCE_PIN')
    return raw
def context_ok(c):
    return c.get('sourceRevision')==SRC and c.get('node')=='24.22.3' and len(c.get('rows',[]))==4 and [x.get('role') for x in c['rows']]==list(NAMES) and all(x['sourceRevision']==SRC and x['inputCount']==95 and (x['provenanceSha256'],x['inventorySha256'],x['lockedPackageEntries'])==PINS[x['role']] for x in c['rows'])
def shape(q):
    need(q['source']=={'gitSource':{'url':'https://github.com/yasminparmar087-ops/oldx-website','revision':SRC}} and q['serviceAccount']==BUILDER and q['images']==IMAGES and q['options']['requestedVerifyOption']=='VERIFIED' and q['timeout']=='4800s' and q['queueTtl']=='600s','RECIPE_SCOPE')
    ids=['a4b-'+phase+'-'+role for phase in ('prepare','build') for role in NAMES]
    need([s['id'] for s in q['steps']]==ids,'STEP_SCOPE')
    for s in q['steps']:
        check=subprocess.run(['/bin/bash','-n'],input=s['script'].encode(),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
        need(check.returncode==0,'RECIPE_SHELL_SYNTAX')
def tagpath(n): return '/v1/'+REPO+'/packages/'+n+'/tags/'+TAG
def main():
    need(os.geteuid()==0 and not sys.flags.optimize and sys.argv[1:]==[APPROVAL],'ROOT_APPROVAL')
    os.umask(0o077); os.chdir('/')
    need(not os.path.lexists(OUT),'BUILD_MARKER_CONSUMED_NO_RETRY')
    rec={'__name__':'_a4b_recovery'}; exec(compile(fetch(REC,RECPIN),'recovery','exec'),rec)
    a=rec['load'](rec['URL']+rec['A3W'],rec['PIN']); b=rec['load'](a['BASE'],a['BASEPIN']); read=a['read']; save=a['save']
    need(context_ok(json.loads(read(CONTEXT,65536))),'CONTEXT_RECEIPT_MISMATCH')
    base=json.loads(read(P/'oldx-a4b-new-base-identity-continuation-20261205/summary.json',65536))
    need(base=={'digest':'sha256:f9f75f48618a01ccf6871e0781f0381700b974943d703f17b26dec3dd6cec51f','signature':'PASS','packageMetadata':'PASS','opensslVersion':'3.5.9-1~deb13u1','opensslTargetMet':False,'fullSecurityAcceptance':False,'builds':0,'deployments':0},'BASE_DECISION_RECEIPT')
    print('A4B_BASE_DECISION=RETAIN_OLD_PIN_PRIVATE_OFF_ONLY',flush=True)
    inv=json.loads(read(INV,65536)); need(inv.get('result')=='PASS_SIX_EFFECTIVE_INVOKERS' and inv.get('effectiveEdges')==6 and inv.get('productEnabled') is False and inv.get('productionEnabled') is False,'A3X_RECEIPT')
    need(hashlib.sha256(read(a['RELEASE'],16384)).hexdigest()==a['PIN'],'A3V_RELEASE_PIN')
    q=json.loads(fetch(REQ,REQPIN)); shape(q)
    need(q['options']=={'machineType':'E2_STANDARD_2','diskSizeGb':'100','logging':'CLOUD_LOGGING_ONLY','requestedVerifyOption':'VERIFIED','volumes':[{'name':'a4b-proof','path':'/a4b-proof'}]},'BUILD_OPTIONS')
    need(q['tags']==['oldx-a4b-four-role-websocket-remediation-once'],'BUILD_TAG_SCOPE')
    for role in NAMES:
        step=next(x for x in q['steps'] if x['id']=='a4b-prepare-'+role)
        need(all(v in step['script'] for v in PINS[role][:2]),'RECIPE_CONTEXT_PINS')
    print('A4B_LOCAL_PINS_AND_RECIPE=PASS',flush=True)
    token=b['access_token']()
    def call(m,h,p,d=None): return rec['transport'](token,m,h,p,d)
    def check(h,p,permissions):
        code,d=call('POST',h,p,{'permissions':permissions})
        need(code==200 and set(d.get('permissions',[]))==set(permissions),'SUBMITTER_ACCESS_UNVERIFIED')
    check('cloudresourcemanager.googleapis.com','/v1/projects/oldx-staging:testIamPermissions',['cloudbuild.builds.create','cloudbuild.builds.get','serviceusage.services.use'])
    check('iam.googleapis.com','/v1/'+BUILDER+':testIamPermissions',['iam.serviceAccounts.actAs'])
    code,d=call('GET','iam.googleapis.com','/v1/'+BUILDER+'?fields=email,projectId,disabled')
    need(code==200 and d.get('email')==SA and d.get('projectId')==PROJECT and d.get('disabled',False) is False,'BUILDER_IDENTITY')
    targets=[('//artifactregistry.googleapis.com/'+REPO,p) for p in ('artifactregistry.repositories.uploadArtifacts','artifactregistry.repositories.downloadArtifacts','artifactregistry.tags.create','artifactregistry.tags.get')]
    targets.append(('//cloudresourcemanager.googleapis.com/projects/oldx-staging','logging.logEntries.create'))
    for resource,permission in targets:
        t={'principal':SA,'fullResourceName':resource,'permission':permission}
        code,d=call('POST',a['IAM_HOST'],a['IAM_PATH'],{'accessTuple':t})
        state=a['state'](code,d,t)
        print('A4B_BUILDER_'+permission+'='+state,flush=True)
        if code!=200: print('A4B_BUILDER_ERROR='+json.dumps(rec['sanitized'](code,d),sort_keys=True),flush=True)
        need(state=='CAN_ACCESS','BUILDER_ACCESS_UNVERIFIED')
    for role,n in NAMES.items():
        code,d=call('GET','artifactregistry.googleapis.com',tagpath(n))
        need(code==404 and d.get('error',{}).get('status')=='NOT_FOUND','CANDIDATE_TAG_OCCUPIED_OR_UNKNOWN')
        print('A4B_TAG_'+role.upper()+'=ABSENT',flush=True)
    print('A4B_BUILD_PREFLIGHT=PASS',flush=True)
    OUT.mkdir(mode=0o700); save(OUT/'intent.json',{'requestSha256':REQPIN,'source':SRC,'images':IMAGES,'maxSubmitPosts':1})
    print('A4B_ONE_SHOT=CONSUMED',flush=True)
    code,op=call('POST','cloudbuild.googleapis.com',BUILD_PATH,q)
    save(OUT/'submit-response.json',{'http':code,'response':op})
    need(code==200,'BUILD_SUBMIT_UNCONFIRMED_NO_RETRY')
    meta=op.get('metadata',{}); job=meta.get('build',{}).get('id') or op.get('response',{}).get('id')
    need(isinstance(job,str) and re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',job),'BUILD_ID_UNAVAILABLE_NO_RETRY')
    save(OUT/'job.json',{'id':job,'requestSha256':REQPIN})
    print('A4B_BUILD_ID='+job,flush=True)
    deadline=time.monotonic()+5460; last=None; refreshed=time.monotonic()
    while True:
        need(time.monotonic()<deadline,'BUILD_PENDING_NO_RETRY')
        if time.monotonic()-refreshed>600: token=b['access_token'](); refreshed=time.monotonic()
        code,d=call('GET','cloudbuild.googleapis.com',BUILD_PATH+'/'+job)
        need(code==200 and d.get('id')==job,'BUILD_READ_UNCERTAIN_NO_RETRY')
        status=d.get('status')
        if status!=last: print('A4B_BUILD_STATUS='+str(status),flush=True); last=status
        if status in ('SUCCESS','FAILURE','INTERNAL_ERROR','TIMEOUT','CANCELLED','EXPIRED'): break
        need(status in ('PENDING','QUEUED','WORKING'),'BUILD_STATUS_UNKNOWN')
        time.sleep(30)
    save(OUT/'terminal.json',d)
    need(status=='SUCCESS','BUILD_TERMINAL_NOT_SUCCESS')
    need(d.get('serviceAccount')==BUILDER and d.get('source',{}).get('gitSource',{}).get('revision')==SRC and d.get('images')==IMAGES and [s.get('id') for s in d.get('steps',[])]==[s['id'] for s in q['steps']] and all(s.get('status')=='SUCCESS' for s in d['steps']),'BUILD_TERMINAL_SCOPE')
    results=d.get('results',{}).get('images',[])
    need(len(results)==4 and {x.get('name') for x in results}==set(IMAGES),'BUILD_OUTPUT_SCOPE')
    rows=[]
    for role,n in NAMES.items():
        tag=IMAGES[list(NAMES).index(role)]; x=next(x for x in results if x['name']==tag); digest=x.get('digest')
        need(isinstance(digest,str) and re.fullmatch('sha256:[a-f0-9]{64}',digest),'BUILD_OUTPUT_DIGEST')
        code,t=call('GET','artifactregistry.googleapis.com',tagpath(n))
        need(code==200 and urllib.parse.unquote(t.get('version','')).endswith('/versions/'+digest),'REGISTRY_TAG_READBACK_UNVERIFIED')
        rows.append({'role':role,'digest':digest,'tag':tag}); print('A4B_'+role.upper()+'_DIGEST='+digest,flush=True)
    save(OUT/'build-summary.json',{'job':job,'source':SRC,'requestSha256':REQPIN,'images':rows,'result':'BUILD_PUBLICATION_REPORTED','independentProvenanceVerified':False,'scansComplete':False,'productEnabled':False,'productionEnabled':False})
    print('A4B_BUILD_PUBLICATION=PASS_REPORTED; PROVENANCE_AND_SCANS_PENDING; PRODUCT=OFF; PRODUCTION=OFF',flush=True)
if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e); print('A4B_STOP='+(s if re.fullmatch('[A-Z][A-Z0-9_]{2,100}',s) else 'LOCAL_OR_API_UNCERTAIN')+'; NO_AUTO_RETRY',flush=True); sys.exit(1)
