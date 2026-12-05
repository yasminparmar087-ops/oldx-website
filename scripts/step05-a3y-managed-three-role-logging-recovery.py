#!/usr/bin/env python3
"""A3Y: exactly one managed three-role build after saved context and scoped permission checks."""
import hashlib,json,os,pathlib,re,subprocess,sys,time,urllib.parse,urllib.request
P=pathlib.Path('/root/.local/state')
OUT=P/'oldx-a3y-managed-three-once-20261205'
CONTEXT=P/'oldx-a3y-context-preflight-20261205/context-pins.json'
INV=P/'oldx-a3x-invoker-batch-20261205/summary.json'
ROOT='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/'
REQ=ROOT+'988c99c7437a3991bef0fdaa3cacc13c278bed54/deployment/four-role/a3y-three-role-build.request.json'
REQPIN='8ade92a22cd768305c351401ac989390078772e9352371e00f8da21352870d65'
REC=ROOT+'38a7db6a0388b227b20dc2b0a85353c6a35a65ef/scripts/step05-a3w-api-recovery-once.py'
RECPIN='2003243ee32700985a00fb6a58aef4c317c4e8d9372e116c9b6e0153c49acb1c'
SRC='b1168587a1e939f60b17de9ba5624e369b539676'
PROJECT='oldx-staging'
REGION='asia-south1'
SA='oldx-step04-build@oldx-staging.iam.gserviceaccount.com'
BUILDER='projects/oldx-staging/serviceAccounts/'+SA
REPO='projects/oldx-staging/locations/asia-south1/repositories/oldx-staging-images'
BUILD_PATH='/v1/projects/oldx-staging/locations/asia-south1/builds'
TAG='a3y-b116858-coherent-source-once'
NAMES={'mediator':'oldx-c2-mediator-h2ah','backend':'oldx-c2-backend-h2ah','reader':'oldx-c2-kms-reader'}
IMAGES=['asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/'+n+':'+TAG for n in NAMES.values()]
PINS={'mediator':('a7e509c90bd76cac8b45dd27b4ddd4d7044ee537cffd7cbe7767d29efecd589c','d3b14081568e1a3556ab4b0d301c02d8c2d1e627d62a65a8d02ed2b0d167409c',170),
'backend':('40143584f0c3a78f93251b12d1de5aec3dc339b3845553adfc3a3519c1ad94e9','528bc6af7ba4fa2a23f6fbe7df2da08043f18f4efe56c37ad4c2de7bd4bc1f4a',181),
'reader':('06182a42ca540c24d9a992f4d2b7843c1e0a108161256f001154d32cfefba85d','39a47f3cd7d5d91a0b0b448fa746604fec9e7fbe37872ba8c4c2b8cb1695a01d',0)}
APPROVAL='--owner-approved-one-managed-three-role-build'
def need(ok,label):
    if not ok: raise ValueError(label)
def fetch(url,pin):
    raw=urllib.request.urlopen(url,timeout=20).read(65537)
    need(0<len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==pin,'SOURCE_PIN')
    return raw
def context_ok(c):
    return c.get('sourceRevision')==SRC and c.get('node')=='24.22.3' and len(c.get('rows',[]))==3 and [x.get('role') for x in c['rows']]==list(NAMES) and all(x['sourceRevision']==SRC and x['inputCount']==95 and (x['provenanceSha256'],x['inventorySha256'],x['lockedPackageEntries'])==PINS[x['role']] for x in c['rows'])
def shape(q):
    need(q['source']=={'gitSource':{'url':'https://github.com/yasminparmar087-ops/oldx-website','revision':SRC}} and q['serviceAccount']==BUILDER and q['images']==IMAGES and q['options']['requestedVerifyOption']=='VERIFIED' and q['timeout']=='2400s' and q['queueTtl']=='600s','RECIPE_SCOPE')
    ids=['a3y-'+phase+'-'+role for phase in ('prepare','build') for role in NAMES]
    need([s['id'] for s in q['steps']]==ids,'STEP_SCOPE')
    for s in q['steps']:
        check=subprocess.run(['/bin/bash','-n'],input=s['script'].encode(),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
        need(check.returncode==0,'RECIPE_SHELL_SYNTAX')
def tagpath(n): return '/v1/'+REPO+'/packages/'+n+'/tags/'+TAG
def main():
    need(os.geteuid()==0 and not sys.flags.optimize and sys.argv[1:]==[APPROVAL],'ROOT_APPROVAL')
    os.umask(0o077); os.chdir('/')
    need(not os.path.lexists(OUT),'BUILD_MARKER_CONSUMED_NO_RETRY')
    rec={'__name__':'_a3y_recovery'}; exec(compile(fetch(REC,RECPIN),'recovery','exec'),rec)
    a=rec['load'](rec['URL']+rec['A3W'],rec['PIN']); b=rec['load'](a['BASE'],a['BASEPIN']); read=a['read']; save=a['save']
    need(context_ok(json.loads(read(CONTEXT,65536))),'CONTEXT_RECEIPT_MISMATCH')
    inv=json.loads(read(INV,65536)); need(inv.get('result')=='PASS_SIX_EFFECTIVE_INVOKERS' and inv.get('effectiveEdges')==6 and inv.get('productEnabled') is False and inv.get('productionEnabled') is False,'A3X_RECEIPT')
    need(hashlib.sha256(read(a['RELEASE'],16384)).hexdigest()==a['PIN'],'A3V_RELEASE_PIN')
    q=json.loads(fetch(REQ,REQPIN)); shape(q)
    print('A3Y_LOCAL_PINS_AND_RECIPE=PASS',flush=True)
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
        print('A3Y_BUILDER_'+permission+'='+state,flush=True)
        if code!=200: print('A3Y_BUILDER_ERROR='+json.dumps(rec['sanitized'](code,d),sort_keys=True),flush=True)
        need(state=='CAN_ACCESS','BUILDER_ACCESS_UNVERIFIED')
    for role,n in NAMES.items():
        code,d=call('GET','artifactregistry.googleapis.com',tagpath(n))
        need(code==404 and d.get('error',{}).get('status')=='NOT_FOUND','CANDIDATE_TAG_OCCUPIED_OR_UNKNOWN')
        print('A3Y_TAG_'+role.upper()+'=ABSENT',flush=True)
    print('A3Y_BUILD_PREFLIGHT=PASS',flush=True)
    OUT.mkdir(mode=0o700); save(OUT/'intent.json',{'requestSha256':REQPIN,'source':SRC,'images':IMAGES,'maxSubmitPosts':1})
    print('A3Y_ONE_SHOT=CONSUMED',flush=True)
    code,op=call('POST','cloudbuild.googleapis.com',BUILD_PATH,q)
    save(OUT/'submit-response.json',{'http':code,'response':op})
    need(code==200,'BUILD_SUBMIT_UNCONFIRMED_NO_RETRY')
    meta=op.get('metadata',{}); job=meta.get('build',{}).get('id') or op.get('response',{}).get('id')
    need(isinstance(job,str) and re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',job),'BUILD_ID_UNAVAILABLE_NO_RETRY')
    save(OUT/'job.json',{'id':job,'requestSha256':REQPIN})
    print('A3Y_BUILD_ID='+job,flush=True)
    deadline=time.monotonic()+3060; last=None; refreshed=time.monotonic()
    while True:
        need(time.monotonic()<deadline,'BUILD_PENDING_NO_RETRY')
        if time.monotonic()-refreshed>600: token=b['access_token'](); refreshed=time.monotonic()
        code,d=call('GET','cloudbuild.googleapis.com',BUILD_PATH+'/'+job)
        need(code==200 and d.get('id')==job,'BUILD_READ_UNCERTAIN_NO_RETRY')
        status=d.get('status')
        if status!=last: print('A3Y_BUILD_STATUS='+str(status),flush=True); last=status
        if status in ('SUCCESS','FAILURE','INTERNAL_ERROR','TIMEOUT','CANCELLED','EXPIRED'): break
        need(status in ('PENDING','QUEUED','WORKING'),'BUILD_STATUS_UNKNOWN')
        time.sleep(30)
    save(OUT/'terminal.json',d)
    need(status=='SUCCESS','BUILD_TERMINAL_NOT_SUCCESS')
    need(d.get('serviceAccount')==BUILDER and d.get('source',{}).get('gitSource',{}).get('revision')==SRC and d.get('images')==IMAGES and [s.get('id') for s in d.get('steps',[])]==[s['id'] for s in q['steps']] and all(s.get('status')=='SUCCESS' for s in d['steps']),'BUILD_TERMINAL_SCOPE')
    results=d.get('results',{}).get('images',[])
    need(len(results)==3 and {x.get('name') for x in results}==set(IMAGES),'BUILD_OUTPUT_SCOPE')
    rows=[]
    for role,n in NAMES.items():
        tag=IMAGES[list(NAMES).index(role)]; x=next(x for x in results if x['name']==tag); digest=x.get('digest')
        need(isinstance(digest,str) and re.fullmatch('sha256:[a-f0-9]{64}',digest),'BUILD_OUTPUT_DIGEST')
        code,t=call('GET','artifactregistry.googleapis.com',tagpath(n))
        need(code==200 and urllib.parse.unquote(t.get('version','')).endswith('/versions/'+digest),'REGISTRY_TAG_READBACK_UNVERIFIED')
        rows.append({'role':role,'digest':digest,'tag':tag}); print('A3Y_'+role.upper()+'_DIGEST='+digest,flush=True)
    save(OUT/'build-summary.json',{'job':job,'source':SRC,'requestSha256':REQPIN,'images':rows,'result':'BUILD_PUBLICATION_REPORTED','independentProvenanceVerified':False,'scansComplete':False,'productEnabled':False,'productionEnabled':False})
    print('A3Y_BUILD_PUBLICATION=PASS_REPORTED; PROVENANCE_AND_SCANS_PENDING; PRODUCT=OFF; PRODUCTION=OFF',flush=True)
if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e); print('A3Y_STOP='+(s if re.fullmatch('[A-Z][A-Z0-9_]{2,100}',s) else 'LOCAL_OR_API_UNCERTAIN')+'; NO_AUTO_RETRY',flush=True); sys.exit(1)
