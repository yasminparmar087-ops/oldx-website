#!/usr/bin/env python3
"""A3W: six precise IAM policy evaluations and one global secret metadata page."""
import hashlib,json,os,pathlib,re,stat,sys,urllib.request
from datetime import datetime,timezone
P=pathlib.Path('/root/.local/state')
OUT=P/'oldx-a3w-iam-secret-metadata-20261205'
RELEASE=pathlib.Path('/root/.oldx-step05-a3v-gateway-release-accepted-20261203.json')
JOURNAL=pathlib.Path('/root/.oldx-step05-a3v-private-off-health-once-20261203.jsonl')
MARKER=pathlib.Path('/root/.oldx-step05-a3v-private-off-health-once-20261203')
PIN='1585d59c375ad8cf208ffa1503f662fa9b2784502caa9f8d99602ca310806c45'
BASE='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/fe7c5c40ed1d7559f07fc77aca30ff27b1653d27/scripts/step05-post-a3o-private-off-health-once.py'
BASEPIN='ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b'
PROJECT='oldx-staging'
NUMBER='38472235077'
REGION='asia-south1'
APPROVAL='--owner-approved-a3w-readonly-six-edges-secret-metadata'
IAM_HOST='policytroubleshooter.googleapis.com'
IAM_PATH='/v3beta/iam:troubleshoot?fields=overallAccessState%2CaccessTuple'
SECRET_HOST='secretmanager.googleapis.com'
SECRET_PATH='/v1/projects/oldx-staging/secrets?pageSize=50&fields=secrets(name%2Clabels)%2CnextPageToken%2CtotalSize'
ROLES={'mediator':('oldx-c2-web-mediator','oldx-c2-mediator-h2ah'),
       'gateway':('oldx-c2-private-gateway','oldx-c2-gateway-h2ah'),
       'backend':('oldx-c2-product-backend','oldx-c2-backend-h2ah'),
       'reader':('oldx-c2-kms-reader','oldx-c2-kms-reader-h2ah')}
EDGES=(('mediator','gateway'),('gateway','backend'),('gateway','reader'),
       ('backend','reader'),('mediator','backend'),('reader','backend'))
STATES={'CAN_ACCESS','CANNOT_ACCESS','UNKNOWN_INFO','UNKNOWN_CONDITIONAL','OVERALL_ACCESS_STATE_UNSPECIFIED'}
SUMMARY=['A3V_HEALTH=PASS','A3V_EVIDENCE=SAVED','A3V_OUTCOME_CLASS=OFF_HEALTH','A3V_HTTP_STATUS=200','A3V_IAM_CLEANUP=VERIFIED','A3V_WORKFLOW_CLEANUP=VERIFIED','A3V_FORWARD_STOP=NONE','A3V_CLEANUP_STOP=NONE']
def need(ok,label):
    if not ok: raise ValueError(label)
def read(path,limit,empty=False):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o600 and (0 if empty else 1)<=s.st_size<=limit,'PRIVATE_PRIOR_EVIDENCE')
        b=f.read(limit+1); need(len(b)==s.st_size,'EVIDENCE_SIZE'); return b
def save(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_EXCL|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(json.dumps(data,sort_keys=True,separators=(',',':')).encode()); f.flush(); os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
def request(a,b):
    need((a,b) in EDGES,'EDGE_SCOPE')
    return {'principal':ROLES[a][0]+'@'+PROJECT+'.iam.gserviceaccount.com',
            'fullResourceName':'//run.googleapis.com/projects/'+PROJECT+'/locations/'+REGION+'/services/'+ROLES[b][1],
            'permission':'run.routes.invoke'}
def state(code,reply,expected):
    if code!=200: return 'UNKNOWN_HTTP_'+str(code)
    tup=reply.get('accessTuple')
    if not isinstance(tup,dict) or any(tup.get(k)!=v for k,v in expected.items()): return 'UNKNOWN_TUPLE_MISMATCH'
    val=reply.get('overallAccessState')
    return val if isinstance(val,str) and val in STATES else 'UNKNOWN_RESPONSE_STATE'
def inventory(code,reply):
    if code!=200: return {'status':'UNKNOWN_HTTP_'+str(code),'visibleCount':None,'purposeHints':None}
    entries=reply.get('secrets',[]); token=reply.get('nextPageToken','')
    need(isinstance(entries,list) and len(entries)<=50 and isinstance(token,str),'SECRET_PAGE_SHAPE')
    names=[]
    hints={'runtime_config':0,'controller_trust':0,'backend_cursor':0}
    for e in entries:
        need(isinstance(e,dict),'SECRET_ENTRY_SHAPE')
        n=e.get('name',''); need(isinstance(n,str) and re.fullmatch(r'projects/(?:oldx-staging|38472235077)/secrets/[A-Za-z0-9_-]{1,255}',n),'SECRET_SCOPE')
        names.append(n)
        # These are name-based discovery hints only, never a purpose binding.
        tag=n.rsplit('/',1)[-1].lower()
        for key,words in {'runtime_config':('runtime','config'),'controller_trust':('controller','trust','spki'),'backend_cursor':('cursor',)}.items():
            if any(w in tag for w in words): hints[key]+=1
    need(len(set(names))==len(names),'DUPLICATE_SECRET')
    total=reply.get('totalSize')
    need(total is None or type(total) is int and total>=len(names),'SECRET_TOTAL_SHAPE')
    return {'status':'PARTIAL_PAGE' if token or (total is not None and total>len(names)) else 'COMPLETE_VISIBLE_GLOBAL_PAGE',
            'visibleCount':len(names),'purposeHints':hints,'confirmedPurposeIds':0}
def selftest():
    tuples=[request(a,b) for a,b in EDGES]
    need(len({(x['principal'],x['fullResourceName']) for x in tuples})==6 and all(x['permission']=='run.routes.invoke' for x in tuples),'TEST_EDGES')
    x=tuples[0]
    for s in ('CAN_ACCESS','CANNOT_ACCESS','UNKNOWN_CONDITIONAL','UNKNOWN_INFO'):
        need(state(200,{'accessTuple':x,'overallAccessState':s},x)==s,'TEST_STATE')
    need(state(403,{},x)=='UNKNOWN_HTTP_403' and state(200,{'accessTuple':tuples[1],'overallAccessState':'CAN_ACCESS'},x)=='UNKNOWN_TUPLE_MISMATCH','TEST_UNKNOWN')
    need(inventory(200,{})['visibleCount']==0 and inventory(200,{'nextPageToken':'x'})['status']=='PARTIAL_PAGE','TEST_PAGE')
    d=inventory(200,{'secrets':[{'name':'projects/38472235077/secrets/runtime-config'}]})
    need(d['purposeHints']['runtime_config']==1 and d['confirmedPurposeIds']==0,'TEST_NO_GUESSED_BINDING')
    try: inventory(200,{'secrets':[{'name':'projects/other/secrets/x'}]})
    except ValueError: pass
    else: raise ValueError('TEST_FOREIGN_PROJECT')
    need(inventory(403,{})['visibleCount'] is None,'TEST_DENIED_NOT_EMPTY')
    print('A3W_LOCAL_SELFTEST=PASS',flush=True)
def main():
    selftest()
    need(os.geteuid()==0 and not sys.flags.optimize and sys.argv[1:]==[APPROVAL],'ROOT_EXACT_APPROVAL')
    os.umask(0o077); os.chdir('/')
    need(not os.path.lexists(OUT),'ONE_SHOT_ALREADY_EXISTS')
    need(hashlib.sha256(read(RELEASE,16384)).hexdigest()==PIN,'RELEASE_PIN')
    read(MARKER,1,empty=True)
    lines=read(JOURNAL,8*1024*1024).splitlines()
    events=[json.loads(x) for x in lines]
    need(any(e.get('event')=='ATTEMPT_OPEN' and e.get('releaseReceiptSha256')==PIN for e in events)
         and [e.get('summary') for e in events if e.get('event')=='ATTEMPT_SUMMARY']==[SUMMARY],'A3V_PASS_CLEANUP_RECEIPT_REQUIRED')
    raw=urllib.request.urlopen(BASE,timeout=20).read(65537)
    need(len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==BASEPIN,'BASELINE_PIN')
    b={'__name__':'_a3w_baseline'}; exec(compile(raw,'baseline','exec'),b)
    api=b['Transport'](b['access_token']())
    OUT.mkdir(mode=0o700)
    save(OUT/'intent.json',{'schema':'bajuto.a3w.readonly.v1','at':datetime.now(timezone.utc).isoformat(),'releaseReceiptSha256':PIN,'edges':[request(*e) for e in EDGES],'secretScope':'one global metadata-only page, max50'})
    print('A3W_ONE_SHOT=CONSUMED',flush=True)
    rows=[]
    for i,(a,c) in enumerate(EDGES):
        req=request(a,c)
        try:
            code,reply=api('POST',IAM_HOST,IAM_PATH,{'accessTuple':req},20)
            result=state(code,reply,req)
        except (b['Stop'],OSError,ValueError):
            code=None; reply={}; result='UNKNOWN_TRANSPORT'
        save(OUT/('edge-'+str(i+1)+'.json'),{'request':req,'http':code,'response':reply,'result':result})
        rows.append({'edge':a+'->'+c,'state':result})
        print('A3W_EDGE_'+a.upper()+'_TO_'+c.upper()+'='+result,flush=True)
    try:
        code,reply=api('GET',SECRET_HOST,SECRET_PATH,None,20)
        sec=inventory(code,reply)
    except (b['Stop'],OSError,ValueError):
        code=None; reply={}; sec={'status':'UNKNOWN_TRANSPORT_OR_SHAPE','visibleCount':None,'purposeHints':None}
    save(OUT/'secret-metadata.json',{'http':code,'response':reply,'result':sec})
    print('A3W_SECRET_GLOBAL_METADATA='+sec['status'],flush=True)
    print('A3W_SECRET_VISIBLE_COUNT='+str(sec['visibleCount']),flush=True)
    print('A3W_SECRET_NAME_HINTS='+json.dumps(sec['purposeHints'],sort_keys=True),flush=True)
    print('A3W_SECRET_PURPOSE_BINDINGS=UNCONFIRMED; NUMERIC_VERSIONS=NOT_QUERIED',flush=True)
    save(OUT/'summary.json',{'edges':rows,'secretMetadata':sec,'cloudMutationRequests':0,'secretPayloadRequests':0,'networkReachabilityVerified':False,'productEnabled':False,'productionEnabled':False})
    print('A3W_READONLY_EVIDENCE=SAVED; CLOUD_MUTATIONS=0; SECRET_PAYLOAD_READS=0; PRODUCT=OFF; PRODUCTION=OFF',flush=True)
    return 0
if __name__=='__main__':
    try: sys.exit(main())
    except (Exception,KeyboardInterrupt) as exc:
        s=str(exc); print('A3W_STOP='+(s if re.fullmatch('[A-Z][A-Z0-9_]{2,100}',s) else 'LOCAL_OR_API_EVIDENCE_UNAVAILABLE')+'; NO_AUTO_RETRY',flush=True); sys.exit(1)
