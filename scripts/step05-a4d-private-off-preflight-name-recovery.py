#!/usr/bin/env python3
"""A4D exact four-image private OFF deployment preflight, no cloud writes."""
import copy,hashlib,json,os,pathlib,re,stat,sys,urllib.request
from datetime import datetime,timezone,timedelta
P=pathlib.Path('/root/.local/state')
OUT=P/'oldx-a4d-private-off-deploy-preflight-name-recovery-20261205'
SCAN=P/'oldx-a4c-four-custody-scans-20261205'
SIGNED=P/'oldx-a4c-four-signed-recovery-20261205'
A3X=P/'oldx-a3x-invoker-batch-20261205'
ROOT='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/'
BASE='6b7aa7f6835d73a31a9cf1568302631bfa1e9748/scripts/step05-post-a3o-private-off-health-once.py'
BASEPIN='ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b'
INV='eddd99f9933b1ced79abe7cde4b7e9a68d342424/scripts/step05-a3x-six-private-invokers-once.py'
SOURCE='f696ca0ed451da2b2341fa91f4052d03e95167ae'
JOB='ad99809a-2cd6-4d1b-b232-2d40dfbf6552'
DB='2026-12-05T06:20:24+00:00'
NEW={'mediator':'1089bd079d7b835e56f96b22e58f10f3edab47e37060d087e5818d9efa259230','backend':'0ec50fc9510791e1462d190923b6743eeda549df9e7488babf0ddea1ad400ce5','reader':'c24812088f162f3843c4593ae063ac29036b8fc9c551229e1cdecf3afecfe9d3','gateway':'95230eb89ef24fae569116c1dcf73050921f37d4055b5b759444857d797348f5'}
ORDER=('reader','backend','gateway','mediator')
APPROVAL='--owner-approved-a4d-private-off-preflight-only'
def h(b): return hashlib.sha256(b).hexdigest()
def need(ok,label):
    if not ok: raise ValueError(label)
def read(path,limit=64*1024*1024):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=limit,'PRIVATE_EVIDENCE')
        b=f.read(limit+1); need(len(b)==st.st_size,'EVIDENCE_SIZE'); return b
def load(path,pin):
    b=urllib.request.urlopen(ROOT+path,timeout=30).read(65537)
    need(0<len(b)<=65536 and h(b)==pin,'HELPER_PIN')
    n={'__name__':'_verified'};exec(compile(b,'pinned','exec'),n);return n
def save(path,obj):
    with path.open('xb') as f:
        f.write(json.dumps(obj,sort_keys=True,separators=(',',':')).encode());f.flush();os.fsync(f.fileno())
def containers_equivalent(template,revision):
    if not isinstance(template,list) or not isinstance(revision,list) or len(template)!=1 or len(revision)!=1: return False
    a,b=template[0],revision[0]
    if not isinstance(a,dict) or not isinstance(b,dict): return False
    if a==b: return True
    if a.get('name') not in (None,''): return False
    name=b.get('name')
    if not isinstance(name,str) or not re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',name): return False
    return {k:v for k,v in a.items() if k!='name'}=={k:v for k,v in b.items() if k!='name'} and not a.get('dependsOn') and not b.get('dependsOn')
def selftest():
    a={'image':'pinned','env':[{'name':'OFF','value':'false'}]}
    b={**a,'name':'generated-1'}
    need(containers_equivalent([a],[b]),'SELFTEST_GENERATED_NAME')
    need(containers_equivalent([a],[a]),'SELFTEST_EXACT')
    need(not containers_equivalent([{**a,'name':'explicit'}],[b]),'SELFTEST_EXPLICIT_DRIFT')
    need(not containers_equivalent([a],[{**b,'image':'changed'}]),'SELFTEST_IMAGE_DRIFT')
    need(not containers_equivalent([a],[{**b,'env':[]}]),'SELFTEST_ENV_DRIFT')
    need(not containers_equivalent([a],[b,b]),'SELFTEST_SIDECAR')
    need(not containers_equivalent([a],[{**b,'name':'bad/name'}]),'SELFTEST_INVALID_NAME')
    need(not containers_equivalent([{**a,'dependsOn':['other']}],[{**b,'dependsOn':['other']}]),'SELFTEST_DEPENDENCY')
    print('A4D_NAME_NORMALIZATION_SELFTEST=PASS_8',flush=True)
def main():
    need(os.geteuid()==0 and not sys.flags.optimize and sys.argv[1:]==[APPROVAL],'OWNER_SCOPE')
    os.umask(0o077);os.chdir('/')
    need(not os.path.lexists(OUT),'PREFLIGHT_ALREADY_EXISTS')
    selftest()
    now=datetime.now(timezone.utc)
    need(timedelta(0)<=now-datetime.fromisoformat(DB)<=timedelta(days=2),'SCAN_EVIDENCE_AGE')
    for role,d in NEW.items():
        w=SCAN/role; q=SIGNED/role; s=json.loads(read(w/'scan-summary.json',65536))
        gr=read(w/'image.grype.json'); sb=read(w/'image.syft.json'); r=json.loads(read(q/'signed-verified.json',65536))
        need(s['digest']=='sha256:'+d and s['dbBuilt']==DB and s['grypeSha256']==h(gr) and s['sbomSha256']==h(sb) and s['criticalOrWebsocketMatches']==0 and s['websocketVersionMatch'] is True and s['severity'].get('Critical',0)==0 and s['severity'].get('High')==18 and s['severity'].get('Unknown')==1,'SCAN_BINDING')
        need(r['role']==role and r['job']==JOB and r['digest']=='sha256:'+d and r['manifestSha256']==h(read(q/'manifest.json',262144))==d and r['envelopeSha256']==h(read(q/'provenance.json')) and set(r['checks'])=={'SCHEMA','SUBJECT','BUILDER','JOB','MODE','CONFIG','STEPS','OPTIONS','RESOLVED','SOURCE','DEPENDENCIES'} and all(v is True for v in r['checks'].values()),'SIGNED_BINDING')
        c=json.loads(read(w/'custody-verified.json',65536))
        need(c['digest']=='sha256:'+d and c['sourceRevision']==SOURCE and c['configDigest']==r['configDigest'],'CUSTODY_BINDING')
    print('A4D_RETAINED_FOUR_EVIDENCE=PASS_NO_RESCAN',flush=True)
    prior=json.loads(read(A3X/'summary.json',65536))
    need(prior['result']=='PASS_SIX_EFFECTIVE_INVOKERS' and prior['effectiveEdges']==6 and prior['productEnabled'] is False and prior['productionEnabled'] is False,'A3X_RECEIPT')
    b=load(BASE,BASEPIN); x=load(INV,'befd245ac45791d74beb7977cc27f581646a1874368b0e510d4d4b15d37ae759')
    api=b['Transport'](b['access_token']())
    def get(path):
        code,d=api('GET','run.googleapis.com',path,None,45);need(code==200,'READ_HTTP_'+str(code));return d
    OUT.mkdir(mode=0o700)
    results=[]
    for role in ORDER:
        path=x['path'](role)
        old=get(path); snap=x['snapshot'](role,old)
        policy=get(x['policy_path'](role))
        bindings,audit=b['policy_contents'](policy)
        expected=sorted(x['member'](r) for r in x['TARGETS'].get(role,()))
        want=[{'role':'roles/run.invoker','members':expected}] if expected else []
        need(bindings==want,'DIRECT_POLICY_DRIFT_'+role.upper())
        oldrev=snap[2]; revision=get(path+'/revisions/'+oldrev)
        need(revision.get('name','').rsplit('/',1)[-1]==oldrev and containers_equivalent(old['template']['containers'],revision.get('containers')) and revision.get('serviceAccount')==old['template']['serviceAccount'] and any(c.get('type')=='Ready' and c.get('state')=='CONDITION_SUCCEEDED' for c in revision.get('conditions',[])),'ROLLBACK_REVISION_UNVERIFIED_'+role.upper())
        print('A4D_'+role.upper()+'_CONTAINER_NAME_NORMALIZATION=PASS',flush=True)
        name=x['ROLES'][role][2]+'-a4d-20261205'
        need(len(name)<=63,'REVISION_NAME_LIMIT')
        code,_=api('GET','run.googleapis.com',path+'/revisions/'+name,None,45)
        need(code==404,'CANDIDATE_REVISION_OCCUPIED_OR_UNKNOWN')
        need(isinstance(old.get('etag'),str) and bool(old['etag']),'SERVICE_ETAG')
        c=copy.deepcopy(old['template']['containers'][0]); image=x['REGISTRY']+x['ROLES'][role][3]+'@sha256:'+NEW[role]
        c['image']=image;c['startupProbe']['httpGet']['path']='/health'
        body={'name':old['name'],'etag':old['etag'],'template':{'containers':[c],'revision':name},'traffic':[{'type':'TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION','revision':oldrev,'percent':100}]}
        save(OUT/(role+'-before.json'),old);save(OUT/(role+'-policy.json'),policy);save(OUT/(role+'-rollback-revision.json'),revision);save(OUT/(role+'-candidate-plan.json'),body)
        results.append({'role':role,'uid':snap[0],'generation':snap[1],'previousRevision':oldrev,'candidateRevision':name,'digest':'sha256:'+NEW[role],'directInvokerCount':len(expected)})
        print('A4D_'+role.upper()+'_PRIVATE_OFF_AND_ROLLBACK=PASS',flush=True)
        print('A4D_'+role.upper()+'_PLAN=CREATE_NO_TRAFFIC; OLD_REVISION='+oldrev,flush=True)
    save(OUT/'summary.json',{'result':'PASS_FOUR_PRIVATE_OFF_PREFLIGHT','checkedAt':now.isoformat(),'source':SOURCE,'job':JOB,'roles':results,'cloudWrites':0,'productEnabled':False,'productionEnabled':False})
    print('A4D_DEPLOY_PREFLIGHT=PASS_4_OF_4; CLOUD_WRITES=0; PRODUCT=OFF; PRODUCTION=OFF',flush=True)
if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('A4D_PREFLIGHT_STOP='+(s if re.fullmatch('[A-Z][A-Z0-9_]{2,160}',s) else 'LOCAL_OR_API_EVIDENCE_UNAVAILABLE')+'; NO_AUTO_RETRY',flush=True);sys.exit(1)
