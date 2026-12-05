#!/usr/bin/env python3
"""A3W recovery: one approved Secret Manager enable; corrected read-only IAM queries."""
import hashlib,http.client,json,os,pathlib,re,signal,ssl,sys,time,urllib.request
P=pathlib.Path('/root/.local/state')
OLD=P/'oldx-a3w-iam-secret-metadata-20261205'
OUT=P/'oldx-a3w-api-recovery-20261205'
APPROVAL='--owner-approved-secretmanager-enable-and-readonly-recovery'
URL='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/'
A3W='bb62a319d4dc953457193d80625726c5f957e4bb/scripts/step05-a3w-iam-secret-metadata-once.py'
PIN='24f873a80270a63e91c8556406d4e370a574222c116d271ecde5a9b94406ec09'
SVC='projects/38472235077/services/secretmanager.googleapis.com'
HOST='serviceusage.googleapis.com'
PATH='/v1/'+SVC
def need(ok,label):
    if not ok: raise ValueError(label)
def load(url,pin):
    raw=urllib.request.urlopen(url,timeout=20).read(65537)
    need(0<len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==pin,'SOURCE_PIN')
    n={'__name__':'_verified'}; exec(compile(raw,'verified','exec'),n); return n
def sanitized(code,d):
    e=d.get('error',{}); e=e if isinstance(e,dict) else {}
    details=e.get('details',[]); rows=[]
    def safe(x):
        return x if isinstance(x,str) and re.fullmatch(r'[A-Za-z0-9_.:/-]{1,200}',x) else None
    for item in details if isinstance(details,list) else []:
        if isinstance(item,dict) and item.get('@type')=='type.googleapis.com/google.rpc.ErrorInfo':
            md=item.get('metadata',{}); md=md if isinstance(md,dict) else {}
            rows.append({'reason':safe(item.get('reason')),'domain':safe(item.get('domain')),'service':safe(md.get('service')),'permission':safe(md.get('permission'))})
    return {'http':code,'status':safe(e.get('status')),'errorInfo':rows}
def transport(token,method,host,path,body):
    def alarm(*_): raise TimeoutError
    old=signal.signal(signal.SIGALRM,alarm); c=None
    try:
        signal.setitimer(signal.ITIMER_REAL,25)
        c=http.client.HTTPSConnection(host,timeout=20,context=ssl.create_default_context())
        c.request(method,path,body=json.dumps(body).encode() if body is not None else None,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json','Accept':'application/json','x-goog-user-project':'oldx-staging'})
        with c.getresponse() as r:
            raw=r.read(262145); need(len(raw)<=262144,'RESPONSE_CAP')
            d=json.loads(raw); need(isinstance(d,dict),'RESPONSE_SHAPE'); return r.status,d
    finally:
        signal.setitimer(signal.ITIMER_REAL,0); signal.signal(signal.SIGALRM,old)
        if c: c.close()
def main():
    need(os.geteuid()==0 and not sys.flags.optimize and sys.argv[1:]==[APPROVAL],'ROOT_EXACT_APPROVAL')
    os.umask(0o077); os.chdir('/')
    need(not os.path.lexists(OUT),'ONE_SHOT_ALREADY_EXISTS')
    a=load(URL+A3W,PIN); read=a['read']; save=a['save']
    prior=json.loads(read(OLD/'summary.json',262144))
    need(len(prior['edges'])==6 and [x['edge'] for x in prior['edges']]==[x+'->'+y for x,y in a['EDGES']] and all(x['state']=='UNKNOWN_HTTP_403' for x in prior['edges']) and prior['secretMetadata']['status']=='UNKNOWN_HTTP_403' and prior['cloudMutationRequests']==0,'PRIOR_403_RECEIPT')
    need(hashlib.sha256(read(a['RELEASE'],16384)).hexdigest()==a['PIN'],'RELEASE_PIN')
    b=load(a['BASE'],a['BASEPIN'])
    need(sanitized(403,{'error':{'status':'PERMISSION_DENIED','details':[{'@type':'type.googleapis.com/google.rpc.ErrorInfo','reason':'USER_PROJECT_DENIED','metadata':{'secret':'never print'}}]}})=={'http':403,'status':'PERMISSION_DENIED','errorInfo':[{'reason':'USER_PROJECT_DENIED','domain':None,'service':None,'permission':None}]},'SANITIZER_TEST')
    print('A3W_RECOVERY_LOCAL_GUARD=PASS',flush=True)
    token=b['access_token']()
    OUT.mkdir(mode=0o700)
    save(OUT/'intent.json',{'service':SVC,'maxEnablePosts':1,'quotaProject':'oldx-staging','prior':'A3W_403'})
    def call(method,host,path,body=None):
        return transport(token,method,host,path,body)
    def query_edge(i,edge):
        req=a['request'](*edge)
        try:
            code,d=call('POST',a['IAM_HOST'],a['IAM_PATH'],{'accessTuple':req})
            result=a['state'](code,d,req); error=sanitized(code,d) if code!=200 else None
        except (OSError,ValueError,http.client.HTTPException):
            result='UNKNOWN_TRANSPORT_OR_SHAPE'; error=None
        row={'edge':'->'.join(edge),'state':result,'error':error}
        save(OUT/('edge-'+str(i)+'.json'),row)
        print('IAM_'+edge[0].upper()+'_TO_'+edge[1].upper()+'='+result,flush=True)
        if error: print('IAM_ERROR='+json.dumps(error,sort_keys=True),flush=True)
        return result
    edges=a['EDGES']; rows=[query_edge(1,edges[0])]
    if rows[0] in ('CAN_ACCESS','CANNOT_ACCESS','UNKNOWN_INFO','UNKNOWN_CONDITIONAL'):
        for i,edge in enumerate(edges[1:],2): rows.append(query_edge(i,edge))
    else: print('IAM_REMAINING_FIVE=NOT_RUN_DIAGNOSTIC_FAILED',flush=True)
    code,d=call('GET',HOST,PATH+'?fields=name,state')
    if code!=200: print('SECRET_API_PREFLIGHT_ERROR='+json.dumps(sanitized(code,d)),flush=True)
    need(code==200 and d.get('name')==SVC and d.get('state') in ('DISABLED','ENABLED'),'SECRET_API_PREFLIGHT_UNKNOWN')
    save(OUT/'api-before.json',d)
    attempted=False
    if d['state']=='DISABLED':
        save(OUT/'enable-intent.json',{'target':SVC,'attempt':1})
        attempted=True
        code,op=call('POST',HOST,PATH+':enable',{})
        if code!=200: print('SECRET_ENABLE_ERROR='+json.dumps(sanitized(code,op)),flush=True)
        need(code==200,'ENABLE_REQUEST_UNCONFIRMED_NO_RETRY')
        name=op.get('name')
        need(isinstance(name,str) and re.fullmatch(r'operations/[A-Za-z0-9_-]{1,200}',name),'OPERATION_NAME_UNKNOWN')
        save(OUT/'operation.json',{'name':name})
        print('SECRET_API_ENABLE_OPERATION=ACCEPTED',flush=True)
        deadline=time.monotonic()+180
        while op.get('done') is not True:
            need(time.monotonic()<deadline,'ENABLE_PENDING_NO_RETRY')
            time.sleep(5); code,op=call('GET',HOST,'/v1/'+name+'?fields=name,done,error,response(service(name,state))')
            need(code==200 and op.get('name')==name,'OPERATION_READ_UNKNOWN')
        save(OUT/'operation-terminal.json',op)
        need('error' not in op and isinstance(op.get('response'),dict),'ENABLE_OPERATION_FAILED_OR_UNKNOWN')
        code,d=call('GET',HOST,PATH+'?fields=name,state')
        need(code==200 and d.get('name')==SVC and d.get('state')=='ENABLED','ENABLE_READBACK_UNKNOWN')
    save(OUT/'api-after.json',d)
    print('SECRET_MANAGER_API=ENABLED_VERIFIED',flush=True)
    code,d=call('GET',a['SECRET_HOST'],a['SECRET_PATH'])
    sec=a['inventory'](code,d)
    save(OUT/'secret-metadata.json',{'response':d if code==200 else sanitized(code,d),'result':sec})
    print('SECRET_METADATA='+sec['status'],flush=True)
    print('SECRET_VISIBLE_COUNT='+str(sec['visibleCount']),flush=True)
    print('SECRET_NAME_HINTS='+json.dumps(sec['purposeHints'],sort_keys=True),flush=True)
    if code!=200: print('SECRET_ERROR='+json.dumps(sanitized(code,d)),flush=True)
    save(OUT/'summary.json',{'iamResults':rows,'apiEnabled':True,'enablePosts':int(attempted),'secretMetadata':sec,'secretPayloadReads':0,'iamWrites':0,'productEnabled':False,'productionEnabled':False})
    print('A3W_RECOVERY_EVIDENCE=SAVED; IAM_WRITES=0; SECRET_PAYLOAD_READS=0; PRODUCT=OFF; PRODUCTION=OFF',flush=True)
if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e); print('A3W_RECOVERY_STOP='+(s if re.fullmatch('[A-Z][A-Z0-9_]{2,100}',s) else 'LOCAL_OR_API_UNCERTAIN')+'; NO_AUTO_RETRY',flush=True); sys.exit(1)
