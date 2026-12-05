#!/usr/bin/env python3
"""A4E reconcile Reader read-only, then create three private OFF revisions with old traffic pinned."""
import copy,hashlib,json,os,pathlib,re,sys,time,urllib.request
from datetime import datetime,timezone,timedelta
P=pathlib.Path('/root/.local/state')
PRIOR=P/'oldx-a4d-private-off-deploy-preflight-name-recovery-20261205'
ORIGINAL=P/'oldx-a4e-four-private-off-no-traffic-20261205'
OUT=P/'oldx-a4e-remaining-private-off-no-traffic-20261205'
REMAINING=('backend','gateway','mediator')
URL='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/3530e6a7a7fc0e30b22387a1c08aafa21eb40a7e/scripts/step05-a4d-private-off-preflight-name-recovery.py'
PIN='e95d16b21db63dd3235b85b336f6faa5e4f7a34d3259873883a8c47aba75162c'
APPROVAL='--owner-approved-a4e-remaining-private-off-no-traffic'
OLD={'reader':'oldx-c2-kms-reader-h2ah-00001-trc','backend':'oldx-c2-backend-h2ah-00001-gv4','gateway':'oldx-c2-gateway-h2ah-a3v-20261205','mediator':'oldx-c2-mediator-h2ah-00001-cp7'}
MASK='template.containers,template.revision,traffic'
def need(ok,label):
    if not ok: raise ValueError(label)
def short(s): return s.rsplit('/',1)[-1] if isinstance(s,str) else None
def traffic_old(service,rev):
    for k in ('traffic','trafficStatuses'):
        t=service.get(k,[])
        if len(t)!=1 or short(t[0].get('revision'))!=rev or t[0].get('percent')!=100 or t[0].get('tag') or t[0].get('type')!='TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION': return False
    return True
def settings(s):
    keys=('name','uid','uri','description','labels','annotations','ingress','launchStage','binaryAuthorization','scaling','invokerIamDisabled','defaultUriDisabled','iapEnabled','multiRegionSettings','customAudiences','buildConfig','sshEnabled','deleteTime','threatDetectionEnabled')
    return {k:s.get(k) for k in keys}
def plan(old,rev,candidate,image):
    c=copy.deepcopy(old['template']['containers'][0])
    c['image']=image;c['startupProbe']['httpGet']['path']='/health'
    return {'name':old['name'],'etag':old['etag'],'template':{'containers':[c],'revision':candidate},'traffic':[{'type':'TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION','revision':rev,'percent':100}]}
def unchanged_template(old,after,body,eq):
    a=copy.deepcopy(old['template']); b=copy.deepcopy(after['template'])
    a.pop('revision',None);b.pop('revision',None)
    a['containers']=body['template']['containers']
    c=a.pop('containers');d=b.pop('containers')
    return a==b and eq(c,d)
def selftest():
    old={'name':'x','etag':'a','template':{'containers':[{'image':'old','startupProbe':{'httpGet':{'path':'/healthz','port':8080}},'env':[{'name':'OLDX_H2AH_ENABLED','value':'false'}]}],'maxInstanceRequestConcurrency':1}}
    before=copy.deepcopy(old); body=plan(old,'old','new','image@sha256:abc')
    need(old==before and body['traffic'][0]['revision']=='old' and body['traffic'][0]['percent']==100 and body['template']['containers'][0]['env']==old['template']['containers'][0]['env'],'SELFTEST_PLAN')
    t={'traffic':body['traffic'],'trafficStatuses':body['traffic']}
    need(traffic_old(t,'old') and not traffic_old(t,'new'),'SELFTEST_TRAFFIC')
    for bad in ([{'type':'TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST','percent':100}],[{**body['traffic'][0],'tag':'test'}],[{**body['traffic'][0],'percent':99}],[]):
        need(not traffic_old({'traffic':body['traffic'],'trafficStatuses':bad},'old'),'SELFTEST_TRAFFIC_REJECT')
    print('A4E_PLAN_AND_TRAFFIC_SELFTEST=PASS',flush=True)
def verify_operation(op):
    need(op.get('done') is True and 'error' not in op and isinstance(op.get('response'),dict),
         'DEPLOY_OPERATION_FAILED_OLD_TRAFFIC_RETAINED')

def verify_service(role, old, policy, body, rev, candidate, after, post_policy, same_policy, eq):
    need(same_policy(policy,post_policy,etag=True),'POST_IAM_DRIFT_'+role.upper())
    need(settings(old)==settings(after) and traffic_old(after,rev),
         'OLD_TRAFFIC_OR_SETTINGS_UNVERIFIED_'+role.upper())
    need(after.get('reconciling',False) is False
         and str(after.get('generation'))==str(after.get('observedGeneration'))
         and int(after['generation'])>int(old['generation'])
         and short(after.get('latestCreatedRevision'))==candidate
         and short(after.get('latestReadyRevision')) in (rev,candidate)
         and after.get('terminalCondition',{}).get('state')=='CONDITION_SUCCEEDED',
         'CANDIDATE_RECONCILIATION_UNVERIFIED')
    need(unchanged_template(old,after,body,eq),'POST_TEMPLATE_DRIFT')

def verify_revision(path, service, body, candidate, revision, eq):
    conditions=revision.get('conditions',[])
    ready=[c.get('state') for c in conditions if c.get('type')=='Ready']
    container_ready=[c.get('state') for c in conditions if c.get('type')=='ContainerReady']
    # Active and ResourcesAvailable are diagnostic for an untagged zero-traffic revision.
    names=(candidate,path.removeprefix('/v2/')+'/revisions/'+candidate,
           service['name']+'/revisions/'+candidate)
    need(revision.get('name') in names
         and eq(body['template']['containers'],revision.get('containers'))
         and revision.get('serviceAccount')==service['template']['serviceAccount']
         and ready==['CONDITION_SUCCEEDED'] and container_ready==['CONDITION_SUCCEEDED'],
         'NEW_REVISION_UNVERIFIED')

def main():
    need(os.geteuid()==0 and not sys.flags.optimize and sys.argv[1:]==[APPROVAL],'OWNER_SCOPE')
    os.umask(0o077);os.chdir('/')
    need(not os.path.lexists(OUT),'ONE_SHOT_EXISTS_NO_REPLAY')
    selftest()
    raw=urllib.request.urlopen(URL,timeout=30).read(65537)
    need(0<len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==PIN,'PREFLIGHT_SOURCE_PIN')
    n={'__name__':'verified_preflight'};exec(compile(raw,'verified_preflight','exec'),n)
    read=n['read']
    def getlocal(role,suffix):return json.loads(read(PRIOR/(role+'-'+suffix+'.json'),262144))
    summary=json.loads(read(PRIOR/'summary.json',65536)); now=datetime.now(timezone.utc)
    need(summary['result']=='PASS_FOUR_PRIVATE_OFF_PREFLIGHT' and summary['source']==n['SOURCE'] and summary['job']==n['JOB'] and summary['cloudWrites']==0 and summary['productEnabled'] is False and summary['productionEnabled'] is False and timedelta(0)<=now-datetime.fromisoformat(summary['checkedAt'])<=timedelta(hours=2) and timedelta(0)<=now-datetime.fromisoformat(n['DB'])<=timedelta(days=2),'PREFLIGHT_RECEIPT')
    need([r['role'] for r in summary['roles']]==list(n['ORDER'])==list(OLD),'ROLE_SCOPE')
    expected_intent={'order':list(OLD),'source':n['SOURCE'],'job':n['JOB'],'trafficPromotion':False,
                     'productEnabled':False,'productionEnabled':False}
    def original(name):
        return json.loads(read(ORIGINAL/name,262144))
    need(original('intent.json')==expected_intent
         and not os.path.lexists(ORIGINAL/'summary.json')
         and all(not os.path.lexists(ORIGINAL/role) for role in REMAINING),'ORIGINAL_JOURNAL_SCOPE')
    b=n['load'](n['BASE'],n['BASEPIN']);x=n['load'](n['INV'],'befd245ac45791d74beb7977cc27f581646a1874368b0e510d4d4b15d37ae759')
    return run(n,b,x,getlocal,summary,original,lambda: b['Transport'](b['access_token']()))

def run(n,b,x,getlocal,summary,original,connect):
    save=n['save']; eq=n['containers_equivalent']
    records={}
    for row in summary['roles']:
        role=row['role'];path=x['path'](role)
        old=getlocal(role,'before');policy=getlocal(role,'policy'); prior=getlocal(role,'rollback-revision'); body=getlocal(role,'candidate-plan')
        snap=x['snapshot'](role,old)
        rev=OLD[role];candidate=x['ROLES'][role][2]+'-a4d-20261205'
        image=x['REGISTRY']+x['ROLES'][role][3]+'@sha256:'+n['NEW'][role]
        need(row['uid']==snap[0] and row['generation']==snap[1] and row['previousRevision']==snap[2]==rev and row['candidateRevision']==candidate and row['digest']=='sha256:'+n['NEW'][role] and body==plan(old,rev,candidate,image),'SAVED_PLAN_BINDING')
        need(short(prior.get('name'))==rev and eq(old['template']['containers'],prior.get('containers')) and prior.get('serviceAccount')==old['template']['serviceAccount'] and any(c.get('type')=='Ready' and c.get('state')=='CONDITION_SUCCEEDED' for c in prior.get('conditions',[])),'ROLLBACK_BINDING')
        records[role]=(path,old,policy,prior,body,rev,candidate)
    path,old,policy,prior,body,rev,candidate=records['reader']
    need(original('reader/request.json')==body,'READER_REQUEST_BINDING')
    accepted=original('reader/operation.json')
    terminal=original('reader/terminal.json')
    need(b['operation_name'](accepted['name'])==terminal.get('name'),'READER_OPERATION_BINDING')
    verify_operation(terminal)
    retained=original('reader/after.json')
    verify_service('reader',old,policy,body,rev,candidate,retained,
                   original('reader/policy-after.json'),b['same_policy'],eq)
    api=connect()
    def get(path):
        code,d=api('GET','run.googleapis.com',path,None,45);need(code==200,'READ_HTTP_'+str(code));return d
    reader=get(path)
    reader_policy=get(x['policy_path']('reader'))
    verify_service('reader',old,policy,body,rev,candidate,reader,reader_policy,b['same_policy'],eq)
    need(reader.get('generation')==retained.get('generation')
         and reader.get('etag')==retained.get('etag'),'READER_SERVICE_DRIFT')
    reader_revision=get(path+'/revisions/'+candidate)
    verify_revision(path,reader,body,candidate,reader_revision,eq)

    def verify_rollback(path,old,prior,rev,role):
        revision=get(path+'/revisions/'+rev)
        need(revision.get('uid')==prior.get('uid') and short(revision.get('name'))==rev
             and eq(old['template']['containers'],revision.get('containers'))
             and revision.get('serviceAccount')==old['template']['serviceAccount']
             and any(c.get('type')=='Ready' and c.get('state')=='CONDITION_SUCCEEDED'
                     for c in revision.get('conditions',[])),'ROLLBACK_DRIFT_'+role.upper())

    verify_rollback(path,old,prior,rev,'reader')

    def fresh(role):
        path,old,policy,prior,body,rev,candidate=records[role]
        current=get(path);x['snapshot'](role,current)
        need(current.get('etag')==old.get('etag') and current.get('generation')==old.get('generation') and current['template']==old['template'] and settings(current)==settings(old) and current.get('traffic')==old.get('traffic'),'SERVICE_DRIFT_'+role.upper())
        need(b['same_policy'](policy,get(x['policy_path'](role)),etag=True),'IAM_DRIFT_'+role.upper())
        verify_rollback(path,old,prior,rev,role)
        code,_=api('GET','run.googleapis.com',path+'/revisions/'+candidate,None,45)
        need(code==404,'CANDIDATE_EXISTS_OR_UNKNOWN_'+role.upper())
    for role in REMAINING: fresh(role)
    print('A4E_READER_RECONCILED_AND_REMAINING_PREFLIGHT=PASS',flush=True)
    OUT.mkdir(mode=0o700)
    save(OUT/'intent.json',{'order':list(REMAINING),'source':n['SOURCE'],'job':n['JOB'],'trafficPromotion':False,'productEnabled':False,'productionEnabled':False})
    save(OUT/'reader-observed.json',{'service':reader,'policy':reader_policy,'revision':reader_revision})
    done=[]
    for role in REMAINING:
        path,old,policy,prior,body,rev,candidate=records[role]
        fresh(role)
        w=OUT/role;w.mkdir(mode=0o700);save(w/'request.json',body)
        print('A4E_'+role.upper()+'_PATCH_INTENT_SAVED',flush=True)
        code,op=api('PATCH','run.googleapis.com',path+'?updateMask='+MASK+'&allowMissing=false',body,45)
        need(code==200,'PATCH_HTTP_'+str(code)+'_NO_RETRY')
        save(w/'operation.json',op); name=b['operation_name'](op['name'])
        print('A4E_'+role.upper()+'_OPERATION_ACCEPTED',flush=True)
        deadline=time.monotonic()+360
        while op.get('done') is not True:
            need(time.monotonic()<deadline,'OPERATION_PENDING_NO_RETRY')
            time.sleep(5);op=get('/v2/'+name);need(op.get('name')==name,'OPERATION_ID_DRIFT')
        save(w/'terminal.json',op)
        after=get(path);save(w/'after.json',after)
        pp=get(x['policy_path'](role));save(w/'policy-after.json',pp)
        verify_operation(op)
        verify_service(role,old,policy,body,rev,candidate,after,pp,b['same_policy'],eq)
        new=get(path+'/revisions/'+candidate);save(w/'candidate-revision.json',new)
        verify_revision(path,after,body,candidate,new,eq)
        done.append({'role':role,'candidateRevision':candidate,'servingRevision':rev,'digest':'sha256:'+n['NEW'][role]})
        save(w/'verified.json',done[-1])
        print('A4E_'+role.upper()+'_CREATED_OLD_TRAFFIC_100=PASS',flush=True)
    save(OUT/'summary.json',{'result':'PASS_THREE_CREATED_NO_TRAFFIC','roles':done,'productEnabled':False,'productionEnabled':False,'trafficPromotion':False})
    print('A4E_DEPLOY_BATCH=PASS_3_OF_3; OLD_TRAFFIC_100; PRODUCT=OFF; PRODUCTION=OFF',flush=True)
if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('A4E_STOP='+(s if re.fullmatch('[A-Z][A-Z0-9_]{2,160}',s) else 'LOCAL_OR_API_EVIDENCE_UNAVAILABLE')+'; NO_AUTO_RETRY; RECONCILE_SAVED_INTENT',flush=True);sys.exit(1)
