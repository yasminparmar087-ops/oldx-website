"""One Auth initialization after 7669111159. Reuse the pinned owner's recovery and journal."""
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys

HERE=Path(__file__).resolve()
BASE=HERE.with_name('continue-7668508242.py')
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

if not BASE.exists():
    BASE=HERE.with_name('step05-mvp-setup.py')
if (sha(BASE)!='b9d0ecb2e8de7ef962ca4ed880833b360057767d2a7bd0d58d1e3c57a8378985' or
    sha(HERE.with_name('step05-mvp-owner-record.py'))!='124100ec0b8f67a2c2bcbcd7110877b621e118160c8530b758b9eac1b9399016'):
    sys.exit('HOLD pinned setup files required')
base=runpy.run_path(str(BASE))
Run,require,save,digest,now,P,N,BILL=[base[k] for k in ('Run','require','save','digest','now','P','N','BILL')]
ADMIN='https://identitytoolkit.googleapis.com/admin/v2/projects/'+P
INIT=base['AUTH']+'/identityPlatform:initializeAuth'
PROVIDERS=('defaultSupportedIdpConfigs','oauthIdpConfigs','inboundSamlConfigs')
HEADER={'x-goog-user-project':P}


def read(path):
    require(path.is_file() and not path.is_symlink())
    return json.loads(path.read_bytes())


def retained(folder,record):
    packet=read(folder/'consent.json')
    evidence=base['resume_checkpoint'](folder.parent,record)
    require(packet==base['remainder'](record,dt.datetime.fromisoformat(packet['utc'][0]),
                                      base['Decimal'](evidence['priorRate']),evidence))
    approval=read(folder/'approval.json')
    require(approval['sha256']==digest(packet) and
            approval['phrase']=='APPROVE REMAINDER 7668508242 AND RECOVERY '+digest(packet)[:16])
    require(read(folder/'alert.json')['name']==packet['alert'])
    require(not any((folder/f).exists() for f in ('completed','auth.intent','auth.response','auth.verified')))
    ids=set(evidence['accounts'].values())
    receipts={}
    for row in packet['requests'][:-1]:
        name=row['name']
        require(read(folder/(name+'.intent'))==row)
        obj=read(folder/(name+'.verified'))
        base['verify'](row,obj)
        if row['url']==base['IAM']:
            uid=base['account_uid'](row,obj)
            require(uid==base['account_uid'](row,read(folder/(name+'.response'))))
            ids.add(uid)
        receipts[name]=digest(obj)
    require(len(ids)==6 and len(receipts)==14 and read(folder/'version.json')['state']=='ENABLED')
    policy=read(folder/'before-network.json')
    pairs=base['classify'](policy,packet['actor'])
    require(all(pair in pairs for pair in evidence['pairs']) and policy.get('auditConfigs',[])==evidence['audit'])
    auth=packet['requests'][-1]
    require(auth['name']=='auth' and auth['url']==INIT and auth['read']==ADMIN+'/config')
    relink=(folder/'unlinked').is_file()
    if relink:
        result=read(folder/'unlinked')
        require(read(folder/'unlink.intent')==packet['unlink'] and result.get('projectId')==P
                and not result.get('billingAccountName') and not result.get('billingEnabled'))
    else:
        require(not (folder/'unlink.intent').exists())
    return packet,relink,pairs,digest(receipts)


PREVIOUS='400e2a4e450496f155c38528f4ca9bc21b8d2b5d8b15b40cbc22149bb2d7998e'
RULES=['roles/firebaserules.system','serviceAccount:service-'+N+'@firebase-rules.iam.gserviceaccount.com']
IDENTITY=['roles/identitytoolkit.serviceAgent','serviceAccount:service-'+N+'@gcp-sa-identitytoolkit.iam.gserviceaccount.com']


def direct(policy,actor,retained,prior):
    # Only the exact unconditional Rules pair is additional to the pinned setup classifier.
    bindings=policy['bindings']
    expected={'role':RULES[0],'members':[RULES[1]]}
    require(bindings.count(expected)==1 and all(b['members'] for b in bindings))
    rest=dict(policy,bindings=[b for b in bindings if b!=expected])
    pairs=sorted(base['classify'](rest,actor)+[RULES])
    require('correction' in retained and policy.get('auditConfigs',[])==retained['audit'])
    require(all(pair in pairs for pair in prior))
    require(all(pair in prior or pair==RULES or base['LAZY'].get(pair[0])==pair[1] for pair in pairs))
    print('IAM_RULES_EXACT_MATCH',len(pairs),'direct pairs. Effective isolation remains gated.')
    return pairs


def held_attempt(prior):
    folder=prior/'auth-7668866311'
    require(folder.is_dir() and not folder.is_symlink())
    allowed={'approval.json','billing.verified','before-auth.json'}
    require({f.name for f in folder.iterdir()}==allowed)
    approval=read(folder/'approval.json')
    scope=approval['scope']
    require(scope['script']==PREVIOUS and scope['relink'] is False and scope['initializeOnce']==INIT
            and scope['header']==HEADER and approval['phrase']=='RETAIN AND AUTH '+digest(scope)[:16])
    require(not (prior/'unlink.intent').exists() and not (prior/'unlinked').exists())
    return digest({f:sha(folder/f) for f in allowed})


def acquire(lock,prior,folder):
    flags=fcntl.LOCK_EX|fcntl.LOCK_NB
    try:
        fcntl.flock(lock,flags)
        return 'already exited'
    except BlockingIOError:
        if folder.exists() or not (prior/'auth-7668866311'/'before-auth.json').is_file():
            raise
    # Local inspection only. Never release another process's lock or change its journal.
    pin=held_attempt(prior)
    packet=read(prior/'consent.json')
    require(now()+dt.timedelta(minutes=45)<dt.datetime.fromisoformat(packet['recoveryExpiry']))
    print('Only if the previous a4fd333 process is paused at UNLINK after HOLD before-auth,')
    print('confirm exclusive ownership, no pending work, active',packet['alert'],'and same billing.')
    print('Gross spend below USD 12, USD 3 reserve, trial only. Keep original recovery until',packet['recoveryExpiry'])
    require(input('To retain billing and transfer recovery type RETAIN AND HANDOFF: ')=='RETAIN AND HANDOFF')
    print('At the previous UNLINK prompt enter HANDOFF. Expected HOLD exits without unlink.')
    require(input('Only after the previous process exits type EXITED here: ')=='EXITED')
    fcntl.flock(lock,flags)
    require(not folder.exists() and held_attempt(prior)==pin)
    return 'RETAIN AND HANDOFF, prior exited'


class AuthRun(Run):
    def agents(self,tag):
        self.label=tag
        policy=self.policy()
        save(self.folder/(tag+'.json'),policy)
        self.seen=direct(policy,self.packet['actor'],self.packet['retained'],self.seen)


    def auth_request(self,url,method,timeout):
        require((method=='POST' and url==INIT) or
                (method=='GET' and url in [ADMIN+'/'+s for s in ('config',*PROVIDERS)]))
        return self.auth_session.request(method,url,headers=HEADER.copy(),timeout=timeout,allow_redirects=False)

    def call(self,url,method='GET',body=None,absent=False,timeout=25):
        if not url.startswith('https://identitytoolkit.googleapis.com/'):
            return super().call(url,method,body,absent,timeout)
        require(not body and not absent)
        res=self.auth_request(url,method,timeout)
        if res.status_code not in (200,204):
            print('HTTP',res.status_code,self.label)
            if method=='GET':
                raise base['ReadStatus'](res.status_code)
            raise ValueError()
        return res.json() if res.content else {}

    def initialize(self,row):
        self.label='auth-absence'
        self.gate(3)
        res=self.auth_request(row['read'],'GET',25)
        error=res.json().get('error',{})
        if res.status_code!=404 or error.get('status')!='NOT_FOUND' or error.get('message')!='CONFIGURATION_NOT_FOUND':
            print('HOLD Auth absence not confirmed',res.status_code)
            raise ValueError()
        self.label='auth-initialize'
        self.gate(3)
        save(self.folder/'auth.intent',dict(row,headers=HEADER))
        result=self.call(INIT,'POST')
        save(self.folder/'auth.response',result)
        require(result=={})
        self.label='auth-config'
        config=self.confirm(row,result)
        require(isinstance(config.get('signIn',{}),dict) and not config.get('multiTenant',{}).get('allowTenants'))
        for collection in PROVIDERS:
            self.label=collection
            page=self.observe(row,ADMIN+'/'+collection)
            require(isinstance(page,dict) and not page.get('nextPageToken'))
            for key,items in page.items():
                if key!='nextPageToken':
                    require(isinstance(items,list) and all(item.get('enabled',False) is False for item in items))
        save(self.folder/'auth.verified',dict(configDigest=digest(config),localAndFederatedClosed=True))
        self.agents('final-agents')
        self.gate(3)
        require(input('Confirm alert active and ongoing cost/stop coverage. Type MONITORED: ')=='MONITORED')
        self.gate(3)
        save(self.folder/'completed',dict(utc=now().isoformat()))
        print('AUTH_CLOSED FINAL_DIRECT_IAM_MATCH SETUP_RECORDED',
              digest({f.name:sha(f) for f in self.folder.iterdir() if f.is_file()}),
              'Effective access and release gated. Product and Production OFF.')


def recovery_target(session,prior,folder,old,receipts):
    approval=read(folder/'approval.json')
    scope=approval.get('scope')
    if scope is None:  # e8d8aee stored the scope fields alongside the phrase
        scope={k:v for k,v in approval.items() if k!='phrase'}
    require(isinstance(scope,dict) and type(scope.get('relink')) is bool)
    relink=scope['relink']
    require(approval['phrase']==('RELINK AND AUTH ' if relink else 'RETAIN AND AUTH ')+digest(scope)[:16])
    require(scope['actor']==old['actor'] and scope['project']==P and scope['number']==N
            and scope['prior']==digest(old) and scope['receipts']==receipts
            and scope['recovery']==old['unlink'] and scope['recoveryExpiry']==old['recoveryExpiry']
            and scope['script'] in (sha(HERE),PREVIOUS,'00ed465d190d1ba9692f16312ded5677a7bddd77a2a056f46ed0def6aadc79ed'))
    target=folder if relink else prior
    alert='Step05-7668866311' if relink else old['alert']
    require(scope['alert']==alert and scope['billing']==(old['requests'][0] if relink else 'retain existing'))
    if (target/'link.intent').exists():
        require(read(target/'link.intent')==old['requests'][0])
    return Run(session,target,dict(old,alert=alert))


def main():
    require(len(sys.argv)==2 and sys.stdin.isatty() and sys.stdout.isatty())
    paths=[p for p in Path.home().glob('step05-review-*/owner.json') if not p.is_symlink() and sha(p)==base['PIN']]
    require(len(paths)==1)
    path=paths[0]
    prior=path.parent/'setup'/'continue-7668508242'
    folder=prior/'auth-7669111159'
    with path.open('rb') as lock:
        handoff=acquire(lock,prior,folder)
        data=lock.read()
        require(hashlib.sha256(data).hexdigest()==base['PIN'])
        record=json.loads(data)
        old,relink,pairs,receipts=retained(prior,record)
        account,session=base['m']['sdk'](sys.argv[1])
        require(account==record['operator'])
        recovery=Run(session,prior,old)
        if folder.exists():
            require(folder.is_dir() and not folder.is_symlink())
            recovery=recovery_target(session,prior,folder,old,receipts)
            require(input('Existing Auth attempt. Guarded recovery only. Type RECOVER: ')=='RECOVER')
            recovery.recover()
            return
        require(not relink and not (prior/'unlink.intent').exists())
        previous=prior/'auth-7668866311'
        held=held_attempt(prior)
        recovery_target(session,prior,previous,old,receipts)
        base['verify'](old['requests'][0],read(previous/'billing.verified'))
        pairs=direct(read(previous/'before-auth.json'),account,old['retained'],pairs)
        require(pairs==sorted(base['baseline'](account)+[RULES,
                ['roles/firestore.serviceAgent',base['PAIRS']['roles/firestore.serviceAgent']]]))
        print('PRIOR_BEFORE_AUTH_HOLD_VERIFIED. No previous Auth dispatch.')
        expiry=dt.datetime.fromisoformat(old['recoveryExpiry'])
        print('Exclusive lock held. Previous process exited. Original recovery ends',old['recoveryExpiry'],'UTC.')
        print('Confirm',old['alert'],'is active, gross spend below USD 12, USD 3 reserve, USD 15 ceiling,')
        print('trial only, no upgrade, same conversion, prior work settled and continuous recovery coverage.')
        choice=input('Type RETAIN if verified or RECOVER for original guarded recovery: ')
        if choice=='RECOVER':
            recovery.recover()
            return
        require(choice=='RETAIN')
        start=now().replace(microsecond=0)
        end=start+dt.timedelta(minutes=30)
        require(end+dt.timedelta(minutes=15)<expiry)
        row=old['requests'][-1]
        link=old['requests'][0]
        scope=dict(actor=account,project=P,number=N,prior=digest(old),receipts=receipts,script=sha(HERE),
                   start=start.isoformat(),end=end.isoformat(),recoveryExpiry=old['recoveryExpiry'],
                   recovery=old['unlink'],alert=old['alert'],relink=False,billing='retain existing',
                   header=HEADER,initializeOnce=INIT,verify=[row['read'],*PROVIDERS,'direct IAM'],
                   budget=old['budget'],grossINR=old['grossINR'],users=0,handoff=handoff,checkpoint=7669111159,
                   heldReceipt=held,rulesAgent=RULES,identityPlatformAgent=IDENTITY)
        print(json.dumps(scope,indent=2))
        print('Rules has broad data and Pub/Sub permissions. Empty synthetic scope only. Effective access stays gated.')
        print('One empty Auth initialization only. Quarantine on failure. No IAM edits, users or activation.')
        phrase='RETAIN AND AUTH '+digest(scope)[:16]
        require(input('Authorize this scope and immediate guarded recovery by typing '+phrase+' : ')==phrase)
        require(start<=now()<start+dt.timedelta(minutes=10))
        require(held_attempt(prior)==held)
        folder.mkdir(mode=0o700)
        save(folder/'approval.json',dict(scope=scope,phrase=phrase))
        packet=dict(old,utc=[start.isoformat()]+[end.isoformat()]*4)
        run=AuthRun(session,folder,packet)
        run.seen=pairs
        try:
            from google.auth.transport.requests import AuthorizedSession
            run.auth_session=AuthorizedSession(session.credentials.with_quota_project(P),max_refresh_attempts=0)
            run.auth_session.trust_env=False
            run.label='billing-guard'
            state=run.call(BILL)
            base['verify'](link,state)
            save(folder/'billing.verified',state)
            run.agents('before-auth')
            run.initialize(row)
        except BaseException as exc:
            print('HOLD',run.label,type(exc).__name__,'No Auth replay.')
            recovery.recover()
            raise SystemExit(1)


if __name__=='__main__':
    os.umask(0o077)
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        sys.exit('HOLD '+type(exc).__name__+'. Preserve receipts. Keep recovery coverage and reconcile billing immediately.')
