"""One Auth initialization after 7668866311. Reuse the pinned owner's recovery and journal."""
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


class AuthRun(Run):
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


def main():
    require(len(sys.argv)==2 and sys.stdin.isatty() and sys.stdout.isatty())
    paths=[p for p in Path.home().glob('step05-review-*/owner.json') if not p.is_symlink() and sha(p)==base['PIN']]
    require(len(paths)==1)
    path=paths[0]
    prior=path.parent/'setup'/'continue-7668508242'
    folder=prior/'auth-7668866311'
    record=read(path)
    account,session=base['m']['sdk'](sys.argv[1])
    require(account==record['operator'])
    old,relink,pairs,receipts=retained(prior,record)
    recovery=Run(session,prior,old)
    if folder.exists():
        with path.open('rb') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            require(input('Existing attempt. Recovery only after all other processes exit. Type RECOVER: ')=='RECOVER')
            if read(folder/'approval.json')['relink']:
                recovery=Run(session,folder,dict(old,alert='Step05-7668866311'))
            recovery.recover()
        return
    expiry=dt.datetime.fromisoformat(old['recoveryExpiry'])
    require(now()+dt.timedelta(minutes=45)<expiry)
    print('Yasmin only. Original recovery ends',old['recoveryExpiry'],'UTC. No extension.')
    print('Confirm exclusive control, prior writes settled, cumulative gross USD below 12, USD 3 reserve,')
    print('USD 15 ceiling, trial only, same conversion, recovery available now. No paid upgrade.')
    if not relink:
        print('Retain original billing and active alert',old['alert'],'with continuous stop and recovery coverage.')
        require(input('Only if safe and old process paused at UNLINK, approve by typing RETAIN AND HANDOFF: ')=='RETAIN AND HANDOFF')
        print('In the original UNLINK prompt type HANDOFF. This declines unlink and exits with HOLD.')
        print('If this handoff stops, use the original pinned continuation for guarded recovery immediately.')
        require(input('After the original process has exited, type EXITED here: ')=='EXITED')
    with path.open('rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(sha(path)==base['PIN'] and not folder.exists())
        require((prior/'unlinked').is_file()==relink and (prior/'unlink.intent').exists()==relink)
        require(not any((prior/f).exists() for f in ('auth.intent','auth.response','auth.verified','completed')))
        start=now().replace(microsecond=0)
        end=start+dt.timedelta(minutes=30)
        require(end+dt.timedelta(minutes=15)<expiry)
        row=old['requests'][-1]
        link=old['requests'][0]
        alert='Step05-7668866311' if relink else old['alert']
        scope=dict(actor=account,project=P,number=N,prior=digest(old),receipts=receipts,script=sha(HERE),
                   start=start.isoformat(),end=end.isoformat(),recoveryExpiry=old['recoveryExpiry'],
                   recovery=old['unlink'],alert=alert,relink=relink,billing=link if relink else 'retain existing',
                   header=HEADER,initializeOnce=INIT,verify=[row['read'],*PROVIDERS,'direct IAM'],
                   budget=old['budget'],grossINR=old['grossINR'],users=0)
        if not relink:
            scope['handoff']='RETAIN AND HANDOFF'
        print(json.dumps(scope,indent=2))
        print('One empty Auth initialization only. Quarantine on failure. No IAM edits, users or activation.')
        phrase=('RELINK AND AUTH ' if relink else 'RETAIN AND AUTH ')+digest(scope)[:16]
        require(input('Authorize this scope and immediate guarded recovery by typing '+phrase+' : ')==phrase)
        require(start<=now()<start+dt.timedelta(minutes=10))
        folder.mkdir(mode=0o700)
        save(folder/'approval.json',dict(scope,phrase=phrase))
        packet=dict(old,utc=[start.isoformat()]+[end.isoformat()]*4,alert=alert)
        run=AuthRun(session,folder,packet)
        run.seen=pairs
        if relink:
            recovery=run
        try:
            from google.auth.transport.requests import AuthorizedSession
            run.auth_session=AuthorizedSession(session.credentials.with_quota_project(P),max_refresh_attempts=0)
            run.auth_session.trust_env=False
            run.label='billing-guard'
            state=run.call(BILL)
            if relink:
                require(not state.get('billingAccountName') and not state.get('billingEnabled'))
                run.gate(1)
                save(folder/'link.intent',link)
                result=run.call(BILL,'PUT',link['body'])
                save(folder/'link.response',result)
                state=run.confirm(link,result)
                print('Create only',alert,'monthly project gross INR',old['grossINR'][1],
                      'exclude credits, actual 50%/100%, owner email.')
                require(input('After review type ALERT VERIFIED: ')=='ALERT VERIFIED')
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
