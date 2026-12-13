"""Verify the retained 84e8ff7 Auth attempt. No Cloud writes or initialization dispatch."""
import datetime as dt
import fcntl
import hashlib
import os
from pathlib import Path
import re
import runpy
import sys

HERE=Path(__file__).resolve()
PIN='e0be699074ee8e0e8162aca3ffbe8c44459bb7fbf6e714c9d6642aef3e2224c4'
SOURCE=HERE.with_name('auth-7669111159.py')
if not SOURCE.exists():
    SOURCE=HERE.with_name('step05-mvp-auth.py')
if hashlib.sha256(SOURCE.read_bytes()).hexdigest()!=PIN:
    sys.exit('HOLD expected 84e8ff7 Auth source')
# Reuse only the local receipt readers, classifier and SDK adapter.
a=runpy.run_path(str(SOURCE))
b=a['base']
require,read,save,digest,sha,now,P,N,BILL=[a[k] for k in ('require','read','save','digest','sha','now','P','N','BILL')]
MANAGEMENT=['roles/firebase.managementServiceAgent','serviceAccount:service-'+N+'@gcp-sa-firebase.iam.gserviceaccount.com']
IAM_READ=b['m']['CRM']+':getIamPolicy'
CONFIG=a['ADMIN']+'/config'
PROVIDERS=tuple(a['ADMIN']+'/'+name for name in a['PROVIDERS'])
FILES={'approval.json','billing.verified','before-auth.json','auth.intent','auth.response','auth.verified','final-agents.json'}


def policy_pairs(policy,old,prior):
    binding=dict(role=MANAGEMENT[0],members=[MANAGEMENT[1]])
    bindings=policy['bindings']
    require(bindings.count(binding)==1)
    rest=dict(policy,bindings=[item for item in bindings if item!=binding])
    pairs=a['direct'](rest,old['actor'],old['retained'],[p for p in prior if p!=MANAGEMENT])
    require(all(p in prior or p==a['IDENTITY'] or p[0]=='roles/cloudkms.serviceAgent' for p in pairs))
    return sorted(pairs+[MANAGEMENT])


def journal(folder):
    require(folder.is_dir() and not folder.is_symlink() and {p.name for p in folder.iterdir()}==FILES)
    require(all(not (folder/name).is_symlink() for name in FILES))
    return digest({name:sha(folder/name) for name in FILES})


def receipts(prior,record):
    old,relink,pairs,ref=a['retained'](prior,record)
    require(not relink and record['operator']==old['actor'])
    folder=prior/'auth-7669111159'
    pin=journal(folder)
    scope=read(folder/'approval.json')['scope']
    a['recovery_target'](None,prior,folder,old,ref)
    require(scope['script']==PIN and scope['relink'] is False and scope['checkpoint']==7669111159
            and scope['heldReceipt']==a['held_attempt'](prior) and scope['users']==0
            and scope['initializeOnce']==a['INIT'] and scope['header']==a['HEADER']
            and scope['rulesAgent']==a['RULES'] and scope['identityPlatformAgent']==a['IDENTITY']
            and scope['budget']==old['budget'] and scope['grossINR']==old['grossINR']
            and scope['verify']==[CONFIG,*a['PROVIDERS'],'direct IAM'])
    b['verify'](old['requests'][0],read(folder/'billing.verified'))
    initial=a['direct'](read(prior/'auth-7668866311'/'before-auth.json'),old['actor'],old['retained'],pairs)
    require(initial==sorted(b['baseline'](old['actor'])+[a['RULES'],['roles/firestore.serviceAgent',b['PAIRS']['roles/firestore.serviceAgent']]]))
    before=a['direct'](read(folder/'before-auth.json'),old['actor'],old['retained'],initial)
    require(before==initial)
    require(read(folder/'auth.intent')==dict(old['requests'][-1],headers=a['HEADER']))
    require(read(folder/'auth.response')=={})
    verified=read(folder/'auth.verified')
    require(verified['localAndFederatedClosed'] is True and re.fullmatch('[0-9a-f]{64}',verified['configDigest']))
    final=policy_pairs(read(folder/'final-agents.json'),old,before)
    require(journal(folder)==pin)
    return old,pin,verified['configDigest'],final


def live(session,auth,old,config_hash,previous):
    # Fixed GET destinations. The only POST is the read-only Resource Manager method.
    def fetch(url):
        opts=dict(timeout=25,allow_redirects=False)
        if url==IAM_READ:
            res=session.post(IAM_READ,json={'options':{'requestedPolicyVersion':3}},**opts)
        elif url==BILL:
            res=session.get(BILL,**opts)
        else:
            require(url in (CONFIG,*PROVIDERS))
            res=auth.get(url,headers=a['HEADER'].copy(),**opts)
        if res.status_code!=200:
            print('HOLD HTTP',res.status_code,url.rsplit('/',1)[-1])
            raise ValueError()
        obj=res.json()
        require(isinstance(obj,dict))
        return obj
    b['verify'](old['requests'][0],fetch(BILL))
    config=fetch(CONFIG)
    require(config.get('name') in ('projects/'+P+'/config','projects/'+N+'/config') and digest(config)==config_hash)
    b['verify'](old['requests'][-1],config)
    require(isinstance(config.get('signIn',{}),dict) and not config.get('multiTenant',{}).get('allowTenants'))
    for url in PROVIDERS:
        page=fetch(url)
        require(not page.get('nextPageToken'))
        for key,values in page.items():
            if key!='nextPageToken':
                require(isinstance(values,list) and all(v.get('enabled',False) is False for v in values))
    policy=fetch(IAM_READ)
    pairs=policy_pairs(policy,old,previous)
    return dict(configDigest=config_hash,policyDigest=digest(policy),directPairs=len(pairs),
                closed=True,managementPair=MANAGEMENT,identityAgent=a['IDENTITY'] in pairs)


def transfer(lock,old):
    flags=fcntl.LOCK_EX|fcntl.LOCK_NB
    try:
        fcntl.flock(lock,flags)
        return 'already exited'
    except BlockingIOError:
        pass
    print('Only if 84e8ff7 is paused at UNLINK after HOLD final-agents and its work has settled,')
    print('retain',old['alert'],'and the same billing assignment. No other operator or pending writes.')
    require(input('To transfer recovery type RETAIN AND HANDOFF: ')=='RETAIN AND HANDOFF')
    print('At the old UNLINK prompt enter HANDOFF. Its HOLD exit leaves billing linked.')
    require(input('After the old process stops type EXITED here: ')=='EXITED')
    fcntl.flock(lock,flags)
    return 'explicit handoff'


def main():
    require(len(sys.argv)==2 and sys.stdin.isatty() and sys.stdout.isatty())
    paths=[p for p in Path.home().glob('step05-review-*/owner.json') if not p.is_symlink() and sha(p)==b['PIN']]
    require(len(paths)==1)
    path=paths[0]
    prior=path.parent/'setup'/'continue-7668508242'
    output=prior/'verified-7669242761.json'
    if output.exists():
        print('Prior receipt only, no new requests:',sha(output))
        return
    old,pin,config_hash,pairs=receipts(prior,read(path))
    print('AUTH_RECEIPTS_VERIFIED. No initialization or IAM write available.')
    expiry=dt.datetime.fromisoformat(old['recoveryExpiry'])
    require(now()+dt.timedelta(minutes=5)<expiry)
    print('Original recovery expires',old['recoveryExpiry'],'No extension. Trial only, no upgrade.')
    print('Confirm active',old['alert'],'gross spend below USD 12, USD 3 cleanup reserve, USD 15 ceiling.')
    print('Firebase Management can change IAM and enable APIs. Empty synthetic scope only.')
    print('If unsafe leave the old recovery in control. Do not proceed.')
    with path.open('rb') as lock:
        mode=transfer(lock,old)
        require(not output.exists() and sha(path)==b['PIN'] and journal(prior/'auth-7669111159')==pin)
        require(not any((prior/f).exists() for f in ('unlink.intent','unlinked')))
        require(read(prior/'consent.json')==old and read(prior/'alert.json')['name']==old['alert'])
        account,session=b['m']['sdk'](sys.argv[1])
        require(account==old['actor'])
        require(input('Confirm exclusive recovery coverage, active alert and costs. Type VERIFY ONLY: ')=='VERIFY ONLY')
        require(now()+dt.timedelta(minutes=3)<expiry)
        from google.auth.transport.requests import AuthorizedSession
        auth=AuthorizedSession(session.credentials.with_quota_project(P),max_refresh_attempts=0)
        auth.trust_env=False
        result=live(session,auth,old,config_hash,pairs)
        require(now()<expiry and journal(prior/'auth-7669111159')==pin)
        save(output,dict(result,verifiedAt=now().isoformat(),project=P,number=N,checkpoint=7669242761,
                         source=sha(HERE),journal=pin,prior=digest(old),handoff=mode,expiry=old['recoveryExpiry'],
                         ownerConfirmedMonitoring=True,effectiveIsolationVerified=False,releaseAuthorized=False))
        print('AUTH_CLOSED FINAL_DIRECT_IAM_MATCH SETUP_RECORDED',sha(output),
              'pairs',result['directPairs'],'identityAgent',result['identityAgent'])


if __name__=='__main__':
    os.umask(0o077)
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        sys.exit('HOLD '+type(exc).__name__+'. No Cloud writes. Preserve journal and original guarded recovery. Never retry initialization.')
