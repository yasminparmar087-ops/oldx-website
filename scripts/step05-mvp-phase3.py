"""One owner-consented project IAM subtraction. No grant, Auth write or forward replay."""
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import sys
import time

HERE=Path(__file__).resolve()
SOURCE=HERE.with_name('residual-7669527774.py')
if not SOURCE.exists():
    SOURCE=HERE.with_name('step05-mvp-residual.py')
PIN='6d0edcbc14c90734a3cfa4b1a6f4d741d04f55f61344721f5a2212c011a1c272'
if hashlib.sha256(SOURCE.read_bytes()).hexdigest()!=PIN:
    sys.exit('HOLD expected 02177f5 residual source')
m=runpy.run_path(str(SOURCE))
v,b=m['v'],m['b']
P,N,EMAIL,MEMBER,SDK,TOKEN,read,save,digest,sha,require,now=[
    m[k] for k in ('P','N','EMAIL','MEMBER','SDK','TOKEN','read','save','digest','sha','require','now')]
SET=b['m']['CRM']+':setIamPolicy'
DNS=v['CONFIG']+'?fields=notification(sendEmail(dnsInfo))'
TARGETS=(SDK,TOKEN)
DELAY=420


def inactive_dns(dns):
    # Config v2 DnsInfo. Only the output timestamp predicate changes.
    require(isinstance(dns,dict) and set(dns)<={'customDomain','pendingCustomDomain','useCustomDomain',
            'customDomainState','domainVerificationRequestTime'})
    require(dns.get('useCustomDomain',False) is False and dns.get('customDomain','')==''
            and dns.get('pendingCustomDomain','')=='' and dns.get('customDomainState')=='NOT_STARTED')
    timestamp=dns['domainVerificationRequestTime']
    require(isinstance(timestamp,str) and re.fullmatch(
        r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{3}(?:[0-9]{3}){0,2})?Z',timestamp))
    dt.datetime.fromisoformat(timestamp[:-1]+'+00:00')


def validate(residual,observation):
    require(residual['project']==P and residual['number']==N and residual['source']==PIN
            and residual['observation']==digest(observation)==m['OBS']
            and observation['source']==m['PIN'] and observation['originalConfigDigest']==residual['original']
            and observation['currentConfigDigest']==residual['currentAtObservation']
            and sorted(observation['failures'])==sorted([*m['TEMPLATES'],'dns','iam.unexpectedPolicy']))
    report=residual['summary']
    for key in m['TEMPLATES']:
        template=report['email'][key]
        require(template['present'] is True and template['failed']==['replyAllowed']
                and template['reply']==template['sender']=='noreply' and template['format']=='HTML'
                and template['types']['replyTo']=='str')
    dns=report['email']['dns']
    require(dns['failed']==['noTimestamp'] and dns['state']=='NOT_STARTED'
            and dns['types']['domainVerificationRequestTime']=='str')
    account=report['account']
    require(account['disabled'] is False and re.fullmatch('[0-9]{21}',account['uid'])
            and report['keys']==0 and report['project']=='EXACT_TWO_UNACCEPTED')
    require(report['direct']['bindings']==report['direct']['members']==0 and
            digest(residual['privateDirectPolicy'])==report['direct']['policyHash']
            and not residual['privateDirectPolicy'].get('bindings'))
    audit=report['audit']
    require(audit['truncated'] is False and audit['events']==1 and audit['asPrincipal']==0)
    require(all(c['success'] and c['actor']=='management' for c in audit['changes']))
    require({e for c in audit['changes'] for e in c['events']}=={'ADD '+r for r in TARGETS})
    previous=residual['proposal']
    require(previous['uid']==account['uid'] and previous['before']==report['policyHash']
            and previous['executionAllowed'] is False and previous['remove']==dict(role=TOKEN,member=MEMBER))


def change(policy,old,pairs,residual):
    # Reconstruct only from fresh policy. The one-role proposal is never executable here.
    require(digest(policy)==residual['summary']['policyHash'])
    first=m['delta'](policy,old,pairs)
    require(first==residual['proposal']['body'])
    kept=[r for r in policy['bindings'] if r not in [dict(role=k,members=[MEMBER]) for k in TARGETS]]
    require(len(kept)==len(policy['bindings'])-2)
    return dict(policy=dict(policy,bindings=kept),updateMask='bindings,etag')


def readback(policy,expected,old,pairs):
    require(policy.get('etag') and policy['etag']!=expected['etag'])
    require(sorted(map(digest,policy['bindings']))==sorted(map(digest,expected['bindings'])))
    require(policy.get('auditConfigs',[])==expected.get('auditConfigs',[])
            and policy.get('version',1)==expected.get('version',1))
    with contextlib.redirect_stdout(None):
        return v['policy_pairs'](policy,old,pairs)


def get_policy(session,url):
    response=session.post(url,json=m['READ_POLICY'],timeout=25,allow_redirects=False)
    require(response.status_code==200)
    return response.json()


def identity(session,uid):
    res=session.get(m['SA']+'?fields=projectId,email,uniqueId,disabled',timeout=25,allow_redirects=False)
    require(res.status_code==200)
    item=res.json()
    require(item['uniqueId']==uid and item['email']==EMAIL and item['projectId']==P
            and item.get('disabled',False) is False)


def submit(session,folder,packet,phrase):
    require(phrase=='REMOVE BOTH '+digest(packet)[:16])
    end=dt.datetime.fromisoformat(packet['writeUntil'])
    require(dt.datetime.fromisoformat(packet['start'])<=now()<end-dt.timedelta(seconds=30))
    save(folder/'intent.json',dict(packet=packet,phrase=phrase,utc=now().isoformat()))
    require(now()<end-dt.timedelta(seconds=30))
    # Exclusive local intent precedes the only write, including ambiguous transport outcomes.
    res=session.post(SET,json=packet['body'],timeout=25,allow_redirects=False)
    if res.status_code!=200:
        print('HOLD setIamPolicy HTTP',res.status_code,'No retry.')
        raise ValueError()
    obj=res.json()
    save(folder/'response.json',obj)
    return obj


def verify_after(session,folder,packet,old,pairs):
    expected=packet['body']['policy']
    deadline=dt.datetime.fromisoformat(packet['verifyUntil'])
    require(now()+dt.timedelta(seconds=30)<deadline)
    first=folder/'immediate.json'
    if not first.exists():
        policy=get_policy(session,v['IAM_READ'])
        readback(policy,expected,old,pairs)
        save(first,dict(policy=policy,utc=now().isoformat()))
    initial=read(first)
    readback(initial['policy'],expected,old,pairs)
    due=dt.datetime.fromisoformat(initial['utc'])+dt.timedelta(seconds=DELAY)
    require(due+dt.timedelta(seconds=240)<deadline)
    if now()<due:
        print('Exact subtraction verified. Keep terminal open through',due.isoformat(),'for regrant check.',flush=True)
        time.sleep(max(0,(due-now()).total_seconds()))
    require(due<=now()<deadline-dt.timedelta(seconds=240))
    identity(session,packet['uid'])
    # Missing resource-level token/delegation paths on the six approved identities and Compute default.
    targets=[n+'@'+P+'.iam.gserviceaccount.com' for n in (*b['PRESERVE'],*b['REMAIN'])]+[b['DEFAULT']]
    for email in targets:
        require(now()<deadline-dt.timedelta(seconds=30))
        policy=get_policy(session,b['IAM']+'/'+email+':getIamPolicy')
        require(not policy.get('bindings'))
    require(now()<deadline-dt.timedelta(seconds=30))
    latest=get_policy(session,v['IAM_READ'])
    verified=readback(latest,expected,old,pairs)
    require(latest['etag']==initial['policy']['etag'] and now()<deadline)
    result=dict(utc=now().isoformat(),packet=digest(packet),startReceipt=digest(initial),
                directPairs=len(verified),policyDigest=digest(latest),checkedTargets=len(targets),
                immediateAndDelayedNoRegrant=True,accountPreserved=True,
                outstandingCredentialsProvenAbsent=False,effectiveIsolationVerified=False,
                releaseAuthorized=False)
    save(folder/'verified.json',result)
    return result


def main():
    require(len(sys.argv)==2 and sys.stdin.isatty() and sys.stdout.isatty())
    paths=[p for p in Path.home().glob('step05-review-*/owner.json') if not p.is_symlink() and sha(p)==b['PIN']]
    require(len(paths)==1)
    path=paths[0]
    prior=path.parent/'setup'/'continue-7668508242'
    folder=prior/'phase3-7669645204'
    with path.open('rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(sha(path)==b['PIN'])
        record=read(path)
        with contextlib.redirect_stdout(None):
            old,pin,original,pairs=v['receipts'](prior,record)
        observation=read(prior/('observed-7669408284-'+m['OBS']+'.json'))
        residual=read(prior/'residual-7669527774.json')
        validate(residual,observation)
        require(observation['journal']==pin and observation['prior']==digest(old)
                and original==residual['original'] and read(prior/'alert.json')['name']==old['alert'])
        expiry=dt.datetime.fromisoformat(old['recoveryExpiry'])
        require(not any((prior/f).exists() for f in ('unlink.intent','unlinked')))
        require(now()<expiry)
        if not folder.exists():
            folder.mkdir(mode=0o700)
        require(not folder.is_symlink())
        intent=folder/'intent.json'
        final=folder/'verified.json'
        uid=residual['summary']['account']['uid']
        binding=dict(project=P,number=N,member=MEMBER,uid=uid,roles=list(TARGETS),actor=old['actor'],
                     script=sha(HERE),checkpoint=7669645204,receipt=digest(residual),recoveryExpiry=old['recoveryExpiry'])
        if not final.exists():
            account,session=b['m']['sdk'](sys.argv[1])
            require(account==old['actor'])
            print('Original recovery expiry',old['recoveryExpiry'],'trial only, USD 12 stop + USD 3 reserve.')
            require(input('Active alert, costs, exclusive control and immediate recovery verified? Type CHECK: ')=='CHECK')
            if intent.exists():
                saved=read(intent)
                packet=saved['packet']
                require(saved['phrase']=='REMOVE BOTH '+digest(packet)[:16])
                require(all(packet[k]==val for k,val in binding.items()))
                require(change(read(folder/'before.json'),old,pairs,residual)==packet['body'])
                print('Intent consumed. Readback only.')
            else:
                require(now()+dt.timedelta(minutes=35)<expiry)
                from google.auth.transport.requests import AuthorizedSession
                auth=AuthorizedSession(session.credentials.with_quota_project(P),max_refresh_attempts=0)
                auth.trust_env=False
                res=auth.get(DNS,headers=v['a']['HEADER'].copy(),timeout=25,allow_redirects=False)
                require(res.status_code==200)
                dns=res.json()['notification']['sendEmail']['dnsInfo']
                inactive_dns(dns)
                identity(session,uid)
                before=get_policy(session,v['IAM_READ'])
                body=change(before,old,pairs,residual)
                start=now().replace(microsecond=0)
                require(start+dt.timedelta(minutes=35)<expiry)
                packet=dict(binding,body=body,before=digest(before),dns=digest(dns),url=SET,
                            start=start.isoformat(),writeUntil=(start+dt.timedelta(minutes=10)).isoformat(),
                            verifyUntil=(start+dt.timedelta(minutes=25)).isoformat(),
                            rollback='Freeze. Separate consent for any restoration. Never automatically grant.',
                            inverseTemplate=dict(ifApprovedOnly=True,restoreOnly=[dict(role=k,members=[MEMBER]) for k in TARGETS],
                                                 etag='REQUIRE_FRESH_UNCHANGED_POST_STATE'))
                print(json.dumps(packet,indent=2))
                print('Only these two singleton grants are removed. SDK account remains enabled.')
                print('Confirm no external consumers, controllers, attached jobs, keys, delegation or known issuance.')
                print('Firebase Admin SDK consumers using this identity can lose access. No alternative grant.')
                print('Stop on uncertainty. Historical Auth difference remains unexplained. No release authority.')
                phrase='REMOVE BOTH '+digest(packet)[:16]
                decision=input('Yasmin only. To approve this exact single change type '+phrase+' : ')
                require(decision==phrase)
                if (folder/'before.json').exists():
                    require(read(folder/'before.json')==before)
                else:
                    save(folder/'before.json',before)
                response=submit(session,folder,packet,decision)
                readback(response,body['policy'],old,pairs)
            result=verify_after(session,folder,packet,old,pairs)
        else:
            packet=read(intent)['packet']
            result=read(final)
            require(result['packet']==digest(packet) and all(packet[k]==val for k,val in binding.items()))
        require(result['immediateAndDelayedNoRegrant'] is True and result['accountPreserved'] is True
                and result['checkedTargets']==7 and result['startReceipt']==digest(read(folder/'immediate.json')))
        print('TWO_GRANTS_REMOVED ACCOUNT_PRESERVED DIRECT_REGRANT_CHECK_CLEAR',digest(result))
        print('Original approval does not authorize account use or IAM restoration.')
        print('Credential exposure and effective isolation remain gated. Recheck regrant before population.')
        accepted=folder/'acceptance.json'
        if not accepted.exists():
            print('Only four literal noreply reply fields and inactive NOT_STARTED output timestamp differ.')
            resolved={key:'literal noreply only' for key in m['TEMPLATES']}
            resolved.update({'dns':'inactive output timestamp verified','iam.unexpectedPolicy':digest(result)})
            review=dict(observation,priorFailures=observation['failures'],resolved=resolved,
                        failures=sorted(set(observation['failures'])-set(resolved)),
                        directIamVerified=result['immediateAndDelayedNoRegrant'],directPairs=result['directPairs'],
                        policyDigest=result['policyDigest'],resolution=digest(result),packet=digest(packet),
                        exception='four exact noreply replies and inactive DNS timestamp only',
                        snapshotOnly=True,effectiveIsolationVerified=False,releaseAuthorized=False)
            save_path=folder/'review.json'
            if save_path.exists():
                require(read(save_path)==review)
            else:
                save(save_path,review)
            v['accept'](review,accepted,expiry)
        else:
            print('Prior limited acceptance receipt',sha(accepted))


if __name__=='__main__':
    os.umask(0o077)
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        sys.exit('HOLD '+type(exc).__name__+'. Freeze writes. Preserve original recovery, no automatic restoration.')
