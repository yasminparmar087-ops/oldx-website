"""7669527774. One read-only residual check. IAM change is private data only."""
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys

HERE=Path(__file__).resolve()
PIN='9f497585ee1a7fb52985a16b56b35f37512a9b878d68515e083789d6d4b3f131'
OBS='99c4486fa953bfad7979b3c9772ca35a0236a177df8030f42b71a1cb6ec451ea'
source=HERE.with_name('verify-7669408284.py')
if not source.exists():
    source=HERE.with_name('step05-mvp-auth-final.py')
if hashlib.sha256(source.read_bytes()).hexdigest()!=PIN:
    sys.exit('HOLD expected 45a33bd verifier')
v=runpy.run_path(str(source))
b=v['b']
P,N,read,save,sha,digest,require,now=[v[k] for k in ('P','N','read','save','sha','digest','require','now')]
EMAIL='firebase-adminsdk-fbsvc@'+P+'.iam.gserviceaccount.com'
MEMBER='serviceAccount:'+EMAIL
SDK='roles/firebase.sdkAdminServiceAgent'
TOKEN='roles/iam.serviceAccountTokenCreator'
SA=b['IAM']+'/'+EMAIL
TEMPLATES=('changeEmailTemplate','resetPasswordTemplate','revertSecondFactorAdditionTemplate','verifyEmailTemplate')
CONFIG=v['CONFIG']+'?fields=notification(sendEmail(dnsInfo,'+','.join(TEMPLATES)+'))'
LOG='https://logging.googleapis.com/v2/entries:list'
READ_POLICY={'options':{'requestedPolicyVersion':3}}


def address(value):
    if value is None:
        return 'absent-or-null'
    if not isinstance(value,str):
        return 'invalid-type'
    if value=='':
        return 'empty'
    for domain,label in [(P+'.firebaseapp.com','project-firebaseapp'),(P+'.web.app','project-webapp')]:
        if value==domain:
            return label
        if value in ('noreply@'+domain,'no-reply@'+domain):
            return 'no-reply-at-'+label
        if value.endswith('@'+domain):
            return 'other-mailbox-at-'+label
    return value if value in ('noreply','no-reply','support') else 'other'


def enum(value,allowed):
    return value if value in allowed else 'other-or-unset'


def mail_checks(config):
    mail=config['notification']['sendEmail']
    out={}
    for key in TEMPLATES:
        item=mail.get(key,{})
        require(isinstance(item,dict))
        checks=dict(customizedFalse=item.get('customized',False) is False,
                    replyAllowed=item.get('replyTo','') in ('','noreply@'+P+'.firebaseapp.com'),
                    senderDefault=item.get('senderLocalPart','noreply')=='noreply',
                    formatKnown=item.get('bodyFormat','HTML') in ('BODY_FORMAT_UNSPECIFIED','PLAIN_TEXT','HTML'),
                    strings=all(isinstance(item.get(k,''),str) for k in ('subject','senderDisplayName','body')))
        out[key]=dict(failed=[k for k,ok in checks.items() if not ok],present=key in mail,
            sender=address(item.get('senderLocalPart')),reply=address(item.get('replyTo')),
            format=enum(item.get('bodyFormat'),('BODY_FORMAT_UNSPECIFIED','PLAIN_TEXT','HTML')),
            types={k:type(item[k]).__name__ for k in ('customized','senderLocalPart','replyTo','bodyFormat',
                   'subject','senderDisplayName','body') if k in item})
    dns=mail.get('dnsInfo',{})
    require(isinstance(dns,dict))
    state=dns.get('customDomainState','NOT_STARTED')
    checks=dict(unused=dns.get('useCustomDomain',False) is False,noCustom=dns.get('customDomain','')=='',
                noPending=dns.get('pendingCustomDomain','')=='',
                initial=state in ('NOT_STARTED','VERIFICATION_STATE_UNSPECIFIED'),
                noTimestamp='domainVerificationRequestTime' not in dns)
    out['dns']=dict(failed=[k for k,ok in checks.items() if not ok],
        custom=address(dns.get('customDomain')),pending=address(dns.get('pendingCustomDomain')),
        state=enum(state,('VERIFICATION_STATE_UNSPECIFIED','NOT_STARTED','IN_PROGRESS','FAILED','SUCCEEDED')),
        types={k:type(dns[k]).__name__ for k in ('customDomain','pendingCustomDomain','useCustomDomain',
               'customDomainState','domainVerificationRequestTime') if k in dns})
    return out


def delta(policy,old,prior):
    # Validate both exceptions as anomalies, never add either to the accepted policy.
    sdk=dict(role=SDK,members=[MEMBER])
    token=dict(role=TOKEN,members=[MEMBER])
    rows=policy['bindings']
    require(policy.get('etag') and rows.count(sdk)==rows.count(token)==1)
    rest=dict(policy,bindings=[r for r in rows if r not in (sdk,token)])
    with contextlib.redirect_stdout(None):
        v['policy_pairs'](rest,old,prior)
    require(not any(MEMBER in r['members'] for r in rest['bindings']))
    after=dict(policy,bindings=[r for r in rows if r!=token])
    return dict(policy=after,updateMask='bindings,etag')


def audit_query():
    return dict(resourceNames=['projects/'+P],pageSize=100,orderBy='timestamp desc',
        filter=('timestamp >= "2026-12-01T00:00:00Z" AND ('
                'protoPayload.authenticationInfo.principalEmail="'+EMAIL+'" OR '
                'protoPayload.resourceName:"'+EMAIL+'" OR '
                'protoPayload.request.accountId="firebase-adminsdk-fbsvc" OR '
                'protoPayload.serviceData.policyDelta.bindingDeltas.member="'+MEMBER+'" OR '
                'protoPayload.metadata.policyDelta.bindingDeltas.member="'+MEMBER+'")'))


def audit_summary(page):
    result=dict(truncated=bool(page.get('nextPageToken')),asPrincipal=0,events=0,changes=[])
    for entry in page.get('entries',[]):
        p=entry['protoPayload']
        method=p.get('methodName','').split('.')[-1]
        actor=p.get('authenticationInfo',{}).get('principalEmail')
        result['events']+=1
        result['asPrincipal']+=int(actor==EMAIL)
        who=('management' if actor==v['MANAGEMENT'][1].split(':')[1] else
             'sdk' if actor==EMAIL else 'other-or-unavailable')
        success=not p.get('status',{}).get('code')
        kinds=[]
        if method=='CreateServiceAccount' and (p.get('request',{}).get('accountId')=='firebase-adminsdk-fbsvc'
                or p.get('resourceName','').endswith('/'+EMAIL)):
            kinds.append('CREATE')
        for field in ('serviceData','metadata'):
            for d in p.get(field,{}).get('policyDelta',{}).get('bindingDeltas',[]):
                if d.get('member')==MEMBER and d.get('role') in (TOKEN,SDK):
                    kinds.append(enum(d.get('action'),('ADD','REMOVE'))+' '+d['role'])
        if kinds:
            result['changes'].append(dict(events=kinds,actor=who,success=success))
    return result


def collect(session,auth,old,prior):
    report={}
    def request(label,client,url,body=None):
        try:
            opts=dict(timeout=25,allow_redirects=False)
            if body is None:
                if url==CONFIG:
                    opts['headers']=v['a']['HEADER'].copy()
                res=client.get(url,**opts)
            else:
                require(url in (v['IAM_READ'],SA+':getIamPolicy',LOG))
                res=client.post(url,json=body,**opts)
            if res.status_code!=200:
                report[label]='HTTP_'+str(res.status_code)
                return None
            obj=res.json()
            require(isinstance(obj,dict))
            return obj
        except Exception:
            report[label]='UNAVAILABLE'
            return None

    def checked(label,obj,fn):
        if obj is not None:
            try:
                report[label]=fn(obj)
            except (ValueError,KeyError,TypeError,AttributeError):
                report[label]='UNEXPECTED'
    checked('email',request('email',auth,CONFIG),mail_checks)
    account=request('account',session,SA+'?fields=projectId,email,uniqueId,disabled')
    local=request('direct',session,SA+':getIamPolicy',READ_POLICY)
    keys=request('keys',session,SA+'/keys?keyTypes=USER_MANAGED&fields=keys(name)')
    policy=request('project',session,v['IAM_READ'],READ_POLICY)
    checked('audit',request('audit',session,LOG,audit_query()),audit_summary)
    def identity(obj):
        uid=obj['uniqueId']
        require(obj['projectId']==P and obj['email']==EMAIL and isinstance(uid,str)
                and uid.isascii() and uid.isdigit() and len(uid)==21 and type(obj.get('disabled',False)) is bool)
        return dict(uid=uid,disabled=obj.get('disabled',False))
    checked('account',account,identity)
    def key_count(obj):
        require(isinstance(obj.get('keys',[]),list) and not obj.get('nextPageToken'))
        return len(obj.get('keys',[]))
    checked('keys',keys,key_count)
    def direct(obj):
        bindings=obj.get('bindings',[])
        require(isinstance(bindings,list))
        return dict(bindings=len(bindings),conditional=any('condition' in r for r in bindings),
                    members=sum(len(r['members']) for r in bindings),policyHash=digest(obj))
    checked('direct',local,direct)
    proposal=None
    if policy is not None:
        try:
            change=delta(policy,old,prior)
            report['project']='EXACT_TWO_UNACCEPTED'
            report['policyHash']=digest(policy)
            if isinstance(report['account'],dict) and isinstance(report['direct'],dict) and type(report['keys']) is int:
                proposal=dict(project=P,number=N,uid=report['account']['uid'],remove=dict(role=TOKEN,member=MEMBER),
                    method='POST',url=b['m']['CRM']+':setIamPolicy',body=change,
                    before=digest(policy),executionAllowed=False,ownerConsent=None,
                    requireBefore=['fresh UID, policy, ETag and ownership match','dependency and controller review',
                                   'no unreviewed key, delegate, use or external dependency','fresh time-bound owner consent'],
                    requireAfter=['read back exact member subtraction and unchanged audit',
                                  'verify effective issuance denial, service-agent drift and outstanding credential expiry'],
                    rollback='Freeze on unexpected impact. Separate consent for any restoration. No automatic grant.',
                    recoveryExpiry=old['recoveryExpiry'],preserveSdkRolePendingReview=True)
        except (ValueError,KeyError,TypeError,AttributeError):
            report['project']='UNEXPECTED'
    return dict(summary=report,privateDirectPolicy=local,proposal=proposal)


def show(result):
    print('RESIDUAL_ONLY',json.dumps(result['summary'],sort_keys=True))
    print('REVIEW_ONLY',digest(result),'proposal',digest(result['proposal']) if result['proposal'] else 'HOLD',
          'NO_CONSENT ISOLATION_UNRESOLVED')


def main():
    require(len(sys.argv)==2 and sys.stdin.isatty() and sys.stdout.isatty())
    paths=[p for p in Path.home().glob('step05-review-*/owner.json') if not p.is_symlink() and sha(p)==b['PIN']]
    require(len(paths)==1)
    path=paths[0]
    prior=path.parent/'setup'/'continue-7668508242'
    with path.open('rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(sha(path)==b['PIN'])
        output=prior/'residual-7669527774.json'
        if output.exists():
            result=read(output)
            require(result['observation']==OBS and result['source']==sha(HERE))
            print('Saved evidence only. No new requests.')
            show(result)
            return
        record=read(path)
        with contextlib.redirect_stdout(None):
            old,pin,original,pairs=v['receipts'](prior,record)
        observed=read(prior/('observed-7669408284-'+OBS+'.json'))
        require(digest(observed)==OBS and observed['journal']==pin and observed['prior']==digest(old)
                and observed['originalConfigDigest']==original and observed['source']==PIN
                and sorted(observed['failures'])==sorted([*TEMPLATES,'dns','iam.unexpectedPolicy']))
        require(not any((prior/f).exists() for f in ('unlinked','unlink.intent','verified-7669408284.json')))
        expiry=dt.datetime.fromisoformat(old['recoveryExpiry'])
        require(now()+dt.timedelta(minutes=4)<expiry)
        account,session=b['m']['sdk'](sys.argv[1])
        require(account==old['actor'])
        print('Original expiry',old['recoveryExpiry'],'trial only. No billing change or deadline extension.')
        require(input('Confirm active alert, cost limits, recovery coverage and six reads. Type DIAGNOSE ONLY: ')=='DIAGNOSE ONLY')
        require(now()+dt.timedelta(minutes=4)<expiry)
        from google.auth.transport.requests import AuthorizedSession
        auth=AuthorizedSession(session.credentials.with_quota_project(P),max_refresh_attempts=0)
        auth.trust_env=False
        result=collect(session,auth,old,pairs)
        result.update(source=sha(HERE),observation=OBS,project=P,number=N,at=now().isoformat(),
                      original=original,currentAtObservation=observed['currentConfigDigest'],
                      difference='UNEXPLAINED',effectiveIsolation=False,releaseAuthorized=False)
        save(output,result)
        show(result)


if __name__=='__main__':
    os.umask(0o077)
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        sys.exit('HOLD '+type(exc).__name__+'. No Cloud writes. Preserve journal and original recovery.')
