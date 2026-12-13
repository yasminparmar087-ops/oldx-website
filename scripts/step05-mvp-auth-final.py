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


# Config v2. Only the empty, inactive staging state is eligible.
USERS='https://identitytoolkit.googleapis.com/v1/projects/'+P+'/accounts:batchGet?maxResults=1&fields=users(disabled),nextPageToken'
TOP=set('name signIn notification quota monitoring multiTenant authorizedDomains subtype client mfa blockingFunctions smsRegionConfig emailPrivacyConfig mobileLinksConfig defaultHostingSite'.split())


def assess(config):
    errors=[]
    def check(label,ok):
        if not ok:
            errors.append(label)

    def fields(label,val,keys):
        if not isinstance(val,dict):
            check(label+'.type',False)
            return {}
        check(label+'.schema',set(val)<=set(keys.split()))
        return val

    def child(obj,key,keys):
        return fields(key,obj.get(key,{}),keys)

    def flags(obj,names,off=False):
        for name in names.split():
            value=obj.get(name,False)
            check(name,value is False if off else type(value) is bool)

    check('config.schema',set(config)==TOP)
    check('name',config.get('name') in ('projects/'+P+'/config','projects/'+N+'/config'))
    check('subtype',config.get('subtype')=='IDENTITY_PLATFORM')
    signin=child(config,'signIn','email phoneNumber anonymous allowDuplicateEmails hashConfig')
    flags(signin,'allowDuplicateEmails',True)
    for key,extra in [('email','passwordRequired'),('phoneNumber','testPhoneNumbers'),('anonymous','')]:
        method=child(signin,key,'enabled '+extra)
        check(key+'.enabled',method.get('enabled',False) is False)
        if key=='email':
            flags(method,'passwordRequired')
        if key=='phoneNumber':
            check('phone.tests',method.get('testPhoneNumbers',{})=={})
    # Output-only hash material is never copied into evidence or displayed.
    child(signin,'hashConfig','signerKey saltSeparator memoryCost algorithm rounds')
    tenant=child(config,'multiTenant','allowTenants defaultTenantLocation')
    flags(tenant,'allowTenants',True)
    check('tenant.location',tenant.get('defaultTenantLocation','')=='')
    mfa=child(config,'mfa','state providerConfigs enabledProviders')
    check('mfa',mfa.get('state','DISABLED')=='DISABLED' and mfa.get('enabledProviders',[])==[]
          and mfa.get('providerConfigs',[])==[])
    blocking=child(config,'blockingFunctions','triggers forwardInboundCredentials')
    check('triggers',blocking.get('triggers',{})=={})
    flags(child(blocking,'forwardInboundCredentials','idToken accessToken refreshToken'),
          'idToken accessToken refreshToken',True)
    hosts=(P+'.firebaseapp.com',P+'.web.app')
    domains=config.get('authorizedDomains')
    check('domains',isinstance(domains,list) and all(v in hosts for v in domains))
    check('hosting',config.get('defaultHostingSite') in (P,'projects/'+P+'/sites/'+P,'projects/'+N+'/sites/'+P))
    client=child(config,'client','firebaseSubdomain permissions apiKey')
    check('client.domain',client.get('firebaseSubdomain',P) in (P,hosts[0]))
    check('client.keyType',isinstance(client.get('apiKey',''),str))
    perms=child(client,'permissions','disabledUserSignup disabledUserDeletion')
    flags(perms,'disabledUserSignup disabledUserDeletion')
    # Both switch positions are documented. Record absence of these extra restrictions
    # explicitly. Neither can substitute for closed providers and zero accounts.
    note=child(config,'notification','sendEmail sendSms defaultLocale')
    check('locale',isinstance(note.get('defaultLocale',''),str))
    templates='changeEmailTemplate legacyResetPasswordTemplate resetPasswordTemplate verifyEmailTemplate revertSecondFactorAdditionTemplate'
    mail=child(note,'sendEmail','method smtp dnsInfo callbackUri '+templates)
    check('email.transport',mail.get('method','DEFAULT')=='DEFAULT' and mail.get('smtp',{})=={})
    check('callback',mail.get('callbackUri','') in ('','https://'+hosts[0]+'/__/auth/action'))
    dns=child(mail,'dnsInfo','customDomainState pendingCustomDomain customDomain useCustomDomain domainVerificationRequestTime')
    flags(dns,'useCustomDomain',True)
    check('dns',dns.get('customDomain','')==dns.get('pendingCustomDomain','')==''
          and dns.get('customDomainState','NOT_STARTED') in ('NOT_STARTED','VERIFICATION_STATE_UNSPECIFIED')
          and 'domainVerificationRequestTime' not in dns)
    for name in templates.split():
        template=child(mail,name,'senderLocalPart subject senderDisplayName bodyFormat replyTo body customized')
        check(name,template.get('customized',False) is False and template.get('replyTo','') in
              ('','noreply@'+hosts[0]) and template.get('senderLocalPart','noreply')=='noreply'
              and template.get('bodyFormat','HTML') in ('HTML','PLAIN_TEXT','BODY_FORMAT_UNSPECIFIED')
              and all(isinstance(template.get(k,''),str) for k in ('subject','senderDisplayName','body')))
    sms=child(note,'sendSms','useDeviceLocale smsTemplate')
    flags(sms,'useDeviceLocale')
    check('sms.template',isinstance(child(sms,'smsTemplate','content').get('content',''),str))
    region=child(config,'smsRegionConfig','allowlistOnly allowByDefault')
    check('sms.regions',region in ({},{'allowlistOnly':{}},{'allowlistOnly':{'allowedRegions':[]}},
                                 {'allowByDefault':{}},{'allowByDefault':{'disallowedRegions':[]}}))
    check('quota',child(config,'quota','signUpQuotaConfig').get('signUpQuotaConfig',{})=={})
    logging=child(child(config,'monitoring','requestLogging'),'requestLogging','enabled')
    flags(logging,'enabled')
    privacy=child(config,'emailPrivacyConfig','enableImprovedEmailPrivacy')
    check('email.privacy',privacy.get('enableImprovedEmailPrivacy') is True)
    domain=child(config,'mobileLinksConfig','domain').get('domain','DOMAIN_UNSPECIFIED')
    check('mobile.domain',domain in ('DOMAIN_UNSPECIFIED','HOSTING_DOMAIN','FIREBASE_DYNAMIC_LINK_DOMAIN'))
    return sorted(set(errors)),dict(signupDisabled=perms.get('disabledUserSignup') is True,
        deletionDisabled=perms.get('disabledUserDeletion') is True,requestLogging=logging.get('enabled') is True,
        smsAllowByDefault='allowByDefault' in region,legacyMobileLinks=domain=='FIREBASE_DYNAMIC_LINK_DOMAIN')


def live(session,auth,old,config_hash,previous):
    errors=[]
    def fetch(url,label):
        opts=dict(timeout=25,allow_redirects=False)
        try:
            if url==IAM_READ:
                res=session.post(IAM_READ,json={'options':{'requestedPolicyVersion':3}},**opts)
            elif url==BILL:
                res=session.get(BILL,**opts)
            else:
                require(url in (CONFIG,USERS,*PROVIDERS))
                res=auth.get(url,headers=a['HEADER'].copy(),**opts)
            if res.status_code!=200:
                errors.append(label+'.HTTP'+str(res.status_code))
                return None
            obj=res.json()
            require(isinstance(obj,dict))
            return obj
        except Exception:
            errors.append(label+'.unavailable')
            return None

    # A missing or changed billing assignment still stops all subsequent requests.
    b['verify'](old['requests'][0],fetch(BILL,'billing') or {})
    config=fetch(CONFIG,'config')
    current=digest(config) if config is not None else None
    details={}
    if config is not None:
        problems,details=assess(config)
        errors.extend(problems)
    for url in PROVIDERS:
        key=url.split('/')[-1]
        page=fetch(url,key)
        if page is not None and (set(page)-{key,'nextPageToken'} or page.get('nextPageToken','')!=''
                or page.get(key,[])!=[]):
            errors.append(key+'.notEmptyOrIncomplete')
    # One presence-only projection. Empty repeated fields are omitted by the REST API.
    users=fetch(USERS,'accounts')
    if users is not None and (set(users)-{'users','nextPageToken'} or users.get('users',[])!=[]
                              or users.get('nextPageToken','')!=''):
        errors.append('accounts.notEmptyOrIncomplete')
    policy=fetch(IAM_READ,'iam')
    pairs=None
    if policy is not None:
        try:
            pairs=policy_pairs(policy,old,previous)
        except (ValueError,KeyError,TypeError):
            errors.append('iam.unexpectedPolicy')
    return dict(originalConfigDigest=config_hash,currentConfigDigest=current,
                historicalDifference='UNEXPLAINED_7669408284',currentMatchesOriginal=current==config_hash,
                historicalFieldDeltaKnown=False,details=details,failures=errors,
                policyDigest=digest(policy) if policy is not None else None,
                directPairs=len(pairs) if pairs else None,directIamVerified=pairs is not None,
                managementPair=MANAGEMENT,identityAgent=a['IDENTITY'] in pairs if pairs else None)


def accept(result,output,expiry):
    print('ORIGINAL_SHA256',result['originalConfigDigest'])
    print('CURRENT_SHA256',result['currentConfigDigest'])
    print('UNEXPLAINED_7669408284. Original fields unavailable. No cause or historical equivalence established.')
    print('Current controls',result['details'],'direct IAM',result['directIamVerified'],'pairs',result['directPairs'])
    print('OBSERVATION_SHA256',digest(result))
    if result['failures'] or not result['directIamVerified']:
        print('HOLD',result['failures'])
        return
    print('Current empty-project checks only. No local, MFA, tenant or federated sign-in, users,')
    print('test numbers, triggers, forwarded credentials, foreign redirects, custom transport or quota override.')
    print('Separate client restrictions, request logging and dormant SMS/mobile settings shown above.')
    print('This decision replaces digest equality only for this observed snapshot. No release,')
    print('historical integrity, controller isolation or population approval. Review the change before accepting.')
    pin=digest(result)
    print('REVIEW_BINDING',pin)
    print('Obtain explicit reviewer acceptance of this binding. Leave blank to save pending without new reads.')
    reference=input('Private reviewer decision reference for this exact binding: ').strip()
    if not reference:
        print('PENDING_REVIEW',pin)
        return
    require(len(reference)<=512)
    reviewer='REVIEWER ACCEPT CURRENT ONLY '+pin[:16]
    require(input('Paste the reviewer response for this snapshot ('+reviewer+'): ')==reviewer)
    phrase='ACCEPT CURRENT ONLY '+pin[:16]
    require(input('Yasmin: confirm that reviewer approval and your own limited decision by typing '+phrase+' : ')==phrase)
    require(now()<expiry)
    approval=dict(observation=pin,ownerAttestedReviewerReference=digest(reference),reviewerResponse=reviewer,
                  ownerAcceptance=phrase,reviewerIdentityAuthenticatedByScript=False,
                  scope='current empty synthetic setup only',acceptedAt=now().isoformat(),
                  historicalDifference='UNEXPLAINED_7669408284',independentCustody=False,
                  effectiveIsolationVerified=False,releaseAuthorized=False)
    save(output,approval)
    print('AUTH_CURRENT_VERIFIED FINAL_DIRECT_IAM_MATCH SETUP_RECORDED',sha(output),
          'pairs',result['directPairs'],'HISTORICAL_DIFFERENCE_UNEXPLAINED')


def main():
    require(len(sys.argv)==2 and sys.stdin.isatty() and sys.stdout.isatty())
    paths=[p for p in Path.home().glob('step05-review-*/owner.json') if not p.is_symlink() and sha(p)==b['PIN']]
    require(len(paths)==1)
    path=paths[0]
    prior=path.parent/'setup'/'continue-7668508242'
    observations='observed-7669408284-*.json'
    output=prior/'verified-7669408284.json'
    with path.open('rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(sha(path)==b['PIN'])
        if output.exists():
            print('Prior receipt only, no new requests:',sha(output))
            return
        old,pin,config_hash,pairs=receipts(prior,read(path))
        expiry=dt.datetime.fromisoformat(old['recoveryExpiry'])
        require(now()<expiry and not any((prior/f).exists() for f in ('unlink.intent','unlinked')))
        require(read(prior/'consent.json')==old and read(prior/'alert.json')['name']==old['alert'])
        binding=dict(project=P,number=N,checkpoint=7669408284,source=sha(HERE),journal=pin,
                     prior=digest(old),expiry=old['recoveryExpiry'],effectiveIsolationVerified=False,
                     releaseAuthorized=False)
        existing=list(prior.glob(observations))
        require(len(existing)<=1)
        if existing:
            result=read(existing[0])
            require(existing[0].name=='observed-7669408284-'+digest(result)+'.json')
            require(all(result.get(k)==v for k,v in binding.items()) and result['originalConfigDigest']==config_hash)
            print('Retained snapshot only, no new requests.',result['verifiedAt'])
        else:
            print('Original expiry',old['recoveryExpiry'],'trial only, gross USD 12 stop, USD 3 reserve, USD 15 ceiling.')
            print('Read-only config, empty provider and user checks, billing guard and direct IAM.')
            account,session=b['m']['sdk'](sys.argv[1])
            require(account==old['actor'])
            require(input('Confirm active alert, costs and continuous recovery. Type VERIFY ONLY: ')=='VERIFY ONLY')
            require(now()+dt.timedelta(minutes=4)<expiry)
            from google.auth.transport.requests import AuthorizedSession
            auth=AuthorizedSession(session.credentials.with_quota_project(P),max_refresh_attempts=0)
            auth.trust_env=False
            result=live(session,auth,old,config_hash,pairs)
            result.update(binding,verifiedAt=now().isoformat(),ownerConfirmedMonitoring=True)
            require(journal(prior/'auth-7669111159')==pin)
            save(prior/('observed-7669408284-'+digest(result)+'.json'),result)
        accept(result,output,expiry)


if __name__=='__main__':
    os.umask(0o077)
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        sys.exit('HOLD '+type(exc).__name__+'. No Cloud writes. Preserve receipts and recovery. Never replay initialization.')
