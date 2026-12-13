"""Owner-terminal reads only. No role grants, builds, billing changes or execution consent."""
import datetime as dt
from decimal import Decimal
from pathlib import Path
import re
import runpy
import sys

HERE=Path(__file__).resolve()
ROOT=HERE.parents[1]
packet=runpy.run_path(str(HERE.with_name('step05-mvp-packet.py')))
proof=runpy.run_path(str(HERE.with_name('step05-mvp-provenance.py')))
phase=runpy.run_path(str(HERE.with_name('step05-mvp-phase3.py')))
b=phase['b']
sdk=b['m']
P,N,sha,digest,save,read,now=[phase[k] for k in ('P','N','sha','digest','save','read','now')]
need=packet['need']
START,END,_,RECOVER=map(dt.datetime.fromisoformat,packet['WINDOW'])
LATEST=END-dt.timedelta(minutes=120)  # reserve queue, build and 30 minutes for evidence
AGENT=phase['EMAIL']
POLICY={'options':{'requestedPolicyVersion':3}}
PERMS=['serviceusage.services.enable','resourcemanager.projects.getIamPolicy',
       'resourcemanager.projects.setIamPolicy','iam.serviceAccounts.create','iam.serviceAccounts.disable',
       'iam.serviceAccounts.actAs','iam.roles.create','iam.roles.delete','storage.buckets.setIamPolicy',
       'storage.objects.create','storage.objects.get','storage.objects.delete',
       'artifactregistry.repositories.create','artifactregistry.repositories.setIamPolicy',
       'artifactregistry.repositories.downloadArtifacts','artifactregistry.repositories.uploadArtifacts',
       'cloudbuild.builds.create','cloudbuild.builds.get','cloudbuild.builds.update']


def timing(t):
    need(max(t,START)+dt.timedelta(minutes=30)<LATEST,'WINDOW_STOP_NO_ROLLOVER')
    need(RECOVER<dt.datetime.fromisoformat(packet['RISK']['exclusiveEnd'].replace('Z','+00:00')),
         'BASE_FRESHNESS')


def existing(home,recovering=False):
    matches=[p for p in home.glob('step05-review-*/release-decision-*/packet.json')
             if not p.is_symlink() and not p.parent.is_symlink() and not p.parent.parent.is_symlink()
             and sha(p)==proof['PACKET']]
    need(len(matches)==1,'ORIGINAL_PACKET')
    path=matches[0]
    private=path.parent.parent
    doc=packet['bound'](path,proof['PACKET'])
    for name,key in [('STEP05_PHASE4','decision'),('STEP05_RELEASE_DECISION','scope')]:
        raw=(ROOT/'docs'/(name+'.md')).read_bytes()
        prefix,sep,_=raw.partition(b'\n## Binding amendment 7673827500\n')
        need(sep and proof['sha'](prefix)==doc[key],'HISTORICAL_DOCUMENT')
    candidates=[p for p in private.glob('phase4-review-*/proposal.json') if not p.parent.is_symlink()
                and not p.is_symlink() and sha(p)==packet['PROPOSAL']]
    need(len(candidates)==1 and doc['proposal']==packet['PROPOSAL'],'PROPOSAL')
    folder=candidates[0].parent
    proposal=packet['bound'](candidates[0],doc['proposal'])
    release=packet['bound'](folder/'release.json',doc['release'])
    need(sha(folder/'source.tgz')==doc['source']==release['archiveSha256'] and
         proposal['publicResponse']==sha(private/'phase4-public-version1.json') and
         doc['oneBuild']['body']==release['build'] and doc['executionAllowed'] is False,'ARCHIVE_BINDING')
    prior=private/'setup/continue-7668508242'
    old=read(prior/'consent.json')
    baseline=read(prior/'phase3-7669645204/immediate.json')['policy']
    need(old['project']==P and old['number']==N and old['actor']==doc['operator']
         and old['recoveryExpiry']==doc['expiry'] and RECOVER<=dt.datetime.fromisoformat(doc['expiry'])
         and doc['windows']==packet['WINDOW'] and doc['risk']==packet['RISK']
         and digest(old['unlink'])==doc['inverseBilling'] and digest(baseline)==doc['priorPolicy'],
         'RECOVERY_OR_POLICY')
    need(recovering or not any((prior/f).exists() for f in ('unlink.intent','unlinked')),'SETTLEMENT_CHANGED')
    current,source_pin=post_audit(home,private,doc)
    # Preserve the historical packet. Only this in-memory view is valid for build comparisons.
    return private,old,dict(doc,historicalPriorPolicy=doc['priorPolicy'],priorPolicy=digest(current),
                            buildPolicy=current,buildReceipt=AUDIT_RECEIPT,sourcePolicyPin=source_pin),release


def costs(rate,spent,forecast,reserve):
    values=[Decimal(v) for v in (rate,spent,forecast,reserve)]
    need(all(x.is_finite() and x>=0 for x in values),'COST_VALUES')
    r,s,f,c=values
    return 1<=r<1000 and f>0 and s+f<12*r and c>=3*r and s+f+c<=15*r


def log_query(end):
    # Include historical Editor and SDK token-creator exposure. No raw payload output.
    return dict(resourceNames=['projects/'+P],pageSize=250,orderBy='timestamp asc',
        filter=('timestamp >= "2026-12-13T00:00:00Z" AND timestamp < "'+end+'" AND ('
                'protoPayload.serviceName="iamcredentials.googleapis.com" OR '
                'protoPayload.serviceName="sts.googleapis.com" OR '
                'protoPayload.serviceName="cloudbuild.googleapis.com" OR '
                'protoPayload.serviceName="run.googleapis.com" OR '
                'protoPayload.authenticationInfo.principalEmail="'+AGENT+'" OR '
                'protoPayload.authenticationInfo.principalEmail="'+b['DEFAULT']+'" OR '
                'protoPayload.methodName =~ "(SetIamPolicy|SetIAMPolicy|CreateServiceAccountKey|UploadServiceAccountKey|CreateWorkloadIdentityPool|CreateWorkforcePool|instances.insert|GenerateAccessToken|GenerateIdToken|SignBlob|SignJwt)")'))


def audit_gap(policy):
    # The Credentials log producer is iamcredentials, but its audit configuration is IAM.
    required={'ADMIN_READ','DATA_READ'}
    covered=set()
    exempt=set()
    for config in policy.get('auditConfigs',[]):
        if config['service'] in ('allServices','iam.googleapis.com'):
            for log in config.get('auditLogConfigs',[]):
                (exempt if log.get('exemptedMembers') else covered).add(log['logType'])
    return sorted(required-covered),sorted(required & exempt)


def collect(session,old,doc,out):
    results={}
    def fetch(label,url,body=None):
        try:
            opts=dict(timeout=20,allow_redirects=False)
            response=session.get(url,**opts) if body is None else session.post(url,json=body,**opts)
            results[label]=dict(http=response.status_code)
            if response.status_code==200:
                value=response.json()
                need(isinstance(value,dict),'RESPONSE')
                results[label]['hash']=digest(value)
                return value
        except Exception as exc:
            results[label]=dict(error=type(exc).__name__)
        return None

    policy=fetch('project',sdk['CRM']+':getIamPolicy',POLICY)
    flags=dict(policyUnchanged=policy is not None and digest(policy)==doc['priorPolicy'])
    flags['currentCredentialAuditCoverage']=policy is not None and not any(audit_gap(policy))
    if policy is not None:
        save(out/'project.json',policy)
    names=(*b['PRESERVE'],*b['REMAIN'])
    accounts=[n+'@'+P+'.iam.gserviceaccount.com' for n in names]+[AGENT,b['DEFAULT']]
    for idx,email in enumerate(accounts):
        url=b['IAM']+'/'+email
        local=fetch('policy'+str(idx),url+':getIamPolicy',POLICY)
        keys=fetch('keys'+str(idx),url+'/keys?keyTypes=USER_MANAGED&fields=keys(name)')
        flags['closed'+str(idx)]=local is not None and not local.get('bindings') and keys is not None and not keys.get('keys')
    bucket=fetch('sourceBucket',b['STORE']+'/'+packet['BUCKET']+'/iam?optionsRequestedPolicyVersion=3')
    if bucket is not None:
        save(out/'bucket.json',bucket)
    flags['sourcePrivate']=bucket is not None and bool(bucket.get('etag')) and all(
        row.get('role') in ('roles/storage.legacyBucketOwner','roles/storage.legacyBucketReader',
                            'roles/storage.legacyObjectOwner','roles/storage.legacyObjectReader')
        and set(row['members'])<={'projectOwner:'+P,'projectEditor:'+P,'projectViewer:'+P}
        and 'condition' not in row for row in bucket.get('bindings',[]))
    for service in doc['setup'][0]['body']['serviceIds']:
        state=fetch(service,b['SU']+'projects/'+N+'/services/'+service+'?fields=state')
        flags[service]=bool(state and state.get('state') in ('ENABLED','DISABLED'))
        results[service]['state']=(state or {}).get('state')
    link=fetch('link',b['BILL'])
    billing=old['requests'][0]['body']['billingAccountName']
    need(re.fullmatch('billingAccounts/[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}',billing),'ACCOUNT')
    flags['sameBilling']=bool(link and link.get('billingEnabled') is True and link.get('billingAccountName')==billing)
    rights=fetch('projectRights',sdk['CRM']+':testIamPermissions',
                 {'permissions':PERMS+[sdk['REMOVE']]})
    access=set((rights or {}).get('permissions',[]))
    missing=sorted(set(PERMS)-access)
    flags['permissions']=not missing
    flags['unlink']=sdk['REMOVE'] in access
    if not flags['unlink']:
        res=fetch('billingRights','https://cloudbilling.googleapis.com/v1/'+billing+':testIamPermissions',
                  {'permissions':[sdk['UNLINK']]})
        flags['unlink']=sdk['UNLINK'] in (res or {}).get('permissions',[])
    query=log_query(now().strftime('%Y-%m-%dT%H:%M:%SZ'))
    events=[]
    flags['logComplete']=False
    for index in range(4):
        page=fetch('audit'+str(index),'https://logging.googleapis.com/v2/entries:list',query)
        if page is None:
            break
        for item in page.get('entries',[]):
            data=item.get('protoPayload',{})
            auth=data.get('authenticationInfo',{})
            events.append(dict(time=item.get('timestamp'),method=data.get('methodName'),
                service=data.get('serviceName'),target=data.get('resourceName'),code=data.get('status',{}).get('code',0),
                caller=auth.get('principalEmail'),delegation=bool(auth.get('serviceAccountDelegationInfo')),
                delta=[d for field in ('metadata','serviceData') for d in
                       data.get(field,{}).get('policyDelta',{}).get('bindingDeltas',[])],
                entryHash=digest(item)))
        if not page.get('nextPageToken'):
            flags['logComplete']=True
            break
        query['pageToken']=page['nextPageToken']
    save(out/'events.json',events)
    flags['auditControl']=any(any(d.get('action')=='REMOVE' and d.get('member')=='serviceAccount:'+AGENT
            and d.get('role')==phase['TOKEN'] for d in e['delta']) for e in events)
    exposures=sum(e['service'] in ('iamcredentials.googleapis.com','sts.googleapis.com') or
                  e['caller'] in (AGENT,b['DEFAULT']) or e['delegation'] or
                  bool(re.search('ServiceAccountKey|GenerateAccessToken|GenerateIdToken|SignBlob|SignJwt',e['method'] or ''))
                  for e in events)
    changes=sum(1 for e in events if e['delta'])
    runtime=sum(1 for e in events if e['service'] in ('run.googleapis.com','cloudbuild.googleapis.com')
                or 'instances.insert' in (e['method'] or ''))
    return dict(checks=flags,requests=results,missing=missing,observedExposureEvents=exposures,
                policyEvents=changes,workloadEvents=runtime,
                auditHash=sha(out/'events.json'),eventCount=len(events),effectiveAccessVerified=False,
                credentialClosureVerified=False,executionAllowed=False)


CONTROLLERS='275c63adf99b6b052364e2a1044bc400536f2d3ac195a3db40550ad5582faa78'
AUDIT_SCOPE='7a020f5655b8ee4bcc62dceabc175f77744b86645587bd04d3f0a71d6ff4954c'
AUDIT_RECEIPT='772df80ac4c9461992c7ebbc91e1c6925c5121fb8eceaea447b24f77d1374b68'


def post_audit(home,private,doc):
    a=runpy.run_path(str(HERE.with_name('step05-mvp-audit-only.py')))
    directory,prior,before,events=a['evidence'](home)
    journal=directory/'audit-7674283661'
    applied=journal/'enable'
    need(directory.parent==private and not journal.is_symlink() and not applied.is_symlink()
         and not (journal/'restore'/'intent.json').exists(),'STALE_AUDIT')
    need(packet['bound'](journal/'classification.json',CONTROLLERS)==events
         and len(events['rows'])==22 and not events['unmatched'] and events['unattributedCurrentPairs']==0
         and prior['actor']==doc['operator'] and digest(before)==doc['priorPolicy'],'CONTROL_RECEIPT')
    intent=read(applied/'intent.json')
    approval=intent['approval']
    scope=approval['scope']
    need(digest(scope)==AUDIT_SCOPE and scope['events']==digest(events)
         and approval['phrase']=='ENABLE AUDIT ONLY '+AUDIT_SCOPE[:20]
         and intent['request']==scope['request']==a['prior']['change'](before)
         and intent['endpoint']==scope['endpoint']==a['SET'] and scope['recovery'] is False,'AUDIT_APPROVAL')
    post=packet['bound'](applied/'verified.json',AUDIT_RECEIPT)
    need(a['normalize'](read(applied/'response.json'))==a['normalize'](post)
         and read(applied/'guarded-inverse.json')==a['reverse'](before,post)
         and not any(audit_gap(post)),'AUDIT_DELTA')
    return post,prior['requests']['sourceBucket']['hash']


def resource_gate(doc,resource,before,live,granted):
    # Compare the entire policy, not just a filtered list of intended recipients.
    name={'source':'Step05SourceGet','repository':'Step05ImageIO'}[resource]
    grant,=[g for g in doc['grants'] if g['addOnly']['role'].endswith('/'+name)]
    addition=grant['addOnly']
    need(addition['members']==[packet['MEMBER']] and before.get('etag') and live.get('etag'),'RESOURCE_ETAG')
    if resource=='source':
        need(digest(before)==doc['sourcePolicyPin'],'SOURCE_PREIMAGE')
        obj=doc['oneBuild']['body']['source']['storageSource']
        need(obj['bucket']==packet['BUCKET'] and obj['object']=='step05/build/'+doc['source']+'.tgz'
             and addition['condition']['expression'].endswith(
                 ' && resource.name == "projects/_/buckets/'+obj['bucket']+'/objects/'+obj['object']+'"'),
             'SOURCE_CONDITION')
    else:
        need(not before.get('bindings'),'REPOSITORY_NOT_EMPTY')
    expected=before
    if granted:
        need(live['etag']!=before['etag'],'RESOURCE_STALE')
        expected=dict(before,etag=live['etag'],version=3,bindings=before.get('bindings',[])+[addition])
    need(set(live)==set(expected) and
         dict(live,bindings=sorted(map(digest,live.get('bindings',[]))))==
         dict(expected,bindings=sorted(map(digest,expected.get('bindings',[])))),'RESOURCE_DRIFT')


def project_gate(doc,live,agents=(),logs=False):
    """Direct policy equality only. No proof of historical expiry or agent authorization."""
    baseline=doc['buildPolicy']
    need(doc['buildReceipt']==AUDIT_RECEIPT and digest(baseline)==doc['priorPolicy']
         and not any(audit_gap(baseline)) and live.get('etag'),'BUILD_BASELINE')
    need(len(set(agents))==len(agents) and set(agents)<=set(b['RELEASE'])
         and doc['anticipatedOnly']==b['RELEASE'],'AGENT_SCOPE')
    expected=list(baseline['bindings'])
    for role in agents:
        expected.append(dict(role=role,members=[b['RELEASE'][role]]))
    if logs:
        grant,=[g for g in doc['grants'] if g['addOnly']['role'].endswith('/Step05BuildLog')]
        need(grant['addOnly']['members']==[packet['MEMBER']],'LOG_RECIPIENT')
        expected.append(grant['addOnly'])
    compare=lambda policy:dict(policy,bindings=sorted(map(digest,policy['bindings'])))
    intended=dict(baseline,bindings=expected)
    if agents or logs:
        need(live['etag']!=baseline['etag'],'STALE_ETAG')
        intended['etag']=live['etag']
    if logs:
        intended['version']=3
    need(compare(live)==compare(intended),'UNAPPROVED_POLICY_CHANGE')


def builder_gate(doc,account,created,local_policy,keys,role_bindings):
    """Require create-response identity continuity. Never reuse a name-only match."""
    name=packet['SA']
    uid=account['uniqueId']
    need(re.fullmatch('[1-9][0-9]{20}',uid) and uid==created['uniqueId']
         and all(a['email']==name and a['projectId']==P and not a.get('disabled',False)
                 for a in (created,account)),'BUILDER_UID')
    need(isinstance(local_policy,dict) and not local_policy.get('bindings')
         and isinstance(keys,dict) and not keys.get('keys') and not keys.get('nextPageToken'),'BUILDER_CONTROLLER')
    need(len(role_bindings)==3 and all(g['addOnly']['members']==[packet['MEMBER']] for g in doc['grants'])
         and role_bindings=={g['read']:g['addOnly'] for g in doc['grants']}
         and doc['oneBuild']['body']['serviceAccount']=='projects/'+P+'/serviceAccounts/'+name,'BUILD_SELECTOR')


if __name__=='__main__':
    sys.exit('Preflight already completed. No replay. Use the verified post-audit baseline for build admission.')
