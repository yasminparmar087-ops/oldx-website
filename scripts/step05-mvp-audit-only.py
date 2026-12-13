"""7674283661. Local event reconciliation and separately consented IAM audit delta only."""
from collections import Counter
from copy import deepcopy
import datetime as dt
import fcntl
import os
from pathlib import Path
import re
import runpy
import sys
import time

HERE=Path(__file__).resolve()
prior=runpy.run_path(str(HERE.with_name('step05-mvp-build-missing.py')))
m=prior['m']
need,sha,digest,save,read,now,b,sdk=[prior[k] for k in ('need','sha','digest','save','read','now','b','sdk')]
P,N=m['P'],m['N']
BUCKET_RECEIPT='925bc8e831a81e5a50d770a2bf72df4058de4a5ce078f8f5cd416f5508eba3bc'
MANAGER='service-agent-manager@system.gserviceaccount.com'
FIREBASE=m['phase']['v']['MANAGEMENT'][1].split(':')[1]
LOGS=['ADMIN_READ','DATA_READ']
CRM=sdk['CRM']
SET=CRM+':setIamPolicy'
READ=CRM+':getIamPolicy'
MASK='auditConfigs,etag'
STOP=prior['LAST']
TEMP=prior['TEMP']


def classify(events,policy,owner):
    """Classify evidence, never infer trust from a domain or a failed request."""
    allowed=set(b['PAIRS'].items()) | {tuple(m['phase']['v']['MANAGEMENT']),
                                      tuple(m['phase']['v']['a']['RULES'])}
    live={(x['role'],a) for x in policy['bindings'] for a in x['members']}
    need(len(live)==9 and live<=allowed|{('roles/owner','user:'+owner)}
         and ('roles/owner','user:'+owner) in live and not live.intersection(TEMP.values()),'DIRECT_DRIFT')
    ids={owner:'owner',MANAGER:'agentManager',FIREBASE:'firebaseManagement',
         b['DEFAULT']:'defaultCompute',m['AGENT']:'sdk'}
    for role,member in allowed:
        ids.setdefault(member.split(':',1)[1],role)
    rows=[]
    additions=set()
    for i,e in enumerate(events):
        caller=ids.get(e['caller'],'unknown' if e['caller'] else 'absent')
        project=e['target'] in {P,N,'projects/'+P,'projects/'+N,
                               '//cloudresourcemanager.googleapis.com/projects/'+P,
                               '//cloudresourcemanager.googleapis.com/projects/'+N}
        method=e['method'] or ''
        crm=e['service']=='cloudresourcemanager.googleapis.com' and method in (
            'SetIamPolicy','SetIAMPolicy','google.iam.v1.IAMPolicy.SetIamPolicy')
        code=e['code']
        need(type(code) is int,'STATUS')
        delta={(d.get('action'),d.get('role'),d.get('member')) for d in e['delta']}
        outcome='unresolved'
        if crm and project and not e['delegation'] and not any(d.get('condition') for d in e['delta']):
            if code!=0 and not delta:
                outcome='failedNoDelta' if caller in ('agentManager','firebaseManagement','owner') else 'unknownFailure'
            elif code==0 and delta:
                pairs={(r,a) for _,r,a in delta}
                actions={x for x,_,_ in delta}
                if caller=='agentManager' and actions=={'ADD'} and pairs<=allowed & live:
                    outcome='agentGrant'
                elif caller=='agentManager' and actions=={'ADD'} and TEMP['editor'] in pairs and (
                        pairs-{TEMP['editor']})<=allowed & live:
                    outcome='historicalEditor'
                elif caller=='firebaseManagement' and actions=={'ADD'} and pairs<={TEMP['sdk'],TEMP['issuer']}:
                    outcome='historicalSDK'
                elif caller=='owner' and actions=={'REMOVE'} and pairs<=set(TEMP.values()):
                    outcome='ownerRemoval'
                if outcome=='agentGrant' or outcome=='historicalEditor':
                    additions.update(pairs & live)
        rows.append(dict(index=i,actor=caller,method='projectSetIamPolicy' if crm and project else 'other',
                         status=code,outcome=outcome,delegated=e['delegation'],entryHash=e['entryHash']))
    return dict(rows=rows,unmatched=[r['index'] for r in rows if r['outcome'] in ('unresolved','unknownFailure')],
                unattributedCurrentPairs=len((live & allowed)-additions),credentialClosureVerified=False,
                effectiveAccessVerified=False,buildAuthorized=False)


def build_boundary(doc,project,bucket,packet):
    # Only existing direct evidence and the proposed build grants, never cloud-wide authority.
    old={'serviceAccount:'+name+'@'+P+'.iam.gserviceaccount.com' for name in (*b['PRESERVE'],*b['REMAIN'])}
    old.update({'serviceAccount:'+b['DEFAULT'],'serviceAccount:'+m['AGENT']})
    need(len(old)==8 and all(doc['checks']['closed'+str(i)] for i in range(8)),'ACCOUNT_SCOPE')
    need(doc['checks']['sourcePrivate'] and doc['checks']['policyUnchanged']
         and doc['requests']['sourceBucket']['hash']==digest(bucket)
         and packet['priorPolicy']==digest(project),'POLICY_SCOPE')
    builder=m['packet']['MEMBER']
    bindings=project['bindings']+bucket.get('bindings',[])
    direct={a for row in bindings for a in row['members']}
    need(not (old|{builder}) & direct and builder not in old,'SUBJECT_OVERLAP')
    need(len(packet['grants'])==3 and all(g['addOnly']['members']==[builder] for g in packet['grants'])
         and packet['oneBuild']['body']['serviceAccount']=='projects/'+P+'/serviceAccounts/'+builder.split(':')[1],
         'BUILDER_SCOPE')
    return dict(priorAccounts=len(old),priorDirectBuildGrants=0,proposedRecipients=1,
                freshBuilderUIDVerified=False,effectiveIsolationVerified=False)


def evidence(home):
    directory,doc,before,events=prior['retained'](home)
    out=directory/'missing-7674150489'
    need(not out.is_symlink(),'PATH')
    bucket=m['packet']['bound'](out/'bucket.json',BUCKET_RECEIPT)
    need(bucket['http']==200 and bucket['matched'] is True and bucket['missing']==[],'STORAGE_RECEIPT')
    review=m['packet']['bound'](out/'review.json',bucket['review'])
    audit=review['audit']
    need(audit['before']==digest(before) and audit['preflight']==prior['PRE']
         and audit['actor']==doc['actor'] and audit['endpoint']==SET and
         audit['forward']==prior['change'](before) and audit['missing']==LOGS and not audit['exempt']
         and audit['script']==sha(HERE.with_name('step05-mvp-build-missing.py'))
         and review['retainedControllerHash']==doc['auditHash'],'AUDIT_BINDING')
    # Link the historical grant to the accepted two-role subtraction without repeating discovery.
    setup=directory.parent/'setup/continue-7668508242'
    folder=setup/'phase3-7669645204'
    verified=read(folder/'verified.json')
    intent=read(folder/'intent.json')['packet']
    residual=read(setup/'residual-7669527774.json')
    need(verified['policyDigest']==digest(before) and verified['packet']==digest(intent)
         and intent['receipt']==digest(residual) and intent['member']=='serviceAccount:'+m['AGENT']
         and verified['immediateAndDelayedNoRegrant'] and verified['checkedTargets']==7,
         'SUBTRACTION_RECEIPT')
    summary=residual['summary']
    result=classify(events,before,doc['actor'])
    result['historicalSDK']=dict(grantedByManagement=all(r['actor']=='management' and r['success']
         for r in summary['audit']['changes']) and {x for row in summary['audit']['changes'] for x in row['events']}
         =={'ADD '+m['phase']['SDK'],'ADD '+m['phase']['TOKEN']},
         directBindings=summary['direct']['bindings'],userKeys=summary['keys'],
         noRegrantThrough=verified['utc'],verifiedTargets=verified['checkedTargets'])
    packets=[p for p in directory.parent.glob('release-decision-*/packet.json')
             if not p.is_symlink() and not p.parent.is_symlink() and sha(p)==doc['packet']]
    need(len(packets)==1,'PACKET')
    result['boundary']=build_boundary(doc,before,read(directory/'bucket.json'),
                                      m['packet']['bound'](packets[0],doc['packet']))
    result['timeline']=review['timeline']
    result['preflight']=prior['PRE']
    result['bucketReceipt']=BUCKET_RECEIPT
    result['review']=bucket['review']
    result['proposal']=digest(audit)
    return directory,doc,before,result


def normalize(policy):
    # IAM lists may be reordered. Preserve all values, duplicates and unknown fields.
    obj=deepcopy(policy)
    for row in obj['bindings']:
        row['members'].sort()
    obj['bindings'].sort(key=digest)
    for config in obj.get('auditConfigs',[]):
        config['auditLogConfigs'].sort(key=digest)
    if 'auditConfigs' in obj:
        obj['auditConfigs'].sort(key=digest)
        if not obj['auditConfigs']:
            del obj['auditConfigs']
    return obj


def check_after(before,body,actual):
    need(body['updateMask']==MASK and actual.get('etag') and actual['etag']!=before['etag']
         and normalize(actual)==normalize(dict(body['policy'],etag=actual['etag'])),'READBACK_DRIFT')


def reverse(original,post):
    check_after(original,prior['change'](original),post)
    return dict(policy=dict(post,auditConfigs=original.get('auditConfigs',[])),updateMask=MASK)


def get(session):
    return m['phase']['get_policy'](session,READ)


def window(recovery):
    t=now()
    deadline=m['RECOVER'] if recovery else STOP
    need(m['START']<=t<deadline-dt.timedelta(seconds=90),'WINDOW_STOP_NO_ROLLOVER')


def dispatch(session,path,old,body,approval,recovery):
    window(recovery)
    need(body['policy']['etag']==old['etag'] and body['updateMask']==MASK and
         dict(body['policy'],auditConfigs=[])==dict(old,auditConfigs=[]),'WRITE_SCOPE')
    if not recovery:
        need(body==prior['change'](old) and m['audit_gap'](old)==(LOGS,[]),'AUDIT_ONLY')
    need(normalize(get(session))==normalize(old),'FRESH_ETAG_OR_POLICY_DRIFT')
    window(recovery)
    save(path/'intent.json',dict(approval=approval,endpoint=SET,request=body,utc=now().isoformat()))
    response=session.post(SET,json=body,timeout=25,allow_redirects=False)
    need(response.status_code==200,'WRITE_UNCERTAIN_NO_REPLAY')
    obj=response.json()
    save(path/'response.json',obj)
    check_after(old,body,obj)
    return obj


def reconcile(session,path,old,body):
    # Re-entry is read-only after intent. Never claim an ambiguous result as our own.
    need(read(path/'intent.json')['request']==body,'INTENT_DRIFT')
    latest=get(session)
    if not (path/'response.json').exists():
        print('POLICY_UNCHANGED' if normalize(latest)==normalize(old) else 'ATTRIBUTION_REQUIRED')
        raise ValueError('AMBIGUOUS_NO_REPLAY')
    response=read(path/'response.json')
    check_after(old,body,response)
    need(normalize(latest)==normalize(response),'CONCURRENT_CHANGE_OR_PROPAGATION')
    save(path/'verified.json',latest)
    return latest


def operate(directory,doc,before,result,out,recovery):
    forward=out/'enable'
    path=out/'restore' if recovery else forward
    if (path/'verified.json').exists():
        print('RECORDED_NO_REPLAY',sha(path/'verified.json'))
        return
    old=read(forward/'verified.json') if recovery else before
    body=reverse(before,old) if recovery else prior['change'](old)
    need(body and not path.is_symlink(),'DELTA')
    pending=(path/'intent.json').exists()
    if not pending:
        window(recovery)
    scope=dict(project=P,number=N,actor=doc['actor'],preflight=prior['PRE'],bucket=BUCKET_RECEIPT,
               review=result['review'],audit=result['proposal'],events=digest(result),script=sha(HERE),
               endpoint=SET,request=body,recovery=recovery,start=m['START'].isoformat(),
               consentBefore=STOP.isoformat(),end=m['END'].isoformat(),recoverBy=m['RECOVER'].isoformat())
    if not pending:
        print('Only',P,'iam.googleapis.com',LOGS,'mask',MASK,'preserve all bindings.')
        print('Original INR 350 + 400 forecast. Stop 1140. Reserve 285. Ceiling 1425. No upgrade.')
        print('Confirm costs including logging, immediate recovery, no competing operation and')
        print('settled work and safe restoration.' if recovery else 'no build authority. New logging cannot recover prior events.')
        phrase=('RESTORE AUDIT ' if recovery else 'ENABLE AUDIT ONLY ')+digest(scope)[:20]
        print('Exact scope SHA256',digest(scope))
        need(input('Yasmin, type '+phrase+' to approve this one request or leave blank to stop: ')==phrase,
             'NO_CONSENT')
        approval=dict(scope=scope,phrase=phrase,utc=now().isoformat())
    actor,session=sdk['sdk'](sys.argv[1])
    need(actor==doc['actor'],'OWNER')
    with session,(directory.parent/'owner.json').open('rb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if not recovery and not pending:
            need(not any((directory.parent/'setup/continue-7668508242'/f).exists()
                         for f in ('unlink.intent','unlinked')),'SETTLEMENT_CHANGED')
        if not pending:
            path.mkdir(mode=0o700,exist_ok=True)
            dispatch(session,path,old,body,approval,recovery)
        else:
            need(read(path/'intent.json')['approval']['scope']==scope,'PRIVATE_SCOPE_DRIFT')
        post=reconcile(session,path,old,body)
        if not recovery:
            save(path/'guarded-inverse.json',reverse(before,post))
    print('AUDIT_RESTORED' if recovery else 'AUDIT_CONFIG_VERIFIED',sha(path/'verified.json'),
          'NO_CREDENTIAL_CLOSURE_NO_BUILD')


def main():
    os.umask(0o077)
    need(len(sys.argv)==2 and sys.stdin.isatty() and sys.stdout.isatty(),'OWNER_TERMINAL')
    directory,doc,before,result=evidence(Path.home())
    out=directory/'audit-7674283661'
    if not out.exists():
        out.mkdir(mode=0o700)
    need(not out.is_symlink(),'PATH')
    path=out/'classification.json'
    if path.exists():
        need(read(path)==result,'CLASSIFICATION_DRIFT')
    else:
        save(path,result)
    counts=Counter((e['actor'],e['method'],e['status'],e['outcome']) for e in result['rows'])
    print('CONTROLLER_REVIEW',sha(path),sorted(counts.items()),'unresolved',result['unmatched'],
          'unattributedPairs',result['unattributedCurrentPairs'],'sdkHistory',result['historicalSDK'],
          'buildBoundary',result['boundary'],'HISTORICAL_CREDENTIAL_GAP',flush=True)
    action=input('Enter ENABLE for separate audit consent, RESTORE after settlement, or Enter for offline review only: ')
    if action not in ('ENABLE','RESTORE'):
        return
    if action=='ENABLE' and now()<m['START']:
        print('Waiting until 14:58 UTC for interactive consent. No automatic write.',flush=True)
        time.sleep(max(0,(m['START']-now()).total_seconds()))
    operate(directory,doc,before,result,out,action=='RESTORE')


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        code=str(exc)
        sys.exit('HOLD '+(code if re.fullmatch('[A-Z_]{3,60}',code) else type(exc).__name__))
