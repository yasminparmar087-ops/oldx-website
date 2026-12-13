"""7674150489. One bucket permissions GET, local exposure review and audit-only proposed delta."""
from copy import deepcopy
import datetime as dt
import os
from pathlib import Path
import re
import runpy
import sys
from urllib.parse import urlencode

HERE=Path(__file__).resolve()
m=runpy.run_path(str(HERE.with_name('step05-mvp-build-preflight.py')))
need,sha,digest,read,save,now,b,sdk=[m[k] for k in ('need','sha','digest','read','save','now','b','sdk')]
PRE='0982cb19f58d78db5ea13f317fb332f59eba359fbd28006132b93a0efc38f00d'
PRIOR_SCRIPT='22289185967d24aa6a472261a4ba74cab21cc0fcc0680d28bd89f81a49d6ccef'
PERMS=sorted(p for p in m['PERMS'] if p.startswith('storage.'))
BUCKET=m['packet']['BUCKET']
URL='https://storage.googleapis.com/storage/v1/b/'+BUCKET+'/iam/testPermissions?'+urlencode(
    [('permissions',p) for p in PERMS])
LAST=m['LATEST']-dt.timedelta(minutes=30)
TEMP={'editor':tuple(b['EDITOR']),'sdk':(m['phase']['SDK'],'serviceAccount:'+m['AGENT']),
      'issuer':(m['phase']['TOKEN'],'serviceAccount:'+m['AGENT'])}


def change(policy):
    missing,exempt=m['audit_gap'](policy)
    if exempt or not missing:
        return None
    need(policy.get('etag') and policy.get('bindings'),'POLICY_ETAG')
    proposed=deepcopy(policy)
    configs=proposed.setdefault('auditConfigs',[])
    entries=[c for c in configs if c['service']=='iam.googleapis.com']
    need(len(entries)<=1,'AMBIGUOUS_AUDIT')
    if not entries:
        entries=[dict(service='iam.googleapis.com',auditLogConfigs=[])]
        configs.extend(entries)
    entries[0].setdefault('auditLogConfigs',[]).extend(dict(logType=t) for t in missing)
    need(not any(m['audit_gap'](proposed)),'COVERAGE')
    return dict(policy=proposed,updateMask='auditConfigs,etag')


def inverse(before,post):
    forward=change(before)
    need(forward and post.get('etag') and post['etag']!=before['etag'] and
         dict(post,etag=before['etag'])==forward['policy'],'POST_POLICY_DRIFT')
    return dict(policy=dict(before,etag=post['etag'],auditConfigs=before.get('auditConfigs',[])),
                updateMask='auditConfigs,etag')


def exposure(events,policy,actor):
    current={(r['role'],member) for r in policy['bindings'] for member in r['members']}
    need(not current.intersection(TEMP.values()),'REGRANT')
    timeline={k:[] for k in TEMP}
    issues=[]
    actors={}
    labels={'owner':actor,'firebaseManagement':m['phase']['v']['MANAGEMENT'][1].split(':')[1],
            'sdk':m['AGENT'],'computeDefault':b['DEFAULT']}
    for role,principal in b['PAIRS'].items():
        labels[role]=principal.split(':')[1]
    labels['rules']=m['phase']['v']['a']['RULES'][1].split(':')[1]
    owner='user:'+actor
    managed=m['phase']['v']['MANAGEMENT'][1].split(':')[1]
    for index,event in enumerate(events):
        need(re.fullmatch(r'[0-9T:.+Z-]{15,40}',event['time']),'EVENT_TIME')
        method=event['method'] or ''
        caller=event['caller']
        flags=set()
        who=next((label for label,email in labels.items() if caller==email),'other')
        actors[who]=actors.get(who,0)+1
        if who=='other':
            flags.add('unrecognizedActor')
        if not caller or event['delegation']:
            flags.add('unresolvedCaller')
        if event['code']!=0:
            flags.add('failedOperation')
        if not event['delta']:
            flags.add('noBindingDelta')
        if re.search('Key|Generate|Sign|Pool|instances.insert',method,re.I):
            flags.add('credentialOrSelector')
        # The retained collector may report the same delta under metadata and serviceData.
        seen=set()
        for row in event['delta']:
            key=(row.get('role'),row.get('member'))
            action=row.get('action')
            if (key,action) in seen:
                continue
            seen.add((key,action))
            if row.get('condition') or action not in ('ADD','REMOVE'):
                flags.add('conditionalOrUnknown')
            label=next((k for k,v in TEMP.items() if v==key),None)
            if label and event['code']==0:
                if action=='REMOVE' and caller!=actor:
                    flags.add('unexpectedRemoval')
                if label in ('issuer','sdk') and action=='ADD' and caller!=managed:
                    flags.add('unexpectedSdkGrant')
                timeline[label].append(dict(action=action,time=event['time'],index=index,actor=who))
            elif key not in current or action!='ADD':
                flags.add('otherChange')
            if key[0]=='roles/owner' and key[1]!=owner:
                flags.add('otherOwner')
        if flags:
            issues.append(dict(index=index,flags=sorted(flags)))
    intervals={}
    for k,rows in timeline.items():
        paired=[r['action'] for r in rows]==['ADD','REMOVE']
        if paired:
            times=[dt.datetime.fromisoformat(r['time'].replace('Z','+00:00')) for r in rows]
            paired=times[0]<times[1]
        intervals[k]=[rows[0]['time'],rows[1]['time']] if paired else None
    return dict(intervals=intervals,timeline=timeline,actors=actors,review=issues,
                renewalCutoffVerified=False,credentialClosureVerified=False,effectiveAccessVerified=False)


def retained(home):
    paths=[p for p in home.glob('step05-review-*/build-preflight-*/readback.json')
           if not p.is_symlink() and not p.parent.is_symlink() and not p.parent.parent.is_symlink()
           and sha(p)==PRE]
    need(len(paths)==1,'PREFLIGHT_REQUIRED')
    path=paths[0]
    doc=m['packet']['bound'](path,PRE)
    need(doc['packet']==m['proof']['PACKET'] and doc['proposal']==m['packet']['PROPOSAL']
         and doc['script']==PRIOR_SCRIPT and sorted(doc['missing'])==PERMS and len(PERMS)==4
         and sorted(k for k,v in doc['checks'].items() if not v)==['currentCredentialAuditCoverage','permissions']
         and doc['executionAllowed'] is False,'PRIOR_SCOPE')
    policy=read(path.parent/'project.json')
    need(digest(policy)==doc['requests']['project']['hash'],'PROJECT_RECEIPT')
    events=m['packet']['bound'](path.parent/'events.json',doc['auditHash'])
    need(len(events)==doc['eventCount']==22 and sum(bool(e['delta']) for e in events)==doc['policyEvents']==12
         and doc['observedExposureEvents']==doc['workloadEvents']==0,'EVENT_RECEIPT')
    return path.parent,doc,policy,events


def bucket_check(session):
    response=session.get(URL,timeout=25,allow_redirects=False)
    result=dict(http=response.status_code,matched=False,missing=None)
    if response.status_code==200:
        obj=response.json()
        got=obj.get('permissions',[])
        need(isinstance(got,list) and len(set(got))==len(got) and set(got)<=set(PERMS)
             and obj.get('kind','storage#testIamPermissionsResponse')=='storage#testIamPermissionsResponse',
             'UNEXPECTED_BUCKET_RESPONSE')
        missing=sorted(set(PERMS)-set(got))
        result.update(missing=missing,matched=not missing,response=digest(obj))
    return result


def main():
    os.umask(0o077)
    need(len(sys.argv)==2 and sys.stdin.isatty() and sys.stdout.isatty(),'OWNER_TERMINAL')
    directory,doc,policy,events=retained(Path.home())
    out=directory/'missing-7674150489'
    review=exposure(events,policy,doc['actor'])
    missing,exempt=m['audit_gap'](policy)
    delta=change(policy)
    if not out.exists():
        out.mkdir(mode=0o700)
    need(not out.is_symlink(),'DIRECTORY')
    audit=dict(preflight=PRE,actor=doc['actor'],before=digest(policy),missing=missing,exempt=exempt,
               endpoint=sdk['CRM']+':setIamPolicy',forward=delta,executionAllowed=False,
               fromUTC=m['START'].isoformat(),consentBefore=LAST.isoformat(),
               expiry=m['END'].isoformat(),recoverBy=m['RECOVER'].isoformat(),
               inverse='Restore only prior auditConfigs against exact readback ETag after settlement.',
               script=sha(HERE))
    review.update(audit=audit,retainedControllerHash=doc['auditHash'],consentDeadline=LAST.isoformat())
    receipt=out/'review.json'
    if receipt.exists():
        need(read(receipt)==review,'REVIEW_DRIFT')
    else:
        save(receipt,review)
    print('RETAINED_REVIEW',sha(receipt),'auditMissing',missing,'exempt',exempt,
          'auditProposal',digest(audit) if delta else 'NONE','actors',review['actors'],
          'grants',{k:[(r['action'] if r['action'] in ('ADD','REMOVE') else 'UNKNOWN',r['time'],r['actor'])
                       for r in rows] for k,rows in review['timeline'].items()},
          'reviewCounts',{f:sum(f in r['flags'] for r in review['review'])
                          for f in sorted({f for r in review['review'] for f in r['flags']})},flush=True)
    result=out/'bucket.json'
    if not result.exists():
        need(not (out/'read.intent').exists(),'PRIOR_READ_UNCERTAIN')
        m['timing'](now())
        print('One GET only',URL)
        need(input('Yasmin: authorize only this read by typing BUCKET 7674150489: ')=='BUCKET 7674150489',
             'NO_READ_CONSENT')
        account,session=sdk['sdk'](sys.argv[1])
        need(account==doc['actor'],'OWNER')
        m['timing'](now())
        save(out/'read.intent',dict(preflight=PRE,account=account,url=URL,utc=now().isoformat()))
        with session:
            outcome=bucket_check(session)
        save(result,dict(outcome,utc=now().isoformat(),review=sha(receipt),executionAllowed=False))
    evidence=read(result)
    need(evidence['review']==sha(receipt),'BUCKET_BINDING')
    print('BUCKET_READ_ONLY',sha(result),'HTTP',evidence['http'],'matched',evidence['matched'],
          'missing',evidence['missing'],'NO_AUDIT_WRITE_NO_BUILD')


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        code=str(exc)
        sys.exit('HOLD '+(code if re.fullmatch('[A-Z_]{3,60}',code) else type(exc).__name__))
