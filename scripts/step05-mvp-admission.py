"""7780594171: one consent-bound provider read batch. No live write or dispatch interface."""
import json,os,re,runpy,signal,sys
from pathlib import Path
from urllib.parse import urlencode
from datetime import timedelta

HERE=Path(__file__).resolve().parent
c=runpy.run_path(str(HERE/'step05-mvp-continuation.py'))
gate,sha,encode,bound,save,now=[c[k] for k in ('gate','sha','encode','bound','save','now')]
PACK='f281d67c3804915cbc7ad09ce52e0b6aa35942e96ca20ca9bcce1536a037622c'
P='bajuto-step05-synth'
N='888378486197'
VPC='oldx-c2-staging-private-vpc'
SUB='oldx-c2-staging-asia-south1'
REG='asia-south1'
PROJECT='projects/'+P
CRM='https://cloudresourcemanager.googleapis.com/v3/'+PROJECT
COMPUTE='https://compute.googleapis.com/compute/v1/'+PROJECT
BILL='https://cloudbilling.googleapis.com/v1/'
DNS='https://dns.googleapis.com/dns/v1/'+PROJECT+'/'
RUN='https://run.googleapis.com/v2/'+PROJECT+'/locations/'+REG+'/services/'
IAM='https://iam.googleapis.com/v1/'+PROJECT+'/serviceAccounts/'
API='https://serviceusage.googleapis.com/v1/projects/'+N+'/services/'
POLICY={'options':{'requestedPolicyVersion':3}}


def receipts(folder,pins,operator):
    plan=bound(folder/'packet.json',PACK)
    gate(plan['prior']==pins and plan['executionAllowed'] is False and plan['target']['project']==P
         and plan['target']['number']==N and plan['binding']['report']==c['REPORT'],'SCOPE')
    result={}
    for mode,prefix,phrase in [('off','45256489ede7cfd6','ACCEPT OFF '),
                               ('dns','1b9df89c4265be78','ACCEPT CONDITIONAL DNS ')]:
        path=folder/(mode+'.json')
        pin=sha(path.read_bytes())
        gate(pin.startswith(prefix),'RECEIPT_PIN')
        row=bound(path,pin)
        gate(row['packet']==PACK and row['prior']==pins and row['binding']==plan['binding']
             and row['decision']==phrase+PACK[:16] and row['owner']==operator and row['mode']==mode
             and row['expiry']==c['END'].isoformat() and row['executionAllowed'] is False
             and row['activationAllowed'] is False and not row['production'] and not row['product'],'RECEIPT')
        result[mode]=pin
    # folder is <review root>/runtime-review-*/continuation-7778080473.
    originals=[p for p in folder.parent.parent.glob('hosted-HOLD-*.json')
               if p.is_file() and not p.is_symlink() and sha(p.read_bytes())==c['HOLD']]
    gate(len(originals)==1 and plan['binding']['hold']==c['HOLD'],'ORIGINAL_HOLD')
    hold=bound(originals[0],c['HOLD'])
    gate(hold['target']==plan['target'] and hold['privateOff']==plan['privateOff']
         and re.fullmatch('[0-9a-f]{64}',hold.get('inverseBilling','')),'ORIGINAL_SCOPE')
    return plan,result,hold['inverseBilling']


def scope(plan,account):
    gate(re.fullmatch('billingAccounts/[A-Z0-9]{6}-[A-Z0-9]{6}-[A-Z0-9]{6}',account),'ACCOUNT')
    q={'billing':BILL+PROJECT+'/billingInfo','account':BILL+account+'?fields=name,open,currencyCode',
       'budgetService':API+'billingbudgets.googleapis.com','project':CRM,'projectPolicy':CRM+':getIamPolicy',
       'vpc':COMPUTE+'/global/networks/'+VPC,'subnet':COMPUTE+'/regions/'+REG+'/subnetworks/'+SUB,
       'dnsService':API+'dns.googleapis.com'}
    for k,fields in [('policies','name,networks,alternativeNameServerConfig,enableInboundForwarding'),
                     ('responsePolicies','responsePolicyName,networks'),
                     ('managedZones','name,visibility,privateVisibilityConfig,forwardingConfig,peeringConfig')]:
        q[k]=DNS+k+'?'+urlencode(dict(fields='nextPageToken,'+k+'('+fields+')',maxResults=100))
    subjects={}
    for role,body in plan['privateOff'].items():
        name=body['metadata']['name']
        gate(re.fullmatch('oldx-c2-(mediator|gateway|backend|kms-reader)-h2ah',name),'SERVICE')
        subjects[role]=body['spec']['template']['spec']['serviceAccountName']
        q['off-'+role]=RUN+name+'?fields=name,uid,etag'
    for role in ('client','publisher'):
        subjects[role]='oldx-step05-v2-'+role+'@'+P+'.iam.gserviceaccount.com'
    gate(set(subjects)==set(plan['target']['uids']) and len(subjects)==6,'ACTORS')
    for role,email in subjects.items():
        gate(re.fullmatch('[a-z0-9-]+@'+re.escape(P+'.iam.gserviceaccount.com'),email),'PRINCIPAL')
        q['identity-'+role]=IAM+email+'?fields=projectId,email,uniqueId,disabled'
        q['selection-'+role]=IAM+email+':getIamPolicy'
    for label,suffix in [('activation','v2'),('fixture','fixtures')]:
        bucket=P+'-step05-'+suffix+'-'+N
        q[label+'Policy']='https://storage.googleapis.com/storage/v1/b/'+bucket+'/iam?optionsRequestedPolicyVersion=3'
    for key in ('config','trust','cursor'):
        q[key+'Policy']='https://secretmanager.googleapis.com/v1/'+PROJECT+'/secrets/oldx-step05-v2-'+key+':getIamPolicy?options.requestedPolicyVersion=3'
    kms=next(r for _,p,r in plan['rights'] if p.endswith('useToSign'))
    gate(kms==PROJECT+'/locations/'+REG+'/keyRings/oldx-c2-h2-signing/cryptoKeys/oldx-c2-attestation-rs256','KEY')
    q['keyPolicy']='https://cloudkms.googleapis.com/v1/'+kms+':getIamPolicy?options.requestedPolicyVersion=3'
    return {k:dict(url=v,method='POST' if k=='projectPolicy' or k.startswith('selection-') else 'GET',body=POLICY if k=='projectPolicy' or k.startswith('selection-') else None)
            for k,v in q.items()}


def assess(rows,plan,account):
    gaps=[]
    for key,result in rows.items():
        if result['status']!=200:
            err=result.get('reason','UNKNOWN')
            if key.startswith('off-') and result['status']==404 and err=='NOT_FOUND':
                continue
            gaps.append(key+'_'+err)
            continue
        obj=result['value']
        if key=='billing':
            ok=obj.get('projectId')==P and not obj.get('billingEnabled') and not obj.get('billingAccountName')
        elif key=='account':
            ok=obj.get('name')==account and obj.get('open') is True and obj.get('currencyCode')=='INR'
        elif key=='project':
            ok=obj.get('name')=='projects/'+N and obj.get('projectId')==P and obj.get('state')=='ACTIVE'
            if obj.get('parent'):
                gaps.append('ANCESTOR_EVIDENCE_REQUIRED')
        elif key.startswith('identity-'):
            ok=(obj.get('uniqueId')==plan['target']['uids'][key[9:]] and obj.get('projectId')==P
                and obj.get('disabled',False) is False and obj.get('email')==result['url'].split('/')[-1].split('?')[0])
        elif key=='vpc':
            ok=obj.get('name')==VPC and not obj.get('peerings') and obj.get('autoCreateSubnetworks') is False
        elif key=='subnet':
            ok=(obj.get('name')==SUB and obj.get('privateIpGoogleAccess') is True and
                obj.get('network','').endswith('/'+PROJECT+'/global/networks/'+VPC))
        elif key in ('managedZones','responsePolicies','policies'):
            ok=not obj.get('nextPageToken') and all(key=='managedZones' and v.get('visibility')=='public'
                                                  for v in obj.get(key,[]))
        elif key.endswith('Service'):
            ok=obj.get('state')=='ENABLED'
        elif key.startswith('off-'):
            ok=False
        else:
            ok=bool(obj.get('etag'))
        if not ok:
            gaps.append(key+'_REVIEW')
    return gaps


def observe(session,spec,reason):
    url=spec['url']
    gate((spec['method']=='GET' and spec['body'] is None) or
         (spec['method']=='POST' and spec['body']==POLICY and (url==CRM+':getIamPolicy' or
          re.fullmatch(re.escape(IAM)+r'[a-z0-9-]+@'+re.escape(P+'.iam.gserviceaccount.com:getIamPolicy'),url))),'READ_ONLY')
    with session.request(spec['method'],url,json=spec['body'],allow_redirects=False,timeout=(5,15)) as response:
        raw=response.content
        gate(len(raw)<=8*1024**2,'RESPONSE_SIZE')
        item=dict(status=response.status_code,url=url,utc=now().isoformat(),sha256=sha(raw))
        if response.status_code==200:
            item['value']=json.loads(raw)
        else:
            code=reason(raw)
            if response.status_code==404:
                try:
                    if json.loads(raw)['error']['status']=='NOT_FOUND':
                        code='NOT_FOUND'
                except (KeyError,ValueError,TypeError):
                    pass
            item['reason']=code if re.fullmatch('[A-Z_0-9]{2,64}',code) else 'UNKNOWN'
        return item


def run_reads(out,queries,batch,until,reason):
    rows={}
    for key,spec in queries.items():
        gate(now()+timedelta(seconds=21)<until,'READ_DEADLINE')
        if key in ('policies','responsePolicies','managedZones') and rows['dnsService'].get('value',{}).get('state')!='ENABLED':
            item=dict(status=0,reason='API_UNVERIFIED')
        else:
            try:
                item=observe(batch.quota if key in ('policies','responsePolicies','managedZones') else batch.sessions[0],spec,reason)
            except (OSError,ValueError,TypeError):
                item=dict(status=0,reason='READ_UNAVAILABLE')
        save(out/(key+'.json'),item)
        rows[key]=item
        if key=='billing' and assess(rows,None,None):
            break
    return rows


def settlement(out):
    print('Use actual settled gross including lag, current trial and conversion records only. Enter skips to HOLD.')
    path=input('Absolute private settlement evidence file, or Enter: ').strip()
    if not path:
        return None
    p=Path(path)
    gate(p.is_absolute() and p.resolve()==p and p.is_file() and p.stat().st_size>0,'COST_SOURCE')
    values=input('Settled gross INR, extra standby/lag, forecast through rollback, INR/USD, remaining trial INR: ').split()
    gate(len(values)==5,'COST_FIELDS')
    row=dict(zip(('settledGrossINR','standbyAndLagINR','forecastINR','INRperUSD','trialRemainingINR'),values))
    from decimal import Decimal
    gross,lag,forecast,rate,trial=map(Decimal,values)
    gate(all(v.is_finite() and v>=0 for v in (gross,lag,forecast,rate,trial)) and min(rate,forecast)>0
         and gross+lag+forecast<12*rate and trial>=forecast+lag+3*rate,'COST_HOLD')
    row.update(evidence=sha(p.read_bytes()),utc=now().isoformat(),source='owner supplied, pending review')
    return save(out/'settlement-input.json',row)


def main():
    os.umask(0o077)
    gate(os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty(),'PRIVATE_TERMINAL')
    folder,pins,review,hosted,operator=c['retained'](Path.home())
    prior=folder/'continuation-7778080473'
    plan,accepted,inverse=receipts(prior,pins,operator)
    root=folder.parent
    out=prior/'admission-7780594171'
    out.mkdir(mode=0o700,exist_ok=True)
    gate(out.resolve()==out and out.stat().st_uid==0 and not out.stat().st_mode&0o077,'OUTPUT')
    if (out/'read.intent').exists():
        print('Existing read intent preserved. No replay.')
        return remaining(out,plan)
    gate(now()<c['LATEST'],'WINDOW_CLOSED')
    g=runpy.run_path(str(HERE/'step05-mvp-g2-once.py'))
    job=root/'build-7674783913-7710136757'
    batch=g['command']['Command'](g,out,job,operator)
    queries=scope(plan,batch.account)
    proposal=dict(packet=PACK,decisions=accepted,queries=queries,latestStart=c['LATEST'].isoformat(),
        expiry=c['END'].isoformat(),plannedOff=plan['privateOff'],requiredAccess=plan['rights'],
        recovery=plan['recovery'],billingInverse=inverse,budget=plan['budget'],gates=plan['operationalGates'],
        dns=plan['dnsAlternative'],hosted=plan['remainingHostedRequirements'],executionAllowed=False)
    pin=sha(encode(proposal))
    path=out/'read-scope.json'
    if path.exists():
        gate(bound(path,pin)==proposal,'SCOPE_CHANGED')
    else:
        save(path,proposal)
    print('Prior receipts preserved. Private scope',path,pin)
    print('At most',len(queries),'reads: billing/status, identities, IAM preimages, network/DNS and service occupancy.')
    print('Single batch, no service enable, cost consent, resource writes, signing or dispatch. Stop on billing drift.')
    phrase='READ ADMISSION '+pin[:16]
    deadline=min(c['LATEST'],now()+timedelta(minutes=10))
    gate(input('Yasmin: type '+phrase+' or Enter to stop: ')==phrase and now()<deadline,'NO_AUTHORITY')
    batch.connect()
    try:
        until=min(c['LATEST'],now()+timedelta(minutes=15))
        gate(now()+timedelta(seconds=30)<until,'WINDOW_CLOSED')
        save(out/'read.intent',dict(pin=pin,owner=operator,phrase=phrase,utc=now().isoformat(),until=until.isoformat()))
        signal.alarm(max(1,int((until-now()).total_seconds())))
        rows=run_reads(out,queries,batch,until,g['recovery']['reason'])
    finally:
        signal.alarm(0)
        for session in batch.sessions:
            session.close()
    gaps=assess(rows,plan,batch.account)
    if set(rows)!=set(queries):
        gaps.append('INCOMPLETE')
    result=dict(scope=pin,receipts={k:sha(encode(v)) for k,v in rows.items()},gaps=gaps,
        pending=['settled cost and trial evidence','authenticated G4 projection and effective readback',
                 'actual revision, VPC DNS trust and control','exact authorized writes and guarded inverses',
                 'hosted storage, functional, negative, quota and stop observations','G8 and lagged cost settlement'],
        executionAllowed=False)
    print('Read journal',save(out/'readback.json',result),'gaps',gaps,flush=True)
    remaining(out,plan)


def remaining(out,plan):
    path=out/'readback.json'
    gate(path.is_file(),'INTERRUPTED_READ_RECONCILE_JOURNAL')
    report=json.loads(path.read_bytes())
    request=bound(out/'read-scope.json',report['scope'])
    gate(request['packet']==PACK,'PACKET')
    rows={k:bound(out/(k+'.json'),v) for k,v in report['receipts'].items()}
    gaps=report['gaps']
    if not any(k.startswith('billing_') for k in gaps) and not (out/'settlement-input.json').exists() and now()<c['LATEST']:
        settlement(out)
    supplied=out/'observations.json'
    if supplied.exists():
        gate(supplied.resolve()==supplied,'PRIVATE_FILE')
        data=json.loads(supplied.read_bytes())
        gate(data['packet']==PACK and data['readbackHash']==sha(path.read_bytes()),'OBSERVATIONS_SCOPE')
        if 'close' in data:
            c['verify_close'](plan,data['close'])
        if 'cost' in data:
            c['cost'](data['cost'])
        for phase in ('projected','readback'):
            if phase in data:
                for name,pin in data[phase]['snapshot']['evidence'].items():
                    gate(name in plan['evidenceDomains'],'DOMAIN')
                    bound(out/(phase+'-'+name+'.json'),pin)
        compared=c['access'](plan['target'],data)
        if 'tests' in data:
            gate(set(compared['results'])=={'projected','readback','storage'},'INCOMPLETE_G4')
            c['verify_results'](plan,data['tests'])
        print('Local receipt comparisons only',list(compared['results']),'provider authenticity still required')
    preimages={k:v['value'].get('etag') for k,v in rows.items()
               if k.endswith('Policy') and v['status']==200}
    packet=dict(packet=PACK,readbackHash=sha(path.read_bytes()),priorDecisions=request['decisions'],
        preimages=preimages,requiredAccess=plan['rights'],domains=plan['evidenceDomains'],
        extraChecks=plan['additionalChecks'],dns=plan['dnsAlternative'],approvalGates=plan['operationalGates'],
        lateStartExclusive=c['LATEST'].isoformat(),expiry=c['END'].isoformat(),off=plan['privateOff'],
        offChecks=plan['offChecks'],tests=plan['journeyChecks'],negatives=plan['negativeChecks'],
        limits=plan['limits'],evidenceInputs=plan['evidenceInputs'],recovery=plan['recovery'],
        billingInverse=request['billingInverse'],gaps=gaps,missing=report['pending'],
        settlementInput=sha((out/'settlement-input.json').read_bytes()) if (out/'settlement-input.json').exists() else None,
        grantsApproved=False,operationalConsent=None,executionAllowed=False)
    pin=sha(encode(packet))
    dest=out/('operational-HOLD-'+pin[:16]+'.json')
    if not dest.exists():
        save(dest,packet)
    print('Operational HOLD',pin,'gaps',gaps,'Product OFF. Production OFF.')


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        label=str(exc)
        sys.exit('HOLD '+(label if re.fullmatch('[A-Z_0-9]{2,64}',label) else type(exc).__name__))
