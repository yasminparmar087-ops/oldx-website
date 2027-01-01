"""7778080473. Terminal decisions and private offline admission only."""
import hashlib,json,os,re,secrets,shutil,sys,subprocess
from pathlib import Path
from datetime import datetime,timedelta,timezone
from decimal import Decimal

HERE=Path(__file__).resolve().parent
END=datetime.fromisoformat('2026-12-17T06:25:18+00:00')
LATEST=END-timedelta(minutes=300)
REPORT='2d5a28e5fa1e483ca00a6b2536178617111714efbebcd07a9218297c3513a89a'
HOLD='98719164c380d84af6e85243f3a8fa1f5e9ba48ca0ee967661ae5034f35b47dd'
DNS='CVE-2026-148716'
FILES={'review.json':'1b246d672f5d73db','owner-decision.draft.json':'822bd82d165','hosted-HOLD.json':'1fe318ea312ee871'}
now=lambda:datetime.now(timezone.utc)
sha=lambda raw:hashlib.sha256(raw).hexdigest()
encode=lambda obj:json.dumps(obj,sort_keys=True,separators=(',',':')).encode()


def gate(condition,label):
    if not condition:
        raise ValueError(label)


def bound(path,pin):
    gate(path.resolve()==path and path.is_file(),'PRIVATE_PATH')
    raw=path.read_bytes()
    gate(sha(raw)==pin,'EVIDENCE_DRIFT')
    return json.loads(raw)


def save(path,obj):
    raw=encode(obj)
    with path.open('xb') as file:
        file.write(raw)
        file.flush()
        os.fsync(file.fileno())
    return sha(raw)


def retained(home):
    hits=[]
    for folder in home.glob('step05-review-*/runtime-review-*'):
        if all((folder/f).is_file() for f in FILES):
            pins={f:sha((folder/f).read_bytes()) for f in FILES}
            if all(pins[f].startswith(v) for f,v in FILES.items()):
                hits.append((folder,pins))
    gate(len(hits)==1,'CHECKPOINT_HASH_SELECTION')
    folder,pins=hits[0]
    review,draft,hosted=[bound(folder/f,pins[f]) for f in FILES]
    b=review['binding']
    gate(hosted['review']==draft['review']==pins['review.json'] and
         hosted['draft']==pins['owner-decision.draft.json'] and b==draft['binding']==hosted['binding']
         and b['report']==REPORT and b['hold']==HOLD and datetime.fromisoformat(b['expiry'])==END
         and not review['mandatoryRoleHolds'] and not review['unmapped'] and len(review['findings'])==41
         and len(review['advisories'])==20 and draft['modes']=={'off':'OWNER_REVIEW','candidate':'HOLD'}
         and not hosted['executionAllowed'] and not draft['approved'],'REVIEW_BINDING')
    gate({k for k,v in review['advisories'].items() if v['candidate']!='ACCEPT'}=={DNS}
         and all(v['off']=='ACCEPT' for v in review['advisories'].values()),'DECISION_DRIFT')
    root=folder.parent
    original,=[p for p in root.glob('hosted-HOLD-*.json') if sha(p.read_bytes())==HOLD]
    hold=bound(original,HOLD)
    gate(hold['target']==hosted['target'] and hold['privateOff']==hosted['privateOff']
         and b['target']==hold['targetSha256'],'TARGET_DRIFT')
    operator=bound(root/'build-7674783913-7710136757'/'packet.json',hold['packet'])['operator']
    return folder,pins,review,hosted,operator


def direct_owner(operator):
    # Existing SDK user credential in the owner's private terminal. No refresh or API calls.
    def offline(event,args):
        if event in ('socket.connect','socket.getaddrinfo','socket.sendto','subprocess.Popen','os.system'):
            raise PermissionError('OFFLINE_ONLY')
    sys.addaudithook(offline)
    exe=shutil.which('gcloud')
    lib=(Path(exe).resolve().parents[1] if exe else Path.home()/'google-cloud-sdk')/'lib'
    gate((lib/'gcloud.py').is_file(),'LOCAL_SDK')
    sys.path[:0]=[str(lib/'third_party'),str(lib)]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials import store
    from google.oauth2.credentials import Credentials
    cfg=properties.VALUES
    gate(cfg.core.account.Get()==operator and not operator.endswith('gserviceaccount.com')
         and not any(v.Get() for v in (cfg.auth.impersonate_service_account,cfg.auth.access_token_file,
                    cfg.auth.credential_file_override)) and not cfg.core.log_http.GetBool()
         and not cfg.auth.disable_ssl_validation.GetBool(),'DIRECT_OWNER')
    cred=store.LoadIfEnabled(allow_account_impersonation=False)
    gate(isinstance(cred,Credentials) and getattr(cred,'account','') in ('',None,operator)
         and bool(cred.refresh_token),'LOCAL_USER_CREDENTIAL')


def access(target,evidence):
    script="""import {requiredAccess,compareAccess,reviewHostedStorage} from './step05-mvp.mjs';
    let s=''; for await(const c of process.stdin)s+=c;
    const {target:t,evidence:e}=JSON.parse(s), rights=requiredAccess(t);
    const results={};
    for(const phase of ['projected','readback']){
      if(!e[phase])continue;
      const {snapshot,hash}=e[phase];
      if(snapshot.phase!==phase)throw Error();
      results[phase]=compareAccess(t,snapshot,hash);
    }
    if(e.storage)results.storage=reviewHostedStorage(t,e.readback.snapshot,e.readback.hash,
      e.storage.observations,e.storage.hash);
    process.stdout.write(JSON.stringify({rights,results}));"""
    result=subprocess.run(['node','--input-type=module','-e',script],cwd=HERE,env={'PATH':os.environ['PATH']},
        input=encode(dict(target=target,evidence=evidence)),capture_output=True,timeout=20)
    gate(result.returncode==0,'ACCESS_OR_STORAGE_MISMATCH')
    return json.loads(result.stdout)


# SHA256 of the canonical [admission closure digest, repair packet digest].
# This exception is unavailable to other packets and ordinary admission checks.
CARRY_SCOPE='918f47dca0e0239d1f00f57dae93683c440134b3a949945fa2dae976cb3b75bf'
CARRY_LIMIT=Decimal('279.97')


# One owner amendment, scoped to the recovered no-build window only.
SPENDING_PIN='889c25eb0758c53b5ae952b2aa8e10f2ecb5799e7a7c3118a005624dadf45fc9'
SPENDING_PACKET='0f901a7bfc45ee40730956fd281b44490cb639d6142a807db49f1e9eda9d6a8a'
SPENDING_LIMITS=dict(stopUSD=20,reserveUSD=5,ceilingUSD=25)

def amended(row,packet):
    if 'spendingApproval' not in row:return False
    gate(row['spendingApproval']==SPENDING_PIN and packet==SPENDING_PACKET
         and 'carryForward' in row,'SPENDING_SCOPE')
    return True

def cost(row,*,repair_packet=None):
    stop,reserve=(20,5) if amended(row,repair_packet) else (12,3)
    gross_key='settledGrossINR'
    if 'carryForward' in row:
        carry=row['carryForward']
        gate(row.get('settled') is False and 'settledGrossINR' not in row and
             isinstance(carry,dict) and set(carry)=={'admission','limitINR'} and
             sha(encode([carry['admission'],repair_packet]))==CARRY_SCOPE and
             carry['limitINR']==str(CARRY_LIMIT),'CARRY_SCOPE')
        gross_key='reportedGrossINR'
    else:
        gate(row['settled'] is True,'COST_HOLD')
    values=[Decimal(str(row[k])) for k in (gross_key,'standbyAndLagINR','forecastINR','INRperUSD','trialRemainingINR')]
    gross,lag,forecast,rate,trial=values
    gate(all(v.is_finite() and v>=0 for v in values) and min(rate,forecast)>0
         and gross+lag+forecast<stop*rate and trial>=forecast+lag+reserve*rate
         and all(row[k] is True for k in ('sameTrial','alertsVerified','unlinkAuthority')),'COST_HOLD')
    if 'carryForward' in row:
        # Reserve the entire approved prior lag inside the existing lag bound.
        gate(gross>=Decimal('279.97') and lag>=CARRY_LIMIT,'CARRY_RESERVE')


def schedule(start):
    gate(start.tzinfo is not None and start<LATEST,'WINDOW_CLOSED')
    return {name:(start+timedelta(minutes=n)).isoformat() for name,n in
            [('start',0),('dispatchFrom',180),('dispatchUntil',200),('recoveredBy',300)]}


def recovery(plan):
    return dict(always='Stop dispatch/signing on failure, ambiguity, drift, quota or timeout. Settle pending effects first.',
        roles={role:dict(image=item['image'],serviceUid=None,resourceVersion=None,baselineIAM=None,
            offRevision=None,candidateRevision=None,restorePercent=100,removeOwnedTag=True,
            retireCandidate=True,verifyIAMEqualsBaseline=True) for role,item in plan['binding']['subjects'].items()},
        objects=[dict(path=plan['target'][key],ownedGeneration=None,precondition='ifGenerationMatch',absent=None)
                 for key in ('activation','fixture')],
        product='c2_'+plan['target']['run']+'_product',usersByVerifiedUid=['seller','buyer'],
        order=['settle ledger and signing','restore pinned traffic by resourceVersion','retire owned tags and candidates',
               'remove owned generations, documents by updateTime and exact synthetic UIDs',
               'revoke temporary access and pilot secret versions, match IAM postimage ETags before inverse',
               'verify effective revocation and retained image dependencies','settle services and outstanding operations',
               'check owned link twice, unlink once, read back OFF, reconcile delayed gross and retained alert/API'],
        billing=dict(forward='only same trial after separate approval',inverse='PUT billingInfo with empty billingAccountName',
                     requireOwnedIntent=True,noReplay=True,expectedProject=plan['target']['project'],
                     requireEmptyAccount=True,requireDisabled=True,laggedFinalGrossINR=None),
        verifier='functions/staging-marketplace/four-role/contract.mjs#verifyRehearsalCleanup',
        onDrift='Freeze affected writes. No blind retries, deletion of shared resources or account changes.')


def verify_results(plan,results):
    # These checks are necessary, never proof of the observations' authenticity.
    t=schedule(datetime.fromisoformat(results['start']))
    seen=set()
    def receipt(row):
        pin=row['receipt']
        gate(re.fullmatch('[a-f0-9]{64}',pin) and pin!='0'*64 and pin not in seen,'RECEIPT')
        seen.add(pin)
    for role,item in plan['binding']['subjects'].items():
        row=results['off'][role]
        receipt(row)
        gate(row['image']==item['image'] and row['uid']==plan['target']['uids'][role] and row['http']==200
             and row['state']=='OFF' and row['productReady'] is False and row['pinnedPercent']==100
             and row['private'] is True and not row['tags'] and row['startupMatches'] is True,'OFF_DRIFT')
    gate([r['case'] for r in results['journey']]==plan['journey'] and
         sorted(r['case'] for r in results['negative'])==sorted(plan['negatives']),'TEST_COVERAGE')
    for row in results['journey']+results['negative']:
        receipt(row)
        at=datetime.fromisoformat(row['utc'])
        gate(datetime.fromisoformat(t['dispatchFrom'])<=at<datetime.fromisoformat(t['dispatchUntil'])
             and row['verified'] is True,'TEST_WINDOW')
        if row['case'] in plan['negatives']:
            gate(row['denied'] is True and row['before']==row['after'] and row['additionalProviderWork']==0,'DENIAL')
    for key in ('requests','signatures','statusReads'):
        n=results['counters'][key]
        gate(type(n)==int and 0<n<=plan['limits'][key],'QUOTA')
    gate(results['counters']['requests']>=len(plan['journey'])+len(plan['negatives']),'REQUEST_COUNT')


def verify_close(plan,event,*,spending=None):
    gate(spending in (None,SPENDING_PIN),'SPENDING_SCOPE')
    ceiling=25 if spending else 15
    gate(event['project']==plan['target']['project'] and event['billingEnabled'] is False and
         event['billingAccountName']=='' and event['pending']==0 and event['settled'] is True
         and Decimal('0')<=Decimal(str(event['finalGrossUSD']))<=ceiling,'SETTLEMENT')
    hashes=set()
    for k in ('ledger','traffic','iam','candidatesAbsent','objectsAbsent','usersAbsent','documentsAbsent',
              'signersRevoked','pilotSecretsRetired','effectiveRevocation','billingReadback','laggedCharges'):
        gate(re.fullmatch('[a-f0-9]{64}',event[k]) and event[k]!='0'*64,'G8_RECEIPT')
        hashes.add(event[k])
    gate(len(hashes)==12,'G8_DISTINCT')


def prepare(folder,pins,review,hosted):
    out=folder/'continuation-7778080473'
    out.mkdir(mode=0o700,exist_ok=True)
    gate(out.resolve()==out and out.stat().st_uid==0 and not out.stat().st_mode&0o077,'PRIVATE_OUTPUT')
    plan=dict(hosted,checkpoint=7778080473,prior=pins,status='HOLD',executionAllowed=False,
              runner=sha(Path(__file__).read_bytes()),evidenceWindowOpenAtPriorReview=hosted['evidenceWindowOpen'])
    del plan['evidenceWindowOpen']
    plan['recovery']=recovery(plan)
    plan['costInputs']=dict.fromkeys(['settledGrossINR','standbyAndLagINR','forecastINR','INRperUSD',
        'trialRemainingINR','settled','sameTrial','alertsVerified','unlinkAuthority'])
    plan['evidenceInputs']=dict(projected=['snapshot','hash'],readback=['snapshot','hash'],
        storage=['observations','hash'],tests=['start','off','journey','negative','counters'],
        close=['ledger','traffic','iam','candidatesAbsent','objectsAbsent','usersAbsent','documentsAbsent',
               'signersRevoked','pilotSecretsRetired','effectiveRevocation','billingReadback','laggedCharges',
               'finalGrossUSD','settled','pending','billingAccountName','billingEnabled','project'])
    plan['rights']=access(plan['target'],{})['rights']
    plan['evidenceDomains']='ancestry iam roleContents aliases credentials selectors serviceAgents data custody administration resourceContexts noDrift'.split()
    plan['additionalChecks']=['closed client rules','Mediator and Backend Auth revocation','Backend default DB scoped CRUD',
        'current UID, role, condition, PAB and inherited control closure','builder revoked','no reusable delegated authority']
    plan['dnsAlternative']=dict(cve=DNS,default='HOLD',scope='one 20-minute isolated synthetic rehearsal only',
        residual='Assume RES_NOAAAA may be active. Malformed reply from compromised DNS could crash a role, interrupt work and leave pending effects.',
        require=['actual named revisions match approved digests and fixed hosts, no resolver or loader overrides',
                 'all traffic on reviewed VPC, approved DNS routing including policies, forwarding and private zones',
                 'no untrusted resolver control or unexplained route, no arbitrary destination, no customer data',
                 'stop on DNS error, crash or restart; no replay; settle pending operations and restore OFF'],
        override='Only the effective flag uncertainty may be accepted. Unknown DNS trust or missing recovery remains HOLD.')
    plan['dnsAlternative']['sources']=['https://docs.cloud.google.com/run/docs/securing/private-networking',
        'https://security-tracker.debian.org/tracker/'+DNS]
    plan['offChecks']=['only absent services','internal ingress, Invoker enforced, all traffic VPC, min 0 max 1',
        'match UID, digest, command, args, false flag, no mounts','private GET /health 200 OFF productReady false',
        'named OFF revision 100%, no tag, record service UID, resourceVersion, IAM and inverse']
    plan['journeyChecks']=['seller save durable draft','seller publish version','buyer list minimized view',
        'buyer detail pinned fixture','seller edit version','seller withdraw and verify buyers lose access']
    plan['negativeChecks']='guest revoked cross-owner role malformed replay quota stop'.split()
    plan['operationalGates']=['fresh scoped reads only after consent; cost, drift, projected access and recovery preimages',
        'explicit same-trial budget and OFF creates with approved inverses','OFF evidence and guarded minimal IAM/config deltas',
        'fresh authenticated G4 readback after propagation; no unknowns','numeric mounts, fixture generation and controller signature',
        'candidate 0%, OFF 100%, exact private tags; DNS decision plus actual routing and observer receipt',
        'separate activation, lifecycle and dispatch approval; 7 Storage positives counted once and 7 authenticated denials',
        'journey and negatives within counters; immediate G8 also on failure']
    path=out/'packet.json'
    if path.exists():
        gate(bound(path,sha(encode(plan)))==plan,'PACKET_DRIFT')
    else:
        save(path,plan)
    return out,plan


def decision(out,plan,review,operator,mode):
    path=out/(mode+'.json')
    packet=sha(encode(plan))
    if path.exists():
        gate(path.resolve()==path and path.stat().st_uid==0 and not path.stat().st_mode&0o077,'DECISION_PATH')
        previous=json.loads(path.read_bytes())
        gate(previous['packet']==packet and previous['owner']==operator and previous['mode']==mode
             and previous['executionAllowed'] is False and previous['binding']==plan['binding']
             and previous['expiry']==END.isoformat() and previous['prior']==plan['prior']
             and previous['decision']==('ACCEPT OFF ' if mode=='off' else 'ACCEPT CONDITIONAL DNS ')+packet[:16]
             and datetime.fromisoformat(previous['utc'])<=now(),'DECISION_DRIFT')
        return sha(path.read_bytes())
    gate(now()<LATEST,'WINDOW_CLOSED')
    print('Private packet',out/'packet.json',packet)
    print('Prior per-finding review',out.parent/'review.json')
    print('Prior evidence',plan['prior'],'exclusive cutoff',END.isoformat())
    if mode=='off':
        print('Yasmin only. Confirm personal review of these exact bounded OFF residuals and controls.')
        for c,row in review['advisories'].items():
            print(c,len(row['groups']),row['analysis'])
        phrase='ACCEPT OFF '+packet[:16]
        reason='One internal disabled rehearsal baseline only, exact reviewed controls; stop on drift, new material exposure or expiry.'
    else:
        print('Separate candidate proposal',plan['dnsAlternative'])
        phrase='ACCEPT CONDITIONAL DNS '+packet[:16]
        reason='Accept conditional availability risk only under every DNS alternative control. No live route evidence or dispatch granted.'
    gate(input('Type '+phrase+' or Enter for HOLD: ')==phrase,'NO_DECISION')
    at=now()
    gate(at<LATEST,'WINDOW_CLOSED')
    record=dict(mode=mode,owner=operator,utc=at.isoformat(),nonce=secrets.token_hex(16),
        authentication='local direct SDK credential plus private interactive confirmation; no online identity assertion',
        packet=packet,prior=plan['prior'],binding=plan['binding'],expiry=END.isoformat(),reason=reason,
        scopedGroups={c:row['groups'] for c,row in review['advisories'].items() if mode=='off' or c==DNS},
        decision=phrase,executionAllowed=False,activationAllowed=False,product=False,production=False)
    return save(path,record)


def main():
    os.umask(0o077)
    gate(os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty(),'OWNER_TERMINAL')
    folder,pins,review,hosted,operator=retained(Path.home())
    out,plan=prepare(folder,pins,review,hosted)
    print('Prepared',sha(encode(plan)),'UTC',now().isoformat(),'latest start exclusive',LATEST.isoformat())
    evidence=out/'observations.json'
    if evidence.exists():
        gate(evidence.resolve()==evidence,'OBSERVATIONS_PATH')
        data=json.loads(evidence.read_bytes())
        gate(data['packet']==sha(encode(plan)),'OBSERVATIONS_SCOPE')
        if 'close' in data:
            verify_close(plan,data['close'])
        if 'cost' in data:
            cost(data['cost'])
        result=access(plan['target'],data)
        if 'tests' in data:
            gate(set(result['results'])=={'projected','readback','storage'},'G4_INCOMPLETE')
            verify_results(plan,data['tests'])
        print('Local comparisons only. Provider evidence and authority remain unverified.',list(result['results']))
    gate(now()<LATEST,'WINDOW_CLOSED')
    direct_owner(operator)
    print('OFF receipt',decision(out,plan,review,operator,'off'))
    print('DNS alternative receipt',decision(out,plan,review,operator,'dns'))
    print('HOLD: costs, authenticated projected and effective access, routes, scoped live approvals and recovery remain open. No dispatch.')


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        label=str(exc)
        sys.exit('HOLD '+(label if re.fullmatch('[A-Z_0-9]{2,60}',label) else type(exc).__name__))
