"""7781233562: one exact admission gap session, with separately authorized recovery."""
import fcntl,json,os,re,runpy,signal,sys,time
from datetime import datetime,timedelta
from decimal import Decimal
from pathlib import Path

HERE=Path(__file__).resolve().parent
a=runpy.run_path(str(HERE/'step05-mvp-admission.py'))
g=runpy.run_path(str(HERE/'step05-mvp-g2-once.py'))
c,b=a['c'],g['command']
gate,sha,encode,save,bound,now=[a[k] for k in ('gate','sha','encode','save','bound','now')]
CSV='e398f9b72d65f442763d6341483eca9ee7d8359986b64b87770ccb7fee47e855'
GAPS=('account','dnsService','vpc','subnet','configPolicy','trustPolicy','cursorPolicy','keyPolicy',
      'policies','responsePolicies','managedZones')
DNS=a['API']+'dns.googleapis.com'
END=c['END']
START=c['LATEST']


def pinned(path,prefix):
    pin=sha(path.read_bytes())
    gate(pin.startswith(prefix),'PRIOR_PIN')
    return bound(path,pin),pin


def prior(home):
    folder,pins,_,_,owner=c['retained'](home)
    previous=folder/'continuation-7778080473'
    plan,accepted,inverse=a['receipts'](previous,pins,owner)
    journal=previous/'admission-7780594171'
    report,readpin=pinned(journal/'readback.json','6c270b0bb5661284')
    op,oppin=pinned(journal/'operational-HOLD-4c1cd83cbd61bc34.json','4c1cd83cbd61bc34')
    request=bound(journal/'read-scope.json',report['scope'])
    gate(report['scope'].startswith('a3465b5f0799747e') and request['decisions']==accepted==op['priorDecisions']
         and request['packet']==op['packet']==a['PACK'] and op['readbackHash']==readpin
         and op['billingInverse']==inverse and not op['executionAllowed']
         and sorted(x.split('_')[0] for x in report['gaps'])==sorted(GAPS),'GAP_SET')
    rows={k:bound(journal/(k+'.json'),pin) for k,pin in report['receipts'].items()}
    gate(len(rows)==33 and set(rows)==set(request['queries']) and b['off'](rows['billing']['value']),'JOURNAL')
    return journal,folder.parent/'build-7674783913-7710136757',plan,owner,request,rows,oppin


def proof(label):
    p=Path(input(label+' private absolute file path: ').strip())
    gate(p.is_absolute() and p.is_file() and p.resolve()==p and 0<p.stat().st_size<32*1024**2,'COST_FILE')
    return sha(p.read_bytes())


def reconcile(gross,lag,rate,trial,forecast):
    values=[Decimal(x) for x in (gross,lag,rate,trial,*forecast)]
    gate(all(x.is_finite() and x>=0 for x in values) and len(forecast) in (1,4),'COST_FORMAT')
    total,standby,fx,balance=values[:4]
    extra=sum(values[4:])
    gate(total>=Decimal('277.52') and 1<=fx<1000 and 0<balance<=Decimal('28302.04')
         and extra>0 and total+standby+extra<12*fx and balance>=standby+extra+3*fx,'COST_LIMIT')
    return dict(settledGrossINR=str(total),standbyAndLagINR=str(standby),INRperUSD=str(fx),
        trialRemainingINR=str(balance),forecastINR=str(extra),components=list(map(str,values[4:])),
        grossUpperINR=str(total+standby+extra),stopINR=str(12*fx),reserveINR=str(3*fx),ceilingINR=str(15*fx))


def costs():
    # 7781743917: reuse verified report; owner supplies one conservative bound,
    # not a false assertion that delayed billing has settled.
    p=Path('/root/step05-cost-evidence/original-billing.csv')
    gate(p.is_file() and p.resolve()==p and p.stat().st_uid==0
         and not p.stat().st_mode&0o077 and sha(p.read_bytes())==CSV,'CSV_DRIFT')
    print('Verified CSV: reported gross INR 277.52. Last observed trial INR 28302.04, net INR 0.')
    print('No new evidence files. Confirm same active Free Trial, no upgrade or concurrent activity.')
    print('Include unreported prior charges/standby in the lag upper bound; forecast covers this session and rollback.')
    print('Use conservative owner estimates, not claimed settled charges. If no defensible bounds, stop.')
    v=input('Lag upper INR, session+rollback upper INR, INR/USD conservative rate, trial lower INR (4 values): ').split()
    gate(len(v)==4,'COST_FIELDS')
    lag,forecast,fx,balance=v
    row=reconcile('277.52',lag,fx,balance,[forecast])
    row['reportedGrossINR']=row.pop('settledGrossINR')
    print('Estimated gross upper INR',row['grossUpperINR'],'stop before',row['stopINR'],'reserve',row['reserveINR'])
    return dict(row,csv=CSV,source='7781743917 verified report and direct owner conservative bounds; settlement unverified',
                forecastScope='retained resources, provider reads, temporary DNS API, network/logs, rollback',
                settlementVerified=False,trialStatus='owner attestation required at TRIAL approval')


def fresh_preflight(out,op):
    # Preserve the first preflight and every refresh; never erase stale evidence.
    paths=[out/'preflight.json',*out.glob('preflight-*.json')]
    valid=[]
    for p in paths:
        if not p.exists():
            continue
        gate(p.resolve()==p,'PREFLIGHT_PATH')
        row=json.loads(p.read_bytes())
        gate(row['prior']==op,'PREFLIGHT_DRIFT')
        if p.name!='preflight.json':
            gate(p.name=='preflight-'+sha(encode(row))+'.json','PREFLIGHT_PIN')
        if now()<datetime.fromisoformat(row['until']):
            valid.append(row)
    return max(valid,key=lambda x:datetime.fromisoformat(x['until'])) if valid else None


class Session(b['Command']):
    def __init__(self,out,job,owner,plan):
        super().__init__(g,out,job,owner)
        self.plan=plan
        self.queries=a['scope'](plan,self.account)

    def state(self):
        obj=self.call(DNS)
        gate(obj.get('name')=='projects/'+a['N']+'/services/dns.googleapis.com'
             and obj.get('state') in ('ENABLED','DISABLED'),'DNS_STATE')
        return obj['state']

    def change_dns(self,enable):
        action='enable' if enable else 'disable'
        body={} if enable else {'disableDependentServices':False}
        op=self.write('dns-'+action,DNS+':'+action,'POST',body)
        name=op['name']
        gate(re.fullmatch('operations/[A-Za-z0-9._-]+',name),'DNS_OPERATION')
        for _ in range(24):
            if op.get('done'):
                break
            time.sleep(3)
            op=self.call(b['SERVICE']+name)
            gate(op['name']==name,'DNS_OPERATION_DRIFT')
        gate(op.get('done') and 'error' not in op and self.state()==('ENABLED' if enable else 'DISABLED'),'DNS_OPERATION_HOLD')
        save(self.out/('dns-'+action+'.verified'),op)

    def budget_read(self):
        names=self.listing()
        gate(len(names)==1 and re.fullmatch(self.collection+'/[A-Za-z0-9_-]+',names[0]),'EXPECTED_EXISTING_ALERT')
        obj=self.call(b['BUDGET']+names[0])
        gate(obj.get('name')==names[0],'ALERT_DRIFT')
        self.recipients(*b['verify_budget'](obj,self.alert))
        save(self.out/'alert.verified',obj)

    def preflight(self):
        # Use the same full billing-account GET as the successful G2 session.
        try:
            acct=self.call(a['BILL']+self.account)
        except Exception as exc:
            print('Account GET failed',type(exc).__name__)
            raise
        gate(acct.get('name')==self.account and acct.get('open') is True and
             acct.get('currencyCode','INR')=='INR','ACCOUNT_DRIFT')
        if not (self.out/'account.json').exists():
            save(self.out/'account.json',acct)
        gate(b['off'](self.call(b['LINK'])) and self.service()=='ENABLED','BILLING_DRIFT')
        return self.state()

    def run(self,scope):
        gate(now()<self.stop and b['off'](self.call(b['LINK'])),'PRELINK_DRIFT')
        self.pending=True
        state=self.write('link',b['LINK'],'PUT',dict(billingAccountName=self.account))
        gate(state.get('projectId')==a['P'] and state.get('billingAccountName')==self.account,'LINK_RESPONSE')
        save(self.out/'link.verified',self.wait_link(True))
        self.budget_read()
        gate(self.state()==scope['dnsBefore'],'DNS_DRIFT')
        if scope['dnsBefore']=='DISABLED':
            gate(scope['temporaryDNS'] is True,'DNS_NOT_APPROVED')
            self.change_dns(True)
        rows={}
        for key in GAPS[2:]:
            gate(now()+timedelta(seconds=25)<self.stop,'READ_LIMIT')
            spec=self.queries[key]
            session=self.quota if spec['url'].startswith(a['DNS']) else self.sessions[0]
            item=a['observe'](session,spec,g['recovery']['reason'])
            save(self.out/(key+'.json'),item)
            rows[key]=item
        gaps=a['assess'](rows,self.plan,self.account)
        for key in GAPS[4:8]:
            value=rows[key].get('value',{})
            if any(m in ('allUsers','allAuthenticatedUsers') for binding in value.get('bindings',[])
                   for m in binding.get('members',[])):
                gaps.append(key+'_PUBLIC')
        save(self.out/'provider-readback.json',dict(gaps=gaps,records={k:sha(encode(v)) for k,v in rows.items()},
             access='POLICY_PREIMAGES_ONLY',dns='NETWORK_CONFIGURATION_ONLY',executionAllowed=False))
        print('Provider configuration gaps',gaps,'effective G4 and revision trust still required.')

    def recover(self,scope):
        if not (self.out/'link.intent').exists() or (self.out/'unlinked.json').exists():
            return
        gate(now()<self.recover_by,'RECOVERY_EXPIRED')
        signal.alarm(max(1,min(150,int((self.recover_by-now()).total_seconds()))))
        try:
            if scope['temporaryDNS'] and (self.out/'dns-enable.intent').exists():
                current=self.state()
                if current=='ENABLED':
                    gate((self.out/'dns-enable.verified').exists() and not (self.out/'dns-disable.intent').exists(),
                         'DNS_OWNERSHIP_UNKNOWN')
                    self.change_dns(False)
                else:
                    gate((self.out/'dns-disable.intent').exists(),'DNS_PENDING')
                save(self.out/'dns-restored.json',dict(state='DISABLED'))
        finally:
            self.pending=True
            self.recover=self.recover_by
            # The existing cleanup checks account ownership twice, journals the inverse and verifies OFF.
            # Its scan window check is irrelevant here. No further forward work is permitted.
            self.stop=self.recover_by
            super().cleanup()
            signal.alarm(0)


def tuples(plan):
    target=plan['target']
    principals={target['uids'][role]:spec['spec']['template']['spec']['serviceAccountName']
                for role,spec in plan['privateOff'].items()}
    result=[]
    for uid,permission,resource in plan['rights']:
        if permission.startswith(('cloudkms.','secretmanager.')):
            service=permission.split('.')[0]
            gate(resource.startswith('projects/'+a['P']+'/'),'G4_TARGET')
            result.append(dict(accessTuple=dict(principal=principals[uid],permission=permission,
                fullResourceName='//'+service+'.googleapis.com/'+resource)))
    gate(len(result)==12,'G4_SCOPE')
    return result


def effective(session):
    service=session.call(a['API']+'policytroubleshooter.googleapis.com')
    save(session.out/'troubleshooter.json',service)
    if service.get('state')!='ENABLED':
        print('G4 HOLD: Policy Troubleshooter unavailable. No enable.')
        return
    states=[]
    for i,request in enumerate(tuples(session.plan)):
        gate(now()+timedelta(seconds=25)<session.stop,'G4_LIMIT')
        url='https://policytroubleshooter.googleapis.com/v3/iam:troubleshoot'
        with session.quota.post(url,json=request,timeout=(5,15),allow_redirects=False) as response:
            body=response.json()
            save(session.out/('access-%02d.json'%i),dict(request=request,status=response.status_code,
                response=body,utc=now().isoformat()))
            if response.status_code!=200:
                print('G4 HOLD: provider HTTP',response.status_code)
                break
            states.append(body.get('overallAccessState','UNKNOWN'))
    print('G4 current pre-grant responses',len(states),'/12. No post-grant or indirect-control claim.')


def approve(out,label,scope,limit):
    pin=sha(encode(scope))
    path=out/(label+'-'+pin+'.json')
    if not path.exists():
        save(path,scope)
    else:
        bound(path,pin)
    phrase=label+' '+pin[:16]
    print('Review privately',path,flush=True)
    gate(input('Yasmin: type '+phrase+' or Enter to stop: ')==phrase and now()<limit,'NOT_APPROVED')
    return dict(scope=pin,phrase=phrase,utc=now().isoformat())


def finish(out,op):
    files={p.name:sha(p.read_bytes()) for p in out.iterdir() if p.is_file() and not p.name.startswith('closure-')}
    record=dict(prior=op,files=files,packet=a['PACK'],scope='admission only',step05='HOLD',
        billingOff=(out/'unlinked.json').exists() and b['off'](json.loads((out/'unlinked.json').read_bytes())),
        temporaryDnsRestored=(out/'dns-restored.json').exists(),finalLaggedCharges=None,
        hosted='NOT_RUN',g8='NOT_VERIFIED',product=False,production=False)
    pin=sha(encode(record))
    dest=out/('closure-'+pin+'.json')
    if not dest.exists():
        save(dest,record)
    print('Private evidence index',pin,'billing OFF receipt',record['billingOff'],'Step05 HOLD')


def execute(session,request,previous,op):
    out=session.out
    gate(request['queries']==session.queries,'READ_SCOPE_DRIFT')
    gate(request['billingInverse']==sha(encode(dict(method='PUT',url=b['LINK'],body=dict(billingAccountName='')))),'INVERSE_DRIFT')
    if (out/'approval.json').exists():
        auth=json.loads((out/'approval.json').read_bytes())
        scope=bound(out/('TRIAL-'+auth['scope']+'.json'),auth['scope'])
        gate(scope['prior']==op and scope['account']==session.account and scope['owner']==session.operator
             and auth['phrase']=='TRIAL '+auth['scope'][:16] and scope['runner']==sha(Path(__file__).read_bytes()),
             'RECOVERY_AUTHORITY')
        session.recover_by=datetime.fromisoformat(scope['recoverBy'])
        gate(session.recover_by<=END,'RECOVERY_TIME')
        if (out/'link.intent').exists() and not (out/'unlinked.json').exists():
            gate(now()<session.recover_by,'RECOVERY_EXPIRED')
            print('Prior authorized recovery only. No relink or repeated forward work.')
            session.connect()
            session.recover(scope)
        return
    gate(now()+timedelta(minutes=30)<START,'INSUFFICIENT_WINDOW')
    pre=fresh_preflight(out,op)
    if pre is not None:
        before=pre['dns']
        session.connect()
    else:
        print('Read same trial account, link, budget API and DNS service state only. No writes.')
        auth=approve(out,'READ',dict(prior=op,account=session.account,project=a['P'],owner=session.operator,
            calls=[a['BILL']+session.account,b['LINK'],b['TARGET'],DNS]),min(START,now()+timedelta(minutes=10)))
        session.connect()
        save(out/('read-approval-'+sha(encode(auth))+'.json'),auth)
        before=session.preflight()
        pre=dict(prior=op,dns=before,until=(now()+timedelta(minutes=15)).isoformat())
        path=out/'preflight.json'
        if path.exists():
            path=out/('preflight-'+sha(encode(pre))+'.json')
        save(path,pre)
    gate(before in ('ENABLED','DISABLED'),'DNS_STATE')
    print('Verified open account. DNS API',before,'Previous DNS state',previous['dnsService'].get('value',{}).get('state'))
    money=costs()
    anchor=now()
    session.stop=anchor+timedelta(minutes=15)
    session.recover_by=anchor+timedelta(minutes=25)
    gate(session.recover_by<START,'INSUFFICIENT_WINDOW')
    scope=dict(prior=op,runner=sha(Path(__file__).read_bytes()),owner=session.operator,account=session.account,
        trialOnly=True,project=a['P'],cost=money,stop=session.stop.isoformat(),recoverBy=session.recover_by.isoformat(),
        link=dict(url=b['LINK'],method='PUT',body=dict(billingAccountName=session.account)),
        unlink=dict(url=b['LINK'],method='PUT',body=dict(billingAccountName='')),inversePin=request['billingInverse'],
        alert=session.alert,verifyOnly=b['budget_spec'](session.alert),dnsBefore=before,temporaryDNS=before=='DISABLED',
        dnsService=DNS,dnsInverse='disable only owned enable, no dependents',queries={k:session.queries[k] for k in GAPS[2:]},
        troubleshootOnlyIfEnabled=tuples(session.plan),recovery='no link or unlink replay; stop on drift or pending work',
        noUpgrade=True,iamChanges=False,dispatch=False)
    print('Confirm same active Free Trial/no upgrade, conservative cost bounds including lag, and no concurrent activity or dependencies.')
    print('Budget alerts are not hard caps. Final lagged cost reconciliation remains pending.')
    print('One same-trial link, existing alert verification, nine missing reads, 12 current G4 checks only if available.')
    print('Temporary DNS API enable and guarded disable:',scope['temporaryDNS'],'No dependent disable.')
    print('Guarded unlink even on failure. Monitor gross, stop before USD 12. Reserve 3, ceiling 15. Ctrl-C to stop.')
    print('Forward stop',session.stop,'recovery by',session.recover_by)
    auth=approve(out,'TRIAL',scope,min(anchor+timedelta(minutes=5),datetime.fromisoformat(pre['until'])))
    save(out/'approval.json',auth)
    signal.alarm(max(1,int((session.stop-now()).total_seconds())))
    try:
        session.run(scope)
        effective(session)
    finally:
        signal.alarm(0)
        session.recover(scope)


def main():
    os.umask(0o077)
    gate(os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty(),'PRIVATE_TERMINAL')
    journal,job,plan,owner,request,rows,op=prior(Path.home())
    out=journal/'session-7781233562'
    out.mkdir(mode=0o700,exist_ok=True)
    gate(out.resolve()==out and out.stat().st_uid==0 and not out.stat().st_mode&0o077,'PATH')
    lock=(out/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    signal.signal(signal.SIGALRM,lambda *_:sys.exit('HOLD TIME_LIMIT'))
    session=Session(out,job,owner,plan)
    try:
        execute(session,request,rows,op)
    finally:
        if session.sessions:
            for s in session.sessions:
                s.close()
        finish(out,op)


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        label=str(exc)
        sys.exit('HOLD '+(label if re.fullmatch('[A-Z_0-9]{2,64}',label) else type(exc).__name__))
