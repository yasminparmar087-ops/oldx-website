"""Recovery for Issue 17 / 7770907561. Billing changes stay in the owner's console."""
import json, re, signal
from datetime import datetime, timedelta
from decimal import Decimal

DB='43fdae4dcd256598cbbcf7c5c0078ed62a389420ce4f6fe79d138beab84d87a5'
END=datetime.fromisoformat('2026-12-17T06:25:18+00:00')
PROJECT='bajuto-step05-synth'
URL='https://cloudbilling.googleapis.com/v1/projects/'+PROJECT+'/billingInfo'


def reconcile(api,marker,blobs,roles,operator):
    check,read,digest=api['check'],lambda p:api['decode'](p.read_bytes()),api['digest']
    claim=read(marker)
    check(re.fullmatch('runtime-g2-[a-z0-9_]{8}',claim['directory']),'CLAIM')
    old=marker.parent/claim['directory']
    check(old.resolve()==old and digest(old/'approval.json')==claim['approval'],'APPROVAL')
    approval=read(old/'approval.json')
    plan=read(old/'plan.json')
    check(digest(old/'plan.json')==approval['plan'] and approval['plan'].startswith('b3e5a3dfc9fbc11a')
          and approval['phrase']=='READ G2 b3e5a3dfc9fbc11a' and plan['report']==api['REPORT']
          and plan['db']==DB and plan['subjects']==roles and plan['operator']==operator
          and digest(old/'classification.json')==plan['classification'],'OLD_PLAN')
    ops=read(old/'configs.json')
    done=read(old/'completed-reads.json')
    cache=old/'blobs'
    intents={'sha256:'+p.stem:read(p) for p in cache.glob('*.intent')}
    failed=set(intents)-set(done)
    check(len(ops)==4 and sum(v['size'] for v in ops.values())==115906 and len(failed)==1
          and not (old/'layers.json').exists() and not (old/'risk-review.json').exists()
          and all(intents.get(k)==ops.get(k)==plan['allowed'][k]==op for k,op in intents.items())
          and all(intents.get(k)==op for k,op in done.items())
          and {p.name for p in cache.iterdir()}=={k[7:] for k in done}|{k[7:]+'.intent' for k in intents},
          'JOURNAL_DRIFT')
    for k,op in done.items():
        raw=(cache/k[7:]).read_bytes()
        check(k in blobs and len(raw)==op['size'] and 'sha256:'+api['sha'](raw)==k,'COMPLETED_BLOB')
        blobs[k]=raw
    print('Verified prior reads',len(done),'one denied config',next(iter(failed)))
    return plan['allowed'],failed.pop()


def reason(raw):
    try:
        obj=json.loads(raw)
        err=obj.get('error',{})
        details=err.get('details',[]) if isinstance(err,dict) else []
        reasons={d.get('reason') for d in details if d.get('@type')=='type.googleapis.com/google.rpc.ErrorInfo'}
        if reasons:
            value,=reasons
            return value if re.fullmatch('[A-Z][A-Z0-9_]{2,63}',value) else 'UNKNOWN'
        messages=[e['message'] for e in obj.get('errors',[])]
        if isinstance(err,dict) and err.get('message'):
            messages.append(err['message'])
        msg,=messages
        if re.search(r'billing (?:is disabled|must be enabled|has not been enabled|is not enabled)|requires billing to be enabled',msg,re.I):
            return 'BILLING_REQUIRED'
        if 'artifactregistry.repositories.downloadArtifacts' in msg and 'denied' in msg.lower():
            return 'DOWNLOAD_PERMISSION_DENIED_OR_RESOURCE_ABSENT'
        if 'Unauthenticated request' in msg:
            return 'UNAUTHENTICATED'
    except (ValueError,TypeError,AttributeError,KeyError):
        pass
    return 'UNKNOWN'


class Batch:
    def __init__(self,api,out,job,operator):
        self.api,self.out,self.job,self.operator=api,out,job,operator
        self.check,self.save,self.now=api['check'],api['save'],api['utc']
        self.sessions=None
        self.pending=False
        self.attempted=False

    def consent(self,label,payload):
        pin=self.save(self.out/(label+'.json'),payload)
        phrase=label+' '+pin[:16]
        print('Review private',self.out/(label+'.json'),pin)
        self.check(input('Yasmin, type '+phrase+' or Enter to stop: ')==phrase,'DECLINED')
        self.save(self.out/(label+'.approved'),dict(phrase=phrase,utc=self.now().isoformat()))

    def state(self,stage):
        with self.sessions[0].get(URL,timeout=(8,15),allow_redirects=False) as r:
            self.check(r.status_code==200,'BILLING_READ_FAILED')
            obj=r.json()
        self.check(obj.get('projectId')==PROJECT and obj.get('name')=='projects/'+PROJECT+'/billingInfo','PROJECT_DRIFT')
        self.save(self.out/(stage+'.json'),obj)
        return obj.get('billingAccountName',''),obj.get('billingEnabled',False)

    def trial(self):
        read=lambda name:self.api['decode']((self.job/'billing'/name).read_bytes())
        scope=read('authority.json')['scope']
        account=scope['link']['body']['billingAccountName']
        self.check(re.fullmatch('billingAccounts/[A-Z0-9]{6}-[A-Z0-9]{6}-[A-Z0-9]{6}',account)
                   and read('link.intent')==scope['link'] and read('link.verified')['billingAccountName']==account
                   and read('alert.json')['name']==scope['alert'],'TRIAL_HISTORY')
        return account,scope['alert']

    def relink(self,k):
        account,alert=self.trial()
        print('Console only. Verify same active Free Trial',account,'project',PROJECT,
              'no upgrade, other activity or dependencies. Confirm prior settlement and safe immediate unlink.')
        print('Gross USD before credits. Include pending costs, transfer, retained storage, keys and all project charges through recovery.')
        prior=Decimal(input('Cumulative gross including pending USD: '))
        extra=Decimal(input('Conservative incremental gross USD through recovery (positive): '))
        self.check(prior>=0 and extra>0 and prior+extra<12,'COST_STOP')
        self.account=account
        self.consent('RELINK',dict(account=account,project=PROJECT,alert=alert,prior=str(prior),
            forecast=str(extra),stopUSD=12,reserveUSD=3,ceilingUSD=15,denied=k,
            plan=self.api['digest'](self.out/'plan.json'),stop=self.stop.isoformat(),recover=self.recover.isoformat()))
        self.check(self.now()+timedelta(minutes=3)<self.stop and self.state('prelink')==('',False),'LINK_DRIFT')
        self.save(self.out/'link.intent',dict(account=account,recover=self.recover.isoformat()))
        self.pending=True
        print('Link ONLY',PROJECT,'to',account,'in console. Restore only missing matching alert',alert,
              'monthly project gross INR at approved conversion, actual USD 6/12 equivalent, exclude credits, owner email.')
        print('Monitor manually. Stop at USD 12 or drift. Reserve 3, ceiling 15. Recover by',self.recover)
        self.check(input('After alert readback type ALERT VERIFIED: ')=='ALERT VERIFIED','ALERT')
        self.check(self.state('linked')==(account,True),'LINK_UNVERIFIED')
        self.save(self.out/'alert.verified',dict(alert=alert,utc=self.now().isoformat()))

    def fetch(self,k,op):
        if not self.sessions:
            self.sessions=self.api['sdk'](self.operator)
            self.check(self.state('initial')==('',False),'EXPECTED_BILLING_OFF')
        try:
            return self.api['fetch'](self.sessions,k,op)
        except PermissionError as exc:
            code=str(exc)
            print('Current HTTP 403',code)
            self.save(self.out/(k[7:]+'.403'),dict(reason=code))
            self.check(not self.attempted and code in ('BILLING_DISABLED','BILLING_REQUIRED'),'REGISTRY_DENIED')
            self.attempted=True
            self.relink(k)
            self.save(self.out/'retry.intent',dict(digest=k))
            return self.api['fetch'](self.sessions,k,op)

    def cleanup(self):
        if self.pending:
            signal.alarm(0)
            print('RECOVERY ONLY. Verify operation ownership, no pending changes or dependencies and gross charges.')
            print('If interrupted, reconcile in console immediately. Deadline',self.recover)
            signal.alarm(max(1,int((self.recover-self.now()).total_seconds())))
            state=self.state('before-unlink')
            if state!=('',False):
                self.check(state==(self.account,True),'ACCOUNT_DRIFT')
                self.check(input('If safe and solely this link type UNLINK: ')=='UNLINK','RECOVERY_REQUIRED')
                self.check(self.state('guard')==state,'UNLINK_DRIFT')
                self.save(self.out/'unlink.intent',dict(account=self.account))
                print('Unlink only',PROJECT,'from',self.account,'in console. Keep cost monitoring through settlement.')
                input('Press Enter after unlink settles: ')
                self.check(self.state('unlinked')==('',False),'UNLINK_UNVERIFIED')
            print('Billing OFF at readback. Reconcile delayed charges and any pending request.')
            signal.alarm(max(1,int((self.stop-self.now()).total_seconds())))
            self.check(self.now()<self.stop,'SCAN_WINDOW')


def recover_only(api,root,resume,job,operator):
    read=lambda p:api['decode'](p.read_bytes())
    claim=read(resume)
    out=root/claim['directory']
    check=api['check']
    check(out.resolve()==out and out.parent==root and api['digest'](out/'approval.json')==claim['approval']
          and (out/'link.intent').exists() and not (out/'unlinked.json').exists()
          and not (out/'risk-review.json').exists(),'RESUME_RETAINED')
    batch=Batch(api,out,job,operator)
    batch.account,_=batch.trial()
    batch.recover=datetime.fromisoformat(read(out/'approval.json')['recoveryBy'])
    check(read(out/'link.intent')==dict(account=batch.account,recover=batch.recover.isoformat())
          and api['utc']()<batch.recover<=END,'MANUAL_RECOVERY_REQUIRED')
    print('Recovery only. Reconcile outstanding console operations. No blob reads or scans.')
    check(input('Type CHECK BILLING for current project readback: ')=='CHECK BILLING','DECLINED')
    batch.sessions=api['sdk'](operator)
    try:
        state=batch.state('recovery-'+api['utc']().strftime('%H%M%S'))
        if state==('',False):
            print('Billing OFF at readback. Verify no pending link and reconcile charges.')
            return
        check(state==(batch.account,True) and not (out/'unlink.intent').exists(),'MANUAL_RECONCILIATION_REQUIRED')
        print('Confirm sole ownership, settlement, no dependencies or pending operations.')
        check(input('If safe type UNLINK: ')=='UNLINK','RECOVERY_REQUIRED')
        check(batch.state('recovery-guard')==state and api['utc']()<batch.recover,'DRIFT')
        batch.save(out/'unlink.intent',dict(account=batch.account))
        input('Unlink only '+PROJECT+' from '+batch.account+' in console then press Enter: ')
        check(api['utc']()<batch.recover and batch.state('unlinked')==('',False),'MANUAL_RECOVERY_REQUIRED')
        print('Billing OFF verified. Monitor through settlement.')
    finally:
        for session in batch.sessions:
            session.close()
