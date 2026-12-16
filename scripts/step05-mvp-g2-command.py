"""Issue 17 / 7771980938. One fresh authority, no replay of interrupted writes."""
import re, signal, time
from decimal import Decimal
from datetime import datetime, timedelta
from urllib.parse import urlencode

P='bajuto-step05-synth'
N='888378486197'
PROJECT='projects/'+N
API='billingbudgets.googleapis.com'
SERVICE='https://serviceusage.googleapis.com/v1/'
TARGET=SERVICE+PROJECT+'/services/'+API
BILL='https://cloudbilling.googleapis.com/v1/'
LINK=BILL+'projects/'+P+'/billingInfo'
BUDGET='https://'+API+'/v1/'
OLD_END='2026-12-16T13:43:34+00:00'


def require(ok,label):
    if not ok:
        raise ValueError(label)


def off(obj):
    return obj.get('projectId')==P and not obj.get('billingAccountName') and not obj.get('billingEnabled')


def previous(api,resume,marker,account,allowed,first):
    read=lambda p:api['decode'](p.read_bytes())
    claim=read(resume)
    require(re.fullmatch('runtime-g2-[a-z0-9_]{8}',claim['directory']),'RESUME_PATH')
    folder=resume.parent/claim['directory']
    require(folder.resolve()==folder,'RESUME_LINK')
    load=lambda name:read(folder/name)
    pin=api['digest'](folder/'plan.json')
    a=load('approval.json')
    plan=load('plan.json')
    require(api['digest'](folder/'approval.json')==claim['approval'] and pin==a['plan']
            and pin.startswith('12ec35d5d3bb33b4') and a['phrase']=='RESUME G2 '+pin[:16]
            and datetime.fromisoformat(a['recoveryBy']).replace(microsecond=0)==datetime.fromisoformat(OLD_END)
            and plan['previousClaim']==api['digest'](marker) and plan['firstDenied']==first
            and plan['db']==api['recovery']['DB'] and plan['allowed']==allowed,'RESUME_AUTHORITY')
    relink=load('RELINK.json')
    require(relink['plan']==pin and relink['account']==account and relink['denied']==first
            and load('RELINK.approved')['phrase']=='RELINK '+api['digest'](folder/'RELINK.json')[:16]
            and load('link.intent')==dict(account=account,recover=a['recoveryBy'])
            and all(off(load(x+'.json')) for x in ('initial','prelink','linked','before-unlink')),
            'PRIOR_LINK_UNRESOLVED')
    require(load(first[7:]+'.403')=={'reason':'BILLING_REQUIRED'}
            and load('completed-reads.json')=={} and load('configs.json')[first]==allowed[first]
            and load('blobs/'+first[7:]+'.intent')==allowed[first]
            and [p.name for p in (folder/'blobs').iterdir()]==[first[7:]+'.intent']
            and not any((folder/x).exists() for x in ('retry.intent','layers.json','risk-review.json')),
            'RESUME_READ_DRIFT')
    return api['digest'](resume)


def budget_spec(alert):
    return dict(displayName=alert,budgetFilter=dict(projects=[PROJECT],calendarPeriod='MONTH',
        creditTypesTreatment='EXCLUDE_ALL_CREDITS'),amount=dict(specifiedAmount=dict(currencyCode='INR',units='1140')),
        thresholdRules=[dict(thresholdPercent=x,spendBasis='CURRENT_SPEND') for x in (.5,1)],
        notificationsRule=dict(enableProjectLevelRecipients=True,disableDefaultIamRecipients=False))


def verify_budget(obj,alert):
    spec=budget_spec(alert)
    f=obj['budgetFilter']
    require(obj['displayName']==alert and not obj.get('spendCap')
            and f.get('calendarPeriod','MONTH')=='MONTH' and f['projects']==[PROJECT]
            and f['creditTypesTreatment']=='EXCLUDE_ALL_CREDITS'
            and not any(v for k,v in f.items() if k not in spec['budgetFilter']),'BUDGET_SCOPE')
    amount=obj['amount']['specifiedAmount']
    require(amount['currencyCode']=='INR' and amount['units']=='1140' and amount.get('nanos',0)==0
            and sorted((t['thresholdPercent'],t.get('spendBasis','CURRENT_SPEND'))
                       for t in obj['thresholdRules'])==[(.5,'CURRENT_SPEND'),(1,'CURRENT_SPEND')],'ALERT_LIMIT')
    rule=obj.get('notificationsRule',{})
    require(not rule.get('pubsubTopic') and not rule.get('monitoringNotificationChannels'),'ALERT_DESTINATION')
    return bool(rule.get('enableProjectLevelRecipients')),not rule.get('disableDefaultIamRecipients',False)


def costs(values):
    gross,pending,extra=map(Decimal,values)
    require(all(x.is_finite() and x>=0 and x.as_tuple().exponent>=-6 for x in (gross,pending,extra))
            and extra>0 and gross+pending+extra<12,'COST_STOP')
    return dict(gross=str(gross),pending=str(pending),incremental=str(extra),total=str(gross+pending+extra))


class Command:
    def __init__(self,api,out,job,operator):
        self.api,self.out,self.operator=api,out,operator
        self.save,self.now=api['save'],api['utc']
        self.account,self.alert=api['recovery']['Batch'](api,out,job,operator).trial()
        self.sessions=None
        self.pending=False
        self.ready=False
        self.collection=self.account+'/budgets'

    def packet(self,resume,marker,original,first):
        history=previous(self.api,resume,marker,self.account,original,first)
        print('Previous claims reconciled. Check current records for',P,self.account,self.alert)
        print('Stop if trial status, previous link settlement, pending requests, dependencies or costs are uncertain.')
        print('Enter current gross USD before credits, pending upper bound and positive incremental forecast')
        print('including bootstrap, retained resources, transfer and recovery. Alerts are not caps.')
        values=costs(input('Gross pending forecast (three USD amounts separated by spaces): ').split())
        source=input('Current cost/trial record reference and forecast basis (no secrets): ').strip()
        require(source and len(source)<=1024,'COST_EVIDENCE')
        values.update(evidence=source,ownerAttested=True,utc=self.now().isoformat())
        return dict(previous=history,oldDeadline=OLD_END,project=P,number=N,account=self.account,
                    enableOnly=API,budget=budget_spec(self.alert),costUSD=values,
                    disposition='retain API and matching alert for settlement; unlink only this new link',
                    bootstrapSeconds=300,executionMinutes=30,recoveryMinutes=10,
                    guards='same active Free Trial, no upgrade, prior attempts settled, no other writes or dependencies, monitor gross',
                    reads='billing status/account, service state/operation, full budget list and get, recipient IAM read only')

    def recover_only(self,claim):
        read=lambda p:self.api['decode'](p.read_bytes())
        marker=read(claim)
        require(re.fullmatch('runtime-g2-[a-z0-9_]{8}',marker['directory']),'RECOVERY_DIRECTORY')
        self.out=claim.parent/marker['directory']
        require(self.out.resolve()==self.out and (self.out/'link.intent').exists()
                and not (self.out/'unlinked.json').exists(),'CLAIM_RETAINED')
        a=read(self.out/'approval.json')
        pin=self.api['digest'](self.out/'plan.json')
        plan=read(self.out/'plan.json')
        self.recover=datetime.fromisoformat(a['recoveryBy'])
        self.stop=datetime.fromisoformat(a['until'])
        require(marker['approval']==self.api['digest'](self.out/'approval.json')
                and a['plan']==pin and a['phrase']=='EXECUTE G2 '+pin[:16]
                and plan['billing']['account']==self.account and plan['operator']==self.operator
                and plan['script']==self.api['digest'](self.api['HERE']/'step05-mvp-g2-once.py')
                and read(self.out/'link.intent')['body']==dict(billingAccountName=self.account)
                and self.now()<self.recover<=self.api['recovery']['END'],'RECOVERY_AUTHORITY')
        print('Recovery only under existing approval. No repeated writes or acquisition.')
        self.connect()
        self.pending=True
        self.cleanup()

    def connect(self):
        self.sessions=self.api['sdk'](self.operator)
        from google.auth.transport.requests import AuthorizedSession
        self.quota=AuthorizedSession(self.sessions[0].credentials.with_quota_project(P),max_refresh_attempts=0)
        self.quota.trust_env=False
        self.sessions=(*self.sessions,self.quota)

    def call(self,url,method='GET',body=None):
        session=self.quota if url.startswith((BUDGET,SERVICE)) else self.sessions[0]
        with session.request(method,url,json=body,timeout=(5,15),allow_redirects=False) as r:
            if r.status_code!=200:
                reason=self.api['recovery']['reason'](r.content)
                print('HOLD',method,r.status_code,reason,flush=True)
                raise ValueError('CONTROL_HTTP_'+str(r.status_code))
            return self.api['decode'](r.content)

    def write(self,name,url,method,body):
        self.save(self.out/(name+'.intent'),dict(url=url,method=method,body=body,utc=self.now().isoformat()))
        obj=self.call(url,method,body)
        self.save(self.out/(name+'.response'),obj)
        return obj

    def linked(self,state):
        return (state.get('projectId')==P and state.get('billingAccountName')==self.account
                and state.get('billingEnabled') is True)

    def wait_link(self,enabled):
        for i in range(10):
            state=self.call(LINK)
            if (self.linked(state) if enabled else off(state)):
                return state
            require(state.get('projectId')==P and state.get('billingAccountName','') in ('',self.account),'ACCOUNT_DRIFT')
            time.sleep(3)
        raise ValueError('BILLING_PROPAGATION')

    def service(self):
        state=self.call(TARGET)
        require(state['name']==PROJECT+'/services/'+API and state['state'] in ('ENABLED','DISABLED'),'SERVICE_DRIFT')
        return state['state']

    def enable(self):
        if self.service()=='DISABLED':
            op=self.write('enable',TARGET+':enable','POST',{})
            name=op['name']
            require(re.fullmatch(r'operations/[a-zA-Z0-9._-]+',name),'OPERATION')
            for i in range(24):
                if op.get('done'):
                    break
                time.sleep(3)
                op=self.call(SERVICE+name)
                require(op['name']==name,'OPERATION_DRIFT')
            require(op.get('done') and 'error' not in op,'ENABLE_UNRESOLVED')
            self.save(self.out/'enabled.json',op)
        require(self.service()=='ENABLED','API_DISABLED')

    def list_page(self,url):
        # Service activation may take time. Only repeat this read on explicit propagation lag.
        for attempt in range(6):
            with self.quota.get(url,timeout=(5,15),allow_redirects=False) as response:
                if response.status_code==200:
                    return self.api['decode'](response.content)
                reason=self.api['recovery']['reason'](response.content)
                require(response.status_code==403 and reason=='SERVICE_DISABLED'
                        and (self.out/'enabled.json').exists() and attempt<5,'BUDGET_LIST_FAILED')
            time.sleep(5)

    def listing(self):
        rows=[]
        token=''
        for i in range(20):
            query={'pageSize':100}
            if token:
                query['pageToken']=token
            obj=self.list_page(BUDGET+self.collection+'?'+urlencode(query))
            require(isinstance(obj,dict) and set(obj)<= {'budgets','nextPageToken'}
                    and isinstance(obj.get('budgets',[]),list),'LIST_FAILED')
            for row in obj.get('budgets',[]):
                projects=row.get('budgetFilter',{}).get('projects',[])
                if row.get('displayName')==self.alert or PROJECT in projects or 'projects/'+P in projects:
                    rows.append(row['name'])
            token=obj.get('nextPageToken')
            if not token:
                require(len(rows)<=1,'AMBIGUOUS_BUDGET')
                return rows
        raise ValueError('INCOMPLETE_LIST')

    def recipients(self,project,default):
        member='user:'+self.operator
        for active,url,roles in (
            (project,'https://cloudresourcemanager.googleapis.com/v1/projects/'+P,{'roles/owner'}),
            (default,BILL+self.account,{'roles/billing.admin'})):
            if active:
                policy=(self.call(url+':getIamPolicy','POST',{'options':{'requestedPolicyVersion':3}})
                        if url.startswith('https://cloudresourcemanager.') else
                        self.call(url+':getIamPolicy?options.requestedPolicyVersion=3'))
                if any(b['role'] in roles and not b.get('condition') and member in b['members']
                       for b in policy.get('bindings',[])):
                    return
        raise ValueError('OWNER_NOTIFICATION_UNVERIFIED')

    def budget(self):
        rows=self.listing()
        if not rows:
            require(self.linked(self.call(LINK)) and not self.listing(),'BUDGET_DRIFT')
            self.recipients(True,False)
            obj=self.write('budget',BUDGET+self.collection,'POST',budget_spec(self.alert))
            rows=[obj['name']]
            require(self.listing()==rows,'CREATE_UNVERIFIED')
        name,=rows
        require(re.fullmatch(self.collection+'/[A-Za-z0-9_-]+',name),'BUDGET_NAME')
        obj=self.call(BUDGET+name)
        require(obj['name']==name,'BUDGET_DRIFT')
        self.recipients(*verify_budget(obj,self.alert))
        self.save(self.out/'budget.verified',obj)

    def bootstrap(self):
        self.connect()
        acct=self.call(BILL+self.account)
        require(acct['name']==self.account and acct['open'] is True and acct.get('currencyCode','INR')=='INR','ACCOUNT')
        require(off(self.call(LINK)),'PRIOR_BILLING_UNRESOLVED')
        self.deadline=self.now()+timedelta(seconds=300)
        signal.alarm(300)
        self.pending=True
        state=self.write('link',LINK,'PUT',dict(billingAccountName=self.account))
        require(state['projectId']==P and state.get('billingAccountName')==self.account,'LINK_RESPONSE')
        self.save(self.out/'link.verified',self.wait_link(True))
        self.enable()
        self.budget()
        require(self.linked(self.call(LINK)) and self.now()<self.deadline,'BOOTSTRAP')
        self.ready=True
        signal.alarm(max(1,int((self.stop-self.now()).total_seconds())))
        print('Budget and owner notification route verified. Monitor gross, Ctrl-C on drift or USD 12.',flush=True)

    def fetch(self,k,op):
        require(self.ready and self.now()<self.stop,'NO_ACQUISITION')
        return self.api['fetch'](self.sessions,k,op)

    def cleanup(self):
        if not self.pending:
            return
        signal.alarm(max(1,int((self.recover-self.now()).total_seconds())))
        require(self.now()<self.recover,'RECOVERY_EXPIRED')
        print('Reconciling billing before offline scans.',flush=True)
        state=self.call(LINK)
        if not off(state):
            require(self.linked(state) and self.linked(self.call(LINK)),'ACCOUNT_DRIFT')
            require((self.out/'link.response').exists()
                    and self.api['decode']((self.out/'link.response').read_bytes()).get('billingAccountName')==self.account
                    and not (self.out/'unlink.intent').exists(),
                    'WRITE_OUTCOME_UNCERTAIN')
            self.write('unlink',LINK,'PUT',dict(billingAccountName=''))
            state=self.wait_link(False)
        if not (self.out/'link.response').exists():
            print('Unconfirmed link request. Reconcile pending state before any further action.')
            raise ValueError('LINK_OUTCOME_UNCERTAIN')
        self.save(self.out/'unlinked.json',state)
        print('Billing OFF verified. Retain alert and API. Monitor delayed charges.',flush=True)
        signal.alarm(max(1,int((self.stop-self.now()).total_seconds())))
        require(self.now()<self.stop,'WINDOW')
