"""Owner-only private OFF deployment and guarded service policy operations."""
import copy,fcntl,json,os,re,runpy,signal,sys,time
from datetime import datetime,timedelta
from pathlib import Path
HERE=Path(__file__).resolve().parent
f=runpy.run_path(str(HERE/'step05-mvp-g4-final.py'))
x,a,b=f['x'],f['a'],f['b']
gate,sha,encode,save,bound,now=[x[k] for k in ('gate','sha','encode','save','bound','now')]
ROOT='https://asia-south1-run.googleapis.com/apis/serving.knative.dev/v1/namespaces/'+a['P']+'/services'
ROLES=('reader','backend','gateway','mediator')
NETWORK='oldx-c2-staging-private-vpc'
SUBNET='oldx-c2-staging-asia-south1'
ANNOTATION='run.googleapis.com/network-interfaces'
FAILED_REV='oldx-c2-kms-reader-h2ah-00001-2fp'
RESUME_PIN='6022c1f4826ff740cb0df2dc5984723a0c4e3a773739d9d7004699af606fb862'

def canonical_network(value):
    interfaces=json.loads(value)
    gate(isinstance(interfaces,list) and len(interfaces)==1,'NETWORK_COUNT')
    row=interfaces[0]
    gate(set(row)=={'network','subnetwork'},'NETWORK_FIELDS')
    def exact(v,suffix,short):
        gate(v in (short,'projects/'+a['P']+'/'+suffix,'projects/'+a['N']+'/'+suffix),'NETWORK_SCOPE')
        return 'projects/'+a['P']+'/'+suffix
    return [dict(network=exact(row['network'],'global/networks/'+NETWORK,NETWORK),
                 subnetwork=exact(row['subnetwork'],'regions/asia-south1/subnetworks/'+SUBNET,SUBNET))]

def corrected(plan):
    plan=copy.deepcopy(plan)
    for spec in plan['privateOff'].values():
        ann=spec['spec']['template']['metadata']['annotations']
        gate(ann['run.googleapis.com/vpc-access-egress']=='all-traffic','EGRESS')
        ann[ANNOTATION]=json.dumps(canonical_network(ann[ANNOTATION]),separators=(',',':'))
    return plan

def prior_failed_resume(journal,op,plan,owner,account,uid,previous):
    folder=journal/'hosted-resume-7782825219'
    receipt=bound(folder/('receipt-'+RESUME_PIN+'.json'),RESUME_PIN)
    gate(receipt['prior']==op and receipt['off']==[] and receipt['billingOff'] is True
         and receipt['candidate'] is False and receipt['hostedJourney'] is False,'RESUME_RECEIPT')
    files=receipt['files']
    def old(name):
        return bound(folder/name,files[name])
    auth=old('approval.json')
    scope=old('OFF-'+auth['scope']+'.json')
    gate(auth['scope'].startswith('25546f1cbc28b5d7') and auth['phrase']=='OFF '+auth['scope'][:16]
         and scope['packet']==a['PACK'] and scope['owner']==owner and scope['account']==account
         and scope['previousHosted']==previous and scope['readerUID']==uid
         and scope['services']==plan['privateOff'] and not scope['iam']
         and not scope['candidate'] and not scope['dispatch'],'RESUME_SCOPE')
    gate(b['off'](old('unlinked.json')) and not any(
         k.endswith(('-create.intent','-pin.intent','-grant.intent')) for k in files),'RESUME_EFFECTS')
    return RESUME_PIN


RATE_PIN='06e1cdaed3d0ed3311246f35099beed176a94e5f1e44b996659c9b3b804168c1'

def prior_rate_stop(journal,op,plan,owner,account,uid,previous,failed):
    folder=journal/'hosted-network-7783229890'
    receipt=bound(folder/('receipt-'+RATE_PIN+'.json'),RATE_PIN)
    gate(receipt['prior']==op and receipt['failedResume']==failed and receipt['off']==[]
         and receipt['billingOff'] is True and receipt['candidate'] is False
         and receipt['hostedJourney'] is False,'RATE_RECEIPT')
    files=receipt['files']
    def old(name):
        return bound(folder/name,files[name])
    auth=old('approval.json')
    scope=old('OFF-'+auth['scope']+'.json')
    gate(auth['scope'].startswith('3126fd26f4103e0a') and auth['phrase']=='OFF '+auth['scope'][:16]
         and scope['packet']==a['PACK'] and scope['owner']==owner and scope['account']==account
         and scope['previousHosted']==previous and scope['readerUID']==uid
         and scope['failedResume']==failed and scope['services']==plan['privateOff']
         and not scope['iam'] and not scope['candidate'] and not scope['dispatch'],'RATE_SCOPE')
    gate(set(files)=={'OFF-'+auth['scope']+'.json','approval.json','link.intent','link.response',
                     'link.verified','lock','unlink.intent','unlink.response','unlinked.json'}
         and b['off'](old('unlinked.json')),'RATE_EFFECTS')
    for name,pin in files.items():
        gate(sha((folder/name).read_bytes())==pin,'RATE_FILE_DRIFT')
    prior=journal/'hosted-resume-7782825219'
    earlier=bound(prior/('receipt-'+failed+'.json'),failed)
    alert=bound(prior/'alert.verified',earlier['files']['alert.verified'])
    return alert

def retained(journal,op):
    prev=journal/'session-7781233562'
    path,=prev.glob('closure-'+f['PIN']+'*.json')
    closure=bound(path,path.stem[8:])
    gate(closure['prior']==op and closure['billingOff'] and closure['temporaryDnsRestored'],'SESSION')
    def old(name):
        return bound(prev/name,closure['files'][name])
    gate(old('provider-readback.json')['gaps']==[],'PROVIDER_GAPS')
    auth=old('approval.json')
    trial=bound(prev/('TRIAL-'+auth['scope']+'.json'),auth['scope'])
    cal=journal/'g4-final-7782299905'
    pin=json.loads((cal/'approval.json').read_bytes())['scope']
    gate(pin.startswith('6f6e32f0af3e3098'),'CALIBRATION')
    scope=bound(cal/('scope-'+pin+'.json'),pin)
    result=json.loads((cal/'tuple-00.json').read_bytes())
    gate(scope['packet']==a['PACK'] and f['conclusive'](scope['queries'][0],result)=='CANNOT_ACCESS'
         and json.loads(bound_raw(cal/'tuple-00.raw',result['rawHash']))==result['body']
         and json.loads((cal/'billing-off.json').read_bytes())['verified'] is True
         and (cal/'disable.verified').is_file(),'CALIBRATION_DRIFT')
    return trial,pin


def prior_reader(journal,op,plan,owner,account):
    previous=journal/'hosted-7782498549'
    pin='4f8a512818c304451a00f7140ff97b0287f97fedb8993ca14708281e4c1083c2'
    receipt=bound(previous/('receipt-'+pin+'.json'),pin)
    gate(receipt['prior']==op and receipt['off']==[] and receipt['billingOff'] is True
         and receipt['candidate'] is False and receipt['hostedJourney'] is False,'PRIOR_OFF')
    files=receipt['files']
    def old(name):
        return bound(previous/name,files[name])
    auth=old('approval.json')
    scope=old('OFF-'+auth['scope']+'.json')
    gate(auth['scope'].startswith('64838667ae47ab56')
         and auth['phrase']=='OFF '+auth['scope'][:16]
         and sha(encode(scope))==auth['scope']
         and scope['packet']==a['PACK'] and scope['owner']==owner and scope['account']==account
         and scope['services']==plan['privateOff'] and scope['iam'] is False
         and scope['candidate'] is False and scope['dispatch'] is False,'PRIOR_SCOPE')
    gate(b['off'](old('unlinked.json')) and
         {k for k in files if k.endswith('-create.intent')}=={'reader-create.intent'} and
         {k for k in files if k.endswith('-create.response')}=={'reader-create.response'} and
         not any(k.endswith('-pin.intent') for k in files),'PRIOR_EFFECTS')
    intent=old('reader-create.intent')
    spec=plan['privateOff']['reader']
    gate(intent['url']==ROOT and intent['method']=='POST' and intent['body']==spec,'PRIOR_CREATE')
    created=old('reader-create.response')
    meta=created['metadata']
    uid=meta['uid']
    gate(meta['name']==spec['metadata']['name'] and isinstance(uid,str) and bool(uid),'PRIOR_UID')
    return pin,uid


def bound_raw(path,pin):
    data=path.read_bytes()
    gate(sha(data)==pin,'RAW_DRIFT')
    return data


def validate(spec,live,require_ready=True):
    meta=live['metadata']
    cfg=live['spec']['template']
    want=spec['spec']['template']
    ann=meta['annotations']
    gate(meta['name']==spec['metadata']['name'] and meta['uid'] and meta['resourceVersion']
         and ann['run.googleapis.com/ingress']=='internal'
         and ann.get('run.googleapis.com/invoker-iam-disabled','false')=='false','PRIVATE')
    for key,v in want['metadata']['annotations'].items():
        actual=cfg['metadata']['annotations'][key]
        gate(canonical_network(actual)==canonical_network(v) if key==ANNOTATION else actual==v,'NETWORK')
    t=cfg['spec']
    gate(not t.get('volumes') and all(t[k]==want['spec'][k] for k in
         ('serviceAccountName','containerConcurrency','timeoutSeconds')),'ATTACHMENT')
    container,=t['containers']
    expected,=want['spec']['containers']
    gate(all(container[k]==expected[k] for k in ('image','command','args','env'))
         and not container.get('volumeMounts') and not container.get('envFrom')
         and container['ports'][0]['containerPort']==8080
         and container['startupProbe']['httpGet']['path']=='/health','OFF_DRIFT')
    if not require_ready:
        return
    status=live['status']
    rev=status['latestReadyRevisionName']
    gate(rev and status['latestCreatedRevisionName']==rev and str(status['observedGeneration'])==str(meta['generation'])
         and any(r['type']=='Ready' and r['status']=='True' for r in status['conditions']),'READY')
    route,=status['traffic']
    gate(route.get('revisionName')==rev and route['percent']==100 and not route.get('tag'),'TRAFFIC')
    return rev


# Historical success, not current provider authority. Keep the existing OFF
# services as the rollback target for the separately authorized candidate runner.
COMPLETED_OFF_PIN='cc827cd26c24aa9a26715c9dac54d1b7d3130d4df838695cb366e34ed26a428e'

def off_baselines(plan,snapshots):
    plan=corrected(plan)
    gate(set(snapshots)==set(ROLES),'OFF_COVERAGE')
    result={}
    for role in ROLES:
        row=snapshots[role]
        live,policy=row['service'],row['policy']
        rev=validate(plan['privateOff'][role],live)
        routes=live['spec']['traffic']
        gate(len(routes)==1 and routes[0].get('revisionName')==rev
             and routes[0].get('percent')==100 and not routes[0].get('tag')
             and not routes[0].get('latestRevision'),'OFF_PIN')
        gate(policy.get('etag') and not policy.get('bindings'),'OFF_POLICY')
        result[role]=dict(service=live,policy=policy,revision=rev,
                          uid=live['metadata']['uid'],verifiedAt=row['verifiedAt'])
    gate(len({v['uid'] for v in result.values()})==4,'OFF_UIDS')
    return result

def completed_off(journal,op,plan,owner,account):
    # This loader deliberately performs no cloud I/O and cannot renew expiry.
    folder=journal/'hosted-network-resume-7783379842'
    receipt=bound(folder/('receipt-'+COMPLETED_OFF_PIN+'.json'),COMPLETED_OFF_PIN)
    gate(receipt['prior']==op and receipt['failedResume']==RESUME_PIN
         and receipt['rateStop']==RATE_PIN and receipt['off']==list(ROLES)
         and receipt['billingOff'] is True and receipt['candidate'] is False
         and receipt['hostedJourney'] is False and receipt['g8']=='HOLD'
         and receipt['step05']=='HOLD','COMPLETED_OFF_SCOPE')
    files=receipt['files']
    def old(name):
        return bound(folder/name,files[name])
    auth=old('approval.json')
    scope=old('OFF-'+auth['scope']+'.json')
    gate(auth['scope'].startswith('5491a98deba93b2b')
         and auth['phrase']=='OFF '+auth['scope'][:16]
         and sha(encode(scope))==auth['scope']
         and scope['packet']==a['PACK'] and scope['owner']==owner
         and scope['account']==account and scope['rateStop']==RATE_PIN
         and scope['services']==corrected(plan)['privateOff']
         and scope['iam'] is False and scope['candidate'] is False
         and scope['dispatch'] is False,'COMPLETED_OFF_APPROVAL')
    gate(b['off'](old('unlinked.json')),'COMPLETED_OFF_BILLING')
    records=off_baselines(plan,{role:old(role+'.off') for role in ROLES})
    gate(records['reader']['uid']==scope['readerUID'],'COMPLETED_READER_UID')
    return dict(receipt=COMPLETED_OFF_PIN,services=records,billingOffAtCompletion=True,
                currentProviderStateVerified=False,executionAllowed=False)

# Reusable Cloud Run v1 request/readback helpers, not an executable approval.
# A tag is a routable endpoint even at zero traffic. Only a separately
# authorized private rehearsal adapter may submit these requests.
PILOT_TAG='oldx-step05-pilot'
MOUNTS={'config':('runtime-config','/run/oldx/config','runtime.json'),
        'trust':('controller-trust','/run/oldx/trust','controller-spki.sha256'),
        'cursor':('backend-cursor','/run/oldx/cursor','cursor-key')}

def candidate_request(plan,role,baseline,live,versions,*,image=None):
    gate(role in ROLES and plan['target']['project']==a['P']
         and plan['target']['number']==a['N'],'CANDIDATE_TARGET')
    run=plan['target']['run']
    gate(re.fullmatch(r'r[a-f0-9]{24}',run) is not None,'CANDIDATE_RUN')
    spec=corrected(plan)['privateOff'][role]
    if 'restoredRevision' in baseline:
        validate(spec,live,require_ready=False)
        rev=baseline['revision']
        st=live['status']
        gate(live==baseline['service'] and st['latestCreatedRevisionName']==baseline['restoredRevision']
             and str(st['observedGeneration'])==str(live['metadata']['generation'])
             and any(c['type']=='Ready' and c['status']=='True' for c in st['conditions'])
             and traffic_facts(st['traffic'])==[(rev,100,'')],'CANDIDATE_OFF_DRIFT')
    else:
        rev=validate(spec,live)
    meta=live['metadata']
    gate(meta['uid']==baseline['uid'] and rev==baseline['revision']
         and live['spec']['traffic']==[dict(revisionName=rev,percent=100)],'CANDIDATE_OFF_DRIFT')
    required=['config','trust']+(['cursor'] if role=='backend' else [])
    gate(set(versions)==set(required) and all(isinstance(v,str) and
         re.fullmatch(r'[1-9][0-9]{0,18}',v) for v in versions.values()),'SECRET_VERSION')
    result=copy.deepcopy(spec)
    result['metadata']['resourceVersion']=meta['resourceVersion']
    template=result['spec']['template']
    name=meta['name']+'-p-'+run[1:]
    gate(len(name)<=63 and name!=rev,'CANDIDATE_REVISION')
    template['metadata']['name']=name
    # Backend waits on Reader, which must call Backend to charge the durable
    # status-read budget. Keep the single instance and allow that callback.
    if role=='backend':
        gate(template['spec']['containerConcurrency']==1,'BACKEND_BASELINE')
        template['spec']['containerConcurrency']=2
    c,=template['spec']['containers']
    gate(c['env']==[dict(name='OLDX_H2AH_ENABLED',value='false')]
         and re.fullmatch(r'asia-south1-docker\.pkg\.dev/'+a['P']+'/'+a['P']+
             r'-images/[a-z0-9-]+@sha256:[a-f0-9]{64}',c['image']) is not None
         and template['spec']['serviceAccountName'].endswith('@'+a['P']+'.iam.gserviceaccount.com'),
         'CANDIDATE_IMAGE_OR_IDENTITY')
    # A separately admitted candidate digest never changes the OFF preimage.
    if image is not None:
        repository=c['image'].split('@')[0]
        gate(re.fullmatch(re.escape(repository)+r'@sha256:[a-f0-9]{64}',image),'CANDIDATE_IMAGE')
        c['image']=image
    c['env']=[dict(name=k,value=v) for k,v in (
        ('OLDX_H2AH_ENABLED','true'),('OLDX_H2AH_PRIVATE_REHEARSAL','true'),
        ('OLDX_FIREBASE_PROJECT_ID',a['P']),('OLDX_FIREBASE_ENV','staging'))]
    c['volumeMounts']=[]
    template['spec']['volumes']=[]
    for key in required:
        label,mount,file=MOUNTS[key]
        c['volumeMounts'].append(dict(name=label,mountPath=mount))
        template['spec']['volumes'].append(dict(name=label,secret=dict(
            secretName='oldx-step05-v2-'+key,items=[dict(key=versions[key],path=file)])))
    result['spec']['traffic']=[dict(revisionName=rev,percent=100),
        dict(revisionName=name,percent=0,tag=PILOT_TAG)]
    return result

def traffic_facts(rows):
    gate(isinstance(rows,list) and len(rows) in (1,2),'PILOT_TRAFFIC')
    result=[]
    for row in rows:
        gate(not row.get('latestRevision') and isinstance(row.get('revisionName'),str),'PILOT_TRAFFIC')
        result.append((row['revisionName'],row.get('percent',0),row.get('tag','')))
    return sorted(result)

def candidate_readback(request,live,uid):
    meta=live['metadata']
    gate(meta['uid']==uid and meta['name']==request['metadata']['name']
         and meta.get('resourceVersion') and meta['annotations'].get('run.googleapis.com/ingress')=='internal'
         and meta['annotations'].get('run.googleapis.com/invoker-iam-disabled','false')=='false','PILOT_PRIVATE')
    want=request['spec']['template']
    got=live['spec']['template']
    rev=want['metadata']['name']
    gate(got['metadata'].get('name')==rev,'PILOT_REVISION')
    for k,v in want['metadata']['annotations'].items():
        actual=got['metadata']['annotations'][k]
        gate(canonical_network(actual)==canonical_network(v) if k==ANNOTATION else actual==v,'PILOT_NETWORK')
    ws,gs=want['spec'],got['spec']
    gate(all(gs.get(k)==ws[k] for k in ('serviceAccountName','containerConcurrency','timeoutSeconds'))
         and gs.get('volumes')==ws['volumes'],'PILOT_ATTACHMENTS')
    wc,=ws['containers']
    gc,=gs['containers']
    gate(all(gc.get(k)==wc[k] for k in ('image','command','args','env','volumeMounts','resources'))
         and not gc.get('envFrom') and gc['ports'][0]['containerPort']==8080
         and gc['startupProbe']['httpGet']['path']=='/health','PILOT_RUNTIME')
    status=live['status']
    gate(str(status.get('observedGeneration'))==str(meta['generation'])
         and status.get('latestReadyRevisionName')==status.get('latestCreatedRevisionName')==rev
         and any(c.get('type')=='Ready' and c.get('status')=='True' for c in status['conditions']),'PILOT_READY')
    expected=traffic_facts(request['spec']['traffic'])
    gate(traffic_facts(live['spec']['traffic'])==expected
         and traffic_facts(status['traffic'])==expected,'PILOT_TRAFFIC')
    return dict(serviceUid=uid,revision=rev,resourceVersion=meta['resourceVersion'],
                serviceReady=True,productReadyVerified=False,dispatchAuthorized=False)

def restore_traffic_request(request,live,uid):
    # Preserve the current template and remove only the known pilot tag.
    # Revision retirement and IAM/config cleanup remain separate G8 effects.
    candidate_readback(request,live,uid)
    result=copy.deepcopy(request)
    result['metadata']['resourceVersion']=live['metadata']['resourceVersion']
    result['spec']['traffic']=[copy.deepcopy(request['spec']['traffic'][0])]
    return result

def invokers(plan):
    byname={v['metadata']['name']:k for k,v in plan['privateOff'].items()}
    principals={plan['target']['uids'][role]:spec['spec']['template']['spec']['serviceAccountName']
                for role,spec in plan['privateOff'].items()}
    principals[plan['target']['uids']['client']]='oldx-step05-v2-client@'+a['P']+'.iam.gserviceaccount.com'
    edges={role:[] for role in ROLES}
    for uid,perm,res in plan['rights']:
        if perm=='run.routes.invoke':
            edges[byname[res.rsplit('/',1)[1]]].append('serviceAccount:'+principals[uid])
    gate(sum(map(len,edges.values()))==7,'INVOKERS')
    return edges


def restricted(policy,members,expiry):
    gate(policy.get('etag') and not policy.get('bindings') and not policy.get('auditConfigs'),'IAM_PREIMAGE')
    return dict(policy,version=3,bindings=[dict(role='roles/run.invoker',members=sorted(members),
        condition=dict(title='Step05SyntheticOnly',expression="request.time < timestamp('"+expiry+"')"))])


class Hosted(x['Session']):
    def call(self,url,method='GET',body=None):
        if method=='POST' and url==ROOT:
            with self.sessions[0].post(url,json=body,allow_redirects=False,timeout=(5,30)) as response:
                gate(response.status_code in (200,201),'CREATE_HTTP_'+str(response.status_code))
                return response.json()
        return super().call(url,method,body)

    def policy(self,role):
        url=a['RUN']+self.plan['privateOff'][role]['metadata']['name']
        return self.call(url+':getIamPolicy?options.requestedPolicyVersion=3')

    def grant(self,role,approved):
        before=self.policy(role)
        gate(before==approved['before'],'IAM_DRIFT')
        after=restricted(before,invokers(self.plan)[role],approved['expiry'])
        gate(after==approved['after'] and approved['expiry']==self.stop.isoformat().replace('+00:00','Z')
             and now()<self.stop,'GRANT_SCOPE')
        save(self.out/(role+'.baseline'),before)
        url=a['RUN']+self.plan['privateOff'][role]['metadata']['name']+':setIamPolicy'
        actual=self.write(role+'-grant',url,'POST',dict(policy=after))
        gate(actual.get('bindings')==after['bindings'] and self.policy(role)==actual,'IAM_READBACK')

    def undo(self,role):
        if not (self.out/(role+'-grant.intent')).exists():
            return
        before=json.loads((self.out/(role+'.baseline')).read_bytes())
        after=json.loads((self.out/(role+'-grant.response')).read_bytes())
        current=self.policy(role)
        gate(current==after and current.get('etag') and now()<self.recover_by,'UNDO_DRIFT')
        url=a['RUN']+self.plan['privateOff'][role]['metadata']['name']+':setIamPolicy'
        inverse=dict(before,etag=current['etag'],version=3,bindings=[])
        self.write(role+'-undo',url,'POST',dict(policy=inverse))
        gate(not self.policy(role).get('bindings'),'UNDO_VERIFY')
        save(self.out/(role+'.revoked'),dict(utc=now().isoformat()))

    def wait_ready(self,url,uid,revision=None,exclude_revision=None):
        for _ in range(50):
            gate(now()+timedelta(seconds=30)<self.stop,'WINDOW')
            data=self.call(url)
            gate(data['metadata']['uid']==uid,'REPLACED')
            st=data.get('status',{})
            if str(st.get('observedGeneration'))==str(data['metadata']['generation']):
                ready=next((v['status'] for v in st.get('conditions',[]) if v['type']=='Ready'),None)
                if ready=='False':
                    name=url.rsplit('/',1)[-1]
                    save(self.out/(name+'.failed-readback'),data)
                    for cond in st.get('conditions',[]):
                        if cond.get('type')=='Ready':
                            print('Revision failure:',cond.get('reason'),str(cond.get('message',''))[:1500],flush=True)
                    raise ValueError('REVISION_FAILED')
                if ready=='True' and (not exclude_revision or st.get('latestCreatedRevisionName')!=exclude_revision) and (not revision or len(data['spec']['traffic'])==1 and data['spec']['traffic'][0].get('revisionName')==revision and not data['spec']['traffic'][0].get('latestRevision')):
                    return data
            time.sleep(4)
        raise ValueError('PENDING_REVISION')

    def deploy(self,role):
        spec=self.plan['privateOff'][role]
        name=spec['metadata']['name']
        gate(re.fullmatch('oldx-c2-(mediator|gateway|backend|kms-reader)-h2ah',name),'SERVICE')
        url=ROOT+'/'+name
        if role=='reader' and getattr(self,'resume_reader',None):
            uid=self.resume_reader
            print('Reader: reusing retained create UID; no second create.',flush=True)
            before=self.call(url)
            gate(before['metadata']['uid']==uid,'REPLACED')
            validate(spec,before,require_ready=False)
            st=before['status']
            gate(st.get('latestCreatedRevisionName')==FAILED_REV and not st.get('latestReadyRevisionName')
                 and any(c.get('type')=='Ready' and c.get('status')=='False'
                         and 'Access to the subnetwork '+SUBNET+' is not allowed' in c.get('message','')
                         for c in st.get('conditions',[])),'READER_STATE_DRIFT')
            gate(not self.policy(role).get('bindings'),'INVOKER_DRIFT')
            save(self.out/'reader.failed-before',before)
            update=copy.deepcopy(spec)
            update['metadata']['resourceVersion']=before['metadata']['resourceVersion']
            # Force a distinct OFF revision, keeping the owned service and its identity.
            revision_name=spec['metadata']['name']+'-netfix-01'
            update['spec']['template']['metadata']['name']=revision_name
            self.write('reader-network-fix',url,'PUT',update)
        else:
            with self.sessions[0].get(url,timeout=(5,15),allow_redirects=False) as r:
                gate(r.status_code==404 and r.json()['error']['status']=='NOT_FOUND','COLLISION')
            created=self.write(role+'-create',ROOT,'POST',spec)
            uid=created['metadata']['uid']
        gate(isinstance(uid,str) and bool(uid),'CREATE_UID')
        live=self.wait_ready(url,uid,exclude_revision=FAILED_REV if role=='reader' else None)
        save(self.out/(role+'.prepin'),live)
        rev=validate(spec,live)
        gate(not self.policy(role).get('bindings'),'INVOKER_DRIFT')
        update=copy.deepcopy(spec)
        update['metadata']['resourceVersion']=live['metadata']['resourceVersion']
        update['spec']['template']['metadata']['name']=rev
        update['spec']['traffic']=[dict(revisionName=rev,percent=100)]
        self.write(role+'-pin',url,'PUT',update)
        pinned=self.wait_ready(url,uid,rev)
        save(self.out/(role+'.pin-readback'),pinned)
        gate(validate(spec,pinned)==rev,'PIN_DRIFT')
        policy=self.policy(role)
        gate(not policy.get('bindings'),'INVOKER_DRIFT')
        save(self.out/(role+'.off'),dict(service=pinned,policy=policy,verifiedAt=now().isoformat()))
        print(role,'private OFF revision pinned. No hosted journey claim.',flush=True)

    def precheck_recipients(self):
        flags=b['verify_budget'](self.prior_alert,self.alert)
        print('Checking existing budget recipient access before billing link.',flush=True)
        super().recipients(*flags)
        self.recipient_cache=(flags,time.monotonic())
        save(self.out/'recipient-prelink.verified',dict(project=flags[0],default=flags[1],
                verifiedAt=now().isoformat()))
        print('Recipient check passed; no repeated recipient request in this session.',flush=True)

    def recipients(self,project,default):
        # Use only this session's fresh successful check; never ignore a 429.
        flags,checked=getattr(self,'recipient_cache',(None,0))
        gate(flags==(project,default) and 0<=time.monotonic()-checked<=180,'RECIPIENT_DRIFT_OR_STALE')

    def forward(self,scope):
        gate(b['off'](self.call(b['LINK'])) and now()<self.stop,'LINK_DRIFT')
        self.precheck_recipients()
        gate(now()<x['START'] and now()<self.stop,'HOSTED_WINDOW_CLOSED')
        gate(b['off'](self.call(b['LINK'])),'LINK_DRIFT')
        self.write('link',b['LINK'],'PUT',dict(billingAccountName=self.account))
        save(self.out/'link.verified',self.wait_link(True))
        self.budget_read()
        for role in ROLES:
            gate(now()+timedelta(minutes=5)<self.stop,'FORWARD_LIMIT')
            self.deploy(role)


def main():
    os.umask(0o077)
    gate(os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty(),'PRIVATE_TERMINAL')
    journal,job,plan,owner,request,_,op=x['prior'](Path.home())
    trial,pin=retained(journal,op)
    previous_pin,reader_uid=prior_reader(journal,op,plan,owner,trial['account'])
    failed_pin=prior_failed_resume(journal,op,plan,owner,trial['account'],reader_uid,previous_pin)
    plan=corrected(plan)
    prior_alert=prior_rate_stop(journal,op,plan,owner,trial['account'],reader_uid,previous_pin,failed_pin)
    out=journal/'hosted-network-resume-7783379842'
    out.mkdir(mode=0o700,exist_ok=True)
    gate(out.resolve()==out and out.stat().st_uid==0 and not out.stat().st_mode&0o077,'PRIVATE')
    lock=(out/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    s=Hosted(out,job,owner,plan)
    s.resume_reader=reader_uid
    s.prior_alert=prior_alert
    gate(trial['account']==s.account and trial['owner']==owner and trial['inversePin']==request['billingInverse'],'ACCOUNT')
    approval=out/'approval.json'
    if approval.exists():
        auth=json.loads(approval.read_bytes())
        scope=bound(out/('OFF-'+auth['scope']+'.json'),auth['scope'])
        gate(scope['packet']==a['PACK'] and scope['owner']==owner and scope['account']==s.account
             and scope['runner']==sha(Path(__file__).read_bytes()) and scope['previousHosted']==previous_pin
             and scope['readerUID']==reader_uid and scope['failedResume']==failed_pin
             and scope['rateStop']==RATE_PIN
             and scope['services']==plan['privateOff'],'RECOVERY_SCOPE')
        if (out/'unlinked.json').exists() or not (out/'link.intent').exists():
            print('No replay. Preserve prior OFF journal.')
            return
        forward=False
    else:
        start=now()
        gate(start<x['START'],'HOSTED_WINDOW_CLOSED')
        scope=dict(packet=a['PACK'],calibration=pin,owner=owner,account=s.account,runner=sha(Path(__file__).read_bytes()),
            previousHosted=previous_pin,readerUID=reader_uid,failedResume=failed_pin,rateStop=RATE_PIN,
            cost=trial['cost'],start=start.isoformat(),stop=(start+timedelta(minutes=40)).isoformat(),
            recoverBy=(start+timedelta(minutes=60)).isoformat(),services=plan['privateOff'],
            recovery='keep only disabled private rollback baselines, guarded unlink owned billing link',
            billingInverse=request['billingInverse'],iam=False,candidate=False,dispatch=False)
        print('Retained cost envelope',trial['cost'])
        print('Only if existing combined bounds still cover all lag, four OFF starts and recovery, same trial, no concurrent activity.')
        print('Verify recipient access while billing OFF. If 429, stop without link; no retry.')
        print('One guarded link, verify current alert and matching recipient flags, correct existing failed Reader network; then create only three absent OFF services if Ready.')
        print('If Reader missing/replaced or another service occupied, stop; retain private OFF and unlink even on failure.')
        print('Stop on drift or projected USD 12. Ctrl-C for recovery. No IAM grant or candidate dispatch.')
        auth=x['approve'](out,'OFF',scope,min(x['START'],start+timedelta(minutes=5)))
        save(approval,auth)
        forward=True
    s.stop=datetime.fromisoformat(scope['stop'])
    s.recover_by=datetime.fromisoformat(scope['recoverBy'])
    gate(now()<s.recover_by<=x['END'],'RECOVERY_EXPIRED')
    signal.signal(signal.SIGALRM,lambda *_:sys.exit('TIME_LIMIT'))
    try:
        s.connect()
        try:
            if forward:
                signal.alarm(max(1,int((s.stop-now()).total_seconds())))
                acct=s.call(b['BILL']+s.account)
                gate(acct.get('open') is True and acct['name']==s.account and now()<x['START'],'TRIAL_DRIFT')
                s.forward(scope)
        finally:
            signal.alarm(0)
            s.recover(dict(temporaryDNS=False))
    finally:
        if s.sessions:
            for session in s.sessions:
                session.close()
        record=dict(scope='private OFF only',prior=op,failedResume=failed_pin,rateStop=RATE_PIN,files={p.name:sha(p.read_bytes()) for p in out.iterdir()
                    if p.is_file() and not p.name.startswith('receipt-')},off=[r for r in ROLES if (out/(r+'.off')).exists()],
                    billingOff=(out/'unlinked.json').exists(),candidate=False,hostedJourney=False,g8='HOLD',step05='HOLD')
        pin=sha(encode(record))
        receipt=out/('receipt-'+pin+'.json')
        if not receipt.exists():
            save(receipt,record)
        print('OFF pins',len(record['off']),'billing OFF receipt',record['billingOff'],'HOLD',pin)


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        label=str(exc)
        sys.exit('HOLD '+(label if re.fullmatch('[A-Z_0-9]{2,64}',label) else type(exc).__name__))
