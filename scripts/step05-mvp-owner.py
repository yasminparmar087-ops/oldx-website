"""Ubuntu owner entry point for the approved Step05 two-image batch."""
import base64,copy,datetime as dt,fcntl,json,os,re,runpy,secrets,signal,sys,tempfile,time
from contextlib import contextmanager,ExitStack
from decimal import Decimal
from pathlib import Path
from urllib.parse import quote

HERE=Path(__file__).resolve().parent
def module(name):
    return runpy.run_path(str(HERE/('step05-mvp-'+name+'.py')))

m=module('candidate-iam')
ch=module('owner-channel')
vm=module('relay')
h=m['h']
x=h['x']
g=x['g']
c=x['c']
P,N=m['P'],m['N']
need,now,save,sha,encode,digest=m['gate'],m['now'],h['save'],h['sha'],h['encode'],m['digest']
REV='09bb0f9fb857fdc5fc10cceb86e6a14578968db0'
ROLES=m['SERVICES']
DB=ch['DB']
STORE='https://firestore.googleapis.com/v1/'+DB
IAM=m['ROLE_API']
API='https://run.googleapis.com/v2/'
ROOT='projects/'+P+'/locations/asia-south1/'
TROUBLE='https://policytroubleshooter.googleapis.com/v3/iam:troubleshoot'
UTC=dt.timezone.utc
PHASES='seller-save seller-publish buyer-list buyer-detail seller-edit seller-withdraw'.split()
DOMAINS='ancestry iam roleContents aliases credentials selectors serviceAgents data custody administration resourceContexts noDrift'.split()


def read(path):
    return json.loads(path.read_bytes())


def instant(s):
    at=dt.datetime.fromisoformat(s.replace('Z','+00:00'))
    need(at.tzinfo and at.utcoffset()==dt.timedelta(0),'NON_UTC')
    return at


def private(path):
    need(path.resolve()==path and path.is_file() and path.stat().st_uid==0 and
         not path.stat().st_mode&0o077 and 0<path.stat().st_size<64*1024**2,'PRIVATE_INPUT')
    return path.read_bytes()


def optional(session,url):
    try:return session.call(url)
    except ValueError as exc:
        if str(exc)!='CONTROL_HTTP_404':raise
        return None


def wait_for(test,until,reason,seconds=90):
    end=min(until,now()+dt.timedelta(seconds=seconds))
    while now()<end:
        result=test()
        if result:return result
        time.sleep(3)
    raise ValueError(reason)


def bodies(run,photo):
    profile=dict(title='Synthetic product',description='Synthetic',category='cars',locationLabel='Sample',
                 basePrice=1,isSold=False,storeId=None,photos=[])
    product='c2_'+run+'_product'
    rows=dict(list=dict(kind='product',limit=1,category='',storeId=None,cursor=None),
              detail=dict(kind='product',id=product))
    for i,(key,action) in enumerate(zip(('save','publish','edit','withdraw'),('draft','publish','draft','withdraw'))):
        if i==1:profile['photos']=[dict(kind='managed',imageId=photo)]
        if i==2:profile['basePrice']=2
        rows[key]=dict(kind='product',requestId='lifecycle_'+str(i),id=product if i else None,
            expectedRevision=i,publication=action,profile=copy.deepcopy(profile))
    return rows


def field(v):
    if type(v) is int:return {'integerValue':str(v)}
    if type(v) is bool:return {'booleanValue':v}
    if v is None:return {'nullValue':None}
    if isinstance(v,str):return {'stringValue':v}
    if isinstance(v,list):return {'arrayValue':{'values':[field(z) for z in v]}}
    return {'mapValue':{'fields':{k:field(val) for k,val in v.items()}}}


def fixtures(run,photo,moderator):
    seller,buyer=['synthetic-c2-'+run+'-'+r for r in ('seller','buyer')]
    need(re.fullmatch('[a-zA-Z0-9_-]{1,100}',moderator) and moderator not in (seller,buyer),'REVIEWER')
    product='c2_'+run+'_product'
    scope=digest(['product',product,None])
    image=(h['HERE'].parent/'tests/integration/fixtures/step05-synthetic-32x24.webp').read_bytes()
    pin=m['fixture_payload']()['sha256']
    return {'Actors/'+uid:dict(uid=uid,canWrite=uid==seller,canPublish=uid==seller,suspended=False)
            for uid in (seller,buyer)} | {
        'Generations/current':dict(value=0),'MediaGenerations/current':dict(value=0),
        'MediaPermissions/'+seller:dict(uid=seller,canRelease=True,suspended=False),
        'MediaPermissions/'+moderator:dict(uid=moderator,canModerate=True,suspended=False),
        'MediaAssociations/'+scope:dict(kind='product',parentId=product,ownerUid=seller,service=None,
            parentRevision=1,visibility='private',photoRevision=1,imageIds=[photo]),
        'MediaAssets/'+photo:dict(imageId=photo,ownerUid=seller,kind='product',parentId=product,service=None,
            parentRevision=1,revision=1,state='attached',references=[scope],processedDigest=pin,
            processed=dict(metadataStripped=True,contentScanned=True,contentType='image/webp',
                           byteSize=len(image),width=32,height=24)),
        'MediaReviews/'+photo:dict(imageId=photo,ownerUid=seller,decision='approved',assetRevision=1,
            processedDigest=pin,revision=1,moderatorUid=moderator)}


class Documents:
    collections=('Actors Generations Private Public Receipts Audit RateLimits MediaGenerations MediaPermissions '
                 'MediaAssociations MediaAssets MediaReviews MediaPublications MediaReceipts MediaAudit '
                 'MediaReferenceReceipts MediaReferenceAudit').split()
    def __init__(self,session,observer,scope):
        self.s,self.reader=session,observer
        self.out=session.out
        run=scope['target']['run']
        self.prefix='rehearsal_'+sha(run.encode())[:32]+'_'
        self.ledger=ch['document_names'](scope['target'],scope['signing']['managedPhotoId'])[0]
        self.records={}
        for item,values in fixtures(run,scope['signing']['managedPhotoId'],scope['moderator']).items():
            group,key=item.split('/')
            self.records[DB+'/marketplace'+group+'_v1/'+self.prefix+key]=field(values)['mapValue']['fields']

    def list_owned(self):
        result={}
        for group in self.collections:
            collection='marketplace'+group+'_v1'
            start=DB+'/'+collection+'/'+self.prefix
            def cursor(key,before):
                return dict(values=[dict(referenceValue=key)],before=before)
            query={'from':[dict(collectionId=collection)],'limit':101,
                   'orderBy':[dict(field=dict(fieldPath='__name__'),direction='ASCENDING')],
                   'startAt':cursor(start,True),'endAt':cursor(start[:-1]+'`',True)}
            rows=self.reader.call(STORE+':runQuery','POST',dict(structuredQuery=query))
            need(rows and all(row.get('readTime') for row in rows) and len(rows)<=100,'DOCUMENT_RANGE')
            for row in rows:
                if 'document' not in row:continue
                doc=row['document']
                name=doc['name']
                need(name.startswith(start) and name!=self.ledger and name not in result and
                     re.fullmatch('[A-Za-z0-9_-]+',name[len(start):]) and doc.get('updateTime'),'DOCUMENT_SCOPE')
                result[name]=doc
        need(len(result)<500,'DATA_BOUND')
        return result

    def seed(self):
        need(not self.list_owned() and optional(self.reader,'https://firestore.googleapis.com/v1/'+self.ledger) is None,
             'REHEARSAL_OCCUPIED')
        writes=[dict(update=dict(name=name,fields=values),currentDocument=dict(exists=False))
                for name,values in self.records.items()]
        reply=self.s.write('seed',STORE+':commit','POST',dict(writes=writes))
        need(len(reply['writeResults'])==len(writes) and reply['commitTime'],'SEED_UNKNOWN')
        docs=self.list_owned()
        need({name:v['fields'] for name,v in docs.items()}==self.records,'SEED_DRIFT')
        save(self.out/'seed.verified',dict(names=sorted(docs),since=reply['commitTime']))

    def cleanup(self):
        if not (self.out/'seed.intent').exists():return
        receipt=read(self.out/'seed.verified')
        need(receipt['names']==sorted(self.records),'SEED_OWNERSHIP')
        docs=self.list_owned()
        need(set(self.records)<=docs.keys() and all(instant(doc['createTime'])>=instant(receipt['since'])
              for doc in docs.values()),'DOCUMENT_OWNERSHIP')
        writes=[dict(delete=name,currentDocument=dict(updateTime=doc['updateTime'])) for name,doc in docs.items()]
        result=self.s.write('retire-documents',STORE+':commit','POST',dict(writes=writes))
        need(len(result['writeResults'])==len(writes) and not self.list_owned(),'DOCUMENT_RETIREMENT')
        save(self.out/'documents.absent',dict(namespace=self.prefix,deleted=len(writes),at=result['commitTime']))


def queries(plan):
    emails={uid:m['member'](actor).split(':',1)[1] for actor,uid in plan['target']['uids'].items()}
    m['required'](plan)
    result=[]
    for uid,permission,resource in plan['rights']:
        service=permission.split('.')[0]
        item=dict(principal=emails[uid],permission=permission)
        if service=='secretmanager':
            # Match the retained successful G4 Secret calibration.
            resource=resource.replace('projects/'+P+'/', 'projects/'+N+'/',1)
            item['conditionContext']=dict(resource=dict(service='secretmanager.googleapis.com',
                name=resource,type='secretmanager.googleapis.com/Secret'))
        item['fullResourceName']='//'+service+'.googleapis.com/'+resource
        result.append(dict(accessTuple=item))
    need(len(result)==26,'ACCESS_COUNT')
    return result


def retry_delay(header,minimum):
    if not header:return minimum
    if re.fullmatch('[0-9]{1,8}',header):return max(minimum,int(header))
    from email.utils import parsedate_to_datetime
    return max(minimum,(parsedate_to_datetime(header)-now()).total_seconds())


def bounded_read(send,out,label,until,guard=None,endpoint=None):
    # Only for read-only operations, including troubleshoot and getIamPolicy.
    for attempt in range(3):
        if guard:guard()
        need(now()+dt.timedelta(seconds=20)<until,'READ_DEADLINE')
        try:
            response=send()
        except Exception as exc:
            # Requests also wraps exhausted transport errors in ConnectionError.
            # Match the concrete SDK error, excluding TLS and proxy subclasses.
            if type(exc).__name__ in ('ReadTimeout','TimeoutError'):
                category='timeout'
            elif (type(exc).__module__,type(exc).__name__)==('requests.exceptions','ConnectionError'):
                category='connection'
            else:raise
            save(out/(label+'-'+category+'-'+secrets.token_hex(6)),dict(attempt=attempt+1,utc=now().isoformat(),
                 endpoint=endpoint,error=type(exc).__name__))
            if attempt==2:raise
            delay=(5,15)[attempt]
        else:
            if response.status_code!=429 or attempt==2:return response
            with response:
                save(out/(label+'-429-'+secrets.token_hex(6)),dict(attempt=attempt+1,
                    utc=now().isoformat(),status=429,body=response.text,retryAfter=response.headers.get('Retry-After')))
                delay=retry_delay(response.headers.get('Retry-After'),(65,130)[attempt])
        need(now()+dt.timedelta(seconds=delay+20)<until,'READ_DEADLINE')
        time.sleep(delay)


def effective_checks(reader,plan,phase,out,until):
    # A bucket check cannot establish an exact object permission. Cover the
    # seven Storage edges with the authenticated per-actor probes separately.
    want='CAN_ACCESS' if phase=='readback' else 'CANNOT_ACCESS'
    results=[]
    for index,query in enumerate(queries(plan)):
        if query['accessTuple']['permission'].startswith('storage.'):continue
        need(now()+dt.timedelta(seconds=20)<until,'IAM_DEADLINE')
        context=query['accessTuple'].setdefault('conditionContext',{})
        url=h['f']['URL'] if 'resource' in context else TROUBLE
        def send():
            context['request']=dict(receiveTime=vm['stamp'](now().replace(microsecond=0)))
            return reader.quota.post(url,json=query,timeout=(5,15),allow_redirects=False)
        with bounded_read(send,out,'effective-'+phase+'-'+str(index),until,endpoint='POST '+url) as response:
            if response.status_code!=200:
                status=reason=None
                try:
                    error=response.json()['error']
                    status=error.get('status')
                    reason=next((v.get('reason') for v in error.get('details',[])
                        if v.get('@type')=='type.googleapis.com/google.rpc.ErrorInfo'),None)
                except (ValueError,KeyError,TypeError,AttributeError):
                    pass
                def label(value):
                    return value if isinstance(value,str) and re.fullmatch('[A-Z][A-Z0-9_]{0,79}',value) else None
                retry=response.headers.get('Retry-After','')
                if isinstance(response.content,bytes):
                    g['save'](out/('effective-'+phase+'-'+str(index)+'-error.raw'),response.content)
                save(out/('effective-'+phase+'-'+str(index)+'-error.json'),
                     dict(url=url,query=query,status=response.status_code,error=label(status),
                          reason=label(reason),retryAfter=retry if re.fullmatch('[0-9]{1,8}',retry) else None))
                need(False,'EFFECTIVE_HTTP_'+str(response.status_code))
            body=response.json()
        state=h['f']['conclusive'](query,dict(status=200,body=body))
        save(out/('effective-'+phase+'-'+str(index)),dict(query=query,body=body))
        need(state==want,'EFFECTIVE_'+phase.upper()+'_HOLD')
        results.append(digest([query,body]))
    need(len(set(results))==19,'EFFECTIVE_COVERAGE')
    return results


def policies(reader,resources):
    return {key:m['policy_read'](reader,dict(api=m['endpoint'](key))) for key in sorted(resources)}


def roles(reader,support):
    attempt=reader.role_attempt
    requirements=m['role_requirements'](attempt=attempt)
    existing={r['suggestedRole']:optional(reader,IAM+r['suggestedRole']) for r in requirements.values()}
    create=m['role_create_requests'](support,existing,attempt=attempt)
    definitions={kind:existing[d['suggestedRole']] or dict(create[kind]['body']['role'],name=d['suggestedRole'])
                 for kind,d in requirements.items()}
    m['validate_roles'](definitions)
    return definitions,digest(create)


def proposal_for(scope,approval):
    t=scope['target']
    return dict(v=1,purpose='oldx.c2.synthetic.lifecycle-run-grant.v1',projectId=P,databaseId='(default)',
        runId=t['run'],gatewayEmail=m['member']('gateway').split(':')[1],gatewayUid=t['uids']['gateway'],
        keyVersion=ch['KEY'],keyPublicSpkiSha256=t['kmsSpki'],mode='one-server-held-kms-grant',signAttempts=1,
        startsAtMs=int(scope['dispatch'].timestamp()*1000),expiresAtMs=int(scope['end'].timestamp()*1000),
        actors={k:'synthetic-c2-'+t['run']+'-'+k for k in ('seller','buyer')},approvalSha256=approval,
        runNonceSha256=secrets.token_hex(32),phaseNonceSha256={k:secrets.token_hex(32) for k in PHASES},
        phases=PHASES,limits=dict(maxRequests=20,maxActors=2,maxProducts=1,maxPhotos=1),grantServerOnly=True,
        legacyOneSignTombstoneImmutable=True,durableStageLedgerRequired=True)


class BuilderLease:
    """Only the retained disabled UID, exact source generation and paired project changes."""
    def __init__(self,owner):
        self.o=owner
        self.s=owner.session
        self.out=self.s.out
        self.b=module('build')
        self.packet=owner.packet
        src=self.packet['build']['source']['storageSource']
        self.bucket='projects/_/buckets/'+src['bucket']
        self.object='https://storage.googleapis.com/storage/v1/b/'+src['bucket']+'/o/'+quote(src['object'],safe='')
        self.builds=self.b['BUILD']
        self.uid=owner.inputs['builderUid']
        self.undo=[]
        self.pending=set()
        self.until=owner.scope['recoverBy']

    def identity(self,disabled):
        sa=self.b['ACCOUNT']
        row=self.s.call(sa)
        need(row['email']==self.b['SA'] and row['projectId']==P and row['uniqueId']==self.uid
             and row.get('disabled',False) is disabled and self.uid not in self.packet_uids(),'BUILDER_DRIFT')
        return row

    def packet_uids(self):
        return self.s.plan['target']['uids'].values()

    def write(self,label,url,method,body,recovery=False):
        if not recovery:self.o.guard(self.o.scope['buildExpiry'])
        need(now()<self.until,'BUILDER_EXPIRED')
        self.pending.add(label)
        value=self.s.write('builder-'+label,url,method,body)
        return value

    def enable(self):
        url=self.b['ACCOUNT']
        def disable():
            self.identity(False)
            self.write('disable',url+':disable','POST',{},True)
            self.identity(True)
            self.pending.remove('disable')
        self.write('enable',url+':enable','POST',{})
        self.undo.append(disable)
        self.identity(False)
        self.pending.remove('enable')

    def role(self,rd):
        rid=rd['roleId']
        name='projects/'+P+'/roles/'+rid
        url=IAM+name
        current=optional(self.s,url)
        need(current is None,'BUILDER_ROLE_PREIMAGE')
        try:
            result=self.write(rid,IAM+'projects/'+P+'/roles','POST',rd)
        except ValueError as exc:
            # A rejected create has no inverse only after confirmed absence.
            # Keep ambiguous writes pending and never retry the POST.
            if str(exc)=='CONTROL_HTTP_400' and rid in self.pending and optional(self.s,url) is None:
                save(self.out/('builder-'+rid+'.rejected'),dict(status=400,absent=True,utc=now().isoformat()))
                self.pending.remove(rid)
            raise
        need(result['name']==name and result['etag'] and result['stage']=='GA' and
             sorted(result['includedPermissions'])==sorted(rd['role']['includedPermissions']),'BUILDER_ROLE')
        def remove():
            need(self.s.call(url)['etag']==result['etag'],'BUILDER_ROLE_DRIFT')
            self.write(rid+'-delete',url+'?etag='+quote(result['etag'],safe=''),'DELETE',None,True)
            need(self.s.call(url).get('deleted') is True,'BUILDER_ROLE_REMAINS')
            self.pending.remove(rid+'-delete')
        self.undo.append(remove)
        self.pending.remove(rid)

    def grant(self,label,resource,bindings):
        api=m['endpoint'](resource)
        change=dict(api=api)
        before=m['policy_read'](self.s,change)
        need(before.get('etag') and not any('serviceAccount:'+self.b['SA'] in row['members']
             for row in before.get('bindings',[])),'BUILDER_ACCESS_EXISTS')
        after=dict(before,version=3,bindings=before.get('bindings',[])+bindings)
        change.update(before=before,after=after)
        save(self.out/('builder-'+label+'.before'),before)
        body=after if api['writeMethod']=='PUT' else dict(policy=after)
        post=self.write(label,api['write'],api['writeMethod'],body)
        m['verify_postimage'](change,post)
        def restore():
            inv=m['inverse'](change,post,m['policy_read'](self.s,change))
            restored=self.write(label+'-undo',api['write'],api['writeMethod'],inv,True)
            need(m['restored_policy'](before,restored) and
                 m['same_policy'](restored,m['policy_read'](self.s,change)),'BUILDER_RESTORE')
            self.pending.remove(label+'-undo')
        self.undo.append(restore)
        need(m['same_policy'](post,m['policy_read'](self.s,change)),'BUILDER_POSTIMAGE')
        self.pending.remove(label)

    def jobs(self):
        data=self.s.call(self.builds+'?pageSize=100&filter='+quote('status=QUEUED OR status=WORKING OR status=PENDING'))
        need(not data.get('nextPageToken'),'BUILD_HISTORY_INCOMPLETE')
        return data.get('builds',[])

    def tags(self):
        for tag in self.packet['build']['images']:
            image,suffix=tag.rsplit('/',1)[1].split(':')
            url=self.b['AR']+'/packages/'+image+'/tags/'+suffix
            need(optional(self.s,url) is None,'REPAIR_TAG_OCCUPIED')

    def start(self):
        self.identity(True)
        sa=self.b['ACCOUNT']
        keys=self.s.call(sa+'/keys?keyTypes=USER_MANAGED')
        policy=self.s.call(sa+':getIamPolicy','POST',dict(options=dict(requestedPolicyVersion=3)))
        need(not keys.get('keys') and not policy.get('bindings'),'BUILDER_DELEGATION')
        repo=self.s.call(self.b['AR'])
        need(repo['dockerConfig']['immutableTags'] and repo['format']=='DOCKER' and
             optional(self.s,self.object) is None and not self.jobs(),'BUILD_OCCUPIED')
        self.tags()
        self.o.guard(self.o.scope['buildExpiry'])
        lease=self.o.scope['builder']
        for row in lease['roles']:self.role(row)
        self.grant('source',self.bucket,lease['bindings'][:1])
        self.grant('project',m['PROJECT'],lease['bindings'][1:])
        self.enable()
        self.tags()
        need(not self.jobs(),'BUILDER_BUSY')

    def settle(self):
        if not (self.out/'submit.intent').exists():return
        intent=read(self.out/'intent.json')
        need(intent['packet']==self.o.pin and read(self.out/'submit.intent')['body']==intent['request'],'BUILD_INTENT')
        if not (self.out/'accepted.json').exists():
            # Never repeat a lost POST. Identify it from the unique uploaded generation.
            page=self.s.call(self.builds+'?pageSize=100&filter='+quote('createTime>="'+intent['dispatch']+'"'))
            need(not page.get('nextPageToken'),'BUILD_AMBIGUOUS')
            match,=[r for r in page.get('builds',[]) if r.get('source')==intent['request']['source']
                    and r.get('serviceAccount')==intent['request']['serviceAccount'] and r.get('images')==intent['request']['images']]
            save(self.out/'accepted.json',dict(id=match['id'],reconciled=True))
        job=read(self.out/'accepted.json')['id']
        need(re.fullmatch('[a-f0-9-]{36}',job),'BUILD_ID')
        url=self.builds+'/'+job
        terminal={'SUCCESS','FAILURE','INTERNAL_ERROR','TIMEOUT','CANCELLED','EXPIRED'}
        def state():
            row=self.s.call(url)
            need(row['id']==job and row['projectId']==P and all(row[k]==intent['request'][k]
                 for k in ('source','images','serviceAccount')),'BUILD_REPLACED')
            return row if row['status'] in terminal else None
        row=state()
        if not row:
            self.write('cancel',url+':cancel','POST',{},True)
            row=wait_for(state,self.until,'BUILD_PENDING',180)
            self.pending.remove('cancel')
        save(self.out/'builder-settled',dict(id=job,status=row['status'],outputs=row.get('results',{}).get('images',[])))

    def remove_source(self):
        if not (self.out/'source.intent').exists():return
        meta=read(self.out/'source.response')
        src=self.packet['build']['source']['storageSource']
        gen=meta['generation']
        need(meta['name']==src['object'] and meta['bucket']==src['bucket'] and re.fullmatch('[1-9][0-9]{0,19}',gen),
             'SOURCE_OWNERSHIP')
        row=self.s.call(self.object)
        need(row['generation']==gen and row['etag']==meta['etag'],'SOURCE_REPLACED')
        url=self.object+'?generation='+gen+'&ifGenerationMatch='+gen
        save(self.out/'source-delete.intent',dict(url=url))
        with self.s.sessions[0].delete(url,allow_redirects=False,timeout=(5,15)) as r:
            need(r.status_code==204,'SOURCE_DELETE')
        need(optional(self.s,self.object+'?generation='+gen) is None,'SOURCE_REMAINS')
        save(self.out/'source.absent',dict(generation=gen))

    def close(self):
        failures=[]
        try:self.settle()
        except Exception:failures.append('build')
        for undo in reversed(self.undo):
            try:undo()
            except Exception:failures.append(undo.__name__)
        if 'build' not in failures:
            try:self.remove_source()
            except Exception:failures.append('source')
        need(not self.pending and not failures,'BUILDER_RECOVERY')
        self.identity(True)
        save(self.out/'builder-recovered',dict(disabled=self.uid,utc=now().isoformat()))


def builder_spec(scope,packet,original):
    b=module('build')
    rows=b['lease_rows'](original)
    start,end=scope['start'],scope['buildExpiry']
    need(dt.timedelta(minutes=95)<=end-start<=dt.timedelta(minutes=110),'BUILDER_WINDOW')
    expr='request.time >= timestamp("'+vm['stamp'](start)+'") && request.time < timestamp("'+vm['stamp'](end)+'")'
    for row in rows:row['addOnly']['condition']['expression']=expr
    src=packet['build']['source']['storageSource']
    rows[0]['addOnly']['condition']['expression']+=' && resource.name == "projects/_/buckets/'+src['bucket']+'/objects/'+src['object']+'"'
    # Deleted IDs can remain reserved after GET returns 404. Bind fresh IDs
    # into the private proposal once, before consent, never during dispatch.
    roles=[copy.deepcopy(original['setup'][i]['body']) for i in (3,4,5)]
    suffix='_'+secrets.token_hex(10)
    for role,row in zip(roles,rows,strict=True):
        binding=row['addOnly']
        need(binding['role']=='projects/'+P+'/roles/'+role['roleId'],'BUILDER_ROLE_REFERENCE')
        role['roleId']+=suffix
        binding['role']+=suffix
    return dict(roles=roles,bindings=[r['addOnly'] for r in rows],
                builder=packet['build']['serviceAccount'],source=src,images=packet['build']['images'],
                cleanup=['cancel owned unfinished build','disable retained UID','restore ETags','retire roles','remove generation'])


class RepairTools(g['Tools']):
    def __init__(self,work,report,path,pin):
        self.repair_database=(path,pin)
        super().__init__(work,report)


def security_scan(owner,images):
    out=owner.session.out
    report=owner.report
    base=read(out/'base-manifest.json')
    key=base['config']['digest']
    archive=report['groups'][key]['archive']
    path=Path(archive['path'])
    need(g['digest'](path)==archive['sha256'] and key=='sha256:ae42088a109cae993713a5fe4f264a1433fbc83f6ddedb9e1ec37b5ffaba15df','BASE_PIN')
    bom=g['g']['bound'](Path(report['pinned']['baseSBOM']),g['g']['PINS']['baseSBOM'])
    need(bom['source']['metadata']['imageID']==key,'BASE_SBOM')
    files,_=g['overlay']['image_files'](path,g['decode'],g['c']['safe_path'])
    blobs={key:None}
    diffs={}
    g['read_archive'](path,{key:len(base['layers'])},blobs,diffs)
    cfg=g['decode'](blobs[key])
    g['c']['reconcile'](files,{k:('base',v) for k,v in files.items()},bom)
    context=g['source_files'](out,owner.packet,repair=True)
    shared,groups={},{}
    for role in m['REPAIR_ROLES']:
        owner.guard(owner.scope['dispatch'])
        ref=images[role]
        directory=out/ref.split('/')[-1].split('@')[0]
        manifest=(directory/'manifest.json').read_bytes()
        need(ref.endswith('@sha256:'+sha(manifest)),'MANIFEST_DRIFT')
        image,_=owner.proof['platform_manifest'](manifest,lambda kind,key:(directory/(kind+'.json')).read_bytes())
        def pull(desc):
            k=desc['digest']
            need(re.fullmatch('sha256:[a-f0-9]{64}',k) and 0<desc['size']<=512*g['M'],'BLOB_SCOPE')
            if k not in blobs:
                owner.guard(owner.scope['dispatch'])
                blobs[k]=g['fetch'](owner.session.sessions[:2],k,dict(image=ref,size=desc['size']))
            return blobs[k]
        config=pull(image['config'])
        config_json=g['decode'](config)
        g['v']['config_bindings'](image,config_json,base,cfg,role)
        layers=[]
        for desc,did in zip(image['layers'],config_json['rootfs']['diff_ids']):
            if did not in diffs:diffs[did]=g['layer'](pull(desc))
            layers.append(diffs[did])
        findings=g['scan_one'](out,owner.tools,role,ref,image,base,cfg,files,bom,config,layers,context[role],shared)
        g['findings'](groups,findings,role,{})
    save(out/'repaired-findings.json',groups)
    # Never inherit an expired disposition or silently accept a new finding.
    for group,row in groups.items():
        allowed=owner.inputs['acceptedFindings'][group]
        need(set(row['roles'])<=set(allowed['roles']) and digest(row['identity'])==group and
             instant(allowed['until'])>=owner.scope['end'] and allowed['decision']=='ACCEPT' and
             allowed['mitigation'] and allowed['owner']==owner.session.operator,'REPAIR_SECURITY_HOLD')
    return digest(dict(findings=groups,scans={k:g['digest'](out/k/'verified.json') for k in m['REPAIR_ROLES']}))


def verify_principals(reader,target):
    observed={}
    for actor,uid in target['uids'].items():
        email=m['member'](actor).split(':')[1]
        url=IAM+'projects/'+P+'/serviceAccounts/'+email
        item=reader.call(url+'?fields=projectId,email,uniqueId,disabled')
        need(item.get('projectId')==P and item['email']==email and item['uniqueId']==uid and
             not item.get('disabled'),'IDENTITY_DRIFT')
        local=reader.call(url+':getIamPolicy','POST',dict(options=dict(requestedPolicyVersion=3)))
        keys=reader.call(url+'/keys?keyTypes=USER_MANAGED')
        need(not local.get('bindings') and not keys.get('keys'),'DELEGATION_DRIFT')
        observed[uid]=[item,local,keys]
    return observed


def verified_off_restore(spec,live,baseline,candidate,restored):
    # A zero-traffic restore can be Ready while the service still names
    # the previous latestReadyRevision. Check the exact revision directly.
    h['validate'](spec,live,require_ready=False)
    meta,st=live['metadata'],live['status']
    expected=spec['spec']['template']['metadata']['name']
    route=[(baseline['revision'],100,'')]
    need(meta['uid']==baseline['uid'] and str(st['observedGeneration'])==str(meta['generation'])
         and any(c['type']=='Ready' and c['status']=='True' for c in st['conditions'])
         and st['latestCreatedRevisionName']==live['spec']['template']['metadata']['name']==expected
         and h['traffic_facts'](live['spec']['traffic'])==h['traffic_facts'](st['traffic'])==route,
         'RESTORE_TRAFFIC')
    need(st['latestReadyRevisionName']==expected or
         (st['latestReadyRevisionName']==candidate and any(c['type']=='ConfigurationsReady'
          and c['status']=='True' and c.get('reason')=='Retired' for c in st['conditions'])),
         'RESTORE_STATUS')
    template=spec['spec']['template']['spec']
    need(restored['name']==ROOT+'services/'+meta['name']+'/revisions/'+expected
         and restored.get('uid') and not restored.get('deleteTime')
         and restored['containers'][0]['image']==template['containers'][0]['image']
         and restored['serviceAccount']==template['serviceAccountName']
         and not restored.get('volumes') and not restored['containers'][0].get('volumeMounts')
         and any(c['type']=='Ready' and c['state']=='CONDITION_SUCCEEDED' for c in restored['conditions']),
         'RESTORE_REVISION')


def restore_revision(s,reader,role,baseline,until):
    # Cloud Run cannot delete the latest revision. Restore the OFF template
    # first, keeping traffic pinned to the original revision throughout.
    name=ROLES[role]
    url=h['ROOT']+'/'+name
    prefix=s.out/('attach-'+role+'.intent')
    if not prefix.exists():return
    request=read(prefix)['body']
    rev=request['spec']['template']['metadata']['name']
    expect=name+'-p-'+s.plan['target']['run'][1:]
    need(rev==expect and request['metadata']['name']==name,'REVISION_SCOPE')
    ref=API+ROOT+'services/'+name+'/revisions/'+rev
    post=read(s.out/('untag-'+role+'.verified'))
    current=reader.call(url)
    need(current['metadata']['resourceVersion']==post['metadata']['resourceVersion'] and
         current['metadata']['uid']==baseline['uid'],'UNTAG_DRIFT')
    candidate=reader.call(ref)
    need(candidate.get('etag') and candidate.get('uid') and
         candidate['name'].split('/')[-1]==rev and candidate['containers'][0]['image']==
         request['spec']['template']['spec']['containers'][0]['image'],'REVISION_IDENTITY')
    spec=copy.deepcopy(h['corrected'](s.plan)['privateOff'][role])
    restore=baseline.get('nextRestore',name+'-r-'+s.plan['target']['run'][1:])
    spec['metadata']['resourceVersion']=current['metadata']['resourceVersion']
    spec['spec']['template']['metadata']['name']=restore
    spec['spec']['traffic']=[dict(revisionName=baseline['revision'],percent=100)]
    need(optional(reader,ref.rsplit('/',1)[0]+'/'+restore) is None,'RESTORE_COLLISION')
    need(now()+dt.timedelta(seconds=60)<until,'RESTORE_WINDOW')
    s.write('restore-off-'+role,url,'PUT',spec)
    live=s.wait_ready(url,baseline['uid'],baseline['revision'],rev)
    restored=reader.call(ref.rsplit('/',1)[0]+'/'+restore)
    verified_off_restore(spec,live,baseline,rev,restored)
    save(s.out/('restore-off-'+role+'.verified'),dict(service=live,revision=restored))
    fresh=reader.call(ref)
    need(fresh['uid']==candidate['uid'] and fresh['etag']==candidate['etag'],'REVISION_REPLACED')
    op=s.write('retire-'+role,ref+'?etag='+quote(fresh['etag'],safe=''),'DELETE',None)
    m['job_operation'](s,op,until)
    wait_for(lambda:optional(reader,ref) is None,until,'REVISION_STILL_PRESENT')
    save(s.out/('retired-'+role),dict(uid=fresh['uid'],revision=rev,off=restore,absent=True))


def replacement_baselines(original,rollback,attempt):
    result=copy.deepcopy(original)
    for role,base in result.items():
        record=rollback['restored'][role]
        live=record['service']
        expected=copy.deepcopy(base['service']['spec'])
        expected['template']['metadata']['name']=record['restore']['name'].split('/')[-1]
        expected['traffic']=[dict(revisionName=base['revision'],percent=100)]
        need(live['spec']==expected and live['metadata']['uid']==base['uid']
             and record['original']['name'].split('/')[-1]==base['revision']
             and h['traffic_facts'](live['status']['traffic'])==[(base['revision'],100,'')],
             'RESTORED_BASELINE_DRIFT')
        base.update(service=live,restoredRevision=expected['template']['metadata']['name'],
                    nextRestore=ROLES[role]+'-r-'+attempt[:24])
    return result


def verify_traffic(reader,plan,baselines):
    snapshots={}
    for role,name in ROLES.items():
        live=reader.call(h['ROOT']+'/'+name)
        base=baselines[role]
        h['validate'](h['corrected'](plan)['privateOff'][role],live,require_ready=False)
        need(live['metadata']['uid']==base['uid'] and
             str(live['status']['observedGeneration'])==str(live['metadata']['generation'])
             and h['traffic_facts'](live['spec']['traffic'])==h['traffic_facts'](live['status']['traffic'])==
             [(base['revision'],100,'')] and any(v['type']=='Ready' and v['status']=='True'
             for v in live['status']['conditions']),'TRAFFIC_DRIFT')
        snapshots[role]=live
    return snapshots


# Each worker owns one non-exported RSA key and exits after its last signature.
WORKER="""
import base64,sys
from cryptography.hazmat.primitives import hashes,serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa,padding
key=rsa.generate_private_key(65537,3072)
def send(b):print(base64.b64encode(b).decode(),flush=True)
send(key.public_key().public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo))
for _ in range(int(sys.argv[1])):
    b=sys.stdin.buffer.readline(131072)
    if not b:break
    send(key.sign(base64.b64decode(b.strip(),validate=True),padding.PKCS1v15(),hashes.SHA256()))
"""

class Signers:
    def __init__(self):
        self.workers={}
        self.order=['controller','observation','lifecycle','lifecycle']
        self.keys={}
        self.pins={}

    def start(self,tools):
        import subprocess
        from cryptography.hazmat.primitives import serialization as ser
        for role in dict.fromkeys(self.order):
            proc=subprocess.Popen([*tools.cmd,'/usr/bin/python3','-IB','-c',WORKER,str(self.order.count(role))],
                env={'PATH':'/usr/bin:/bin'},cwd='/',stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL)
            self.workers[role]=proc
            der=self.receive(proc)
            self.pins[role]=sha(der)
            self.keys[role]=ser.load_der_public_key(der).public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo).decode()
        need(len(set(self.pins.values()))==3,'CUSTODY')

    def receive(self,proc):
        import select
        need(select.select([proc.stdout],[],[],15)[0],'SIGNER_TIMEOUT')
        row=proc.stdout.readline(2048)
        need(row.endswith(b'\n'),'SIGNER_EXIT')
        return base64.b64decode(row.strip(),validate=True)

    def sign(self,role,data):
        need(self.order and role==self.order.pop(0) and 0<len(data)<=65536,'SIGN_SCOPE')
        proc=self.workers[role]
        proc.stdin.write(base64.b64encode(data)+b'\n')
        proc.stdin.flush()
        sig=self.receive(proc)
        if role not in self.order:need(proc.wait(5)==0,'SIGNER_PENDING')
        return sig

    def close(self):
        for proc in self.workers.values():
            if proc.poll() is None:proc.kill()
            proc.wait(5)
            proc.stdin.close()
            proc.stdout.close()


def gross_field(row):
    return 'reportedGrossINR' if 'carryForward' in row else 'settledGrossINR'


def validated_cost(row,packet=None):
    c['cost'](row,repair_packet=packet)
    rate=Decimal(str(row['INRperUSD']))
    extra=Decimal(str(row['relayGrossAndRemainingUSD']))
    need(0<extra<=Decimal('0.10') and Decimal(str(row['forecastINR']))>=rate*extra
         and Decimal(str(row[gross_field(row)]))>=Decimal('277.52'),'COST_SCOPE')
    return row


PRIOR_ATTEMPT='3e7e6609e1feba0aec2c89992eccf369aa4a6b75adc2b27c5c4db6ced1402717'


def prior_attempt(folder):
    claim=folder/'owner.claim'
    record=json.loads(private(claim))
    journal=Path(record['journal'])
    need(journal.parent==folder and journal.resolve()==journal and journal.name.startswith('live-')
         and not (folder/'build.claim').exists() and not (folder/'replacement.claim').exists(),
         'CONSUMED_NO_REPLAY')
    files=[claim,*journal.rglob('*')]
    need(not any(f.is_symlink() for f in files) and
         digest({str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()})==PRIOR_ATTEMPT,
         'PRIOR_ATTEMPT_DRIFT')
    return journal


def replacement_inputs(folder):
    journal=prior_attempt(folder)
    inputs=json.loads(private(folder/'owner.json'))
    prior=read(journal/'repair-scope.json')
    need(prior['integration']['inputs']==digest(inputs),'INPUT_DRIFT')
    cost=validated_cost(inputs['cost'],inputs['packet'])
    need(cost==prior['integration']['cost'] and 'carryForward' in cost,'REPLACEMENT_COST')
    # One combined allowance. The original admission lag stays fully reserved.
    return dict(inputs,replacement=dict(prior=PRIOR_ATTEMPT,
        forecastScope='Dec 29 stopped attempt including delayed charges plus replacement and recovery',
        settlementPending=True))


HOSTED_G2_PIN='a1e690af4b0692acc9ac1745fa84368469c26257097d355358a089663fa9109c'
RECOVERED_HOSTED='d3abc727e05d8b83d79aaf64773bd2091e723aa7934693920eaa43aa689e5141'
RECOVERED_EFFECTIVE='b331c2921c84ee9eaeeedc4ebc3e26be1659f4f47302c9afa5b1fec9efacbe17'
RENEWAL_PIN='aba80a05b5dad8daf9b887bd78efd8c72f9e84e8a60c6352e50cc4678603065a'
QUOTA_CLAIM='hosted-8216197491.claim'
RECOVERED_QUOTA='b7430c4f05689f8e8af215c1b5bc248352fdf06fabfacd7a1314544d9e156981'
PRELINK_CLAIM='hosted-8218017559.claim'
RECOVERED_PRELINK='847c7f219ffafd255c6560966d866cb139a232800f72ed7131c4df2b8e240bcd'
STORAGE_CLAIM='hosted-46cdbc67.claim'
RECOVERED_STORAGE='70e4d6a17e964b7a9241ef72d11b02336016089178877ae0344f75fc2e41a8b3'
TIMEOUT_CLAIM='hosted-5e5bc304.claim'
RECOVERED_TIMEOUT='fca445cf91d1f63be8354101f939f7a36fba51ed70b108aef97eb87a9da62547'
JOB_CLAIM='hosted-133c2de3.claim'
RECOVERED_JOB='19186eb5423e86faffb5032b922081e0484cd8c8d9ffd8c8770b00fbc954abe7'
REFRESH_CLAIM='hosted-938a6a29.claim'
RECOVERED_REFRESH='e61950b8a688c88b1b6692f15b1e8f5a0d5c592a3d2bdbd3e1cf030defee484c'
LOG_CLAIM='hosted-47012b87.claim'
RECOVERED_LOG='bac8407609ee547ca6293cd2401c35663805ae2cb99f25cdfb67c666ff3e36be'
BILLING_CLAIM='hosted-f9a9e068.claim'
RECOVERED_BILLING='f74195cf2ba028287000822532356fd3f7cd5fc6690ebc3674e99763bdc2fca5'
ROLE_CLAIM='hosted-7091a4ea.claim'
RECOVERED_ROLE='a5420fcc6a0f3cbcef64ec1ef36775faab92559f1dfee840cc4fac1455925427'
FIXTURE_CLAIM='hosted-b3de68ef.claim'
RECOVERED_FIXTURE='43b168c19c57814ffe3186acb7c9c32c670947e49707ee6d784a7d4b9087993e'
ACTIVATION_CLAIM='hosted-d030760b.claim'
RECOVERED_ACTIVATION='0a7c21e64e4773d31cfe680c02048531b4f2e23adb14a3354f7f4d6bb89c1a79'
POLICY_BASE='c338037bc943585fb03c21a90ba234501d4550e2'
RECOVERED_POLICY='e55821f7deb60df86da0af344e3d03b1d6903d25f5167db6374c4c19873478a4'
PUBLISHER_BASE='6830b864abd98b29e872c6f37c23dba2e04c668b'
RECOVERED_PUBLISHER='d9645796b8182cb8ccfd2fd4aa2d89b1cd24c827ad9d51897746f4374abcdc0d'
READBACK_BASE='a7bcff2c72e37ec759fcb5aae870d5bed7e54efe'
RECOVERED_READBACK='1d5b80162b3b4836c432c70e1d9b78b76c8f7811a08daf3e07e19c964e0bf5b5'
PENDING_BASE='fcdf6307c89b42ffb763adf5d4563a8aca63e8f8'
RECOVERED_PENDING='6c827aea70b152570b0e0c540550c3a9abb650a73a03739d9e04c44e648dacd5'
REHEARSAL_BASE='a93f08f3236ee85baee4d1be34c961b0c9fef6b3'
NEXT_CLAIM='hosted-'+REHEARSAL_BASE[:8]+'.claim'


def recovered_hosted(folder,latest=False):
    claim=folder/('final-hosted.claim' if latest else 'hosted.claim')
    previous=json.loads(private(claim))
    journal=Path(previous['journal'])
    need(journal.parent==folder and journal.resolve()==journal and journal.name.startswith('live-')
         and previous['prior']==(RECOVERED_HOSTED if latest else HOSTED_G2_PIN),
         'CONSUMED_NO_REPLAY')
    files=[claim,*journal.rglob('*')]
    pin=RECOVERED_EFFECTIVE if latest else RECOVERED_HOSTED
    need(not any(f.is_symlink() for f in files) and
         digest({str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()})==pin
         and (not latest or read(journal/'troubleshooter/restored.json')['body']['state']=='DISABLED')
         and h['b']['off'](read(journal/'unlinked.json')) and read(journal/'dns-restored.json')['state']=='DISABLED'
         and not (journal/'candidate.claim').exists(),'HOSTED_RECOVERY_DRIFT')
    return pin


def rollback_policies(journal,pins,chain):
    # Only consume bytes authenticated by the enclosing recovery digest.
    def load(name):
        raw=private(journal/name)
        need(sha(raw)==pins[journal.name+'/'+name],'ROLLBACK_RECEIPT_DRIFT')
        return json.loads(raw)
    admitted=load('controls-admit')['policies']
    if chain:
        need(encode(admitted)==encode(chain['latest']),'ROLLBACK_CHAIN_DRIFT')
    final=admitted.copy()
    for index,key in enumerate(sorted(admitted)):
        label='candidate-iam-%02d'%index
        if journal.name+'/'+label+'.intent' not in pins:continue
        if journal.name+'/'+label+'.noeffect' in pins:
            need(encode(load(label+'.noeffect'))==encode(admitted[key]),'ROLLBACK_NOEFFECT')
            continue
        restored=load(label+'.restored')
        intent=load(label+'-undo.intent')
        response=label+'-undo.response'
        if journal.name+'/'+response not in pins:
            retry=load('recovery-continuation/undo.intent')
            need(all(retry[k]==intent[k] for k in ('url','method','body'))
                 and retry['body']==m['inverse'](dict(before=admitted[key],api=m['endpoint'](key),
                     after=load(label+'.response')),load(label+'.verified'),load('recovery-continuation/trust-0')),
                 'ROLLBACK_CONTINUATION_DRIFT')
            response='recovery-continuation/undo.response'
        need(intent['url']==m['endpoint'](key)['write']
             and encode(restored)==encode(load(response))
             and isinstance(restored.get('etag'),str) and restored['etag']
             and m['restored_policy'](admitted[key],restored),'ROLLBACK_POLICY_DRIFT')
        final[key]=restored
    if journal.name+'/controls-revoked' in pins:
        need(encode(load('controls-revoked')['policies'])==encode(final),'ROLLBACK_READBACK_DRIFT')
    chain.setdefault('original',admitted)
    chain['latest']=final


def hosted_inputs(folder,rollback=None):
    need(not (folder/NEXT_CLAIM).exists(),'HOSTED_HOLD')
    recovered_hosted(folder)
    recovered_hosted(folder,latest=True)
    claim=folder/QUOTA_CLAIM
    stopped=json.loads(private(claim))
    journal=Path(stopped['journal'])
    need(stopped['prior']==RECOVERED_EFFECTIVE and journal.parent==folder and journal.resolve()==journal
         and journal.name.startswith('live-'),'QUOTA_CLAIM')
    files=[claim,*journal.rglob('*')]
    previous=digest({str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()})
    need(previous==RECOVERED_QUOTA and not any(f.is_symlink() for f in files)
         and h['b']['off'](read(journal/'unlinked.json'))
         and not any((journal/k).exists() for k in ('dns-enable.intent','link.response','candidate.claim')),
         'QUOTA_RECOVERY_DRIFT')
    claim=folder/PRELINK_CLAIM
    stopped=json.loads(private(claim))
    journal=Path(stopped['journal'])
    need(stopped['prior']==previous and journal.parent==folder and journal.resolve()==journal
         and journal.name.startswith('live-'),'PRELINK_CLAIM')
    files=[claim,*journal.rglob('*')]
    previous=digest({str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()})
    need(previous==RECOVERED_PRELINK and not any(f.is_symlink() for f in files)
         and LiveSession.confirmed_off(read(journal/'billing-reconciled.json')['state'])
         and not (journal/'link.intent').exists(),'PRELINK_RECOVERY_DRIFT')
    for claim_name,pin,restoration in (
            (STORAGE_CLAIM,RECOVERED_STORAGE,'revocation-recovery'),
            (TIMEOUT_CLAIM,RECOVERED_TIMEOUT,'troubleshooter'),
            (JOB_CLAIM,RECOVERED_JOB,'recovery-only/troubleshooter'),
            (REFRESH_CLAIM,RECOVERED_REFRESH,'troubleshooter/recovery-401'),
            (LOG_CLAIM,RECOVERED_LOG,'recovery-only/troubleshooter')):
        claim=folder/claim_name
        stopped=json.loads(private(claim))
        journal=Path(stopped['journal'])
        need(stopped['prior']==previous and journal.parent==folder and journal.resolve()==journal
             and journal.name.startswith('live-'),'STORAGE_CLAIM')
        files=[claim,*journal.rglob('*')]
        pins={str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()}
        previous=digest(pins)
        need(previous==pin and not any(f.is_symlink() for f in files)
             and LiveSession.confirmed_off(read(journal/'unlinked.json'))
             and len(set(read(journal/'effective-revocation')['checks']))==19
             and read(journal/restoration/'restored.json')['body']['state']=='DISABLED'
             and not (journal/'hosted-acceptance').exists(),'STORAGE_RECOVERY_DRIFT')
        if claim_name in (JOB_CLAIM,LOG_CLAIM):
            need(LiveSession.confirmed_off(read(journal/'recovery-only/unlinked.json'))
                 and read(journal/'probe-00-retired')['deleted'] is True
                 and read(journal/'retire-fixture.verified')['absent'] is True,'JOB_RECOVERY_DRIFT')
        if claim_name in (REFRESH_CLAIM,LOG_CLAIM):
            confirm='unlinked-401-confirm.json' if claim_name==REFRESH_CLAIM else 'recovery-only/off-confirmed.json'
            need(LiveSession.confirmed_off(read(journal/confirm))
                 and read(journal/'dns-restored.json')['state']=='DISABLED','REFRESH_RECOVERY_DRIFT')
        if rollback is not None:
            rollback_policies(journal,pins,rollback)
    # The post-link failure consumed its claim before DNS or IAM writes.
    # Keep the last authenticated policies and advance the recovery chain.
    for name,pin,postlink in ((BILLING_CLAIM,RECOVERED_BILLING,False),
                              (ROLE_CLAIM,RECOVERED_ROLE,True)):
        claim=folder/name
        stopped=json.loads(private(claim))
        journal=Path(stopped['journal'])
        need(stopped['prior']==previous and journal.parent==folder and journal.resolve()==journal
             and journal.name.startswith('live-'),'BILLING_CLAIM_DRIFT')
        files=[claim,*journal.rglob('*')]
        previous=digest({str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()})
        need(previous==pin and not any(f.is_symlink() for f in files)
             and LiveSession.confirmed_off(read(journal/'unlinked.json'))
             and read(journal/'unlink.response')==read(journal/'unlinked.json')
             and read(journal/'signers-retired')['pins']==read(journal/'repair-scope.json')['integration']['signerPins']
             and not any((journal/k).exists() for k in ('dns-enable.intent','candidate.claim'))
             and (journal/'controls-postlink').is_file()==postlink
             and not list(journal.glob('role-*.intent'))
             and not list(journal.glob('candidate-iam-*.intent')),'BILLING_RECOVERY_DRIFT')
    claim=folder/FIXTURE_CLAIM
    stopped=json.loads(private(claim))
    journal=Path(stopped['journal'])
    need(stopped['prior']==previous and journal.parent==folder and journal.resolve()==journal
         and journal.name.startswith('live-'),'FIXTURE_CLAIM_DRIFT')
    files=[claim,*journal.rglob('*')]
    pins={str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()}
    previous=digest(pins)
    recovery=journal/'recovery-only'
    need(previous==RECOVERED_FIXTURE and not any(f.is_symlink() for f in files)
         and all(LiveSession.confirmed_off(read(p)) for p in
                 (journal/'unlinked.json',recovery/'unlinked.json',recovery/'off-confirmed.json'))
         and read(recovery/'delete.response')['status']==204
         and read(recovery/'retire-fixture.verified')['absent'] is True
         and read(journal/'probe-00-retired')['deleted'] is True
         and len(set(read(journal/'effective-revocation')['checks']))==19
         and read(journal/'dns-restored.json')['state']=='DISABLED'
         and read(journal/'troubleshooter/restored.json')['body']['state']=='DISABLED'
         and not (journal/'hosted-acceptance').exists(),'FIXTURE_RECOVERY_DRIFT')
    if rollback is not None:
        rollback_policies(journal,pins,rollback)
    claim=folder/ACTIVATION_CLAIM
    stopped=json.loads(private(claim))
    journal=Path(stopped['journal'])
    need(stopped['prior']==previous and journal.parent==folder and journal.resolve()==journal
         and journal.name.startswith('live-'),'ACTIVATION_CLAIM_DRIFT')
    files=[claim,*journal.rglob('*')]
    pins={str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()}
    previous=digest(pins)
    final=journal/'revision-recovery'
    need(previous==RECOVERED_ACTIVATION and not any(f.is_symlink() for f in files)
         and LiveSession.confirmed_off(read(final/'after.json'))
         and read(final/'activation-receipt-correction.json')['corrected']['absent'] is True
         and read(journal/'retire-fixture.verified')['absent'] is True
         and read(journal/'probe-02-retired')['deleted'] is True
         and len(set(read(journal/'effective-revocation')['checks']))==19
         and read(journal/'dns-restored.json')['state']=='DISABLED'
         and read(journal/'troubleshooter/restored.json')['body']['state']=='DISABLED'
         and not (journal/'hosted-acceptance').exists(),'ACTIVATION_RECOVERY_DRIFT')
    if rollback is not None:
        rollback_policies(journal,pins,rollback)
        rollback['pin']=previous
        rollback['restored']={}
        rollback['disabled']={}
        def retained(name):
            return h['bound'](journal/name,pins[journal.name+'/'+name])
        for role in ROLES:
            record=retained('revision-recovery/final-'+role)
            need(retained('revision-recovery/retire-'+role+'.verified')['absent'] is True,'RETIREMENT_DRIFT')
            rollback['restored'][role]=record
        for key in m['MOUNTS']:
            row=retained('mount-'+key+'-disable.response')
            need(row['state']=='DISABLED' and row['etag'] and m['secret_name_matches'](row['name'],key,'/versions/1'),
                 'MOUNT_RECOVERY_DRIFT')
            rollback['disabled'][key]=row
    # The post-link read stopped before any IAM, mount or service write.
    # Keep the previous restoration snapshots and advance the receipt chain.
    claim=folder/('hosted-'+POLICY_BASE[:8]+'.claim')
    stopped=json.loads(private(claim))
    journal=Path(stopped['journal'])
    need(stopped['prior']==previous and stopped['base']==POLICY_BASE and journal.parent==folder
         and journal.resolve()==journal and journal.name.startswith('live-'),'POLICY_CLAIM_DRIFT')
    files=[claim,*journal.rglob('*')]
    previous=digest({str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()})
    need(previous==RECOVERED_POLICY and not any(f.is_symlink() for f in files)
         and stopped['decision']==digest(read(journal/'repair-scope.json'))==read(journal/'approval.json')['scope']
         and LiveSession.confirmed_off(read(journal/'unlinked.json'))
         and read(journal/'unlink.response')==read(journal/'unlinked.json')
         and not (journal/'hosted-acceptance').exists(),'POLICY_RECOVERY_DRIFT')
    claim=folder/('hosted-'+PUBLISHER_BASE[:8]+'.claim')
    stopped=json.loads(private(claim))
    journal=Path(stopped['journal'])
    need(stopped['prior']==previous and stopped['base']==PUBLISHER_BASE and journal.parent==folder
         and journal.resolve()==journal and journal.name.startswith('live-'),'PUBLISHER_CLAIM_DRIFT')
    files=[claim,*journal.rglob('*')]
    pins={str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()}
    previous=digest(pins)
    recovery=journal/'recovery-only'
    need(previous==RECOVERED_PUBLISHER and not any(f.is_symlink() for f in files)
         and stopped['decision']==digest(read(journal/'repair-scope.json'))==read(journal/'approval.json')['scope']
         and all(LiveSession.confirmed_off(read(p)) for p in (journal/'unlinked.json',recovery/'unlinked.json'))
         and read(recovery/'retire-fixture.verified')['absent'] is True
         and read(journal/'probe-00-retired')['deleted'] is True
         and len(set(read(journal/'effective-revocation')['checks']))==19
         and read(journal/'dns-restored.json')['state']=='DISABLED'
         and read(journal/'troubleshooter/restored.json')['body']['state']=='DISABLED'
         and not (journal/'hosted-acceptance').exists(),'PUBLISHER_RECOVERY_DRIFT')
    if rollback is not None:
        rollback_policies(journal,pins,rollback)
        rollback['pin']=previous
    claim=folder/('hosted-'+READBACK_BASE[:8]+'.claim')
    stopped=json.loads(private(claim))
    journal=Path(stopped['journal'])
    need(stopped['prior']==previous and stopped['base']==READBACK_BASE and journal.parent==folder
         and journal.resolve()==journal and journal.name.startswith('live-'),'READBACK_CLAIM_DRIFT')
    files=[claim,*journal.rglob('*')]
    pins={str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()}
    previous=digest(pins)
    recovery=journal/'recovery-continuation'
    need(previous==RECOVERED_READBACK and not any(f.is_symlink() for f in files)
         and stopped['decision']==digest(read(journal/'repair-scope.json'))==read(journal/'approval.json')['scope']
         and LiveSession.confirmed_off(read(recovery/'unlinked.json'))
         and read(recovery/'roles.json')['unresolved']==[]
         and len(set(read(journal/'effective-revocation')['checks']))==19
         and read(journal/'dns-restored.json')['state']=='DISABLED'
         and read(recovery/'troubleshooter/restored.json')['body']['state']=='DISABLED'
         and not (journal/'hosted-acceptance').exists(),'READBACK_RECOVERY_DRIFT')
    if rollback is not None:
        rollback_policies(journal,pins,rollback)
        rollback['pin']=previous
    claim=folder/('hosted-'+PENDING_BASE[:8]+'.claim')
    stopped=json.loads(private(claim))
    journal=Path(stopped['journal'])
    need(stopped['prior']==previous and stopped['base']==PENDING_BASE and journal.parent==folder
         and journal.resolve()==journal and journal.name=='live-8hf83j9p','PENDING_CLAIM_DRIFT')
    files=[claim,*journal.rglob('*')]
    pins={str(f.relative_to(folder)):sha(private(f)) for f in files if f.is_file()}
    previous=digest(pins)
    need(previous==RECOVERED_PENDING and not any(f.is_symlink() for f in files)
         and stopped['decision']==digest(read(journal/'repair-scope.json'))==read(journal/'approval.json')['scope']
         and LiveSession.confirmed_off(read(journal/'unlinked.json'))
         and read(journal/'unlink.response')==read(journal/'unlinked.json')
         and read(journal/'retire-fixture.verified')['absent'] is True
         and read(journal/'probe-00-retired')['deleted'] is True
         and len(set(read(journal/'effective-revocation')['checks']))==19
         and read(journal/'dns-restored.json')['state']=='DISABLED'
         and read(journal/'troubleshooter/restored.json')['body']['state']=='DISABLED'
         and not (journal/'hosted-acceptance').exists(),'PENDING_RECOVERY_DRIFT')
    if rollback is not None:
        rollback_policies(journal,pins,rollback)
        rollback['pin']=previous
    root=folder/'offline-8187806931'
    evidence=h['bound'](root/'coverage-8188982896'/'hosted-g2.json',HOSTED_G2_PIN)
    for name,pin in evidence['files'].items():
        path=folder/name
        need(path.is_relative_to(folder) and sha(private(path))==pin,'HOSTED_EVIDENCE_DRIFT')
    inputs=json.loads(private(folder/'owner.json'))
    renewed=root/'renew-8285033668'
    renewal=h['bound'](renewed/'approval.json',RENEWAL_PIN)
    spend=h['bound'](renewed/'spending-amendment.json',c['SPENDING_PIN'])
    need(spend['g2']==RENEWAL_PIN and spend['prior']==previous==renewal['priorRecovery']
         and spend['base']==REHEARSAL_BASE and spend['packet']==inputs['packet']
         and spend['limits']==dict(renewal['limits'],**c['SPENDING_LIMITS'])
         and spend['INRperUSD']==inputs['cost']['INRperUSD']
         and spend['maxRehearsals']==1 and spend['privateConfirmationRequired']
         and spend['noBuild'] and not spend['executionAllowed'],'SPENDING_SCOPE')
    # Owner verified the same free trial on 1 January at 22:33 IST.
    inputs['cost'].update({k:spend[k] for k in ('reportedGrossINR','standbyAndLagINR','forecastINR')})
    inputs['cost'].update(spendingApproval=c['SPENDING_PIN'],trialRemainingINR='28297',
        trialVerified='2027-01-01T17:03:00Z',trialExpiry='2027-02-10')
    need(instant(inputs['cost']['trialVerified'])<=now() and
         instant(renewal['until'])<instant('2027-02-09T18:30:00Z'),'TRIAL_WINDOW')
    validated_cost(inputs['cost'],inputs['packet'])
    need(renewal['prior']==HOSTED_G2_PIN and renewal['images']==evidence['images']
         and renewal['owner']==inputs['operator'] and renewal['decision']=='ACCEPT'
         and renewal['maxRehearsals']==1 and renewal['executionAllowed'] is False,'RENEWAL_HOLD')
    for name,pin in renewal['files'].items():
        need(sha(private(renewed/name))==pin,'RENEWAL_DRIFT')
    inputs.update(review=renewal['review'],validThrough=renewal['until'])
    claim=read(folder/'build.claim')
    journal=Path(claim['journal'])
    need(journal.parent==folder and journal.resolve()==journal and
         claim['packet']==inputs['packet']==evidence['packet'] and
         read(folder/'replacement.claim')['journal']==str(journal) and
         read(journal/'builder-recovered')['disabled']==inputs['builderUid'] and
         read(journal/'source.absent')['generation']==read(journal/'source.response')['generation'] and
         h['b']['off'](read(root/'remaining-188'/'unlinked.json')),'BUILD_RECOVERY')
    need(evidence['owner']==inputs['operator'] and evidence['decision']=='ACCEPT' and
         evidence['executionAllowed'] is False and set(evidence['images'])==set(ROLES)
         and now()+dt.timedelta(minutes=195)<instant(renewal['until']),'G2_HOLD')
    return dict(inputs,retainedBuild=dict(spendingApproval=c['SPENDING_PIN'],receipt=RENEWAL_PIN,job=evidence['job'],recoveredAttempt=previous,
        proof=evidence['files']['offline-8187806931/proof.json'],
        images=evidence['images'],until=renewal['until'],security=RENEWAL_PIN,
        priorRecovery={k:evidence['files'][journal.name+'/'+k] for k in ('source.absent','builder-recovered')}))


def execution_inputs(folder):
    return hosted_inputs(folder) if (folder/'build.claim').exists() else replacement_inputs(folder)


def receipt(ref):
    raw=private(Path(ref['path']))
    need(sha(raw)==ref['sha256'],'EVIDENCE_DRIFT')
    return raw


def reviewed(inputs,plan,owner,until):
    review=json.loads(receipt(inputs['review']))
    need(review['operator']==owner and review['targetSha256']==digest(plan['target']) and
         instant(review['validThrough'])>=until and instant(review['asOf'])<=now() and
         review['unknown']==[] and review['otherRights']==[] and
         set(review['evidence'])==set(DOMAINS) and isinstance(review['controls'],list),'CONTROL_CLOSURE')
    need(set(review['policies'])=={r['policy'] for r in m['required'](plan)} and
         all(re.fullmatch('[a-f0-9]{64}',pin) for pin in review['policies'].values()),'POLICY_COVERAGE')
    need(all(len(pair)==2 and (pair[0]==pair[1] or pair[1] not in plan['target']['uids'].values())
             for pair in review['controls']),'INDIRECT_CONTROL')
    for ref in review['evidence'].values():receipt(ref)
    media=json.loads(receipt(inputs['media']))
    need(media['sha256']==m['fixture_payload']()['sha256'] and media['decision']=='approved'
         and media['moderatorUid']==inputs['moderator'] and media['metadataStripped'] is True
         and media['contentScanned'] is True and receipt(media['scan']),'MEDIA_REVIEW')
    return review


def projected_edges(plan,definitions,changes,actual,phase):
    # Expand only bindings verified against the baseline and scoped delta.
    result=[]
    for resource,change in changes.items():
        if phase=='readback':m['verify_postimage'](change,actual[resource])
        else:need(actual[resource]==change['after'],'PROJECTION_DRIFT')
    for row in m['required'](plan):
        kind=row['kind']
        definition=definitions[kind]
        member=m['member'](row['actor'])
        bindings=actual[row['policy']]['bindings']
        match,=[b for b in bindings if b['role']==definition['name'] and member in b['members'] and
                b.get('condition') in [a['condition'] for a in changes[row['policy']]['added']
                  if a['role']==definition['name'] and member in a['members'] and
                  (not row['condition'] or a['condition']['expression'].endswith(json.dumps(row['condition'])))]]
        if kind not in ('Database','AuthRead'):
            result.extend([plan['target']['uids'][row['actor']],p,row['resource']] for p in definition['includedPermissions'])
    return sorted(result)


G8_FILES=dict(ledger=['settled-ledger','hosted-acceptance','probe-09-retired'],traffic=['traffic-final'],
    iam=['controls-revoked','builder-recovered'],candidatesAbsent=['retired-'+r for r in ROLES],
    objectsAbsent=['retire-fixture.verified','retire-activation.verified','source.absent'],
    usersAbsent=['seller.absent','buyer.absent'],documentsAbsent=['documents.absent'],
    signersRevoked=['signers-retired','relay-recovered'],
    pilotSecretsRetired=['mount-'+k+'-disable.response' for k in m['MOUNTS']],
    effectiveRevocation=['effective-revocation'],billingReadback=['unlinked.json'])


class Owner:
    def __init__(self,session,reader,folder,inputs,signers):
        self.session,self.reader,self.folder=session,reader,folder
        self.plan,self.out=session.plan,session.out
        self.inputs,self.signers=inputs,signers
        self.proof=module('provenance')
        self.life=self.documents=self.lease=None
        self.index=0
        self.api_out=self.out/'troubleshooter'
        self.api_out.mkdir(mode=0o700)

    def guard(self,until):
        need(now()<until and not (self.out/'STOP').exists(),'OPERATOR_STOP')
        self.cost()

    def cost(self):
        need(not (self.out/'STOP').exists(),'OPERATOR_STOP')
        path=self.out/'cost-update.json'
        row=self.inputs['cost']
        if path.exists():
            update=json.loads(private(path))
            need(update['decision']==self.scope['decisionHash'],'COST_UPDATE')
            fresh=validated_cost(update['cost'],self.pin)
            need(fresh.get('spendingApproval')==row.get('spendingApproval') and fresh.get('carryForward')==row.get('carryForward'),'CARRY_DRIFT')
            for k in (gross_field(row),'standbyAndLagINR','forecastINR','relayGrossAndRemainingUSD'):
                need(Decimal(str(fresh[k]))>=Decimal(str(row[k])),'COST_DECREASE')
            need(fresh['INRperUSD']==row['INRperUSD'],'RATE_DRIFT')
            row=fresh
        return validated_cost(row,self.pin)

    def authorize_repair(self,packet,pin,decision,consent_pin):
        scope=self.scope
        need(self.packet==packet and pin==self.pin and digest(decision)==consent_pin and
             decision['integration']==scope['integration'],'SCOPE_DRIFT')
        self.guard(scope['start']+dt.timedelta(minutes=10))
        need(digest(execution_inputs(self.folder))==decision['integration']['inputs'],'INPUT_DRIFT')
        print('One staging batch. Monitor gross and create STOP in',self.out,'on drift. Product/Production OFF.')
        if 'retainedBuild' in self.inputs:
            print('One no-build rehearsal. Setup 75 minutes, hosted 20, recovery 100.',
                  'USD 20 stop, USD 5 recovery reserve, USD 25 ceiling. Verify unlink and settle delayed charges.')
            cost=scope['cost']
            total=sum(Decimal(str(cost[k])) for k in (gross_field(cost),'standbyAndLagINR','forecastINR'))
            print('Reported INR gross',cost[gross_field(cost)],'plus prior lag and recovery allowance',cost['standbyAndLagINR'],
                  'plus window and recovery forecast',cost['forecastINR'],'=',total,
                  '(USD %.2f at retained rate).'%(total/Decimal(str(cost['INRperUSD']))))
            print('Check current gross before credits plus all unposted charges and remaining work',
                  'against this allowance. Include prior runs and both recovery relinks exactly once.')
        print('Confirm only if the trial and rate remain conservative, prior costs including lag fit',
              'the retained allowances and INR',scope['cost']['forecastINR'],'covers this window and recovery.',
              'Confirm availability through recovery. If uncertain press Enter for HOLD.',flush=True)
        auth=x['approve'](self.out,'STEP05',decision,scope['start']+dt.timedelta(minutes=10))
        need(auth['scope']==consent_pin,'OWNER_AUTHORITY')
        save(self.out/'approval.json',auth)
        for client in (self.session,self.reader):
            client.bind_roles(decision,consent_pin)
        need(digest(execution_inputs(self.folder))==decision['integration']['inputs'],'INPUT_DRIFT')
        self.pending_claim=(pin,consent_pin,decision['integration']['inputs'])
        self.session.billing_dispatch=scope['dispatch']
        self.session.stop=self.reader.stop=scope['dispatch']
        scope.update(decisionHash=consent_pin,relayHash=digest(decision['resources']))
        self.session.connect()
        self.reader.connect()
        self.verify_off()
        self.controls('prelink')
        need(optional(self.reader,'https://firestore.googleapis.com/v1/'+decision['integration']['permanentLedgerReadOnly'])
             is None,'LEDGER_ALREADY_USED')
        self.lease=BuilderLease(self)
        self.lease.identity(True)
        self.session.forward_guard=lambda:self.guard(scope['end'])
        need(self.session.state()==('DISABLED' if scope['temporaryDNS'] else 'ENABLED'),'DNS_DRIFT')
        return scope

    def claim_after_billing_reads(self):
        pin,consent_pin,inputs=self.pending_claim
        self.guard(self.scope['dispatch']-dt.timedelta(seconds=60))
        need(digest(execution_inputs(self.folder))==inputs,'INPUT_DRIFT')
        # Recheck the cached recipient deadline after any quota wait.
        s=self.session
        s.recipients(*h['b']['verify_budget'](s.prior_alert,s.alert))
        save(self.out/'billing-ready.json',dict(utc=now().isoformat(),decision=consent_pin,
             accountOpen=True,billingEnabled=False,quotaProject=P))
        hosted='retainedBuild' in self.inputs
        record=dict(packet=pin,decision=consent_pin,journal=str(self.out),prior=PRIOR_ATTEMPT)
        if hosted:record.update(prior=RECOVERED_PENDING,base=REHEARSAL_BASE)
        save(self.folder/(NEXT_CLAIM if hosted else 'replacement.claim'),record)

    def verify_probe_capacity(self):
        # One Direct VPC /28 allocation plus the later relay NIC. A count
        # alone cannot prove block availability or reserve future capacity.
        live=self.reader.call(vm['SUB']+'?views=WITH_UTILIZATION')
        save(self.out/'probe-subnet-readback.json',live)
        expected=self.scope['probeSubnet']
        need(live.get('id')==expected['id'] and live.get('selfLink')==expected['selfLink']
             and live.get('network')==expected['network']
             and live.get('ipCidrRange')==self.scope['subnetCIDR']
             and live.get('privateIpGoogleAccess') is True,'PROBE_SUBNET_DRIFT')
        ranges=live.get('utilizationDetails',{}).get('ipv4Utilizations',[])
        primary=[row for row in ranges if not row.get('rangeName')]
        need(len(primary)==1 and re.fullmatch(r'[0-9]+',str(primary[0].get('totalFreeIp'))),
             'PROBE_SUBNET_UTILIZATION_UNKNOWN')
        need(int(primary[0]['totalFreeIp'])>=16+1,'PROBE_SUBNET_IP_CAPACITY')

    def verify_linked_policies(self):
        scope=self.scope
        self.guard(scope['buildExpiry'])
        current=self.controls('postlink')
        if 'retainedBuild' in scope:self.verify_probe_capacity()
        definitions,_=roles(self.reader,scope['roleSupport'])
        m['compile_changes'](self.plan,current,definitions,scope['start'],scope['end'])

    def reviewed_preimage(self,resource,current):
        # Comparison only. controls() journals and returns the live policy.
        retained=self.scope.get('retainedBuild')
        if not retained:return current
        chain=self.rollback
        need(chain['pin']==retained['recoveredAttempt'],'ROLLBACK_CHAIN_DRIFT')
        original=chain['original'][resource]
        if set(original)!={'etag'} or not original['etag']:return current
        need(encode(current)==encode(chain['latest'][resource])
             and set(current) in ({'etag'},{'etag','version'})
             and type(current.get('version',1)) is int and current.get('version',1)==1,
             'OFF_PREIMAGE')
        return original

    def verify_off(self):
        live=verify_traffic(self.reader,self.plan,self.scope['baselines'])
        for role in ROLES:
            row=self.scope['baselines'][role]
            resource=ROOT+'services/'+ROLES[role]
            need(live[role]==row['service'] and
                 self.reviewed_preimage(resource,self.reader.policy(role))==row['policy'],'OFF_PREIMAGE')
        return live

    def controls(self,phase):
        scope=self.scope
        review=reviewed(self.inputs,self.plan,self.session.operator,scope['recoverBy'])
        principals=verify_principals(self.reader,self.plan['target'])
        # reviewed() requires all eleven approved pins even before linking.
        expected=review['policies']
        if phase=='prelink':
            expected={k:pin for k,pin in expected.items() if '/cryptoKeys/' not in k and '/secrets/' not in k}
        if phase=='postlink':
            # Billing admission and the downstream service's billing view
            # can disagree. Only the four deferred reads may wait for it.
            deferred={m['endpoint'](k)['read'] for k in expected
                      if '/cryptoKeys/' in k or '/secrets/' in k}
            self.reader.billing_window=(deferred,self.session,scope['buildExpiry'],iter((65,130)))
        try:
            current=policies(self.reader,expected)
        finally:
            if phase=='postlink':self.reader.billing_window=None
        if phase=='revoked':
            need(all(m['restored_policy'](self.scope['policies'][k],v) for k,v in current.items()),'IAM_RECOVERY')
        elif phase!='readback':
            need({k:digest(m['normalized'](self.reviewed_preimage(k,v))) for k,v in current.items()}==expected,
                 'POLICY_DRIFT')
        save(self.out/('controls-'+phase),dict(identities=principals,policies=current,review=digest(review)))
        return current

    @contextmanager
    def builder_lease(self,session,packet,scope):
        need(session is self.session and packet==self.packet and scope is self.scope,'LEASE_DRIFT')
        try:
            self.lease.start()
            yield
        finally:
            session.forward_guard=None
            self.lease.close()
        session.forward_guard=lambda:self.guard(scope['end'])

    def retained_proof(self,retained):
        need(retained==self.inputs['retainedBuild'] and retained['receipt']==RENEWAL_PIN
             and self.scope['recoverBy']<instant(retained['until']),'G2_REUSE')
        journal=Path(read(self.folder/'build.claim')['journal'])
        # Preserve original timestamps and explicitly attribute these G8 receipts to the prior build.
        for name,pin in retained['priorRecovery'].items():
            need(save(self.out/name,h['bound'](journal/name,pin))==pin,'RECOVERY_DRIFT')
        proof=h['bound'](self.folder/'offline-8187806931'/'proof.json',retained['proof'])
        need(proof['executionAllowed'] is False and proof['job']==read(journal/'builder-settled')['id'],'BUILD_DRIFT')
        return proof

    def accept_changed_images(self,proof,images):
        if 'retainedBuild' in self.inputs:
            retained=self.inputs['retainedBuild']
            need(images==retained['images'] and self.scope['recoverBy']<instant(retained['until']),'G2_IMAGES')
            self.security=retained['security']
        else:
            self.security=security_scan(self,images)
        self.scope.update(images=images,verifiedSubjects=proof['subjects'])
        return True

    def admit(self,plan):
        s=self.scope
        self.guard(s['dispatch'])
        live=self.verify_off()
        current=self.controls('admit')
        defs,role_pin=roles(self.reader,s['roleSupport'])
        self.changes=m['compile_changes'](plan,current,defs,s['start'],s['end'])
        mounts={k:digest(self.reader.call(m['SECRET_API']+m['secret_parent'](k))) for k in m['MOUNTS']}
        m['empty_mounts'](self.reader,mounts)
        requests={}
        for role in ROLES:
            versions={k:s['mountVersions'][k] for k in mounts if k!='cursor' or role=='backend'}
            requests[role]=digest(h['candidate_request'](plan,role,s['baselines'][role],live[role],versions,image=s['images'][role]))
        s.update(mounts=mounts,requests=requests,definitions=defs,roleChangesHash=role_pin,policies=current,iamHash=digest(self.changes))
        s['signing'].update(proposal=proposal_for(s,s['decisionHash']),evidence=dict(
            identity=digest([s['target'],s['images'],s['requests']]),iam=s['iamHash'],media=self.inputs['media']['sha256'],
            cleanup=digest(self.packet['recovery']),security=self.security,rollback=digest(s['baselines'])))
        self.documents=Documents(self.session,self.reader,s)
        f=h['f']
        if f['state'](self.session,self.api_out,'initial',s['dispatch'])=='DISABLED':
            op=f['call'](self.session,self.api_out,'enable',f['SERVICE']+':enable','POST',{},s['dispatch'])
            save(self.api_out/'enable.verified',f['operation'](self.session,self.api_out,'enable',op,s['dispatch']))
            need(f['state'](self.session,self.api_out,'active',s['dispatch'])=='ENABLED','TROUBLESHOOTER_HOLD')
        return s

    def effective(self,phase):
        s=self.scope
        self.guard(s['dispatch'])
        actual=self.controls(phase)
        defs=s['definitions']
        if phase=='projected':
            need(actual==s['policies'],'PROJECT_DRIFT')
            actual={k:row['after'] for k,row in self.changes.items()}
        else:
            defs={k:self.reader.call(IAM+v['name']) for k,v in defs.items()}
            m['validate_roles'](defs)
        rights=projected_edges(self.plan,defs,self.changes,actual,phase)
        results=effective_checks(self.reader,self.plan,phase,self.out,s['dispatch'])
        review=self.review
        evidence={k:v['sha256'] for k,v in review['evidence'].items()}
        evidence.update(iam=digest([actual,results]),roleContents=digest(defs),noDrift=sha((self.out/('controls-'+phase)).read_bytes()))
        snap=dict(targetSha256=digest(s['target']),phase=phase,evidence=evidence,rights=rights,
                  unknown=review['unknown'],controls=review['controls'])
        row=dict(snapshot=snap,hash=digest(snap))
        save(self.out/('access-'+phase),row)
        return row

    def approved_probe(self,index,request):
        self.guard(self.scope['end'])
        order=[('publisher','fixture-create'),('publisher','activation-create'),('client','denied-create'),
               *((actor,'storage-read') for actor in (*ROLES,'publisher')),('client','journey')]
        need(index==self.index<len(order) and order[index]==(request['actor'],request['mode']),'JOB_SEQUENCE')
        task=request['body']['template']['template']
        need(task['serviceAccount']==m['member'](request['actor']).split(':')[1] and task['maxRetries']==0
             and request['name']==ROOT+'jobs/step05-probe-'+self.scope['run'] and
             task['containers'][0]['image']==self.packet['baseline']['reader']['image'],'CLIENT_SCOPE')
        self.index+=1
        return digest(request)

    def wait_signing(self):
        launch=self.scope['dispatch']-dt.timedelta(minutes=5)
        while now()<launch:
            self.guard(self.scope['dispatch'])
            time.sleep(max(0,min(15,(launch-now()).total_seconds())))

    def sign(self,role,data):
        self.guard(self.scope['end'])
        need(self.scope['dispatch']-dt.timedelta(minutes=5)<=now(),'EARLY_SIGN')
        return self.signers.sign(role,data)

    def before_dispatch(self,signed,verified):
        self.guard(self.scope['end'])
        need(not self.signers.order and verified==read(self.out/'verified-storage'),'DISPATCH_EVIDENCE')
        self.life=signed['lifecycle']
        self.documents.seed()
        while now()<self.scope['dispatch']:
            self.guard(self.scope['end'])
            time.sleep(max(0,min(10,(self.scope['dispatch']-now()).total_seconds())))

    def current_state(self):
        names=ch['document_names'](self.scope['target'],self.scope['signing']['managedPhotoId'])
        rows=self.reader.call(STORE+':batchGet','POST',dict(documents=names))
        return ch['snapshot'](names,rows,self.life)

    def verify_durable_results(self,journey):
        observed=self.current_state()
        ledger=observed['ledger']
        need(self.index==9 and observed==read(self.out/'journey-stopped-after') and ledger['state']=='STOPPED' and
             ledger['nextStage']==ledger['requests']==ledger['signAttempts']==6 and ledger['statusReads']==24 and
             read(self.out/'relay-authenticated')['relay']==self.scope['relayHash'],'DURABLE_RESULT')
        previous=None
        for label in ch['LABELS']:
            before=read(self.out/('journey-'+label+'-before'))
            need(previous is None or previous==before,'LEDGER_GAP')
            previous=read(self.out/('journey-'+label+'-after'))
            need(read(self.out/('journey-'+label+'.response'))['digest'],'REPLY_MISSING')
        save(self.out/'hosted-acceptance',dict(journey=journey,state=observed,decision=self.scope['decisionHash']))

    def settle(self,session,jobs):
        self.session.forward_guard=None
        session.stop=self.reader.stop=self.scope['recoverBy']
        self.signers.close()
        if (self.out/'submit.intent').exists():
            need((self.out/'builder-settled').exists(),'BUILD_PENDING')
        if self.life and (self.out/'probe-08-run.intent').exists():
            observed=self.current_state()
            ledger=observed['ledger']
            need(ledger is None or ledger['state'] in ('STOPPED','COMPLETE','READY'),'LEDGER_PENDING')
            if (self.out/'hosted-acceptance').exists():
                need(observed==read(self.out/'hosted-acceptance')['state'],'LATE_WRITE')
            save(self.out/'settled-ledger',observed)
        save(self.out/'signers-retired',dict(processes={role:p.returncode for role,p in self.signers.workers.items()},
                                            pins=self.signers.pins))

    def retire_candidates_and_data(self,session):
        # Independent inverses can proceed once Jobs have settled and all tags are removed.
        pending=[]
        reasons={}
        try:self.documents.cleanup()
        except Exception as exc:
            pending.append('documents')
            reasons['documents']=type(exc).__name__
        for role,base in self.scope['baselines'].items():
            try:restore_revision(session,self.reader,role,base,self.scope['recoverBy'])
            except Exception as exc:
                pending.append(role)
                reasons[role]=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Z_0-9]{2,80}',str(exc)) else type(exc).__name__
        if pending:
            save(self.out/'retirement-hold',dict(unresolved=pending,reasons=reasons))
            raise ValueError('RETIREMENT_INCOMPLETE')
        save(self.out/'traffic-final',verify_traffic(self.reader,self.plan,self.scope['baselines']))

    def revocation(self):
        current=self.controls('revoked')
        results=effective_checks(self.reader,self.plan,'revoked',self.out,self.scope['recoverBy'])
        save(self.out/'effective-revocation',dict(checks=results,storage={k:v for k,v in current.items()
            if k.startswith('projects/_/buckets/')}))

    def settlement(self):
        billing=read(self.out/'unlinked.json')
        need(h['b']['off'](billing) and billing['projectId']==P,'UNLINK_UNVERIFIED')
        files={k:{name:sha((self.out/name).read_bytes()) for name in names} for k,names in G8_FILES.items()}
        journal=dict(files=files,decision=self.scope['decisionHash'],account=self.session.account,
                     operator=self.session.operator,packet=self.pin,utc=now().isoformat(),cost=self.cost())
        pin=save(self.out/'awaiting-charges.json',journal)
        print('Billing OFF verified. G8 requires delayed gross evidence for',pin,flush=True)
        return finish(self.out,self.plan)


def finish(out,plan):
    journal=read(out/'awaiting-charges.json')
    auth=read(out/'approval.json')
    decision=h['bound'](out/'repair-scope.json',auth['scope'])
    need(auth['scope']==journal['decision'] and auth['phrase']=='STEP05 '+auth['scope'][:16] and
         decision['packet']==journal['packet'] and read(out/'hosted-acceptance')['decision']==auth['scope']
         and h['b']['off'](read(out/'unlinked.json')),'G8_AUTHORITY')
    need(set(journal['files'])==set(G8_FILES) and all(set(journal['files'][k])==set(names)
         for k,names in G8_FILES.items()),'G8_COVERAGE')
    for entries in journal['files'].values():
        for name,pin in entries.items():
            need(Path(name).name==name and sha((out/name).read_bytes())==pin,'G8_DRIFT')
    path=out/'charges.json'
    need(path.is_file(),'DELAYED_GROSS_PENDING')
    row=json.loads(private(path))
    need(row['journal']==sha((out/'awaiting-charges.json').read_bytes()) and row['operator']==journal['operator']
         and row['project']==P and row['account']==journal['account'] and row['settled'] is True and
         row['pending']==0 and instant(journal['utc'])<instant(row['through'])<=now() and
         0<=Decimal(str(row['relayGrossUSD']))<=Decimal('0.10'),'LAGGED_CHARGES')
    report=receipt(row['report'])
    cost=journal['cost']
    approved=decision.get('integration',{}).get('cost',{})
    need(approved.get('carryForward')==cost.get('carryForward'),'CARRY_DRIFT')
    gross=Decimal(str(row['grossINR']))
    if 'carryForward' in cost:
        validated_cost(cost,journal['packet'])
        prior=Decimal(str(row.get('priorDelayedINR','-1')))
        need(prior.is_finite() and 0<=prior<=c['CARRY_LIMIT'] and
             gross>=Decimal('279.97')+prior,'PRIOR_SETTLEMENT')
    need(sha(report)!=x['CSV'] and gross>=Decimal(str(cost[gross_field(cost)])),'GROSS_REPORT')
    total=Decimal(str(row['grossINR']))/Decimal(str(journal['cost']['INRperUSD']))
    state=read(out/'unlinked.json')
    event=dict(project=state['projectId'],billingEnabled=state['billingEnabled'],
               billingAccountName=state.get('billingAccountName',''),pending=row['pending'],settled=row['settled'],
               finalGrossUSD=str(total),laggedCharges=digest(row),**{k:digest(v) for k,v in journal['files'].items()})
    need(cost.get('spendingApproval')==approved.get('spendingApproval'),'SPENDING_SCOPE')
    if c['amended'](cost,journal['packet']):
        need(all(decision['limits'][k]==v for k,v in c['SPENDING_LIMITS'].items()),'SPENDING_SCOPE')
    c['verify_close'](plan,event,spending=cost.get('spendingApproval'))
    save(out/'settlement.json',event)
    return event


def configure(owner,job,off,subnet,work):
    from cryptography.hazmat.primitives import serialization as ser
    d=owner.inputs
    s=owner.session
    folder=owner.folder
    path,=folder.glob('approval-*.json')
    owner.pin=path.stem[9:]
    packet=owner.packet=h['bound'](path,owner.pin)
    release=read(folder/'release.json')
    hold,=[read(p) for p in job.parent.glob('hosted-HOLD-*.json') if g['digest'](p)==c['HOLD']]
    prior,=[read(p) for p in job.parent.glob('phase4-review-*/release.json') if g['digest'](p)==hold['release']]
    need(packet==m['repair_packet'](s.plan,off,prior,release,s.operator,s.account) and d['packet']==owner.pin,
         'PACKET_DRIFT')
    original=h['bound'](job/'packet.json',hold['packet'])
    owner.report=h['bound'](job.parent/'g2-review-4pd8kp07.json',g['REPORT'])
    db=d['database']
    reuse=d.get('retainedBuild')
    packet=owner.packet=m['window_packet'](packet,owner.pin,d['cost'],reuse)
    if reuse:
        import pwd
        from types import SimpleNamespace
        user=pwd.getpwnam('bajuto-dev')
        owner.tools=SimpleNamespace(until=instant(reuse['until']),cmd=['/usr/bin/unshare','--net','--',
            '/usr/bin/setpriv','--reuid='+str(user.pw_uid),'--regid='+str(user.pw_gid),
            '--clear-groups','--no-new-privs','--'])
        need(m['repair_images'](s.plan,release,h['bound'](folder/'offline-8187806931'/'proof.json',reuse['proof'])['subjects'])
             ==reuse['images'],'G2_IMAGES')
    else:
        owner.tools=RepairTools(work,owner.report,Path(db['path']),db['sha256'])
    start=now().replace(microsecond=0)
    at=lambda n:start+dt.timedelta(minutes=n)
    target=s.plan['target']
    run=target['run']
    photo=sha(encode([run,packet['archive']]))[:32]
    dispatch=75 if reuse else 180
    recovery=at(dispatch+120)
    owner.review=reviewed(d,s.plan,s.operator,recovery)
    need(d['operator']==s.operator and d['account']==s.account and owner.tools.until>at(dispatch+20) and
         instant(d['validThrough'])>=recovery and receipt(d['billing']) and receipt(d['alerts']) and
         receipt(d['recovery']) and receipt(d['retainedSecurity']) and
         re.fullmatch('[1-9][0-9]{20}',d['builderUid']) and type(d['temporaryDNS']) is bool,'OWNER_EVIDENCE')
    pem=receipt(d['kmsPublic'])
    public=ser.load_pem_public_key(pem)
    need(sha(public.public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo))==target['kmsSpki'] and
         public.public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo)==pem,'KMS_PIN')
    owner.signers.start(owner.tools)
    signing=dict(sourceRevision=release['routeBaseRevision'],repairRevision=REV,managedPhotoId=photo,
                 publicKeys=dict(owner.signers.keys,kms=pem.decode()),signerPins=owner.signers.pins)
    scope=owner.scope=dict(start=start,buildExpiry=at(70 if reuse else 105),dispatch=at(dispatch),end=at(dispatch+20),recoverBy=recovery,
        repairPacket=owner.pin,packet=digest(s.plan),target=target,operator=s.operator,account=s.account,project=P,
        limits=packet['limits'],run=run,relayImage=d['relayImage'],subnetCIDR=subnet['ipCidrRange'],
        cost=owner.cost(),channel=dict(signer=vm['PUB'],bodies=bodies(run,photo)),moderator=d['moderator'],
        temporaryDNS=d['temporaryDNS'],link=dict(billingAccountName=s.account),unlink=dict(billingAccountName=''),
        baselines=off['services'],repairRelease=release,signing=signing,roleSupport=owner.review['roleSupport'])
    scope['builder']=None if reuse else builder_spec(scope,packet,original)
    need(all(re.fullmatch('[a-f0-9]{64}',k) for k in d['acceptedFindings'])
         and all(entry['decision']=='ACCEPT' and entry['owner']==s.operator and entry['mitigation'] and
                 instant(entry['until'])>=scope['end'] and set(entry['roles'])<=set(m['REPAIR_ROLES'])
                 for entry in d['acceptedFindings'].values()),'FINDING_DISPOSITION')
    docs=Documents(s,owner.reader,scope)
    attempt=secrets.token_hex(16)
    if reuse:
        scope['baselines']=replacement_baselines(off['services'],owner.rollback,attempt)
        s.mount_history=owner.reader.mount_history=owner.rollback['disabled']
    scope['mountVersions']=m['next_mount_versions'](s)
    scope['integration']=dict(inputs=digest(d),operator=s.operator,account=s.account,runner=sha(Path(__file__).read_bytes()),
        builder=scope['builder'],cost=scope['cost'],dns=scope['temporaryDNS'],link=scope['link'],unlink=scope['unlink'],
        billingQuotaProject=P,
        policyTroubleshooter='enable only if disabled and restore without dependent disable',
        controls=d['review'],signerPins=owner.signers.pins,isolatedWorkers=['controller','observation','lifecycle'],
        iam=packet['grants'],roleAttempt=attempt,roles=m['role_requirements'](attempt=attempt),baseline=packet['baseline'],
        candidates={r:name+'-p-'+run[1:] for r,name in ROLES.items()},
        restoreOff={r:scope['baselines'][r].get('nextRestore',name+'-r-'+run[1:]) for r,name in ROLES.items()},
        mountVersions=scope['mountVersions'],offPreimages=digest(scope['baselines']),
        seed=docs.records,cleanupPrefix=docs.prefix,permanentLedgerReadOnly=docs.ledger,
        testJob=ROOT+'jobs/step05-probe-'+run,users=['synthetic-c2-'+run+'-'+k for k in ('seller','buyer')],
        recovery=d['recovery'],limits=packet['limits'],product=False,production=False)
    if reuse:
        scope['probeSubnet']=scope['integration']['probeSubnet']={
            k:subnet[k] for k in ('id','selfLink','network','ipCidrRange')}
        scope['retainedBuild']=scope['integration']['retainedBuild']=reuse
    else:
        scope['integration']['replacement']=d['replacement']
    return scope


class LiveSession(h['Hosted']):
    forward_guard=None
    recovering=False
    billing_window=None

    def bind_roles(self,decision,pin):
        integration=decision['integration']
        attempt=integration['roleAttempt']
        need(not hasattr(self,'_role_attempt') and digest(decision)==pin and attempt
             and integration['roles']==m['role_requirements'](attempt=attempt),'ROLE_APPROVAL_DRIFT')
        self._role_attempt=attempt

    @property
    def role_attempt(self):
        need(bool(getattr(self,'_role_attempt',None)),'ROLE_SCOPE')
        return self._role_attempt

    def wait_for_policy_billing(self,url,raw,status):
        urls,owner,expiry,delays=self.billing_window
        if url not in urls or self.recovering or owner.recovering:return False
        try:
            error=json.loads(raw)['error']
            if error['code']!=status:return False
            if status==400:
                if (error['status']!='FAILED_PRECONDITION' or
                    error['details']!=[{'@type':'type.googleapis.com/google.rpc.PreconditionFailure',
                        'violations':[dict(type='BILLING_DISABLED',subject=N)]}]):return False
            elif status==403:
                if error['status']!='PERMISSION_DENIED':return False
                # Service Infrastructure can report billing propagation as
                # ErrorInfo. Never infer it from a status or message alone.
                info,=[v for v in error['details'] if v['@type'] not in (
                    'type.googleapis.com/google.rpc.LocalizedMessage','type.googleapis.com/google.rpc.Help')]
                meta=info['metadata']
                if (info['@type']!='type.googleapis.com/google.rpc.ErrorInfo'
                    or info['reason']!='BILLING_DISABLED' or info['domain']!='googleapis.com'
                    or meta['consumer']!='projects/'+P or meta['containerInfo']!=P
                    or meta['service']!='secretmanager.googleapis.com'
                    or not url.startswith(m['SECRET_API']+'projects/'+P+'/secrets/')):return False
            else:return False
        except (ValueError,KeyError,TypeError):return False
        until=min(self.stop,expiry)
        delay=next(delays,None)
        need(delay is not None,'POLICY_BILLING_UNAVAILABLE')
        need(owner.out==self.out and owner.linked(read(self.out/'link.verified'))
             and (self.out/'alert.verified').is_file() and not (self.out/'unlink.intent').exists(),
             'BILLING_SCOPE')
        for wait in (delay,0):
            owner.forward_guard()
            need(now()+dt.timedelta(seconds=wait+45)<until,'READ_DEADLINE')
            state=owner.billing_request(h['b']['LINK'],None,until)
            need(owner.linked(state),'ACCOUNT_DRIFT')
            if wait:
                need(now()+dt.timedelta(seconds=wait+45)<until,'READ_DEADLINE')
                time.sleep(wait)
        owner.forward_guard()
        return True

    def connect(self):
        super().connect()
        # The bundled SDK's with_quota_project copies the OAuth access token
        # without its expiry. Restore the deadline before the first request
        # so google-auth refreshes proactively, including during recovery.
        self.quota.credentials.expiry=self.sessions[0].credentials.expiry

    def service_read(self,send,url,deadline):
        return bounded_read(send,self.out,'service-read',deadline,self.forward_guard,'GET '+url)

    def change_dns(self,enable):
        try:return super().change_dns(enable)
        except Exception as exc:
            if type(exc).__name__ not in ('ReadTimeout','TimeoutError'):raise
            label='dns-'+('enable' if enable else 'disable')
            need((self.out/(label+'.intent')).exists(),'DNS_INTENT')
            state=self.state()
            need(state==('ENABLED' if enable else 'DISABLED'),'DNS_OUTCOME_UNKNOWN')
            save(self.out/(label+'.verified'),dict(reconciled=True,state=state))

    @staticmethod
    def confirmed_off(state):
        return h['b']['off'](state) and state.get('billingEnabled') is False

    def recovery_billing_state(self,url,deadline=None):
        return self.billing_request(url,None,deadline or self.recover_by)

    def billing_request(self,url,body,deadline):
        write=body is not None
        linking=write and not self.recovering
        if write:
            need(body==dict(billingAccountName=self.account if linking else ''),'BILLING_SCOPE')
        for attempt,delay in enumerate((65,None) if write else (65,130,None)):
            if not self.recovering and self.forward_guard:self.forward_guard()
            margin=60 if linking else 20
            need(now()+dt.timedelta(seconds=margin)<deadline,'RECOVERY_EXPIRED')
            # The default SDK transport shares the CLI consumer's quota.
            # Pin the same synthetic consumer for admission, mutation and recovery.
            transport=self.quota
            need(transport.credentials.quota_project_id==P,'BILLING_QUOTA_PROJECT')
            options=dict(allow_redirects=False,timeout=(5,15))
            try:
                request=transport.put(url,json=body,**options) if write else transport.get(url,**options)
            except Exception as exc:
                if type(exc).__name__ not in ('ReadTimeout','TimeoutError'):raise
                save(self.out/('billing-timeout-'+secrets.token_hex(6)),dict(write=write,
                     recovery=self.recovering,attempt=attempt+1,utc=now().isoformat()))
                if write:
                    # Never submit a second write after a timeout. A verified
                    # unlink can close recovery. A link must stop forward work.
                    if not linking:
                        state=self.recovery_billing_state(url,deadline)
                        save(self.out/'unlink-timeout-read.json',state)
                        if self.confirmed_off(state):return state
                    raise
                if delay is None:raise
                delay=(5,15)[attempt]
                need(now()+dt.timedelta(seconds=delay+margin)<deadline,'RECOVERY_EXPIRED')
                time.sleep(delay)
                continue
            with request as response:
                if response.status_code!=200:
                    g['save'](self.out/('billing-error-'+secrets.token_hex(6)+'.raw'),response.content)
                if response.status_code!=429:
                    need(response.status_code==200,'CONTROL_HTTP_'+str(response.status_code))
                    return self.api['decode'](response.content)
                try:
                    error=json.loads(response.content)['error']
                    details=next((v for v in error.get('details',[]) if
                        v.get('@type')=='type.googleapis.com/google.rpc.ErrorInfo'),{})
                    metadata=details.get('metadata',{})
                    quota={k:metadata[k] for k in ('service','quota_metric','quota_limit','quota_location',
                           'quota_unit','quota_limit_value') if isinstance(metadata.get(k),str)}
                    consumer=metadata.get('consumer')
                    if isinstance(consumer,str) and re.fullmatch(r'projects/[0-9]{1,20}',consumer):
                        quota['consumer']=consumer
                except (ValueError,KeyError,TypeError,AttributeError):
                    quota={}
                retry=response.headers.get('Retry-After','')
            label=('link' if linking else 'unlink') if write else 'read'
            method='UpdateProjectBillingInfo' if write else ('GetProjectBillingInfo' if url==h['b']['LINK']
                    else 'GetIamPolicy' if ':getIamPolicy' in url else 'GetBillingAccount')
            save(self.out/('billing-'+label+'-429-'+secrets.token_hex(8)+'.json'),
                 dict(api='cloudbilling.googleapis.com',method=method,recovery=self.recovering,
                      quota=quota,retryAfter=retry[:64],attempt=attempt+1,utc=now().isoformat()))
            if delay is None and write and not linking:
                state=self.recovery_billing_state(url,deadline)
                save(self.out/'unlink-final-read.json',state)
                if self.confirmed_off(state):return state
            need(delay is not None,'CONTROL_HTTP_429')
            delay=retry_delay(retry,delay)
            need(now()+dt.timedelta(seconds=delay+margin)<deadline,'RECOVERY_EXPIRED')
            time.sleep(delay)
            if write:
                # Only a definitive 429 permits one further PUT, and only
                # after observing the original authorized preimage again.
                state=self.recovery_billing_state(url,deadline)
                save(self.out/(label+'-after-429.json'),state)
                if not linking and self.confirmed_off(state):
                    return state
                need(self.confirmed_off(state) if linking else self.linked(state),'ACCOUNT_DRIFT')
                if not linking:
                    need(self.linked(self.recovery_billing_state(url,deadline)),'ACCOUNT_DRIFT')
                save(self.out/(label+'-retry.intent'),dict(body=body,url=url,utc=now().isoformat()))

    def storage_policy(self,url,body):
        # Cloud Storage may reject a role already visible through IAM. Only
        # retry a definite rejection with the same approved policy and ETag.
        deadline=self.billing_dispatch if self.forward_guard else self.stop
        for attempt in range(3):
            if self.forward_guard:self.forward_guard()
            need(now()+dt.timedelta(seconds=45)<deadline,'IAM_WRITE_WINDOW')
            path=self.out/('storage-policy-'+secrets.token_hex(8))
            try:
                response=self.sessions[0].put(url,json=body,allow_redirects=False,timeout=(5,15))
            except Exception as exc:
                save(path,dict(method='PUT',utc=now().isoformat(),request=digest(body),error=type(exc).__name__))
                raise
            with response:
                code=response.status_code
                if code==200:return self.api['decode'](response.content)
                save(path,dict(method='PUT',url=url,request=digest(body),status=code,utc=now().isoformat(),
                     retryAfter=response.headers.get('Retry-After'),raw=base64.b64encode(response.content).decode()))
                need(attempt<2 and code in (400,429),'CONTROL_HTTP_'+str(code))
                if code==400:
                    message=response.json().get('error',{}).get('message','')
                    role=next((k for k,v in m['role_requirements'](attempt=self.role_attempt).items() if k in ('ObjectCreate','ObjectGet')
                        and message=="Role ("+v['suggestedRole']+") does not exist in the resource's hierarchy."
                        and any(b['role']==v['suggestedRole'] for b in body['bindings'])),None)
                    need(role and (self.out/('role-'+role+'.verified')).is_file(),'CONTROL_HTTP_400')
                delay=retry_delay(response.headers.get('Retry-After'),(65,130)[attempt])
            need(now()+dt.timedelta(seconds=delay+90)<deadline,'IAM_WRITE_WINDOW')
            time.sleep(delay)
            if code==400:
                created=read(self.out/('role-'+role+'.verified'))
                current=self.call(IAM+created['name'])
                need(current==created and not current.get('deleted'),'ROLE_DRIFT')
            current=self.call(url+'?optionsRequestedPolicyVersion=3')
            need(current.get('etag') and current['etag']==body['etag'],'IAM_PREIMAGE_DRIFT')
            save(path.with_suffix('.retry-intent'),dict(request=digest(body),preimage=digest(current)))

    def probe_read(self,until,url,method='GET',body=None):
        need((method=='GET' and body is None and url.startswith(m['RUN_V2'])) or
             (method=='POST' and url=='https://logging.googleapis.com/v2/entries:list'),'PROBE_READ_SCOPE')
        return self.call(url,method,body,read_until=until)

    def call(self,url,method='GET',body=None,*,read_until=None):
        if method=='PUT' and url==h['b']['LINK']:
            need(isinstance(body,dict),'BILLING_SCOPE')
            return self.billing_request(url,body,self.recover_by if self.recovering else self.billing_dispatch)
        if method=='GET' and body is None and url.startswith(h['b']['BILL']):
            if self.recovering:
                return self.recovery_billing_state(url)
            deadline=self.stop if (self.out/'link.verified').exists() else self.billing_dispatch
            return self.billing_request(url,None,deadline)
        if self.forward_guard:self.forward_guard()
        if method=='PUT' and url.startswith('https://storage.googleapis.com/storage/v1/b/') and url.endswith('/iam'):
            return self.storage_policy(url,body)
        dns=url.startswith(x['a']['DNS'])
        if dns:need(method=='GET','DNS_READ_ONLY')
        if method=='GET' or (method=='POST' and url.endswith((':getIamPolicy',':testIamPermissions',
                                                              ':batchGet',':runQuery','/entries:list'))):
            # Retain the transport selected by Command.call, including the
            # explicit user project for DNS, Service Usage and Budgets.
            transport=self.quota if dns or url.startswith((h['b']['SERVICE'],h['b']['BUDGET'])) else self.sessions[0]
            send=lambda:transport.request(method,url,json=body,timeout=(5,15),allow_redirects=False)
            while True:
                window=self.billing_window
                eligible=window and method=='GET' and body is None and url in window[0]
                deadline=min(self.stop,read_until) if read_until else self.stop
                with bounded_read(send,self.out,'provider-read',min(deadline,window[2]) if eligible else deadline,
                                  window[1].forward_guard if eligible else self.forward_guard,
                                  method+' '+url.split('?')[0]) as response:
                    code,raw=response.status_code,response.content
                    if code==200:return self.api['decode'](raw)
                    if code!=404:
                        label='provider-error-'+secrets.token_hex(6)
                        g['save'](self.out/(label+'.raw'),raw)
                        save(self.out/(label+'.json'),dict(method=method,endpoint=url.split('?')[0],
                             request=digest([method,url,body]),status=code,response=sha(raw),utc=now().isoformat()))
                if code in (400,403) and eligible and self.wait_for_policy_billing(url,raw,code):continue
                raise ValueError('CONTROL_HTTP_'+str(code))
        return super().call(url,method,body)

    def arm_cleanup_deadline(self,until,*,services=False):
        # The owner CLI installs a SIGALRM handler that unwinds to the
        # mandatory service recovery finally, even during provider backoff.
        # Session.recover bounds DNS restoration to 150 seconds. Leave
        # Troubleshooter its own interval ahead of DNS and emergency unlink.
        cutoff=until-dt.timedelta(minutes=15,seconds=150 if services else 300)
        seconds=int((cutoff-now()).total_seconds())
        need(seconds>0,'EMERGENCY_UNLINK')
        signal.alarm(seconds)
        return cutoff

    def recover(self,scope):
        self.forward_guard=None
        self.recovering=True
        self.stop=scope['recoverBy']
        try:
            signal.alarm(0)
            if (self.out/'troubleshooter/enable.intent').exists():
                cutoff=self.arm_cleanup_deadline(self.stop,services=True)
                h['f']['restore'](self,self.out/'troubleshooter',cutoff)
        finally:
            signal.alarm(0)
            if ((self.out/'link.intent').exists() and not (self.out/'link.response').exists()
                    and not (self.out/'unlinked.json').exists() and not (self.out/'dns-enable.intent').exists()):
                # No response proves ownership. Never unlink a surprising account.
                url=h['b']['LINK']
                first=self.recovery_billing_state(url)
                save(self.out/'billing-reconciled.json',dict(state=first,utc=now().isoformat()))
                need(self.confirmed_off(first),'LINK_OUTCOME_UNCERTAIN')
                state=self.recovery_billing_state(url)
                need(self.confirmed_off(state),'LINK_OUTCOME_UNCERTAIN')
                save(self.out/'unlinked.json',state)
            super().recover(scope)


def main():
    import resource,subprocess
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.signal(signal.SIGALRM,lambda *_:sys.exit('HOLD DEADLINE'))
    need(os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty() and len(sys.argv)==1,'ROOT_TTY')
    home=Path('/root')
    folder=home/('step05-route-'+REV)
    need(folder.is_dir() and folder.resolve()==folder and folder.stat().st_uid==0 and not folder.stat().st_mode&0o077,
         'ORIGINAL_PACKET_REQUIRED')
    with ExitStack() as stack:
        lock=stack.enter_context((folder/'owner.lock').open('a'))
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        claim=folder/NEXT_CLAIM
        if not claim.exists() and (folder/'final-hosted.claim').exists() and (
                Path(read(folder/'final-hosted.claim')['journal'])/'awaiting-charges.json').exists():
            claim=folder/'final-hosted.claim'
        if not claim.exists() and (folder/'hosted.claim').exists() and (
                Path(read(folder/'hosted.claim')['journal'])/'awaiting-charges.json').exists():
            claim=folder/'hosted.claim'
        if not claim.exists() and (folder/'build.claim').exists() and (
                Path(read(folder/'build.claim')['journal'])/'awaiting-charges.json').exists():
            claim=folder/'build.claim'
        if claim.exists():
            record=read(claim)
            out=Path(record['journal'])
            need(out.parent==folder and out.resolve()==out and record['packet']==read(out/'repair-scope.json')['packet']
                 and (out/'awaiting-charges.json').is_file() and not (out/'settlement.json').exists(),'CONSUMED_NO_REPLAY')
            finish(out,dict(target=dict(project=P)))
            print('G8 evidence reconciled. Review required. Product and Production OFF.')
            return
        rollback={}
        need((folder/'build.claim').is_file(),'RETAINED_BUILD_REQUIRED')
        inputs=hosted_inputs(folder,rollback)
        need(subprocess.check_output(['node','-v'],timeout=10).strip()==b'v24.22.3','NODE_VERSION')
        journal,job,plan,operator,request,_,op=x['prior'](home)
        trial,_=h['retained'](journal,op)
        account=trial['account']
        off=h['completed_off'](journal,op,plan,operator,account)
        previous,uid=h['prior_reader'](journal,op,plan,operator,account)
        failed=h['prior_failed_resume'](journal,op,plan,operator,account,uid,previous)
        alert=h['prior_rate_stop'](journal,op,h['corrected'](plan),operator,account,uid,previous,failed)
        prev=journal/'session-7781233562'
        path,=prev.glob('closure-'+h['f']['PIN']+'*.json')
        closure=h['bound'](path,path.stem[8:])
        if 'carryForward' in inputs['cost']:
            need(inputs['cost']['carryForward']['admission']==path.stem[8:] and
                 closure['scope']=='admission only' and closure['hosted']=='NOT_RUN' and
                 closure['billingOff'] and closure['temporaryDnsRestored'],'CARRY_ADMISSION')
        report=h['bound'](prev/'provider-readback.json',closure['files']['provider-readback.json'])
        subnet=h['bound'](prev/'subnet.json',report['records']['subnet'])['value']
        out=Path(tempfile.mkdtemp(prefix='live-',dir=folder))
        session,reader=[LiveSession(out,job,operator,plan) for _ in range(2)]
        session.prior_alert=alert
        need(session.account==account and trial['owner']==operator and trial['inversePin']==request['billingInverse'],'TRIAL')
        signers=Signers()
        stack.callback(signers.close)
        owner=Owner(session,reader,folder,inputs,signers)
        owner.rollback=rollback
        work=Path(stack.enter_context(tempfile.TemporaryDirectory(dir='/var/tmp')))
        scope=configure(owner,job,off,subnet,work)
        print('Private journal',out,flush=True)
        try:
            m['live_batch'](session,reader,owner,folder,owner.pin,proposal=scope)
        finally:
            signal.alarm(0)
            for client in (session,reader):
                for transport in client.sessions or ():transport.close()


if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Z_0-9]{2,80}',str(exc)) else type(exc).__name__
        sys.exit('HOLD '+reason+' Product and Production OFF')
