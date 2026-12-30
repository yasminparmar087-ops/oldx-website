"""One ephemeral TLS connection for the approved synthetic client Job."""
import base64, datetime, hashlib, ipaddress, json, os, re, secrets, socket, ssl, time
from pathlib import Path

P='bajuto-step05-synth'
AUTH='https://identitytoolkit.googleapis.com/v1/'
ADMIN=AUTH+'projects/'+P+'/accounts:'
DB='projects/'+P+'/databases/(default)/documents'
KEY='projects/'+P+'/locations/asia-south1/keyRings/oldx-c2-h2-signing/cryptoKeys/oldx-c2-attestation-rs256/cryptoKeyVersions/1'
LABELS='guest revoked wrong-role malformed save replay cross-owner publish list detail edit withdraw quota stop stopped'.split()
ACTORS='- revoked buyer seller seller seller buyer seller buyer buyer seller seller seller - seller'.split()
STATUS=[403,403,403,403,200,409,403,200,200,200,200,200,409,200,409]


def require(ok,label):
    if not ok: raise ValueError(label)


def read_timeout(exc):
    # google-auth wraps requests timeouts when fetching verification keys.
    while exc is not None:
        if type(exc).__name__ in ('ReadTimeout','TimeoutError'):return True
        exc=exc.__cause__
    return False


def raw(obj):
    return json.dumps(obj,separators=(',',':'),sort_keys=True).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip('=')


def private(address):
    ip=ipaddress.IPv4Address(address)
    return any(ip in ipaddress.IPv4Network(net) for net in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))


def tls(host):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as ser,hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,host)])
    now=datetime.datetime.now(datetime.timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(seconds=10))
          .not_valid_after(now+datetime.timedelta(minutes=20))
          .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(host))]),False)
          .sign(key,hashes.SHA256()).public_bytes(ser.Encoding.PEM))
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.num_tickets=0
    fd=os.memfd_create('step05-tls')
    try:
        with os.fdopen(fd,'wb',closefd=False) as f:
            f.write(cert)
            f.write(key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
        ctx.load_cert_chain('/proc/self/fd/'+str(fd))
    finally:
        os.close(fd)
    return ctx,cert.decode()


def document_names(target,photo):
    run=target['run']
    require(re.fullmatch('r[a-f0-9]{24}',run) and re.fullmatch('[a-zA-Z0-9_-]{20,80}',photo),'DOCUMENT_SCOPE')
    ns='rehearsal_'+sha(run.encode())[:32]+'_'
    ledger=sha(raw(['oldx.c2.permanent.multisign.lifecycle.v1',target['uids']['gateway'],KEY]))
    product=ns+'product_c2_'+run+'_product'
    return [DB+'/'+path for path in ('marketplaceRateLimits_v1/'+ledger,'marketplacePrivate_v1/'+product,
            'marketplacePublic_v1/'+product,'marketplaceMediaAssets_v1/'+ns+photo)]


def snapshot(names,rows,life):
    docs={}
    for row in rows:
        require(bool(row.get('readTime')) and ('found' in row)!=('missing' in row),'READ_INCOMPLETE')
        doc=row.get('found')
        name=doc['name'] if doc else row['missing']
        require(name in names and name not in docs,'READ_SCOPE')
        docs[name]=doc
    require(len(docs)==len(names),'READ_INCOMPLETE')
    ledger=None
    if docs[names[0]]:
        fields=docs[names[0]]['fields']
        ledger={k:int(fields[k]['integerValue']) for k in ('requests','nextStage','signAttempts','statusReads','windowEndMs')}
        ledger.update({k:fields[k]['stringValue'] for k in ('policyDigest','state')})
        require(ledger['policyDigest']==life['policyDigest'] and ledger['windowEndMs']==life['expiresAtMs'],'LEDGER_DRIFT')
    return dict(stateSha256=sha(raw(docs)),ledger=ledger)


def bound_channel(scope,packet,pin):
    cfg=scope['channel']
    import runpy
    relay=runpy.run_path(str(Path(__file__).with_name('step05-mvp-relay.py')))
    require(scope['repairPacket']==pin and scope['operator']==packet['operator'] and
            set(cfg)=={'signer','bodies'} and cfg['signer']==relay['PUB'] and
            scope['relayHash']==sha(raw(relay['plan'](scope['target'],packet['operator'],scope))) and
            sha(raw(scope['target']))==packet['targetSha256'],'CHANNEL_PREREQUISITES')
    return sha(raw(dict(packet=pin,operator=scope['operator'],run=packet['run'],channel=cfg,relay=scope['relayHash'],
                        window=[scope[k].isoformat() for k in ('start','dispatch','end','recoverBy')])))


def verify_business(label,rows,names,life,data):
    docs={r['found']['name']:r['found']['fields'] for r in rows if 'found' in r}
    product='c2_'+life['runId']+'_product'
    if label in ('save','publish','edit','withdraw'):
        expected=('save','publish','edit','withdraw').index(label)+1
        record=docs[names[1]]
        require(record['id']['stringValue']==product and record['ownerUid']['stringValue']==life['sellerUid']
                and int(record['revision']['integerValue'])==expected and data['ok'] is True
                and record['published']['booleanValue']==(label in ('publish','edit'))
                and (names[2] in docs)==(label in ('publish','edit')),'PRODUCT_STATE')
    if label in ('publish','list','detail'):
        media=docs[names[3]]
        require(media['processedDigest']['stringValue']==life['mediaSha256'] and
                media['parentId']['stringValue']==product and media['ownerUid']['stringValue']==life['sellerUid'],
                'MEDIA_STATE')
    if label in ('list','detail'):
        if label=='list':
            item,=data['items']
        else:
            item=data['profile']
        view=docs[names[2]]
        require(set(item)==set(view) and set(item)<=set('id kind revision title description category locationLabel basePrice isSold storeId'.split())
                and item['id']==product and item['kind']=='product' and item['revision']==2,'BUYER_FIELDS')
        for key,field in view.items():
            (kind,value),=field.items()
            require(kind in ('integerValue','doubleValue','booleanValue','stringValue','nullValue')
                    and item[key]==(int(value) if kind=='integerValue' else value),'BUYER_DRIFT')


class OwnerChannel:
    def __init__(self,session,scope,signed,check,save):
        self.session,self.check,self.save=session,check,save
        self.auth,self.plain=session.sessions[:2]
        self.target=session.plan['target']
        self.life=signed['lifecycle']
        self.end=self.life['expiresAtMs']/1000
        self.recover=scope['recoverBy'].timestamp()
        self.config=scope['channel']
        self.signer=self.config['signer']
        self.users={}
        self.tokens={}
        self.results=None
        self.input={k:signed[k] for k in ('lifecycle','proof','stop')}
        self.input['bodies']=self.config['bodies']
        self.names=document_names(self.target,scope['signing']['managedPhotoId'])
        require(self.target['project']==P and self.life['runId']==self.target['run'] and
                self.end==scope['end'].timestamp() and self.end-1200<=time.time()<self.end and
                re.fullmatch('[a-z][a-z0-9-]{4,28}[a-z0-9]@'+P+r'\.iam\.gserviceaccount\.com',self.signer)
                and self.signer!=signed['configuration']['clientPrincipal'],'CHANNEL_SCOPE')

    def current(self):
        self.check()
        require(self.life['startsAtMs']<=time.time()*1000<self.life['expiresAtMs'],'CHANNEL_TIMEOUT')

    def exchange(self,operation,send,*,read=False,recovery=False):
        # Only operation names are safe here. URLs can contain Firebase keys.
        deadline=self.recover if recovery else self.end
        for attempt in range(3):
            if not recovery:self.current()
            require(time.time()+17<deadline,'RECOVERY_EXPIRED' if recovery else 'CHANNEL_TIMEOUT')
            try:return send()
            except Exception as exc:
                if not read_timeout(exc):raise
                self.save(self.session.out/('timeout-'+secrets.token_hex(6)),
                          dict(operation=operation,attempt=attempt+1,recovery=recovery))
                if not read or attempt==2:raise
                delay=(2,5)[attempt]
                require(time.time()+delay+17<deadline,'CHANNEL_TIMEOUT')
                time.sleep(delay)

    def certificate_request(self,request):
        def fetch(url,method='GET',**kwargs):
            require(method=='GET','CERTIFICATE_METHOD')
            kwargs['timeout']=(5,12)
            return self.exchange('verification-keys',lambda:request(url=url,method=method,**kwargs),read=True)
        return fetch

    def post(self,url,body,*,public=False,recovery=False):
        operation=url.split('?')[0].rsplit(':',1)[-1]
        send=lambda:(self.plain if public else self.auth).post(url,json=body,allow_redirects=False,timeout=(5,12))
        with self.exchange(operation,send,read=url in (ADMIN+'lookup','https://firestore.googleapis.com/v1/'+DB+':batchGet'),
                           recovery=recovery) as r:
            require(r.status_code==200,'OWNER_HTTP')
            return r.json()

    def lookup(self,uid,recovery=False):
        users=self.post(ADMIN+'lookup',dict(localId=[uid]),recovery=recovery).get('users',[])
        require(not users or len(users)==1 and users[0]['localId']==uid,'ACCOUNT_DRIFT')
        return users[0] if users else None

    def revoke(self,uid,recovery=False):
        cutoff=int(time.time())
        try:self.post(ADMIN+'update',dict(localId=uid,validSince=str(cutoff)),recovery=recovery)
        except Exception as exc:
            if not read_timeout(exc):raise
        require(int(self.lookup(uid,recovery)['validSince'])>=cutoff,'REVOCATION')
        return cutoff

    def issue(self,uid,key):
        from google.oauth2.id_token import verify_firebase_token
        from google.auth.transport.requests import Request
        now=int(time.time())
        header=b64(raw(dict(alg='RS256',typ='JWT')))
        body=b64(raw(dict(iss=self.signer,sub=self.signer,uid=uid,iat=now,exp=min(now+60,int(self.end)),
            aud='https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit')))
        message=header+'.'+body
        sig=self.post('https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/'+self.signer+':signBlob',
                      dict(payload=base64.b64encode(message.encode()).decode()))
        custom=message+'.'+b64(base64.b64decode(sig['signedBlob'],validate=True))
        token=self.post(AUTH+'accounts:signInWithCustomToken?key='+key,
                        dict(token=custom,returnSecureToken=True),public=True)['idToken']
        claims=verify_firebase_token(token,self.certificate_request(Request(session=self.plain)),audience=P)
        require(claims['iss']=='https://securetoken.google.com/'+P and claims['sub']==uid and
                claims['exp']>self.end and claims['firebase']['sign_in_provider']=='custom','SESSION_DRIFT')
        return token,claims['auth_time']

    def sessions(self):
        self.current()
        send=lambda:self.auth.get('https://identitytoolkit.googleapis.com/admin/v2/projects/'+P+'/config',
                                  timeout=(5,12),allow_redirects=False)
        with self.exchange('auth-config',send,read=True) as r:
            require(r.status_code==200,'AUTH_CONFIG')
            config=r.json()
        key=config['client']['apiKey']
        require(re.fullmatch('[A-Za-z0-9_-]{20,100}',key) and
                all(not config['signIn'].get(k,{}).get('enabled') for k in ('email','phoneNumber','anonymous')),
                'AUTH_CONFIG')
        for role in ('seller','buyer'):
            uid='synthetic-c2-'+self.target['run']+'-'+role
            require(self.life[role+'Uid']==uid and not self.lookup(uid),'USER_COLLISION')
            started=int(time.time()*1000)
            self.save(self.session.out/(role+'.create.intent'),dict(uid=uid,started=started))
            row=None
            try:
                result=self.post(AUTH+'accounts:signUp',dict(targetProjectId=P,localId=uid))
                require(result['localId']==uid,'CREATE_ID')
            except Exception as exc:
                if not read_timeout(exc):raise
                row=self.lookup(uid)
                require(row and started<=int(row['createdAt'])<=int(time.time()*1000)
                        and not any(row.get(k) for k in ('email','phoneNumber','providerUserInfo')),'CREATE_UNKNOWN')
            self.users[role]=uid
            if row is None:row=self.lookup(uid)
            self.save(self.session.out/(role+'.created'),dict(uid=uid,createdAt=row['createdAt']))
        uid=self.users['seller']
        self.tokens['revoked'],old=self.issue(uid,key)
        require(abs(time.time()-old)<30,'AUTH_CLOCK')
        while int(time.time())<=old:
            self.current()
            time.sleep(.2)
        cutoff=self.revoke(uid)
        require(cutoff>old,'REVOKED_SESSION')
        while int(time.time())<=cutoff:
            self.current()
            time.sleep(.2)
        for role,uid in self.users.items():
            self.tokens[role],at=self.issue(uid,key)
            require(at>=int(self.lookup(uid)['validSince']),'SESSION_REVOKED')

    def retire(self):
        self.tokens.clear()
        pending=[]
        for role in ('seller','buyer'):
            if not (self.session.out/(role+'.create.intent')).exists(): continue
            try:
                uid=self.users[role]
                prior=json.loads((self.session.out/(role+'.created')).read_bytes())
                require(prior==dict(uid=uid,createdAt=self.lookup(uid,True)['createdAt']),'USER_OWNERSHIP')
                self.revoke(uid,True)
                self.save(self.session.out/(role+'.delete.intent'),dict(uid=uid))
                try:self.post(ADMIN+'delete',dict(localId=uid),recovery=True)
                except Exception as exc:
                    if not read_timeout(exc):raise
                require(self.lookup(uid,True) is None,'USER_REMAINS')
                self.save(self.session.out/(role+'.absent'),dict(uid=uid,absent=True))
            except Exception:
                pending.append(role)
        require(not pending,'USER_RECOVERY_HOLD')

    def observe(self,label,phase):
        rows=self.post('https://firestore.googleapis.com/v1/'+DB+':batchGet',dict(documents=self.names))
        state=snapshot(self.names,rows,self.life)
        self.rows=rows
        self.save(self.session.out/('journey-'+label+'-'+phase),state)
        return state

    def open(self,relay):
        self.ctx,cert=tls(relay.host)
        return dict(host=relay.host,port=9443,cert=cert,target=self.target,deadline=self.life['expiresAtMs'])

    def authenticate(self,hello,audience,execution):
        from google.oauth2.id_token import verify_oauth2_token
        from google.auth.transport.requests import Request
        require(hello['execution']==execution,'EXECUTION_DRIFT')
        claims=verify_oauth2_token(hello['assertion'],self.certificate_request(Request(session=self.plain)),audience=audience)
        require(claims['sub']==self.target['uids']['client'] and claims['email_verified'] is True and
                claims['email']=='oldx-step05-v2-client@'+P+'.iam.gserviceaccount.com' and
                abs(time.time()-claims['iat'])<90,'CLIENT_IDENTITY')

    def serve(self,relay,execution):
        self.current()
        with relay.conn as conn:
            conn.settimeout(30)
            with self.ctx.wrap_socket(conn,server_side=True) as secured, secured.makefile('rb') as reader:
                challenge=secrets.token_hex(32)
                secured.sendall(raw(dict(challenge=challenge))+b'\n')
                seq=0
                def receive(kind):
                    self.current()
                    line=reader.readline(262145)
                    require(line.endswith(b'\n') and len(line)<=262144,'CHANNEL_FRAME')
                    msg=json.loads(line)
                    require(msg['sequence']==seq and msg['kind']==kind,'CHANNEL_ORDER')
                    return msg['value']
                def send(value):
                    nonlocal seq
                    self.current()
                    secured.sendall(raw(dict(sequence=seq,value=value))+b'\n')
                    seq+=1
                self.authenticate(receive('hello'),'urn:oldx:step05:'+challenge+':'+execution,execution)
                relay.verified(execution)
                self.sessions()
                send(self.input)
                previous=None
                for i,(label,actor) in enumerate(zip(LABELS,ACTORS)):
                    if actor!='-':
                        require(receive('session')==actor,'SESSION_ORDER')
                        send(self.tokens[actor])
                    require(receive('before')==label,'BEFORE_ORDER')
                    before=self.observe(label,'before')
                    require(before==previous if i else before['ledger'] is None,'STATE_DRIFT')
                    send(before)
                    intent=receive('intent')
                    require(intent['label']==label and re.fullmatch('[a-f0-9]{64}',intent['digest']),'INTENT')
                    self.save(self.session.out/('journey-'+label+'.intent'),dict(label=label,digest=intent['digest']))
                    send(True)
                    require(receive('after')==label,'AFTER_ORDER')
                    after=self.observe(label,'after')
                    if STATUS[i]!=200: require(before==after,'DENIAL_CHANGED_STATE')
                    if i>=4:
                        stage=sum(STATUS[k]==200 for k in range(4,min(i+1,12)))
                        ledger=after['ledger']
                        expected='STOPPED' if i>=13 else 'COMPLETE' if stage==6 else 'READY'
                        require(ledger and ledger['state']==expected and ledger['nextStage']==ledger['requests']==
                                ledger['signAttempts']==stage and ledger['statusReads']==4*stage,'COUNTER_DRIFT')
                    previous=after
                    send(after)
                    reply=receive('verify')
                    require(reply['label']==label,'RESULT_ORDER')
                    verify_business(label,self.rows,self.names,self.life,reply['data'])
                    self.save(self.session.out/('journey-'+label+'.response'),dict(digest=sha(raw(reply['data']))))
                    send(True)
                rows=receive('complete')
                require(len(rows)==15 and all(set(r)=={'label','status','sha256'} and r['label']==LABELS[i]
                    and r['status']==STATUS[i] and re.fullmatch('[a-f0-9]{64}',r['sha256'])
                    for i,r in enumerate(rows)),'JOURNEY_INCOMPLETE')
                self.results=rows
                send(True)


def dispatch(api,session,owner,scope,signed,jobs,register,relay):
    def check():
        require(not (session.out/'STOP').exists(),'STOP')
        api['a']['c']['cost'](owner.cost(),repair_packet=scope['repairPacket'])
    ch=OwnerChannel(session,scope,signed,check,api['h']['save'])
    index=len(jobs)
    public=ch.open(relay)
    request=api['probe_job'](session.plan,'client','denied-create',scope['end'])
    request['mode']='journey'
    task=request['body']['template']['template']
    args=task['containers'][0]['args']
    source=Path(__file__).with_name('step05-mvp-private-probe.mjs').read_text()
    source+='\n'+Path(__file__).with_name('step05-mvp-client-channel.mjs').read_text()
    args[2]=source
    args[-1]=raw(public).decode()
    task['timeout']=str(max(1,int(ch.end-time.time())-25))+'s'
    request['probeSha256']=sha(source.encode())
    def started(operation,ready):
        ref=operation['metadata']
        name=ref['name']
        root=api['job_name'](request['name'])
        require(re.fullmatch(re.escape(root)+r'/executions/[a-z0-9-]+',
                name.replace('projects/888378486197/','projects/'+P+'/',1)) and ref['uid'],'EXECUTION_NAME')
        execution=session.call(api['RUN_V2']+name)
        require(execution['uid']==ref['uid'] and execution['name']==name and
                api['job_name'](execution['job'])==root and not execution.get('completionTime') and
                execution['taskCount']==execution['parallelism']==1,'EXECUTION_DRIFT')
        api['task_matches'](task,execution['template'])
        live=api['job_readback'](request,session.call(api['RUN_V2']+root),ready['uid'])
        require(live['generation']==ready['generation'] and live['latestCreatedExecution']['name']==name and
                int(live['executionCount'])==int(ready.get('executionCount',0))+1,'JOB_DRIFT')
        ch.serve(relay,name.rsplit('/',1)[1])
    pin=owner.approved_probe(index,request)
    register(request,ch)
    receipt=api['run_probe_job'](session,request,pin,index,scope['end'],jobs[-1],started=started)
    jobs.append(receipt)
    register(None,ch)
    require(ch.results is not None,'JOURNEY_MISSING')
    return ch.results


def local_addresses():
    import subprocess
    ip=next(p for p in ('/usr/sbin/ip','/usr/bin/ip','/sbin/ip') if Path(p).is_file())
    rows=json.loads(subprocess.check_output([ip,'-j','-4','address','show','up'],
                     env={'PATH':'/usr/sbin:/usr/bin'},timeout=5,stderr=subprocess.DEVNULL))
    return {entry['local'] for row in rows for entry in row.get('addr_info',[])
            if entry.get('family')=='inet' and entry.get('scope')=='global'
            and not entry.get('tentative') and private(entry['local'])}


def candidates(records,addresses):
    # References do not establish consent. In particular a project Owner,
    # an IAM binding or an unrelated KMS signing key cannot identify a signer.
    endpoints=set()
    signers=set()
    def visit(value,context=''):
        if isinstance(value,list):
            for item in value: visit(item,context)
        elif isinstance(value,dict):
            if context in ('ownerchannel','privatechannel','clientchannel','ubuntuchannel',
                           'privateendpoint','ubuntuendpoint','ownerendpoint','channel'):
                host=value.get('host',value.get('ipv4',value.get('address')))
                port=value.get('port')
                if isinstance(host,str) and host in addresses and type(port)==int and 1024<=port<=65535:
                    endpoints.add((host,port))
            for key,item in value.items():
                field=re.sub('[^a-z]','',key.lower())
                if (field in ('firebasecustomtokensigner','customtokensigner','firebasesigner') or
                    context in ('firebase','firebasecustomtoken','customtoken','ownerchannel','channel') and
                    field in ('signer','signeremail','signerserviceaccount')):
                    account=item.get('email') if isinstance(item,dict) else item
                    if isinstance(account,str) and re.fullmatch('[a-z][a-z0-9-]{4,28}[a-z0-9]@'+P+
                            r'\.iam\.gserviceaccount\.com',account) and not account.startswith('oldx-step05-v2-client@'):
                        signers.add(account)
                visit(item,field)
    visit(records)
    return endpoints,signers


def discover(home):
    import runpy
    admission=runpy.run_path(str(Path(__file__).with_name('step05-mvp-admission.py')))
    c=admission['c']
    folder,pins,review,hosted,operator=c['retained'](home)
    previous=folder/'continuation-7778080473'
    plan,decisions,_=admission['receipts'](previous,pins,operator)
    revision='09bb0f9fb857fdc5fc10cceb86e6a14578968db0'
    route=home/('step05-route-'+revision)
    require(route.resolve()==route and route.stat().st_uid==0 and not route.stat().st_mode&0o077,'PRIVATE_PACKET')
    path,=route.glob('approval-*.json')
    packet=c['bound'](path,path.stem[9:])
    require(packet['revision']==revision and packet['originalPacket']==admission['PACK'] and
            packet['operator']==operator and packet['project']==P and packet['run']==plan['target']['run']
            and packet['targetSha256']==sha(raw(plan['target'])),'RECEIPT_SCOPE')
    journal=previous/'admission-7780594171'
    report=journal/'readback.json'
    pin=sha(report.read_bytes())
    require(pin.startswith('6c270b0bb5661284'),'READBACK_DRIFT')
    report=c['bound'](report,pin)
    scope=c['bound'](journal/'read-scope.json',report['scope'])
    require(scope['packet']==admission['PACK'] and scope['decisions']==decisions,'READBACK_SCOPE')
    records=[packet,plan,review,hosted,scope]
    for name,digest in report['receipts'].items():
        require(name in scope['queries'] and re.fullmatch('[a-zA-Z0-9_-]+',name),'RECEIPT_NAME')
        records.append(c['bound'](journal/(name+'.json'),digest))
    # Only follow hash-linked owner decision files in this retained admission.
    for mode,digest in decisions.items():
        records.append(c['bound'](previous/(mode+'.json'),digest))
    addresses=local_addresses()
    endpoints,signers=candidates(records,addresses)
    def status(items):
        return 'AMBIGUOUS' if len(items)>1 else 'REFERENCE_ONLY' if items else 'NO_MATCH_IN_CHECKED_RECEIPTS'
    return dict(status='HOLD',localPrivateIPv4='PRESENT' if addresses else 'MISSING',
                ownerAddressAndPort=status(endpoints),firebaseCustomTokenSigner=status(signers),
                vpcReachability='NOT_TESTED',executionAllowed=False,cloudCalls=0)


def caller_check(session,uid,expires):
    # No VM probing, tunnel creation, service activation, signing or IAM writes.
    account='oldx-step05-v2-publisher@'+P+'.iam.gserviceaccount.com'
    iam='https://iam.googleapis.com/v1/projects/'+P+'/serviceAccounts/'+account
    def read(url,**kwargs):
        require(time.monotonic()<expires,'AUTHORITY_EXPIRED')
        with session.request('POST' if 'json' in kwargs else 'GET',url,timeout=(5,12),
                             allow_redirects=False,**kwargs) as result:
            if result.status_code!=200: return None
            return result.json()
    sa=read(iam,params={'fields':'projectId,email,uniqueId,disabled'})
    signer='UNKNOWN'
    if sa is not None:
        signer='DISABLED_OR_DRIFT'
        if sa.get('uniqueId')==uid and sa.get('projectId')==P and sa.get('email')==account and not sa.get('disabled'):
            permission='iam.serviceAccounts.signBlob'
            result=read(iam+':testIamPermissions',json=dict(permissions=[permission]))
            signer=('PRESENT' if result.get('permissions')==[permission] else 'NOT_CONFIRMED') if result is not None else 'UNKNOWN'
    service=read('https://serviceusage.googleapis.com/v1/projects/888378486197/services/iamcredentials.googleapis.com',
                 params={'fields':'state'})
    relay=[]
    complete=True
    root='https://www.googleapis.com/compute/v1/projects/'+P
    for suffix in 'abc':
        zone='asia-south1-'+suffix
        page=read('https://compute.googleapis.com/compute/v1/projects/'+P+'/zones/'+zone+'/instances',
            params=dict(filter='status = RUNNING',maxResults=500,
                fields='nextPageToken,items(name,status,networkInterfaces(network,subnetwork,accessConfigs(type),ipv6AccessConfigs(type)))'))
        if page is None or page.get('nextPageToken'):
            complete=False
            continue
        for vm in page.get('items',[]):
            interfaces=vm.get('networkInterfaces',[])
            if vm.get('status')!='RUNNING' or len(interfaces)!=1: continue
            nic=interfaces[0]
            if (nic.get('network')==root+'/global/networks/oldx-c2-staging-private-vpc' and
                nic.get('subnetwork')==root+'/regions/asia-south1/subnetworks/oldx-c2-staging-asia-south1' and
                not nic.get('accessConfigs') and not nic.get('ipv6AccessConfigs')):
                relay.append(dict(zone=zone,name=vm['name']))
    return dict(status='HOLD',publisherOwnerSignBlob=signer,iamCredentials=(service or {}).get('state','UNKNOWN'),
                privateVM=('INCOMPLETE' if not complete else 'NONE' if not relay else 'CANDIDATE_ONLY'),
                route='NOT_TESTED',executionAllowed=False),relay


def caller_main():
    import shutil,sys
    require(sys.stdin.isatty() and sys.stdout.isatty(),'OWNER_TTY')
    home=Path('/root')
    def pinned(pattern,pin):
        data,=[buf for path in home.glob(pattern) if path.resolve()==path and path.is_file()
               and sha(buf:=path.read_bytes())==pin]
        return json.loads(data)
    operator=pinned('step05-review-*/owner.json','e5f399070cdc677583ca0585ebcdbfce2ca11fb79f851f59de85b277619217d0')['operator']
    target=pinned('step05-review-*/runtime-review-*/continuation-7778080473/packet.json',
                  'f281d67c3804915cbc7ad09ce52e0b6aa35942e96ca20ca9bcce1536a037622c')['target']
    require(target['project']==P and target['number']=='888378486197','PROJECT_DRIFT')
    root=Path(shutil.which('gcloud') or home/'google-cloud-sdk/bin/gcloud').resolve().parents[1]
    lib=root/'lib'
    sys.path[:0]=[str(lib/'third_party'),str(lib)]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials import store
    from google.oauth2.credentials import Credentials
    from google.auth.transport.requests import AuthorizedSession
    cfg=properties.VALUES
    require(cfg.core.account.Get()==operator and not any(x.Get() for x in (cfg.auth.impersonate_service_account,
            cfg.auth.access_token_file,cfg.auth.credential_file_override)) and not cfg.core.log_http.GetBool()
            and not cfg.auth.disable_ssl_validation.GetBool(),'DIRECT_OWNER')
    print('One 5-minute read-only check in '+P+': Publisher identity, owner signBlob permission, IAM Credentials API state,')
    print('running VM metadata in three Mumbai zones for private subnet matches. No tunnel, token signing, grant or billing change.')
    nonce=secrets.token_hex(4)
    start=time.monotonic()
    require(input('Approve these reads now by entering READ '+nonce+' : ')=='READ '+nonce and
            time.monotonic()-start<120,'NO_AUTHORITY')
    expires=time.monotonic()+300
    cred=store.LoadIfEnabled(allow_account_impersonation=False)
    require(isinstance(cred,Credentials) and getattr(cred,'account','') in ('',None,operator),'DIRECT_OWNER')
    with AuthorizedSession(cred,max_refresh_attempts=0) as session:
        session.trust_env=False
        report,relay=caller_check(session,target['uids']['publisher'],expires)
    os.umask(0o077)
    with (home/('step05-caller-'+nonce+'.json')).open('xb') as f:
        f.write(raw(dict(report=report,candidates=relay,at=int(time.time()))))
    print(json.dumps(report))


if __name__=='__main__':
    import sys
    if sys.argv[1:]==['--caller-check'] and os.geteuid()==0 and Path.home()==Path('/root'):
        try:
            caller_main()
        except Exception:
            sys.exit('HOLD owner check incomplete. No automatic retry.')
        sys.exit(0)
    if sys.argv[1:]!=['--discover'] or os.geteuid()!=0 or Path.home()!=Path('/root'):
        sys.exit('HOLD Ubuntu owner-root --discover required')
    try:
        print(json.dumps(discover(Path('/root'))))
    except Exception as exc:
        label=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Z_]{2,48}',str(exc)) else 'PRIVATE_RECEIPTS_OR_LOCAL_ADDRESS_UNAVAILABLE'
        sys.exit('HOLD '+label+' (no Cloud calls)')
