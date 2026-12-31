"""One Step05 owner-only byte relay. No standalone live entry point."""
import datetime as dt
import ipaddress,json,re,shutil,socket,subprocess,time
from decimal import Decimal
from urllib.parse import quote

P='bajuto-step05-synth'
N='888378486197'
ZONE='asia-south1-a'
ROOT='https://compute.googleapis.com/compute/v1/projects/'+P
Z=ROOT+'/zones/'+ZONE
NET=ROOT+'/global/networks/oldx-c2-staging-private-vpc'
SUB=ROOT+'/regions/asia-south1/subnetworks/oldx-c2-staging-asia-south1'
PUB='oldx-step05-v2-publisher@'+P+'.iam.gserviceaccount.com'
IAM='https://iam.googleapis.com/v1/projects/'+P
SA=IAM+'/serviceAccounts/'+PUB
SIGN='iam.serviceAccounts.signBlob'
IAP='https://iap.googleapis.com/v1/projects/'+N+'/iap_tunnel/zones/'+ZONE+'/instances/'
TUNNEL='roles/iap.tunnelResourceAccessor'
# No TLS termination, keys, credentials, packet logging or package downloads on the VM.
BRIDGE="""#!/usr/bin/python3
import select,socket,time
def listen(port):
    s=socket.socket()
    s.bind(('0.0.0.0',port))
    s.listen(1)
    s.settimeout(360)
    return s
with listen(8443) as owner,listen(9443) as job:
    a=owner.accept()[0]
    owner.close()
    a.sendall(b'READY\\n')
    b=job.accept()[0]
    job.close()
    deadline=time.monotonic()+1200
    with a,b:
        a.settimeout(30)
        b.settimeout(30)
        while time.monotonic()<deadline:
            ready=select.select([a,b],[],[],90)[0]
            if not ready: break
            for src in ready:
                data=src.recv(65536)
                if not data: raise SystemExit
                (b if src is a else a).sendall(data)
"""


def need(ok,reason):
    if not ok: raise ValueError(reason)


def stamp(at):
    need(at.tzinfo is not None and at.microsecond==0,'UTC_REQUIRED')
    return at.astimezone(dt.timezone.utc).isoformat().replace('+00:00','Z')


def plan(target,operator,scope):
    run=target['run']
    need(target['project']==P and target['number']==N and re.fullmatch('r[a-f0-9]{24}',run)
         and scope['operator']==operator and scope['channel']['signer']==PUB,'RELAY_IDENTITY')
    start,end=scope['dispatch'],scope['end']
    launch=start-dt.timedelta(minutes=5)
    expiry=launch+dt.timedelta(minutes=30)
    need(scope['buildExpiry']<=launch and launch<start<end<=start+dt.timedelta(minutes=20)
         and expiry<scope['recoverBy'],'RELAY_WINDOW')
    image=scope['relayImage']
    need(re.fullmatch(r'projects/ubuntu-os-cloud/global/images/ubuntu-2404-noble-amd64-v[0-9]{8}(?:[a-z0-9-]*)',image),
         'PINNED_UBUNTU_IMAGE')
    cidr=ipaddress.IPv4Network(scope['subnetCIDR'])
    need(cidr.is_private and cidr.prefixlen>=8,'SUBNET_SCOPE')
    name='step05-relay-'+run
    role='Step05Sign'+run
    vm=dict(name=name,machineType='zones/'+ZONE+'/machineTypes/e2-micro',tags=dict(items=[name]),
        serviceAccounts=[],canIpForward=False,labels={'step05-relay':run},
        networkInterfaces=[dict(network=NET,subnetwork=SUB,stackType='IPV4_ONLY')],
        disks=[dict(boot=True,autoDelete=True,initializeParams=dict(diskName=name,diskSizeGb='10',
            diskType='zones/'+ZONE+'/diskTypes/pd-standard',sourceImage=image))],
        scheduling=dict(automaticRestart=False,terminationTime=stamp(expiry),instanceTerminationAction='DELETE'),
        metadata=dict(items=[dict(key='block-project-ssh-keys',value='TRUE'),dict(key='startup-script',value=BRIDGE)]))
    rules=[dict(name=name+'-'+label,network=NET,direction='INGRESS',priority=900,targetTags=[name],
        sourceRanges=[source],allowed=[dict(IPProtocol='tcp',ports=[port])])
        for label,source,port in [('iap','35.235.240.0/20','8443'),('job',str(cidr),'9443')]]
    def binding(kind,role_name,begin,extra=''):
        expr="request.time >= timestamp('"+stamp(begin)+"') && request.time < timestamp('"+stamp(end)+"')"+extra
        return dict(role=role_name,members=['user:'+operator],condition=dict(title=name+'-'+kind,expression=expr))
    return dict(vm=vm,firewalls=rules,publisherUid=target['uids']['publisher'],
        role=dict(roleId=role,role=dict(title=role,includedPermissions=[SIGN],stage='GA')),
        signing=binding('sign','projects/'+P+'/roles/'+role,start),
        tunnel=binding('iap',TUNNEL,launch,' && destination.port == 8443'),
        createAfter=stamp(launch),launchBefore=stamp(end),afterVerifiedStorage=True,
        expires=stamp(expiry),capUSD='0.10',
        cleanup=['close-tunnel','remove-owned-bindings','retire-owned-role','delete-firewalls',
                 'delete-instance','verify-disk-absent','verify-owner-signing-restored'])


def same_resource(actual,expected):
    return actual.split('/projects/',1)[-1]==expected.split('/projects/',1)[-1]


class Relay:
    def __init__(self,api,session,scope,owner):
        self.api,self.s,self.scope,self.owner=api,session,scope,owner
        self.p=plan(session.plan['target'],session.operator,scope)
        need(scope['relayHash']==api['digest'](self.p),'RELAY_DRIFT')
        self.now=api['now']
        self.undo=[]
        self.process=None
        self.conn=None
        self.uncertain=set()

    def guard(self):
        need(self.now()<self.scope['end'] and not (self.s.out/'STOP').exists(),'RELAY_STOP')
        row=self.owner.cost()
        self.api['a']['c']['cost'](row,repair_packet=self.scope['repairPacket'])
        need(0<Decimal(str(row['relayGrossAndRemainingUSD']))<=Decimal(self.p['capUSD']),'RELAY_COST')

    def optional(self,url):
        try: return self.s.call(url)
        except ValueError as exc:
            if str(exc)=='CONTROL_HTTP_404': return None
            raise

    def write(self,label,url,method,body,recovery=False):
        if recovery: need(self.now()<self.scope['recoverBy'],'RELAY_RECOVERY_EXPIRED')
        else: self.guard()
        self.uncertain.add(label)
        return self.s.write('relay-'+label,url,method,body)

    def operation(self,label,root,result):
        name=result['name']
        need(re.fullmatch('[a-zA-Z0-9_-]+',name),'OP_NAME')
        for _ in range(60):
            if result.get('status')=='DONE':
                need(not result.get('error') and result.get('targetId'),'RELAY_OPERATION')
                return result['targetId']
            need(self.now()<self.scope['recoverBy'],'OP_EXPIRED')
            time.sleep(2)
            result=self.s.call(root+'/operations/'+name)
            need(result['name']==name,'OP_DRIFT')
        raise ValueError('OP_PENDING')

    def resource(self,label,root,kind,body):
        parent=root+'/'+kind
        url=parent+'/'+body['name']
        need(self.optional(url) is None,'RELAY_OCCUPIED')
        result=self.write(label,parent,'POST',body)
        identity=self.operation(label,root,result)
        def remove():
            current=self.optional(url)
            if current is None: return
            need(current['id']==identity,'RELAY_REPLACED')
            key=label+'-remove'
            op=self.write(key,url,'DELETE',None,True)
            need(self.operation(key,root,op)==identity and self.optional(url) is None,'RELAY_DELETE')
            self.uncertain.remove(key)
        self.undo.append(remove)
        self.uncertain.remove(label)
        live=self.s.call(url)
        need(live['id']==identity and live['name']==body['name'],'RELAY_READBACK')
        return live

    def grant(self,label,url,binding):
        read=lambda:self.s.call(url+':getIamPolicy','POST',dict(options=dict(requestedPolicyVersion=3)))
        prior=read()
        need(prior.get('etag') and not any(b.get('condition',{}).get('title')==binding['condition']['title']
             for b in prior.get('bindings',[])),'RELAY_IAM_PREIMAGE')
        after=dict(prior,version=3,bindings=prior.get('bindings',[])+[binding])
        change=dict(before=prior,after=after,api=dict(writeMethod='POST'))
        self.api['h']['save'](self.s.out/('relay-'+label+'.before'),prior)
        post=self.write(label,url+':setIamPolicy','POST',dict(policy=after))
        self.api['verify_postimage'](change,post)
        def restore():
            inverse=self.api['inverse'](change,post,read())
            key=label+'-restore'
            self.write(key,url+':setIamPolicy','POST',inverse,True)
            need(self.api['restored_policy'](prior,read()),'RELAY_IAM_RESTORE')
            self.uncertain.remove(key)
        self.undo.append(restore)
        self.uncertain.remove(label)
        need(self.api['same_policy'](post,read()),'RELAY_IAM_DRIFT')

    def can_sign(self):
        result=self.s.call(SA+':testIamPermissions','POST',dict(permissions=[SIGN]))
        need(result.get('permissions',[]) in ([],[SIGN]),'OWNER_PERMISSION')
        return result.get('permissions')==[SIGN]

    def enable_signer(self):
        self.guard()
        sa=self.s.call(SA+'?fields=uniqueId,email,disabled')
        need(sa['email']==PUB and sa['uniqueId']==self.p['publisherUid'] and not sa.get('disabled'),'PUBLISHER_DRIFT')
        self.initial_sign=self.can_sign()
        if self.initial_sign: return
        role=self.p['role']
        url=IAM+'/roles/'+role['roleId']
        need(self.optional(url) is None,'SIGN_ROLE_OCCUPIED')
        created=self.write('role',IAM+'/roles','POST',role)
        need(created['name']==self.p['signing']['role'] and created['includedPermissions']==[SIGN]
             and created['etag'],'SIGN_ROLE')
        def retire():
            live=self.s.call(url)
            need(live['etag']==created['etag'] and live['includedPermissions']==[SIGN],'SIGN_ROLE_DRIFT')
            self.write('role-delete',url+'?etag='+quote(live['etag'],safe=''),'DELETE',None,True)
            need(self.s.call(url).get('deleted') is True,'SIGN_ROLE_DELETE')
            self.uncertain.remove('role-delete')
        self.undo.append(retire)
        self.uncertain.remove('role')
        self.grant('sign',SA,self.p['signing'])

    def verified(self,execution):
        need(self.scope['dispatch']<=self.now()<self.scope['end'],'RELAY_DISPATCH')
        self.guard()
        need(self.can_sign(),'SIGN_NOT_EFFECTIVE')
        self.api['h']['save'](self.s.out/'relay-authenticated',dict(execution=execution,
            relay=self.scope['relayHash'],utc=self.now().isoformat(),tls='TLSv1.3'))

    def start(self):
        self.guard()
        # Dispatch opens the journey window. A later launch consumes that
        # same window without shifting any IAM, VM, or recovery deadline.
        at=self.now()
        need(self.scope['dispatch']-dt.timedelta(minutes=5)<=at<self.scope['end'],'RELAY_LAUNCH')
        self.connect_by=min(at+dt.timedelta(minutes=5),self.scope['end'])
        need(self.s.call(SUB)['ipCidrRange']==self.scope['subnetCIDR'],'RELAY_SUBNET_DRIFT')
        vm=self.p['vm']
        name=vm['name']
        self.disk=Z+'/disks/'+name
        need(self.optional(self.disk) is None,'RELAY_DISK_OCCUPIED')
        live=self.resource('vm',Z,'instances',vm)
        nic,=live['networkInterfaces']
        disk,=live['disks']
        sched=live['scheduling']
        need(not live.get('serviceAccounts') and not live.get('canIpForward') and
             not nic.get('accessConfigs') and not nic.get('ipv6AccessConfigs') and
             same_resource(nic['network'],NET) and same_resource(nic['subnetwork'],SUB)
             and ipaddress.ip_address(nic['networkIP']) in ipaddress.ip_network(self.scope['subnetCIDR'])
             and live['tags']['items']==[name] and live['machineType'].endswith('/'+vm['machineType'])
             and disk['autoDelete'] and disk['boot'] and same_resource(disk['source'],self.disk)
             and sched['instanceTerminationAction']=='DELETE' and not sched.get('automaticRestart')
             and dt.datetime.fromisoformat(sched['terminationTime'].replace('Z','+00:00'))==
                 dt.datetime.fromisoformat(self.p['expires'].replace('Z','+00:00')),'VM_DRIFT')
        actual=self.s.call(self.disk)
        need(str(actual['sizeGb'])=='10' and actual['type'].endswith('/diskTypes/pd-standard')
             and actual['sourceImage'].endswith('/'+self.scope['relayImage']),'DISK_DRIFT')
        for rule in self.p['firewalls']:
            current=self.resource(rule['name'].split('-')[-1]+'-fw',ROOT+'/global','firewalls',rule)
            need(same_resource(current['network'],NET) and not current.get('disabled') and
                 all(current[k]==v for k,v in rule.items() if k!='network'),'FW_DRIFT')
        self.grant('iap',IAP+live['id'],self.p['tunnel'])
        self.enable_signer()
        self.host=nic['networkIP']
        self.tunnel(name)

    def tunnel(self,name):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            local=sock.getsockname()
        cmd=[shutil.which('gcloud'),'compute','start-iap-tunnel',name,'8443','--zone='+ZONE,'--project='+P,
             '--account='+self.s.operator,'--local-host-port=127.0.0.1:'+str(local[1]),'--quiet',
             '--iap-tunnel-disable-connection-check']
        self.process=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        while self.now()<self.connect_by:
            self.guard()
            need(self.process.poll() is None,'IAP_CLOSED')
            try:
                self.conn=socket.create_connection(local,timeout=5)
                self.conn.settimeout(15)
                if self.conn.recv(6,socket.MSG_WAITALL)==b'READY\n': return
            except OSError: pass
            if self.conn: self.conn.close()
            time.sleep(2)
        raise ValueError('IAP_NOT_READY')

    def close(self):
        failures=[]
        if self.conn: self.conn.close()
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try: self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        for undo in reversed(self.undo):
            try: undo()
            except Exception: failures.append('INVERSE_HOLD')
        if hasattr(self,'disk') and self.optional(self.disk) is not None: failures.append('DISK_PRESENT')
        if hasattr(self,'initial_sign') and self.can_sign()!=self.initial_sign: failures.append('SIGN_DRIFT')
        need(not failures and not self.uncertain,'RELAY_RECOVERY_HOLD')
        self.api['h']['save'](self.s.out/'relay-recovered',dict(relay=self.scope['relayHash'],utc=self.now().isoformat()))
