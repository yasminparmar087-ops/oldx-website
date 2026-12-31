import datetime as dt,json,runpy,socket,ssl,unittest,tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

base=Path(__file__).parent
relay,channel,api=[runpy.run_path(str(base/('step05-mvp-'+name+'.py'))) for name in ('relay','owner-channel','candidate-iam')]


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.at=dt.datetime(2026,12,22,10,tzinfo=dt.timezone.utc)
        self.target=dict(project=relay['P'],number=relay['N'],run='r'+'a'*24,uids={'publisher':'1'*21})
        self.scope=dict(operator='owner',target=self.target,dispatch=self.at,end=self.at+dt.timedelta(minutes=20),
            buildExpiry=self.at-dt.timedelta(minutes=10),recoverBy=self.at+dt.timedelta(hours=1),
            relayImage='projects/ubuntu-os-cloud/global/images/ubuntu-2404-noble-amd64-v20261201',
            channel=dict(signer=relay['PUB'],bodies={}),subnetCIDR='10.32.0.0/24',repairPacket='a'*64,
            start=self.at-dt.timedelta(hours=1))
        self.spec=relay['plan'](self.target,'owner',self.scope)
        self.scope['relayHash']=api['digest'](self.spec)

    def test_binding(self):
        self.assertEqual(self.spec['expires'],'2026-12-22T10:25:00Z')
        self.assertEqual(self.spec['vm']['serviceAccounts'],[])
        self.assertNotIn('accessConfigs',self.spec['vm']['networkInterfaces'][0])
        self.assertEqual(self.spec['role']['role']['includedPermissions'],['iam.serviceAccounts.signBlob'])
        self.assertEqual([r['sourceRanges'] for r in self.spec['firewalls']],[['35.235.240.0/20'],['10.32.0.0/24']])
        packet=dict(operator='owner',run=self.target['run'],targetSha256=api['digest'](self.target))
        channel['bound_channel'](self.scope,packet,'a'*64)
        for bad in [dict(subnetCIDR='10.33.0.0/24'),dict(end=self.at+dt.timedelta(minutes=21)),
                    dict(channel=dict(signer='other',bodies={}))]:
            with self.assertRaises(ValueError):
                channel['bound_channel'](dict(self.scope,**bad),packet,'a'*64)

    def test_before_authority(self):
        session=SimpleNamespace(plan=dict(target=self.target),operator='owner',account='acct')
        packet=dict(run=self.target['run'],operator='owner',limits=dict(ceilingUSD=15),recovery={},
                    targetSha256=api['digest'](self.target))
        cost=dict(settledGrossINR=1,standbyAndLagINR=1,forecastINR=1,INRperUSD=80,trialRemainingINR=500,
                  settled=True,sameTrial=True,alertsVerified=True,unlinkAuthority=True,relayGrossAndRemainingUSD='0.10')
        proposal=dict(self.scope,cost=cost,account='acct',limits=packet['limits'])
        subnet=dict(name=relay['SUB'].split('/')[-1],privateIpGoogleAccess=True,ipCidrRange='10.32.0.0/24',network=relay['NET'])
        decision=api['relay_decision']
        with patch.dict(decision.__globals__,now=lambda:proposal['start']):
            result=decision(session,packet,'a'*64,proposal,subnet)
            self.assertFalse(result['executionAllowed'])
            self.assertEqual(result['resources'],self.spec)
            cost['relayGrossAndRemainingUSD']='0.11'
            with self.assertRaisesRegex(ValueError,'RELAY_COST'):
                decision(session,packet,'a'*64,proposal,subnet)

    def test_private_relay(self):
        # The actual VM loop is exercised with Unix socket pairs, no TCP or provider access.
        for valid in [False,True]:
            owner,a=socket.socketpair()
            client,b=socket.socketpair()
            class Listener:
                def bind(self,addr): self.conn={8443:a,9443:b}[addr[1]]
                def listen(self,n): pass
                def settimeout(self,n): pass
                def accept(self): return (self.conn,None)
                def close(self): pass
                def __enter__(self):return self
                def __exit__(self,*_):pass
            def forward():
                try: exec(relay['BRIDGE'].replace('s=socket.socket()', 's=Listener()'),dict(Listener=Listener))
                except (SystemExit,ConnectionResetError):pass
            ch=channel['OwnerChannel'].__new__(channel['OwnerChannel'])
            ch.target={}
            ch.life=dict(expiresAtMs=1)
            ch.current=lambda:None
            events=[]
            def authenticate(hello,aud,execution):
                events.append('authenticate')
                if not valid:raise ValueError('IDENTITY')
            def issue():
                events.append('issue')
                raise ValueError('STOP_AFTER_AUTH')
            ch.authenticate=authenticate
            ch.sessions=issue
            r=SimpleNamespace(conn=owner,host='10.32.0.4',verified=lambda ex:events.append('verify'))
            cfg=ch.open(r)
            with ThreadPoolExecutor(max_workers=2) as pool:
                loop=pool.submit(forward)
                if loop.done(): loop.result()
                owner.settimeout(3)
                self.assertEqual(owner.recv(6),b'READY\n')
                server=pool.submit(ch.serve,r,'job')
                client.settimeout(3)
                with ssl.create_default_context(cadata=cfg['cert']).wrap_socket(client,server_hostname=r.host) as peer:
                    self.assertEqual(peer.version(),'TLSv1.3')
                    self.assertEqual(len(json.loads(peer.recv(500))['challenge']),64)
                    peer.sendall(b'{"sequence":0,"kind":"hello","value":{}}\n')
                    with self.assertRaisesRegex(ValueError,'STOP_AFTER_AUTH' if valid else 'IDENTITY'):
                        server.result(timeout=4)
                loop.result(timeout=4)
            self.assertEqual(events,['authenticate','verify','issue'] if valid else ['authenticate'])

    def test_lease_lifecycle(self):
        state={}
        calls=[]
        root=relay['Z']
        disk=root+'/disks/'+self.spec['vm']['name']
        def call(url,*args):
            if url==relay['SUB']:return dict(ipCidrRange=self.scope['subnetCIDR'])
            if url.endswith(':getIamPolicy'):return state.get('policy',dict(version=1,etag='first'))
            if url.startswith(relay['SA']+'?'):return dict(email=relay['PUB'],uniqueId='1'*21)
            if url==relay['SA']+':testIamPermissions':return dict(permissions=[relay['SIGN']])
            if url not in state:raise ValueError('CONTROL_HTTP_404')
            return state[url]
        def write(label,url,method,body):
            calls.append(label)
            if url.endswith(':setIamPolicy'):
                state['policy']=dict(body['policy'],etag=label)
                return state['policy']
            if method=='DELETE':
                identity=state.pop(url)['id']
                if '/instances/' in url:del state[disk]
            else:
                identity=str(len(calls))
                row=dict(body,id=identity)
                if url.endswith('/instances'):
                    state[disk]=dict(sizeGb='10',type='zones/x/diskTypes/pd-standard',sourceImage='https://compute.googleapis.com/compute/v1/'+self.scope['relayImage'])
                    row['disks']=[dict(source=disk,boot=True,autoDelete=True)]
                    row['networkInterfaces']=[dict(body['networkInterfaces'][0],networkIP='10.32.0.4')]
                    row['machineType']=relay['ROOT']+'/'+row['machineType']
                state[url+'/'+body['name']]=row
            return dict(name='op',targetId=identity,status='DONE')
        with tempfile.TemporaryDirectory() as tmp:
            session=SimpleNamespace(operator='owner',plan=dict(target=self.target),call=call,write=write,out=Path(tmp))
            lease=relay['Relay'](api,session,self.scope,None)
            lease.now=lambda:self.at+dt.timedelta(seconds=79)
            lease.guard=lambda:None
            lease.tunnel=lambda _:None
            lease.start()
            self.assertEqual(lease.connect_by,lease.now()+dt.timedelta(minutes=5))
            self.assertEqual(lease.host,'10.32.0.4')
            lease.close()
            self.assertEqual(list(state),['policy'])
            self.assertEqual(state['policy']['bindings'],[])
            self.assertEqual(calls,['relay-vm','relay-iap-fw','relay-job-fw','relay-iap','relay-iap-restore',
                                    'relay-job-fw-remove','relay-iap-fw-remove','relay-vm-remove'])

    def test_launch_never_extends_approved_end(self):
        s=SimpleNamespace(operator='owner',plan=dict(target=self.target))
        lease=relay['Relay'](api,s,self.scope,None)
        lease.guard=lambda:None
        for when in (self.at-dt.timedelta(seconds=301),self.scope['end']):
            lease.now=lambda:when
            with self.assertRaisesRegex(ValueError,'RELAY_LAUNCH'):lease.start()
        lease.now=lambda:self.scope['end']-dt.timedelta(seconds=10)
        s.call=lambda *_:dict(ipCidrRange='drift')
        with self.assertRaisesRegex(ValueError,'RELAY_SUBNET_DRIFT'):lease.start()
        self.assertEqual(lease.connect_by,self.scope['end'])

    def test_restore_and_drift(self):
        for drift in [False,True]:
            with tempfile.TemporaryDirectory() as tmp:
                state=dict(etag='a',version=1,bindings=[])
                def write(label,url,method,body):
                    nonlocal state
                    state=dict(body['policy'],etag=state['etag']+'b')
                    return state
                s=SimpleNamespace(operator='owner',plan={'target':self.target},out=Path(tmp),
                                  call=lambda *_:state,write=write)
                r=relay['Relay'](api,s,self.scope,None)
                r.guard=lambda:None
                r.now=lambda:self.at
                r.grant('sign',relay['SA'],self.spec['signing'])
                if drift:
                    state=dict(state,etag='foreign')
                    with self.assertRaisesRegex(ValueError,'RECOVERY_HOLD'):r.close()
                    self.assertEqual(state['etag'],'foreign')
                else:
                    r.close()
                    self.assertEqual(state['bindings'],[])
                self.assertEqual((s.out/'relay-recovered').exists(),not drift)

if __name__=='__main__': unittest.main()
