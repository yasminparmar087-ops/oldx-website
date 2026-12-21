import json,runpy,ssl,unittest,tempfile,subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

here=Path(__file__).resolve().parent
m=runpy.run_path(str(here/'step05-mvp-owner-channel.py'))

class ChannelTests(unittest.TestCase):
    def test_caller_permissions_and_relay(self):
        p=m['P']
        root='https://www.googleapis.com/compute/v1/projects/'+p
        nic=dict(network=root+'/global/networks/oldx-c2-staging-private-vpc',
                 subnetwork=root+'/regions/asia-south1/subnetworks/oldx-c2-staging-asia-south1')
        calls=[]
        class Session:
            status_code=200
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def request(self,method,url,**kwargs):
                calls.append((method,url))
                if method=='POST':
                    assert url.endswith(':testIamPermissions') and kwargs['json']==dict(permissions=['iam.serviceAccounts.signBlob'])
                    self.data=kwargs['json']
                elif url.endswith('/instances'):
                    self.data=dict(items=[dict(status='RUNNING',name='private',networkInterfaces=[nic]),
                        dict(status='RUNNING',name='public',networkInterfaces=[dict(nic,accessConfigs=[{}])])])
                elif 'serviceusage' in url:self.data=dict(state='ENABLED')
                else:self.data=dict(email=url.split('/')[-1],projectId=p,uniqueId='123')
                return self
            def json(self):return self.data
        check=m['caller_check']
        with self.assertRaisesRegex(ValueError,'AUTHORITY_EXPIRED'):check(Session(),'123',0)
        self.assertFalse(calls)
        report,relays=check(Session(),'123',float('inf'))
        self.assertEqual((len(calls),len(relays)),(6,3))
        self.assertEqual(report['publisherOwnerSignBlob'],'PRESENT')
        self.assertTrue(all(row['name']=='private' for row in relays))
        self.assertEqual(report['route'],'NOT_TESTED')
        self.assertFalse(report['executionAllowed'])
        calls.clear()
        self.assertEqual(check(Session(),'456',float('inf'))[0]['publisherOwnerSignBlob'],'DISABLED_OR_DRIFT')
        self.assertNotIn('POST',[method for method,url in calls])

    def test_local_only(self):
        host='10.13.14.15'
        signer='synthetic-signer@'+m['P']+'.iam.gserviceaccount.com'
        rows=[dict(addr_info=[dict(family='inet',scope='global',local=v) for v in [host,'127.0.0.1','203.0.113.1']])]
        with patch('subprocess.check_output',return_value=json.dumps(rows).encode()) as call:
            addresses=m['local_addresses']()
        self.assertEqual(addresses,{host})
        self.assertEqual(call.call_args.args[0][1:],['-j','-4','address','show','up'])
        records=[dict(vpc=dict(host=host,port=1234),keyPolicy=dict(signer=signer)),
                 dict(ownerChannel=dict(host='192.168.1.2',port=1234))]
        self.assertEqual(m['candidates'](records,addresses),(set(),set()))
        records.append(dict(privateChannel=dict(host=host,port=1234),firebaseCustomTokenSigner=signer))
        self.assertEqual(m['candidates'](records,addresses),({(host,1234)},{signer}))

    def test_tls_memory_only(self):
        host='10.13.14.15'
        server,cert=m['tls'](host)
        self.assertNotIn('PRIVATE',cert)
        client=ssl.create_default_context(cadata=cert)
        a,b,c,d=[ssl.MemoryBIO() for _ in range(4)]
        peer=client.wrap_bio(a,b,server_hostname=host)
        owner=server.wrap_bio(c,d,server_side=True)
        for _ in range(5):
            for endpoint,src,dst in [(peer,b,c),(owner,d,a)]:
                try:endpoint.do_handshake()
                except ssl.SSLWantReadError:pass
                dst.write(src.read())
        self.assertEqual(peer.version(),'TLSv1.3')
        source='\n'.join((here/('step05-mvp-'+x+'.mjs')).read_text() for x in ('private-probe','client-channel'))
        subprocess.run(['node','--input-type=module','--check'],input=source.encode(),check=True)

    def test_snapshot(self):
        life=dict(runId='r'+'a'*24,policyDigest='b'*64,expiresAtMs=60000)
        names=m['document_names'](dict(run=life['runId'],uids=dict(gateway='1'*21)),'a'*20)
        fields={k:dict(integerValue=str(v)) for k,v in dict(requests=6,signAttempts=6,nextStage=6,statusReads=24,windowEndMs=60000).items()}
        fields.update(state=dict(stringValue='COMPLETE'),policyDigest=dict(stringValue=life['policyDigest']))
        rows=[dict(found=dict(name=names[0],fields=fields),readTime='t')]+[dict(missing=n,readTime='t') for n in names[1:]]
        state=m['snapshot'](names,rows,life)
        self.assertEqual(state['ledger']['statusReads'],24)
        self.assertEqual(state,m['snapshot'](names,rows[::-1],life))
        for bad in (rows[1:],rows+[rows[0]]):
            with self.assertRaises(ValueError):m['snapshot'](names,bad,life)
        with self.assertRaisesRegex(ValueError,'LEDGER_DRIFT'):
            m['snapshot'](names,rows,dict(life,policyDigest='c'*64))

    def test_sessions_and_retirement(self):
        obj=m['OwnerChannel'].__new__(m['OwnerChannel'])
        run='r'+'a'*24
        obj.target=dict(run=run)
        obj.life={r+'Uid':'synthetic-c2-'+run+'-'+r for r in ('seller','buyer')}
        obj.current=lambda:None
        obj.tokens={}
        obj.users={}
        class Config:
            status_code=200
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def json(self):return dict(client=dict(apiKey='a'*32),signIn={})
        obj.auth=SimpleNamespace(get=lambda *args,**kwargs:Config())
        saved={}
        def post(url,body,recovery=False):
            uid=body['localId']
            if url.endswith(':signUp'):
                saved[uid]=dict(localId=uid,createdAt='1',validSince='1')
                return saved[uid]
            if url.endswith(':lookup'):return dict(users=[saved[uid[0]]] if uid[0] in saved else [])
            if url.endswith(':update'):saved[uid].update(body)
            if url.endswith(':delete'):del saved[uid]
        obj.post=post
        obj.issue=lambda uid,key:('fake-session',10 if not obj.tokens else 14)
        with tempfile.TemporaryDirectory() as tmp,patch('time.time',return_value=12):
            obj.session=SimpleNamespace(out=Path(tmp))
            obj.save=lambda p,data:p.write_text(json.dumps(data))
            with patch('time.time',side_effect=[12,12,12,13]):
                obj.sessions()
            self.assertEqual(set(obj.tokens),{'seller','buyer','revoked'})
            self.assertEqual(len(saved),2)
            obj.retire()
            self.assertFalse(saved or obj.tokens)
            self.assertFalse(any('fake-session' in p.read_text() for p in Path(tmp).iterdir()))

if __name__=='__main__':unittest.main()
