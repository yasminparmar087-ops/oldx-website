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
        obj.end=200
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
            with patch('time.time',side_effect=[12]*6+[13]):
                obj.sessions()
            self.assertEqual(set(obj.tokens),{'seller','buyer','revoked'})
            self.assertEqual(len(saved),2)
            obj.retire()
            self.assertFalse(saved or obj.tokens)
            self.assertFalse(any('fake-session' in p.read_text() for p in Path(tmp).iterdir()))

    def test_auth_timeout_readback(self):
        from unittest.mock import MagicMock
        obj=m['OwnerChannel'].__new__(m['OwnerChannel'])
        obj.end=200
        obj.recover=500
        obj.current=lambda:None
        obj.auth=MagicMock()
        obj.plain=MagicMock()
        obj.save=lambda p,data:p.write_text(json.dumps(data))
        def response(**data):
            r=MagicMock(status_code=200)
            r.__enter__.return_value=r
            r.json.return_value=data
            return r
        with tempfile.TemporaryDirectory() as tmp,patch('time.time',return_value=12),patch('time.sleep'):
            obj.session=SimpleNamespace(out=Path(tmp))
            user=dict(localId='u',validSince='12',createdAt='10000')
            obj.auth.post.side_effect=[TimeoutError(),TimeoutError(),response(users=[user])]
            self.assertEqual(obj.revoke('u'),12)
            self.assertEqual([v.args[0].split(':')[-1] for v in obj.auth.post.call_args_list],
                             ['update','lookup','lookup'])
            fetch=MagicMock(side_effect=[TimeoutError(),'certificate'])
            self.assertEqual(obj.certificate_request(fetch)('https://example.invalid/certs'),'certificate')
            obj.plain.post.side_effect=TimeoutError()
            with self.assertRaises(TimeoutError):
                obj.post(m['AUTH']+'accounts:signInWithCustomToken?key=PRIVATE',dict(token='PRIVATE'),public=True)
            obj.plain.post.assert_called_once()
            obj.users={'seller':'u'}
            obj.tokens={}
            obj.save(obj.session.out/'seller.create.intent',dict(uid='u'))
            obj.save(obj.session.out/'seller.created',dict(uid='u',createdAt='10000'))
            obj.end=10
            obj.auth.post.side_effect=[response(users=[user]),response(),response(users=[user]),
                                       TimeoutError(),response(users=[])]
            obj.retire()
            self.assertTrue((obj.session.out/'seller.absent').exists())
            self.assertFalse(any('PRIVATE' in p.read_text() for p in Path(tmp).iterdir()))

    def test_auth_create_timeout(self):
        from unittest.mock import MagicMock
        obj=m['OwnerChannel'].__new__(m['OwnerChannel'])
        obj.target=dict(run='r'+'a'*24)
        obj.life={k+'Uid':'synthetic-c2-'+obj.target['run']+'-'+k for k in ('buyer','seller')}
        obj.users={};obj.tokens={};obj.end=200
        obj.current=lambda:None
        obj.save=lambda p,data:p.write_text(json.dumps(data))
        obj.auth=MagicMock()
        reply=MagicMock(status_code=200)
        reply.__enter__.return_value=reply
        reply.json.return_value=dict(client=dict(apiKey='x'*32),signIn={})
        obj.auth.get.side_effect=[TimeoutError(),reply]
        created={}
        def post(url,body,recovery=False):
            if url.endswith(':lookup'):
                uid=body['localId'][0]
                return dict(users=[created[uid]] if uid in created else [])
            self.assertTrue(url.endswith(':signUp'))
            uid=body['localId']
            self.assertNotIn(uid,created)
            created[uid]=dict(localId=uid,createdAt='12000',validSince='1')
            raise TimeoutError()
        obj.post=post
        obj.issue=MagicMock(side_effect=TimeoutError())
        with tempfile.TemporaryDirectory() as tmp,patch('time.time',return_value=12),patch('time.sleep'):
            obj.session=SimpleNamespace(out=Path(tmp))
            with self.assertRaises(TimeoutError):obj.sessions()
            self.assertEqual(obj.auth.get.call_count,2)
            self.assertEqual(len(list(Path(tmp).glob('*.created'))),2)
            obj.issue.assert_called_once()

if __name__=='__main__':unittest.main()
