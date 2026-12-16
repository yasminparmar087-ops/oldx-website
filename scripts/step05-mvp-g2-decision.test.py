"""Offline decision joins only. Synthetic documents, no scans."""
import runpy,tempfile,unittest
from pathlib import Path

x=runpy.run_path(str(Path(__file__).with_name('step05-mvp-g2-decision.py')))
sha,encode,write=x['SHA'],x['encode'],x['write']


class Decision(unittest.TestCase):
    def test_catalogue(self):
        rows=x['catalogue']()
        self.assertEqual(rows['CVE-2026-148716']['candidate'],'HOLD')
        self.assertEqual(rows['CVE-2026-95619']['off'],'ACCEPT')
        self.assertEqual(rows['CVE-2026-121481']['candidate'],'ACCEPT')

    def test_exact_off_projection(self):
        base=['PATH=/trusted','OPENSSL_CONF=/etc/ssl/openssl.cnf']
        env=base+['OLDX_H2AH_ENABLED=false','NODE_ENV=production']
        cfg=dict(Entrypoint=['/nodejs/bin/node'],Cmd=['role.mjs'],Env=env)
        container=dict(command=cfg['Entrypoint'],args=cfg['Cmd'],env=[dict(name='OLDX_H2AH_ENABLED',value='false')])
        compare=lambda c,e:x['configuration'](dict(cfg,Env=e),base,dict(containers=[c]))
        self.assertEqual(compare(container,env[::-1]),[])
        for bad in (env+['PATH=/trusted'],env+['LD_PRELOAD=x'],env[1:]+['PATH=/other']):
            self.assertEqual(compare(container,bad),['IMAGE_ENV'])
        for override in (dict(command=[]),dict(args=['other']),dict(volumeMounts=[{}]),dict(env=[]),
                         dict(env=container['env']*2),dict(envFrom=[{}])):
            self.assertEqual(compare(dict(container,**override),env),['OFF_OVERRIDE'])

    def test_signed_projection(self):
        import io,tarfile
        t=dict(project='bajuto-step05-synth',number='888378486197',
               uids={r:str(200000000000000000000+i) for i,r in enumerate(x['ROLES']+['client','publisher'])},
               kmsSpki='d'*64,run='trial',activation='step05/activation/'+'1'*32+'.json',
               fixture='step05/v2/synthetic/'+'2'*32+'.webp')
        # Independent release projector output for this synthetic target.
        projected=x['expected_sources'](t)
        self.assertEqual(projected['contract'],'7f101d108bebdc5215f17b6149c700ac9f1f62c8593756711b502ac9c3e1b365')
        self.assertEqual(projected['bootstrap'],'6b6d12499b0116036b35be999781d63268a05bef2c1390d99ee5d78cefdcf7c1')
        self.assertEqual(projected['bindings'],'1b9aed74ba2670bad6987082a4575e75bed8740767fd9db78baf2573fc6642ff')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            folder=root/'build-7674783913-7710136757'
            folder.mkdir()
            path=folder/'source.tgz'
            with tarfile.open(path,'w:gz') as tar:
                for role in ('reader','backend'):
                    name=x['PREFIX']+'bindings.mjs'
                    raw=(x['HERE'].parent/name).read_bytes().replace(b'oldx-staging',t['project'].encode())
                    if role=='backend':
                        raw+=b'/* unexpected */'
                    member=tarfile.TarInfo(role+'/'+name)
                    member.size=len(raw)
                    tar.addfile(member,io.BytesIO(raw))
            data=x['projected'](dict(target=t,archive=sha(path.read_bytes())),root)
            self.assertEqual(data['reader']['bindings'],projected['bindings'])
            self.assertIsNone(data['backend']['bindings'])
            with self.assertRaisesRegex(ValueError,'ARCHIVE'):
                x['projected'](dict(target=t,archive='0'*64),root)

    def test_join_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            native={k:'abc' for k in ('nodejs/bin/node','lib/libstdc++.so.6.0.33','lib/libc.so.6','lib/libssl.so.3','lib/libcrypto.so.3')}
            start=dict(Entrypoint=['/nodejs/bin/node'],User='65532:65532',WorkingDir='/app',
                Cmd=['functions/staging-marketplace/four-role/backend.mjs'],Env=['LD_PRELOAD=bad'])
            cfg=write(root/'config.json',dict(config=start,rootfs=dict(diff_ids=['a','b']),architecture='amd64',os='linux'))
            inv=write(root/'file-inventory.json',dict(image='ref',configSha256=cfg,diffIDs=['a','b'],
                files={k:['sha256',v] for k,v in native.items()},layers=[dict(native=native),dict(native={'app/addon.node':'def'})]))
            m=dict(config=dict(digest='sha256:'+cfg),layers=[1,2])
            meta=dict(imageID='sha256:'+cfg)
            sbom=dict(source=dict(metadata=meta))
            raw=write(root/'syft.json',sbom)
            corrected=write(root/'grype-input.json',sbom)
            result=write(root/'grype.json',dict(source=dict(target=meta),matches=[],descriptor=dict(db=dict(status=dict(valid=True)))))
            pin=write(root/'verified.json',dict(subject='ref',expiry='t',dbSHA256=x['DB'],inventory=inv,
                rawSyft=raw,sbomSha256=corrected,grypeSha256=result))
            args=(root,'backend','ref',m,dict(layers=[1]),dict(completed=dict(backend=pin),expiry='t',groups={}),
                  dict(containers=[dict(volumeMounts=[{}])]),['PATH=/bin'],{})
            flags=x['child'](*args)['exposure']['flags']
            self.assertIn('REVIEW_SOURCE_BINDINGS',flags)
            self.assertEqual(flags[:3],['IMAGE_ENV','OFF_OVERRIDE','ADDITIONAL_NATIVE_OR_WASM'])
            (root/'grype.json').write_bytes(b'{}')
            with self.assertRaisesRegex(ValueError,'HASH_GRYPE'):
                x['child'](*args)

    def test_coverage(self):
        groups={}
        levels=iter(['High']*10+['Medium']*14+['Low']*5+['Negligible']*11)
        for cve in x['catalogue']():
            if cve.startswith(('CVE-201','CVE-2026-14')):
                names,version=['libc6'],'2.41-12+deb13u6'
            elif cve in ('CVE-2026-121481','CVE-2026-95690'):
                names,version=['libssl3t64'],'3.5.10-1~deb13u1'
            else:
                names,version=['gcc-14','libatomic1','libgcc-s1','libstdc++6'],'14.2.0-19'
            for name in names:
                historical=cve!='CVE-2026-148716'
                ident=[cve,'debian:13',next(levels) if historical else 'Low',name,version,'deb',dict(versions=[])]
                groups[sha(encode(ident))]=dict(identity=ident,roles=x['ROLES'],historical=historical)
        hist={k for k,v in groups.items() if v['historical']}
        rows=x['classify'](groups,hist)
        self.assertFalse(any(row.get('unmapped') for row in rows.values()))
        with self.assertRaises(ValueError):
            x['classify'](groups,set())


unittest.main()
