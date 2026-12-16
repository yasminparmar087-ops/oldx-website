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
        self.assertEqual(rows['CVE-2026-121481']['candidate'],'MITIGATE')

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
                  dict(containers=[dict(volumeMounts=[{}])]))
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
