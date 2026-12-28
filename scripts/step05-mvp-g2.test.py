import io
import json
import runpy
import tarfile
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path

v=runpy.run_path(str(Path(__file__).with_name('step05-mvp-g2.py')))
sha=v['sha']
now=datetime(2026,12,15,tzinfo=timezone.utc)


def descriptor(raw):
    return dict(digest='sha256:'+sha(raw),size=len(raw))


class Evidence(unittest.TestCase):
    def test_grype_schema_and_freshness(self):
        def status(schema,age=1,valid=True):
            db=dict(valid=valid,schemaVersion=schema,built=(now-timedelta(hours=age)).isoformat())
            return v['database'](db,now)['status']
        for schema in ('6.1.10','v6.1.11','6.1.12'):
            self.assertEqual(status(schema),'current')
        for schema in ('6.1.9','6.1.010','6.2.10','7.1.10','vv6.1.10','6.1.11-rc1',None):
            self.assertEqual(status(schema),'review')
        self.assertEqual(status('6.1.11',valid=False),'review')
        self.assertEqual(status('6.1.11',valid=1),'review')
        self.assertEqual(status('6.1.11',age=-1),'review')
        self.assertEqual(status('6.1.11',age=48),'expired')

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.layer=b'layer'
        self.config=json.dumps(dict(rootfs=dict(diff_ids=[descriptor(self.layer)['digest']]))).encode()
        self.key=descriptor(self.config)['digest']
        m=dict(config=descriptor(self.config),layers=[descriptor(self.layer)])
        self.images={'a':m,'b':m}

    def discover(self):
        return v['discover']([self.root],self.images,now)

    def test_cache(self):
        (self.root/'cache').write_bytes(self.layer)
        r=self.discover()
        self.assertEqual(len(r['groups']),1)
        self.assertEqual(list(r['uncached']),[self.key])
        (self.root/'cache').write_bytes(b'wrong')
        self.assertEqual(len(self.discover()['uncached']),2)

    def test_archive_and_tamper(self):
        for layer in [self.layer,b'wrong']:
            with tarfile.open(self.root/'image.tar','w') as tar:
                for name,data in [('manifest.json',b'[{"Config":"config","Layers":["layer"]}]'),
                                  ('config',self.config),('layer',layer)]:
                    entry=tarfile.TarInfo(name)
                    entry.size=len(data)
                    tar.addfile(entry,io.BytesIO(data))
            self.assertEqual(bool(self.discover()['uncached']),layer!=self.layer)

    def test_evidence_across_roots(self):
        def write(name,obj):
            path=self.root/name
            path.parent.mkdir(exist_ok=True)
            raw=json.dumps(obj).encode()
            path.write_bytes(raw)
            return sha(raw)
        meta=dict(imageID=self.key,os='linux',architecture='amd64')
        sbom=write('prior/syft.json',dict(descriptor=dict(name='syft',version='1.57.1'),
            artifacts=[{}],source=dict(type='image',metadata=meta)))
        cfg={k:[] for k in ('only-fixed','only-notfixed','ignore-wontfix','vex-documents','vex-add','ignore')}
        for age,linked,missing in [(1,False,True),(1,True,False),(48,True,True),(-1,True,True)]:
            db=dict(valid=True,schemaVersion='v6.1.10',built=(now-timedelta(hours=age)).isoformat())
            report=write('other/grype.json',dict(descriptor=dict(name='grype',version='0.122.1',
                configuration=cfg,db=dict(status=db)),source=dict(type='image',target=meta),matches=[]))
            write('receipt/grype-verified.json',dict(grypeSha256=report,sbomSha256=sbom if linked else 'wrong'))
            self.assertEqual(any('Grype' in gap for gap in self.discover()['groups'][self.key]['missing']),missing)


if __name__=='__main__':
    unittest.main()
