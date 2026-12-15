import gzip
import io
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

x=runpy.run_path(str(Path(__file__).with_name('step05-mvp-g2-once.py')))
digest=lambda raw:'sha256:'+x['sha'](raw)
desc=lambda raw:dict(size=len(raw),digest=digest(raw))


class Batch(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.base=b'base'
        self.old=b'from old archive'
        self.extra=b'new layer'
        self.cfg=x['encode'](dict(rootfs=dict(diff_ids=list(map(digest,[self.base,self.old,self.extra])))))
        self.a=x['PREFIX']+'one@sha256:'+'a'*64
        self.b=x['PREFIX']+'two@sha256:'+'b'*64
        self.manifest=dict(config=desc(self.cfg),layers=[desc(gzip.compress(i)) for i in (self.base,self.old,self.extra)])

    def test_config_then_only_unique_uncovered_layer(self):
        images={self.a:self.manifest,self.b:self.manifest}
        blobs={d['digest']:None for d in [self.manifest['config'],*self.manifest['layers']]}
        diffs={digest(self.base):self.base}
        inherited={self.manifest['layers'][0]['digest']:digest(self.base)}
        path=self.root/'old.tar'
        x['archive'](path,x['encode'](dict(rootfs=dict(diff_ids=[digest(self.old)]))),[self.old])
        alternate={}
        x['read_archive'](path,{},blobs,diffs,alternate)
        allowed={k:op for k,op in x['remaining'](images,blobs,diffs).items() if k not in inherited}
        self.assertEqual(len(allowed),3)
        calls=[]
        def fetch(s,k,op):
            calls.append(k)
            return self.cfg if k==digest(self.cfg) else gzip.compress(self.extra)
        with patch.dict(x['acquire'].__globals__,sdk=lambda actor:(),fetch=fetch):
            x['acquire'](self.root,images,blobs,diffs,inherited,'offline',allowed,alternate)
        self.assertEqual(calls,[digest(self.cfg),self.manifest['layers'][2]['digest']])
        self.assertEqual(diffs[digest(self.old)],self.old)

    def test_tampered_archive(self):
        path=self.root/'bad.tar'
        x['archive'](path,self.cfg,[self.base,self.old,b'wrong'])
        with self.assertRaisesRegex(ValueError,'ARCHIVE_DIFFID'):
            x['read_archive'](path,{digest(self.cfg):3},{},{})

    def test_redirect_and_hash(self):
        class Response:
            def __init__(self,code,location='',data=b''):
                self.status_code=code
                self.headers={'Location':location}
                self.raw=io.BytesIO(data)
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def get(self,*args,**kw): return self
        def get(location,data):
            return x['fetch']((Response(307,location),Response(200,data=data)),digest(b'ok'),dict(image=self.a,size=2))
        self.assertEqual(get('https://storage.googleapis.com/x',b'ok'),b'ok')
        with self.assertRaisesRegex(ValueError,'REDIRECT_SCOPE'):
            get('https://storage.googleapis.com.example.org/',b'ok')
        with self.assertRaisesRegex(ValueError,'BLOB_MISMATCH'):
            get('https://storage.googleapis.com/x',b'no')

    def test_dispositions_remain_pending(self):
        groups={}
        row=dict(vulnerability=dict(id='CVE-test',severity='High'),artifact=dict(name='lib',version='1',type='deb'))
        for role in ('backend','reader'):
            x['findings'](groups,dict(matches=[row]),role,{})
        item,=groups.values()
        self.assertEqual(len(item['roles']),2)
        self.assertEqual(item['candidate'],'PENDING')

    def test_no_unlisted_request(self):
        with self.assertRaisesRegex(ValueError,'READ_SET_DRIFT'):
            x['acquire'](self.root,{self.a:self.manifest},{digest(self.cfg):None},{},{},'offline',{},{})


if __name__=='__main__':
    unittest.main()
