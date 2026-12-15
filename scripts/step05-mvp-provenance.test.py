import runpy
import unittest
from pathlib import Path

v=runpy.run_path(str(Path(__file__).with_name('step05-mvp-provenance.py')))
check=v['check_external']


class SourceBinding(unittest.TestCase):
    def test_generation(self):
        for n in (1,2**53+1,2**63-1,0,-1,2**63,True,1.0,'1',None):
            source=dict(bucket='b',object='o',generation=str(n) if type(n) is int else '1')
            ext=dict(buildConfig='',substitutions={},gcsPath=dict(source,generation=n))
            with self.subTest(n=n):
                if type(n) is int and 0<n<2**63:
                    check(ext,source,source)
                else:
                    self.assertRaises(ValueError,check,ext,source,source)

    def test_exact_binding(self):
        source=dict(bucket='b',object='o',generation='42')
        path=dict(source,generation=42)
        ext=dict(buildConfig='',substitutions={},gcsPath=path)
        for k,value in [('bucket','B'),('object','/o'),('generation','43'),('generation','042')]:
            changed=dict(source,**{k:value})
            self.assertRaises(ValueError,check,ext,changed,changed)
            self.assertRaises(ValueError,check,ext,source,changed)
        for bad in [dict(ext,extra=1),dict(ext,substitutions={'x':1}),
                    *(dict(ext,gcsPath=x) for x in (None,{},dict(path,extra=1))),
                    *({k:v for k,v in ext.items() if k!=missing} for missing in ext)]:
            self.assertRaises(ValueError,check,bad,source,source)


class ArchiveHashes(unittest.TestCase):
    def test_generation_and_checksums(self):
        uri='gs://b/o#42'
        raw=b'abc'
        sha=dict(type='SHA256',value='ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=')
        md5=dict(type='MD5',value='kAFQmDzST7DWlj99KOF/cg==')
        def verify(groups):
            v['check_hashes'](groups,uri,v['sha'](raw),raw)
        for rows in ([sha],[sha,md5],[md5,sha]):
            verify({uri:dict(fileHash=rows)})
        for rows in ([],[md5],[sha,sha],[sha,md5,md5],[dict(sha,value='bad'),md5],
                     [sha,dict(md5,value='bad')],[sha,dict(md5,type='OTHER')],[dict(sha,extra=1)]):
            self.assertRaises(ValueError,verify,{uri:dict(fileHash=rows)})
        group=dict(fileHash=[sha])
        for groups in ({'gs://b/o':group},{uri+'0':group},{uri:group,'extra':group},{}):
            self.assertRaises(ValueError,verify,groups)


if __name__=='__main__':
    unittest.main()
