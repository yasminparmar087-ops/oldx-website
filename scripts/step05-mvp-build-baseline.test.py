"""Only the new post-audit admission checks. No Cloud client or owner files."""
from pathlib import Path
from copy import deepcopy
import runpy
import tempfile
import unittest

m=runpy.run_path(str(Path(__file__).with_name('step05-mvp-build-preflight.py')))
a=runpy.run_path(str(Path(__file__).with_name('step05-mvp-audit-only.py')))
packet=m['packet']
before=dict(etag='original',bindings=[dict(role='roles/owner',members=['user:example'])])
after=dict(a['prior']['change'](before)['policy'],etag='audited')
doc=dict(priorPolicy=m['digest'](after),buildPolicy=after,buildReceipt=m['AUDIT_RECEIPT'],
         anticipatedOnly=m['b']['RELEASE'],oneBuild=dict(body=dict(
         serviceAccount='projects/'+m['P']+'/serviceAccounts/'+packet['SA'])),
         grants=[dict(read=k,addOnly=dict(role='projects/test/roles/'+k,members=[packet['MEMBER']]))
                 for k in ('Step05BuildLog','Step05ImageIO','Step05SourceGet')])


class Baseline(unittest.TestCase):
    def test_join(self):
        fn=m['post_audit']
        with tempfile.TemporaryDirectory() as tmp:
            home=Path(tmp)
            directory=home/'build-preflight-example'
            journal=directory/'audit-7674283661'
            applied=journal/'enable'
            applied.mkdir(parents=True)
            events=dict(rows=[{}]*22,unmatched=[],unattributedCurrentPairs=0)
            save=m['save']
            classification=journal/'classification.json'
            save(classification,events)
            body=a['prior']['change'](before)
            scope=dict(events=m['digest'](events),request=body,endpoint=a['SET'],recovery=False)
            pin=m['digest'](scope)
            save(applied/'intent.json',dict(request=body,endpoint=a['SET'],approval=dict(
                scope=scope,phrase='ENABLE AUDIT ONLY '+pin[:20])))
            save(applied/'verified.json',after)
            save(applied/'response.json',after)
            save(applied/'guarded-inverse.json',a['reverse'](before,after))
            env=dict(fn.__globals__,CONTROLLERS=m['sha'](classification),AUDIT_SCOPE=pin,
                     AUDIT_RECEIPT=m['sha'](applied/'verified.json'))
            class Modules:
                @staticmethod
                def run_path(_):
                    return dict(a,evidence=lambda h:(directory,dict(actor='example',requests=dict(sourceBucket=dict(hash='source-pin'))),before,events))
            env['runpy']=Modules
            check=type(fn)(fn.__code__,env)
            original=dict(operator='example',priorPolicy=m['digest'](before))
            self.assertEqual(check(home,home,original),(after,"source-pin"))
            (journal/'restore').mkdir()
            save(journal/'restore/intent.json',{})
            with self.assertRaisesRegex(ValueError,'STALE_AUDIT'):
                check(home,home,original)

    def test_resource_scope(self):
        d=deepcopy(doc)
        d['source']='c'*64
        obj='step05/build/'+d['source']+'.tgz'
        d['oneBuild']['body']['source']=dict(storageSource=dict(bucket=packet['BUCKET'],object=obj))
        source=dict(etag='bucket',bindings=[])
        d['sourcePolicyPin']=m['digest'](source)
        row=next(g['addOnly'] for g in d['grants'] if g['read']=='Step05SourceGet')
        row['condition']=dict(expression='time && resource.name == "projects/_/buckets/'+packet['BUCKET']+'/objects/'+obj+'"')
        live=dict(etag='post',version=3,bindings=[row])
        m['resource_gate'](d,'source',source,live,True)
        with self.assertRaisesRegex(ValueError,'RESOURCE_DRIFT'):
            m['resource_gate'](d,'source',source,dict(live,bindings=[row,dict(role='roles/owner')]),True)
        with self.assertRaisesRegex(ValueError,'REPOSITORY_NOT_EMPTY'):
            m['resource_gate'](d,'repository',live,live,False)

    def test_no_stale_policy_or_extra_roles(self):
        check=m['project_gate']
        check(doc,after)
        for bad in (before,dict(after,etag='drift'),dict(after,auditConfigs=[])):
            with self.assertRaises(ValueError):
                check(doc,bad)
        roles=m['b']['RELEASE']
        generated=[dict(role=k,members=[v]) for k,v in roles.items()]
        live=dict(after,etag='next',bindings=after['bindings']+generated)
        check(doc,live,list(roles))
        live['bindings'].append(dict(role='roles/editor',members=['serviceAccount:'+m['b']['DEFAULT']]))
        with self.assertRaises(ValueError):
            check(doc,live,list(roles))

    def test_builder_uid_and_recipients(self):
        sa=dict(projectId=m['P'],email=packet['SA'],uniqueId='1'*21)
        bindings={g['read']:deepcopy(g['addOnly']) for g in doc['grants']}
        check=m['builder_gate']
        check(doc,sa,sa,{},{},bindings)
        for created,policy,keys in [(dict(sa,uniqueId='2'*21),{},{}),(sa,{'bindings':[{}]},{}),
                                    (sa,{},dict(keys=[{}]))]:
            with self.assertRaises(ValueError):
                check(doc,sa,created,policy,keys,bindings)
        bindings['Step05SourceGet']['members']=['serviceAccount:'+m['AGENT']]
        with self.assertRaises(ValueError):
            check(doc,sa,sa,{},{},bindings)


unittest.main()
