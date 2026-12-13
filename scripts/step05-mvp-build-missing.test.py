"""Focused offline checks for the two 7674150489 gaps."""
from pathlib import Path
import runpy
import unittest
from urllib.parse import parse_qs,urlsplit

r=runpy.run_path(str(Path(__file__).with_name('step05-mvp-build-missing.py')))
policy=dict(etag='old',version=3,bindings=[dict(role='roles/owner',members=['user:owner'])])
audit=lambda name,kind:dict(service=name,auditLogConfigs=[dict(logType=kind)])


class Missing(unittest.TestCase):
    def test_bucket_only(self):
        class Session:
            calls=0
            status_code=200
            def get(self,url,timeout,allow_redirects):
                self.calls+=1
                self.url=url
                self.redirects=allow_redirects
                return self
            def json(self):
                return {'permissions':r['PERMS'][:-1]}
        s=Session()
        result=r['bucket_check'](s)
        url=urlsplit(s.url)
        self.assertEqual((url.scheme,url.netloc,url.path),('https','storage.googleapis.com',
            '/storage/v1/b/bajuto-step05-synth-step05-v2-888378486197/iam/testPermissions'))
        self.assertEqual(parse_qs(url.query),dict(permissions=r['PERMS']))
        self.assertEqual(s.calls,1)
        self.assertFalse(s.redirects)
        self.assertEqual(result['missing'],[r['PERMS'][-1]])
        self.assertFalse(result['matched'])
        s.status_code=403
        self.assertIsNone(r['bucket_check'](s)['missing'])

    def test_producer_is_not_configuration(self):
        existing=dict(policy,auditConfigs=[audit('iamcredentials.googleapis.com','ADMIN_READ'),
                                           audit('allServices','DATA_READ')])
        delta=r['change'](existing)
        self.assertEqual(delta['policy']['auditConfigs'],existing['auditConfigs']+[audit('iam.googleapis.com','ADMIN_READ')])
        self.assertEqual(delta['updateMask'],'auditConfigs,etag')
        self.assertEqual(delta['policy']['bindings'],existing['bindings'])
        self.assertIsNone(r['change'](delta['policy']))
        after=dict(delta['policy'],etag='new')
        self.assertEqual(r['inverse'](existing,after)['policy'],dict(existing,etag='new'))
        with self.assertRaises(ValueError):
            r['inverse'](existing,dict(after,bindings=[]))

    def test_exemption(self):
        entry=audit('allServices','DATA_READ')
        entry['auditLogConfigs'][0]['exemptedMembers']=['user:other']
        self.assertIsNone(r['change'](dict(policy,auditConfigs=[entry])))

    def test_grant_history_and_unknown_actor(self):
        role,member=r['TEMP']['issuer']
        def event(action,time,actor):
            row=dict(action=action,role=role,member=member)
            return dict(caller=actor,time='2026-12-13T'+time+':00Z',method='SetIamPolicy',
                        delta=[row,row],code=0,delegation=False)
        events=[event('ADD','07:00','unknown'),event('REMOVE','08:00','owner')]
        result=r['exposure'](events,policy,'owner')
        self.assertTrue(result['intervals']['issuer'])
        self.assertEqual(result['actors']['other'],1)
        self.assertFalse(result['credentialClosureVerified'])
        self.assertFalse(result['renewalCutoffVerified'])
        self.assertIsNone(r['exposure'](events[1:],policy,'owner')['intervals']['issuer'])
        with self.assertRaises(ValueError):
            r['exposure'](events,dict(policy,bindings=[dict(role=role,members=[member])]),'owner')


unittest.main()
