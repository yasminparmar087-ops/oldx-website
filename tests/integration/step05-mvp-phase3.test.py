"""Only the 7669645204 delta. Synthetic policy, owner and clock."""
import datetime as dt
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock,patch

x=runpy.run_path(str(Path(__file__).resolve().parents[2]/'scripts/step05-mvp-phase3.py'))
m=x['m']
v=x['v']
b=x['b']
digest=x['digest']


def ok(value):
    r=Mock(status_code=200)
    r.json.return_value=value
    return r


class Phase3(unittest.TestCase):
    def setUp(self):
        self.folder=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.old=dict(actor='owner',retained=dict(audit=[],correction='yes'))
        self.pairs=b['baseline']('owner')+[v['a']['RULES'],v['MANAGEMENT']]
        self.kept=[dict(role=k,members=[member]) for k,member in self.pairs]
        self.removed=[dict(role=k,members=[x['MEMBER']]) for k in x['TARGETS']]
        self.before=dict(bindings=self.kept+self.removed,auditConfigs=[],version=3,etag='before')
        self.after=dict(self.before,bindings=self.kept,etag='after')
        self.uid='1'*21
        self.observation=dict(source=m['PIN'],originalConfigDigest='a',currentConfigDigest='b',
                              failures=[*m['TEMPLATES'],'dns','iam.unexpectedPolicy'])
        self.enterContext(patch.dict(m,OBS=digest(self.observation)))
        mail={k:dict(present=True,failed=['replyAllowed'],sender='noreply',reply='noreply',format='HTML',
                     types=dict(replyTo='str')) for k in m['TEMPLATES']}
        mail['dns']=dict(failed=['noTimestamp'],state='NOT_STARTED',types=dict(domainVerificationRequestTime='str'))
        event=dict(success=True,actor='management',events=['ADD '+r for r in x['TARGETS']])
        summary=dict(policyHash=digest(self.before),email=mail,account=dict(disabled=False,uid=self.uid),keys=0,
                     direct=dict(bindings=0,members=0,policyHash=digest({})),project='EXACT_TWO_UNACCEPTED',
                     audit=dict(truncated=False,events=1,asPrincipal=0,changes=[event]))
        proposal=dict(body=m['delta'](self.before,self.old,self.pairs),before=digest(self.before),uid=self.uid,
                      executionAllowed=False,remove=dict(role=x['TOKEN'],member=x['MEMBER']))
        self.residual=dict(project=x['P'],number=x['N'],source=x['PIN'],observation=m['OBS'],original='a',
                           currentAtObservation='b',summary=summary,privateDirectPolicy={},proposal=proposal)

    def test_literal_only(self):
        x['validate'](self.residual,self.observation)
        for key in m['TEMPLATES']:
            for change in (dict(reply='no-reply'),dict(sender='support'),dict(failed=['replyAllowed','customizedFalse'])):
                with patch.dict(self.residual['summary']['email'][key],change),self.assertRaises(ValueError):
                    x['validate'](self.residual,self.observation)

    def test_inactive_only(self):
        record=dict(customDomainState='NOT_STARTED',domainVerificationRequestTime='1970-01-01T00:00:00.123456789Z')
        x['inactive_dns'](record)
        for extra in (dict(customDomainState='IN_PROGRESS'),dict(useCustomDomain=True),dict(pendingCustomDomain='x'),
                      dict(customDomain='x'),dict(domainVerificationRequestTime='2026-02-30T00:00:00Z'),dict(new=True)):
            with self.assertRaises(ValueError):
                x['inactive_dns'](dict(record,**extra))

    def test_policy(self):
        body=x['change'](self.before,self.old,self.pairs,self.residual)
        self.assertEqual(body,dict(policy=dict(self.after,etag='before'),updateMask='bindings,etag'))
        with self.assertRaises(ValueError):
            x['change'](dict(self.before,etag='new'),self.old,self.pairs,self.residual)
        for extra in (dict(bindings=self.kept+self.removed[:1]),dict(bindings=self.kept[1:]),dict(auditConfigs=[{}])):
            with self.assertRaises(ValueError):
                x['readback'](dict(self.after,**extra),body['policy'],self.old,self.pairs)

    def test_single_attempt(self):
        session=Mock()
        session.post.return_value=Mock(status_code=409)
        start=x['now']()
        packet=dict(start=start.isoformat(),writeUntil=(start+dt.timedelta(minutes=10)).isoformat(),
                    body=x['change'](self.before,self.old,self.pairs,self.residual))
        phrase='REMOVE BOTH '+digest(packet)[:16]
        with self.assertRaises(ValueError):
            x['submit'](session,self.folder,packet,'wrong')
        session.post.assert_not_called()
        with self.assertRaises(ValueError):
            x['submit'](session,self.folder,packet,phrase)
        with self.assertRaises(FileExistsError):
            x['submit'](session,self.folder,packet,phrase)
        self.assertEqual(session.post.call_count,1)

    def delayed(self,latest):
        start=x['now']()
        clock=[start]
        session=Mock()
        session.post.side_effect=[ok(self.after)]+[ok({})]*7+[ok(latest)]
        session.get.return_value=ok(dict(uniqueId=self.uid,email=x['EMAIL'],projectId=x['P']))
        packet=dict(uid=self.uid,verifyUntil=(start+dt.timedelta(minutes=25)).isoformat(),
                    body=x['change'](self.before,self.old,self.pairs,self.residual))
        def advance(seconds):
            clock[0]+=dt.timedelta(seconds=seconds)
        with patch.dict(x['verify_after'].__globals__,now=lambda:clock[0]),patch('time.sleep',side_effect=advance):
            result=x['verify_after'](session,self.folder,packet,self.old,self.pairs)
        self.assertEqual((clock[0]-start).total_seconds(),420)
        self.assertTrue(result['immediateAndDelayedNoRegrant'])
        self.assertFalse(result['effectiveIsolationVerified'])
        self.assertTrue(all(c.args[0].endswith(':getIamPolicy') for c in session.post.call_args_list))

    def test_postchecks(self):
        self.delayed(self.after)

    def test_regrant(self):
        with self.assertRaises(ValueError):
            self.delayed(dict(self.after,bindings=self.kept+self.removed))
        self.assertFalse((self.folder/'verified.json').exists())


if __name__=='__main__':
    unittest.main()
