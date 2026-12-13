"""Synthetic reads only. No owner profile or live IAM."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock,patch

m=runpy.run_path(str(Path(__file__).resolve().parents[2]/'scripts/step05-mvp-residual.py'))


def ok(obj):
    response=Mock(status_code=200)
    response.json.return_value=obj
    return response


class Residual(unittest.TestCase):
    def setUp(self):
        v=m['v']
        self.old=dict(actor='owner',retained=dict(audit=[],correction='retained'),recoveryExpiry='original')
        self.prior=m['b']['baseline']('owner')+[v['a']['RULES'],v['MANAGEMENT']]
        self.rows=[dict(role=k,members=[p]) for k,p in self.prior]
        self.sdk=dict(role=m['SDK'],members=[m['MEMBER']])
        self.token=dict(role=m['TOKEN'],members=[m['MEMBER']])
        self.policy=dict(bindings=self.rows+[self.sdk,self.token],etag='fresh',version=3,auditConfigs=[])
        self.account=dict(email=m['EMAIL'],uniqueId='1'*21,projectId=m['P'])
        self.mail={name:dict(body='secret body',senderLocalPart='custom-sender',
                             replyTo='private@example.test',customized=False) for name in m['TEMPLATES']}
        self.mail['dnsInfo']=dict(customDomain='private.example.test',customDomainState='SUCCEEDED')
        self.auth=Mock()
        self.auth.get.return_value=ok(dict(notification=dict(sendEmail=self.mail)))
        self.session=Mock()
        self.session.get.side_effect=[ok(self.account),ok({})]
        self.session.post.side_effect=[ok({}),ok(self.policy),ok({})]

    def test_minimal_exact_delta(self):
        result=m['collect'](self.session,self.auth,self.old,self.prior)
        request=result['proposal']
        self.assertFalse(request['executionAllowed'])
        self.assertEqual(request['body']['policy'],dict(self.policy,bindings=self.rows+[self.sdk]))
        self.assertEqual(request['uid'],self.account['uniqueId'])
        self.assertEqual(self.auth.get.call_count,1)
        self.assertEqual(self.session.get.call_count,2)
        self.assertEqual([c.args[0] for c in self.session.post.call_args_list],
                         [m['SA']+':getIamPolicy',m['v']['IAM_READ'],m['LOG']])
        self.assertIsNone(request['ownerConsent'])
        self.assertNotIn('setIamPolicy',str(self.session.method_calls))

    def test_no_message_content(self):
        result=m['collect'](self.session,self.auth,self.old,self.prior)
        for private in ('private.example.test','private@example.test','secret body','custom-sender'):
            self.assertNotIn(private,json.dumps(result))
        checks=result['summary']['email']
        for k in m['TEMPLATES']:
            self.assertEqual(checks[k]['failed'],['replyAllowed','senderDefault'])
        self.assertEqual(checks['dns']['failed'],['noCustom','initial'])

    def test_policy_mismatch(self):
        for binding in (self.token,self.sdk):
            for change in (dict(condition={}),dict(members=[m['MEMBER'],'user:other']),dict(members=['user:other'])):
                with patch.dict(binding,change),self.assertRaises(ValueError):
                    m['delta'](self.policy,self.old,self.prior)
        for change in (dict(etag=''),dict(auditConfigs=[{}]),dict(bindings=self.policy['bindings'][1:])):
            with patch.dict(self.policy,change),self.assertRaises(ValueError):
                m['delta'](self.policy,self.old,self.prior)

    def test_partial_failure_no_proposal(self):
        self.account['projectId']='other'
        self.auth.get.return_value=Mock(status_code=403)
        result=m['collect'](self.session,self.auth,self.old,self.prior)
        self.assertIsNone(result['proposal'])
        self.assertEqual(result['summary']['email'],'HTTP_403')
        self.assertEqual(self.session.post.call_count,3)

    def test_audit_no_raw_actors(self):
        d=dict(action='ADD',role=m['TOKEN'],member=m['MEMBER'])
        event=dict(authenticationInfo=dict(principalEmail='private@example.test'),
                   serviceData=dict(policyDelta=dict(bindingDeltas=[d])))
        result=m['audit_summary'](dict(entries=[dict(protoPayload=event)],nextPageToken='opaque'))
        self.assertTrue(result['truncated'])
        self.assertEqual(result['changes'][0]['events'],['ADD '+m['TOKEN']])
        self.assertNotIn('private',str(result))


if __name__=='__main__':
    unittest.main()
