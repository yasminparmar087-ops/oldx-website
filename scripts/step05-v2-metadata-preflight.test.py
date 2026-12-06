import copy
import json
from unittest.mock import MagicMock, patch
import runpy
import unittest
from pathlib import Path

S = runpy.run_path(str(Path(__file__).with_name('step05-v2-metadata-preflight.py')))


def matrix():
    return {
        'checkpoint': S['EVIDENCE'], 'preflightId': '1'*32,
        'secrets': {purpose: dict(id=purpose, location=S['REGION'], version='2', mode='existing')
                    for purpose in S['PURPOSES']},
        'authority': {name: dict(custodian=name, spki=number*64)
                      for name, number in zip(('controller','observer','lifecycle'), '123')},
        'activation': dict(bucket='oldx-staging-fixture', object='step05/activation/'+'2'*32+'.json',
                           publisher='fixture-publisher'+S['SUFFIX'], publisherUid='8'*21),
        'actors': dict(client='fixture-client'+S['SUFFIX'], clientUid='9'*21,
                       sellerUid='fixture-seller', buyerUid='fixture-buyer'),
        'media': dict(bucket='oldx-staging-fixture-media', object='derived/test.webp', generation='2',
                      sha256='4'*64, derivativeId='image_'+'a'*20, version=1, contentType='image/webp'),
    }


class Metadata(unittest.TestCase):
    def test_iam_echo_requires_requested_fields_and_a_definitive_state(self):
        cases = (
            ('CAN_ACCESS', {}, 'VERIFIED'),
            ('CANNOT_ACCESS', {}, 'HOLD_IAM_MISMATCH'),
            ('CAN_ACCESS', {'principal': 'different'}, 'UNKNOWN_IAM'),
            ('CAN_ACCESS', {'fullResourceName': 'different'}, 'UNKNOWN_IAM'),
            ('CAN_ACCESS', {'permission': 'different'}, 'UNKNOWN_IAM'),
            ('UNKNOWN_CONDITIONAL', {}, 'UNKNOWN_IAM'),
        )
        for state, override, expected in cases:
            with self.subTest(state=state, override=override):
                def api(method, host, path, body, timeout):
                    if host == S['POLICY']:
                        echo = {**body['accessTuple'], 'conditionContext': {}, **override}
                        return 200, dict(accessTuple=echo, overallAccessState=state)
                    return 404, {}

                self.assertEqual(S['collect'](matrix(), api)['backend_cursor_access'], expected)

    def test_exact_read_methods_and_permissions(self):
        calls = []

        def api(method, host, path, body, timeout):
            calls.append((method,host,path,body))
            self.assertLessEqual(timeout,8)
            self.assertNotIn(':access',path)
            self.assertNotIn('alt=media',path)
            if body is not None:
                self.assertEqual((method,host,path),('POST',S['POLICY'],S['POLICY_PATH']))
                return 200, dict(accessTuple=body['accessTuple'],overallAccessState='CAN_ACCESS')
            self.assertEqual(method,'GET')
            if path.endswith('fields=name,state'):
                return 200, dict(name=path.split('?',1)[0][4:],state='ENABLED')
            if path.endswith('fields=name,replication'):
                return 200, dict(name=path.split('?',1)[0][4:],
                                 replication={'userManaged':{'replicas':[{'location':'asia-south1'}]}})
            return 404, {}

        rows = S['collect'](matrix(),api)
        self.assertEqual(sum(k.endswith('_access') for k in rows),9)
        self.assertEqual(rows['trust_version'],'VERIFIED')
        self.assertEqual(rows['cursor_secret'],'VERIFIED')
        self.assertEqual(rows['mediator_cursor_denied'],'HOLD_IAM_MISMATCH')
        self.assertEqual(rows['activation_backend_delete'],'HOLD_IAM_MISMATCH')
        self.assertEqual(rows['activation_object'],'NOT_VISIBLE_REQUIRES_CREATE_PRECONDITION')
        self.assertEqual(rows['client_to_mediator'],'VERIFIED')
        self.assertEqual(len(calls),len(rows))
        self.assertTrue(any('generation=2&fields=' in path for _,_,path,_ in calls))

    def test_bad_selections_fail_before_transport(self):
        good = matrix()
        changes = (
            ('secrets','config',dict(version='latest')),
            ('secrets','config',dict(location='global')),
            ('secrets','config',dict(id='other/name')),
            ('authority','observer',dict(spki=S['KMS_SPKI'])),
            ('authority','observer',dict(custodian='CONTROLLER')),
        )
        for section, label, patch in changes:
            with self.subTest(patch=patch):
                bad = copy.deepcopy(good)
                bad[section][label].update(patch)
                with self.assertRaises(ValueError):
                    S['collect'](bad,lambda *_: self.fail('transport reached'))

    def test_unknown_and_proposed_never_pass(self):
        selection = matrix()
        selection['secrets']['config'].update(mode='proposed-new', version='1')

        def api(method, host, path, body, timeout):
            if body:
                return 200, dict(accessTuple={},overallAccessState='CAN_ACCESS')
            if path.endswith('/secrets/config?fields=name,replication'):
                return 404, {}
            return 403, {}

        rows = S['collect'](selection,api)
        self.assertEqual(rows['config_secret'],'HOLD_CREATION_UNVERIFIED')
        self.assertNotIn('config_version',rows)
        self.assertEqual(rows['activation_object'],'UNKNOWN_HTTP_403')
        self.assertEqual(rows['client_to_mediator'],'UNKNOWN_IAM')

    def test_scoped_transport_uses_quota_only_for_read_only_policy_post(self):
        wire = MagicMock()
        reply = wire.getresponse.return_value.__enter__.return_value
        reply.status = 200
        reply.read.return_value = b'{}'
        base = MagicMock()
        api = S['transport'](dict(Transport=lambda _: base, deadline_alarm=lambda *_: None,
                                  encode=lambda x: json.dumps(x).encode(), decode=json.loads), 'test-token')
        with patch.object(S['http'].client, 'HTTPSConnection', return_value=wire):
            api('GET','iam.googleapis.com','/v1/projects/oldx-staging/serviceAccounts/fixture',None,1)
            self.assertNotIn('x-goog-user-project',wire.request.call_args.kwargs['headers'])
            api('POST',S['POLICY'],S['POLICY_PATH'],{'accessTuple':{}},1)
            self.assertEqual(wire.request.call_args.kwargs['headers']['x-goog-user-project'],'oldx-staging')
            with self.assertRaises(ValueError):
                api('GET','secretmanager.googleapis.com','/v1/projects/oldx-staging/secrets/x/versions/1:access',None,1)
        base.assert_not_called()


if __name__ == '__main__':
    unittest.main()
