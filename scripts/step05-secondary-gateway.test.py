import json
import runpy
import unittest
from copy import deepcopy
from pathlib import Path

here = Path(__file__).parent
mod = runpy.run_path(str(here / 'step05-secondary-gateway.py'))
shared = mod['SHARED']
domain = mod['DOMAIN']


class Migration(unittest.TestCase):
    def setUp(self):
        self.roster = {f'account-{i}'+domain: str(10**20+i) for i in range(12)}
        self.roster[shared] = mod['SHARED_UID']
        self.identity = ('synthetic-secondary'+domain, '2'*21)
        image = 'example.invalid/image@sha256:'+'a'*64
        name = mod['PARENT']+'secondary'
        self.before = dict(name=name, uid='s', etag='before', active='secondary-old',
                           latest='secondary-old', revisions={'secondary-old': shared}, tags=[],
                           traffic=deepcopy(mod['LATEST']), template=dict(serviceAccount=shared,
                           containers=[dict(image=image)], timeout='30s'))
        self.pins = (name, 's', 'before', 'secondary-old', image)

    def plan(self):
        return mod['projection'](self.before, self.pins, self.identity, self.roster)

    def test_only_account_changes_history_still_open(self):
        plan = self.plan()
        self.assertEqual(plan['template'], dict(self.before['template'], serviceAccount=self.identity[0]))
        self.assertEqual(self.before['template']['serviceAccount'], shared)
        after = dict(self.before, template=plan['template'], etag='after',
                     active='secondary-new', latest='secondary-new',
                     revisions={'secondary-old': shared, 'secondary-new': self.identity[0]})
        diff = mod['routing_diff']
        self.assertEqual(diff(plan, after), dict(activeIdentityChanged=True, executable=False,
                         historicalExposure='UNRESOLVED', effectiveIsolation='UNPROVEN'))
        for change in [dict(name='other'), dict(tags=['old']), dict(active='secondary-old'), dict(etag='before'),
                       dict(revisions={'secondary-new': self.identity[0]})]:
            with self.assertRaises(ValueError):
                diff(plan, dict(after, **change))

    def test_identity_aliases(self):
        email, uid = self.identity
        for pair in [(shared, uid), (email, mod['SHARED_UID']), ('foreign@example.com', uid)]:
            self.identity = pair
            with self.assertRaises(ValueError):
                self.plan()

    def test_drift_and_protected_target(self):
        for field in ['uid', 'etag', 'latest', 'active']:
            with self.assertRaises(ValueError):
                mod['projection'](dict(self.before, **{field:'drift'}), self.pins, self.identity, self.roster)
        self.before['template']['containers'][0]['image'] = 'mutable:latest'
        with self.assertRaises(ValueError):
            self.plan()
        self.before['template']['containers'][0]['image'] = self.pins[-1]
        self.before['name'] = mod['PARENT']+'oldx-c2-gateway-h2ah'
        old = 'oldx-c2-gateway-h2ah-old'
        self.before.update(active=old, latest=old, revisions={old: shared})
        self.pins = (self.before['name'], 's', 'before', old, self.pins[-1])
        with self.assertRaises(ValueError):
            self.plan()

    def test_route_b_shared_contract(self):
        root = here.parent
        contract = 'functions/staging-marketplace/four-role/contract.mjs'
        source = (root / contract).read_text()
        self.assertIn(shared, source)
        self.assertIn(mod['SHARED_UID'], source)
        self.assertIn('r.principal!==pin.principal||r.uid!==pin.uid', source)
        for role in ['gateway', 'backend', 'reader', 'mediator']:
            path = root / 'deployment/four-role'
            self.assertIn(contract, json.loads((path / role / 'copy-closure.json').read_text())['files'])
            self.assertIn('"'+contract+'"', (path / ('Dockerfile.'+role)).read_text())


if __name__ == '__main__':
    unittest.main()
