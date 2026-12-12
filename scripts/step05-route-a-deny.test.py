import json
import runpy
import sys
import unittest
from itertools import product
from pathlib import Path

root = Path(__file__).resolve().parents[1]
m = runpy.run_path(str(root / 'scripts/step05-route-a-deny.py'))
packet = json.loads((root / 'docs/BAJUTO_STEP05_ROUTE_A_DENY.json').read_text())
rules = [r['denyRule'] for r in packet['templateRules']]


class Overlay(unittest.TestCase):
    def test_exact_retained_overlay(self):
        self.assertEqual(packet, m['projection'](matrix['subjects']))
        hits = list(m['storage_hits'](packet, proof['direct']))
        self.assertEqual(len({tuple(r['tuple']) for r, _ in hits}), 144)
        self.assertEqual(sum(hit for _, hit in hits), 130)
        positive = {(r['tuple'][0], r['tuple'][1], r['tuple'][3]) for r, hit in hits if r['projected']}
        self.assertEqual(positive, {(s, 'activation', 'get') for s in m['RUNTIME']} |
                         {('backend', 'fixture', 'get'), ('publisher', 'fixture', 'create'),
                          ('publisher', 'activation', 'create')})
        for r, hit in hits:
            who, target, scope, verb = r['tuple']
            if r['projected']:
                self.assertFalse(hit)
            elif not hit:
                self.assertEqual(scope, 'adjacent')
                self.assertIn((who, target, verb), positive)
        self.assertEqual(sum(bool(r['projected']) for r, _ in hits), 7)

    def test_secondary_has_no_storage_exception(self):
        rows = [dict(tuple=('secondary', t, s, v)) for t, s, v in product(
            ['activation','fixture'], ['reserved','adjacent'], ['create','get','update','delete'])]
        rows += [dict(tuple=('secondary', t, 'bucket', 'list')) for t in ('activation','fixture')]
        self.assertEqual(sum(hit for _, hit in m['storage_hits'](packet, rows)), 18)

    def test_no_unscoped_or_operator_bypass(self):
        self.assertFalse(packet['executable'])
        self.assertEqual(len(rules), 8)
        for rule in rules:
            expr = rule['denialCondition']['expression']
            self.assertIn('resource.matchTagId(', expr)
            self.assertNotIn('resource.name', expr)
            if m['ALL'] in rule['deniedPrincipals']:
                self.assertIn(m['AGENTS'], rule['exceptionPrincipals'])
                if len(rule['exceptionPrincipals']) > 1:
                    self.assertEqual(rule['deniedPermissions'], ['iam.googleapis.com/serviceAccounts.getAccessToken'])
                    self.assertNotIn('<LOCKED>', expr)
                    self.assertIn('<PUBLISHER>', expr)

    def test_old_gateway_credential_counterexample(self):
        old = dict(tuple=('gateway', 'activation', 'reserved', 'get'))
        self.assertFalse(next(m['storage_hits'](packet, [old]))[1])


if __name__ == '__main__':
    matrix = m['pinned'](sys.argv.pop(1), m['MATRIX'])
    proof = m['pinned'](sys.argv.pop(1), m['PROOF'])
    unittest.main()
