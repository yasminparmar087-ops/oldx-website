import runpy,unittest
from pathlib import Path
from datetime import timedelta

x=runpy.run_path(str(Path(__file__).with_name('step05-mvp-continuation.py')))


class Continuation(unittest.TestCase):
    def test_deadline(self):
        with self.assertRaises(ValueError):
            x['schedule'](x['LATEST'])
        self.assertEqual(x['schedule'](x['LATEST']-timedelta(seconds=1))['recoveredBy'],
                         (x['END']-timedelta(seconds=1)).isoformat())

    def test_budget(self):
        row=dict(settledGrossINR=100,standbyAndLagINR=50,forecastINR=100,INRperUSD=95,
                 trialRemainingINR=1500,settled=True,sameTrial=True,alertsVerified=True,unlinkAuthority=True)
        x['cost'](row)
        for update in (dict(forecastINR=990),dict(settled=False),dict(trialRemainingINR=1)):
            with self.assertRaises(ValueError):
                x['cost'](dict(row,**update))

    def test_access(self):
        t=dict(project='bajuto-step05-synth',number='888378486197',
               uids={r:str(200000000000000000000+i) for i,r in enumerate(['reader','backend','mediator','gateway','client','publisher'])},
               kmsSpki='d'*64,run='trial',activation='step05/activation/'+'1'*32+'.json',
               fixture='step05/v2/synthetic/'+'2'*32+'.webp')
        a=x['access'](t,{})
        self.assertEqual(len(a['rights']),26)
        self.assertEqual(a['results'],{})
        with self.assertRaises(ValueError):
            x['access'](t,dict(readback=dict(snapshot={},hash='a'*64)))

    def test_unlink_guard(self):
        with self.assertRaisesRegex(ValueError,'SETTLEMENT'):
            x['verify_close'](dict(target=dict(project='test')),dict(project='test',billingEnabled=True))


unittest.main()
