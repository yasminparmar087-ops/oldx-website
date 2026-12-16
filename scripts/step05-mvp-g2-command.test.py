"""New billing guards only, with no SDK or network."""
import runpy, tempfile, unittest
from pathlib import Path
from unittest.mock import Mock, patch

api=runpy.run_path(str(Path(__file__).with_name('step05-mvp-g2-once.py')))
m=api['command']


class Guards(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.b=b=object.__new__(m['Command'])
        b.api=api
        b.out=Path(tmp.name)
        b.save,b.now=api['save'],api['utc']
        b.account='billingAccounts/AAAAAA-BBBBBB-CCCCCC'
        b.collection=b.account+'/budgets'
        b.alert='retained'
        b.operator='owner@example.invalid'
        b.ready=False
        b.pending=True
        b.stop=b.now()+m['timedelta'](minutes=5)
        b.recover=b.stop+m['timedelta'](minutes=10)
        self.on=dict(projectId=m['P'],billingEnabled=True,billingAccountName=b.account)
        self.off=dict(projectId=m['P'],billingEnabled=False)
        self.row=dict(m['budget_spec'](b.alert),name=b.collection+'/123')

    def test_cost_reserve(self):
        self.assertEqual(m['costs'](['4','1','2'])['total'],'7')
        for x in ('7','NaN','0','-1'):
            with self.assertRaises(ValueError):
                m['costs'](['4','1',x])

    def test_reuse_paginated(self):
        b=self.b
        b.list_page=Mock(side_effect=[dict(nextPageToken='more'),dict(budgets=[self.row])])
        b.call=Mock(side_effect=[self.row,dict(bindings=[dict(role='roles/owner',members=['user:'+b.operator])])])
        b.write=Mock()
        b.budget()
        b.write.assert_not_called()
        self.assertTrue((b.out/'budget.verified').exists())

    def test_create_once(self):
        b=self.b
        b.list_page=Mock(side_effect=[{},{},dict(budgets=[self.row])])
        b.recipients=Mock()
        b.call=Mock(side_effect=[self.on,self.row])
        b.write=Mock(return_value=self.row)
        b.budget()
        b.write.assert_called_once_with('budget',m['BUDGET']+b.collection,'POST',m['budget_spec'](b.alert))

    def test_list_error_or_duplicates_no_create(self):
        b=self.b
        b.write=Mock()
        for obj in (dict(error='SERVICE_DISABLED'),dict(budgets=[self.row,self.row])):
            b.list_page=Mock(return_value=obj)
            with self.assertRaises(ValueError):
                b.budget()
        b.write.assert_not_called()

    def test_wrong_budget_or_recipient(self):
        self.row['budgetFilter']['services']=['partial']
        with self.assertRaises(ValueError):
            m['verify_budget'](self.row,self.b.alert)
        self.b.call=Mock(return_value={'bindings':[]})
        with self.assertRaises(ValueError):
            self.b.recipients(True,True)

    @patch('signal.alarm')
    def test_failure_unlinks_before_reads(self,alarm):
        b=self.b
        b.connect=Mock()
        b.call=Mock(side_effect=[dict(name=b.account,open=True),self.off,self.on,self.on,self.on,self.on,self.off,self.off])
        b.service=Mock(return_value='DISABLED')
        b.budget=Mock(side_effect=ValueError('BAD_ALERT'))
        b.enable=Mock(side_effect=ValueError('API_FAILED'))
        with self.assertRaisesRegex(ValueError,'API_FAILED'):
            try:
                b.bootstrap()
            finally:
                b.cleanup()
        self.assertTrue((b.out/'unlinked.json').exists())
        self.assertEqual([c.args[2] for c in b.call.call_args_list if len(c.args)>1],
                         [dict(billingAccountName=b.account),dict(billingAccountName='')])
        with self.assertRaises(ValueError):
            b.fetch('x',{})

    @patch('signal.alarm')
    def test_drift_no_unlink(self,alarm):
        b=self.b
        b.call=Mock(return_value=dict(self.on,billingAccountName='foreign'))
        with self.assertRaisesRegex(ValueError,'ACCOUNT_DRIFT'):
            b.cleanup()
        self.assertFalse((b.out/'unlink.intent').exists())


unittest.main()
