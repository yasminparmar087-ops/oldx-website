import runpy,unittest
from pathlib import Path
from unittest.mock import MagicMock

a=runpy.run_path(str(Path(__file__).with_name('step05-mvp-admission.py')))
class Admission(unittest.TestCase):
    def test_read_only(self):
        s=MagicMock()
        response=s.request.return_value.__enter__.return_value
        response.status_code=200
        response.content=b'{}'
        for url in (a['CRM']+':getIamPolicy',a['IAM']+'actor@'+a['P']+'.iam.gserviceaccount.com:getIamPolicy'):
            a['observe'](s,dict(url=url,method='POST',body=a['POLICY']),None)
        for method in ('POST','PUT','DELETE'):
            with self.assertRaises(ValueError):
                a['observe'](s,dict(url=a['CRM']+':setIamPolicy',method=method,body=a['POLICY']),None)
        self.assertEqual(s.request.call_count,2)

    def test_dns(self):
        for value in ({'nextPageToken':'more'},{'managedZones':[{'visibility':'private'}]}):
            self.assertTrue(a['assess']({'managedZones':dict(status=200,value=value)},None,None))

    def test_billing(self):
        for value in ({},{'projectId':a['P'],'billingEnabled':True},{'projectId':a['P'],'billingAccountName':'pending'}):
            self.assertTrue(a['assess']({'billing':dict(status=200,value=value)},None,None))

unittest.main()
