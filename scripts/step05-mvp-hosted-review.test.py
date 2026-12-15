import json
from pathlib import Path
import runpy
import unittest
import tempfile
from unittest.mock import patch

here = Path(__file__).parent
v = runpy.run_path(str(here/'step05-mvp-hosted-review.py'))
p = runpy.run_path(str(here/'step05-mvp-packet.py'))


class HostedProjection(unittest.TestCase):
    def setUp(self):
        roles = ['gateway','backend','reader','mediator']
        target = dict(project=p['P'],number=p['N'])
        target['uids'] = {name:str(10**20+i) for i,name in enumerate(roles+['client','publisher'])}
        self.release = dict(pinned=target,services={},build=dict(images=[]),
            targetSha256=v['sha'](json.dumps(target,sort_keys=True,separators=(',',':')).encode()))
        self.build = dict(id=v['JOB'],status='SUCCESS',results=dict(images=[]))
        self.receipt = dict(job=v['JOB'],subjects={})
        for i,role in enumerate(roles,1):
            name = p['REGISTRY']+'/'+role
            digest = str(i)*64
            self.release['build']['images'].append(name+':original')
            spec = dict(containers=[dict(image=name+'@sha256:REVIEWED_DIGEST_REQUIRED')])
            self.release['services'][role] = dict(spec=dict(template=dict(spec=spec)))
            self.receipt['subjects'][name+':replacement'] = dict(manifest=digest)
            self.build['results']['images'].insert(0,dict(name=name+':replacement',digest='sha256:'+digest))

    def project(self):
        return v['project'](p,self.release,self.receipt,self.build)

    def test_exact_image_despite_tag_and_order(self):
        result = self.project()
        self.assertEqual(result['reader']['spec']['template']['spec']['containers'][0]['image'],
                         p['REGISTRY']+'/reader@sha256:'+'3'*64)

    def test_private_chain_and_journal_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            root = home/'step05-review-test'
            journal = root/'build-7674783913-7710136757'
            def save(path,data):
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text(json.dumps(data))
                return p['pin'](path)
            phase = save(root/'setup/continue-7668508242/phase3-7669645204/acceptance.json',{})
            archive = save(journal/'source.tgz','test')
            release = save(root/'phase4-review-test/release.json',dict(self.release,
                archiveSha256=archive,sourceSha256='a'*64))
            proposal = save(root/'phase4-review-test/proposal.json',dict(accepted=phase,release=release))
            packet = save(journal/'packet.json',dict(proposal=proposal,release=release,
                source=archive,expiry='test',budget={},inverseBilling='test'))
            unlink = save(journal/'billing/unlinked',{})
            closed = save(journal/'closed.json',dict(unlink=unlink,executionAllowed=False))
            build = save(journal/'build.json',self.build)
            receipt = save(root/('retrospective-'+v['JOB']+'.json'),dict(self.receipt,
                retrospective=True,executionAllowed=False,deploymentAllowed=False,closure=closed,
                packet=packet,archive=archive,inputs={'build.json':build,'source.tgz':archive}))
            with patch.dict(v['prepare'].__globals__,PHASE3=phase,PACKET=packet,CLOSED=closed,RECEIPT=receipt):
                compiler = dict(p,PROPOSAL=proposal)
                self.assertFalse(v['prepare'](home,compiler)[1]['executionAllowed'])
                save(journal/'billing/unlinked',{'changed':True})
                self.assertRaises(ValueError,v['prepare'],home,compiler)

    def test_drift(self):
        self.build['results']['images'][0]['digest']='sha256:'+'f'*64
        self.assertRaises(ValueError,self.project)
        self.setUp()
        self.release['pinned']['uids']['client']='9'*21
        self.assertRaises(ValueError,self.project)


if __name__=='__main__':
    unittest.main()
