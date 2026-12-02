"""Focused A2T tests: source-only; no network, gcloud, Docker, deployment."""
import copy
import importlib.util
import json
import unittest
from pathlib import Path

P = Path(__file__).with_name('step05-a2t-source-only-private-off-smoke-proposal.py')
spec = importlib.util.spec_from_file_location('a2t', P)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class A2TSourceOffline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest=json.loads(m.MANIFEST.read_text(encoding='utf-8'))
        cls.images=json.loads(m.IMAGES.read_text(encoding='utf-8'))
        cls.bootstrap=m.BOOTSTRAP.read_text(encoding='utf-8')
        cls.server=m.SERVER.read_text(encoding='utf-8')

    def proposal(self,manifest=None,images=None,bootstrap=None,server=None):
        return m.assemble(
            copy.deepcopy(manifest if manifest is not None else self.manifest),
            copy.deepcopy(images if images is not None else self.images),
            bootstrap if bootstrap is not None else self.bootstrap,
            server if server is not None else self.server)

    def test_real_source_four_pinned_off(self):
        x=self.proposal()
        self.assertFalse(x['executionAllowed'])
        self.assertFalse(x['productionAllowed'])
        self.assertFalse(x['hostedServiceCreated'])
        self.assertEqual(x['mode'],'SOURCE_ONLY_PLAN')
        self.assertEqual(x['secretMountsDeferredForOFFOnly'],9)
        self.assertEqual([s['role'] for s in x['services']],list(m.ROLES))
        self.assertEqual(len(set(s['immutableImageCandidate'] for s in x['services'])),4)
    def test_every_proposal_is_private_and_no_secret_copied(self):
        x=self.proposal()
        for s in x['services']:
            self.assertEqual(s['ingressMustBe'],'internal')
            self.assertEqual(s['envMustExactlyBe'],{'OLDX_H2AH_ENABLED':'false'})
            self.assertEqual(s['minimumInstances'],0)
            self.assertEqual(s['maximumInstances'],1)
            self.assertTrue(s['omitSecretVolumesForOFFSmokeOnly'])
            self.assertFalse(s['hostedObserved'])
            self.assertIn('@sha256:',s['immutableImageCandidate'])
        raw=json.dumps(x)
        for forbidden in ('UNKNOWN_APPROVED','secretName','volumeMounts','cursor-key','latest','apiVersion'):
            self.assertNotIn(forbidden,raw)
    def test_nonfrozen_manifest_rejected(self):
        bad=copy.deepcopy(self.manifest);bad['executionAllowed']=True
        with self.assertRaises(m.Stop):self.proposal(manifest=bad)
    def test_mutated_immutable_digest_rejected(self):
        bad=copy.deepcopy(self.images)
        bad['roles']['backend']['image']='registry.invalid/latest'
        with self.assertRaises(m.Stop):self.proposal(images=bad)
    def test_replaced_service_identity_rejected(self):
        bad=copy.deepcopy(self.images)
        bad['roles']['reader']['serviceAccount']='different@oldx-staging.iam.gserviceaccount.com'
        with self.assertRaises(m.Stop):self.proposal(images=bad)
    def test_config_enabled_rejected(self):
        bad=copy.deepcopy(self.manifest)
        bad['services']['gateway']['cloudRunServiceTemplate']['spec']['template']['spec']['containers'][0]['env'][0]['value']='true'
        with self.assertRaises(m.Stop):self.proposal(manifest=bad)
    def test_public_ingress_rejected(self):
        bad=copy.deepcopy(self.manifest);bad['network']['ingress']='all'
        with self.assertRaises(m.Stop):self.proposal(manifest=bad)
    def test_wrong_volume_count_rejected(self):
        bad=copy.deepcopy(self.manifest)
        bad['services']['backend']['cloudRunServiceTemplate']['spec']['template']['spec']['volumes'].pop()
        with self.assertRaises(m.Stop):self.proposal(manifest=bad)
    def test_bootstrap_off_must_precede_secret_reads(self):
        bad=self.bootstrap.replace("if(env.OLDX_H2AH_ENABLED!=='true')return off();","")
        with self.assertRaises(m.Stop):self.proposal(bootstrap=bad)
    def test_server_unbound_must_be_503(self):
        bad=self.server.replace("if(!bound()){res.writeHead(503","if(!bound()){res.writeHead(200")
        with self.assertRaises(m.Stop):self.proposal(server=bad)
    def test_no_cli_execution_arguments(self):
        self.assertEqual(m.main(['--deploy']),2)

if __name__=='__main__':
    unittest.main()
