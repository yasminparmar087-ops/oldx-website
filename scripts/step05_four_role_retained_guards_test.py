"""NEW consolidated boundary cases; pure frozen helpers, synthetic private files only.
No runner/CLI import or invocation, SDK, Docker, Grype, registry or Cloud.
"""
import datetime, hashlib, json, tempfile, unittest
from pathlib import Path
from step05_h2ao_oci_identity import manifest_config
from step05_h2aw_runtime_support import validate_db, db_config, DB_STATUS_TIMEOUT
from step05_h2am_acceptance_support import Stop

class RetainedBoundaries(unittest.TestCase):
    def test_all_four_role_new_bytes_cannot_reuse_historical_child_pins(self):
        for role in ('mediator','gateway','backend','reader'):
            raw=json.dumps({'role':role,'newCandidate':True}).encode()
            with self.assertRaises(Stop) as failure:
                manifest_config(raw,'example.invalid/'+role+'@sha256:'+'a'*64)
            self.assertEqual(failure.exception.code,'PINNED_CHILD_MANIFEST_HASH_MISMATCH')

    def test_all_four_missing_manifest_proofs_fail_closed(self):
        for role in ('mediator','gateway','backend','reader'):
            with self.assertRaises(Stop) as failure:
                manifest_config(b'', 'example.invalid/'+role+'@sha256:'+'a'*64)
            self.assertEqual(failure.exception.code,'CHILD_MANIFEST_BYTES_MISSING')

    def test_existing_db_invalid_and_expired_cannot_become_candidate_security_evidence(self):
        now=datetime.datetime(2026,11,29,tzinfo=datetime.timezone.utc)
        with tempfile.TemporaryDirectory(prefix='bajuto-db-boundary-') as tmp:
            root=Path(tmp);(root/'6').mkdir(mode=0o700)
            (root/'6/vulnerability.db').write_bytes(b'synthetic-no-grype')
            (root/'6/vulnerability.db').chmod(0o600)
            good={'valid':True,'schemaVersion':'v6.1.2','built':now.isoformat(),'path':str(root/'6/vulnerability.db')}
            self.assertTrue(validate_db(good,root,now=now)['valid'])
            for value,code in (({**good,'valid':False},'EXISTING_DB_NOT_EXPLICITLY_VALID_NO_DOWNLOAD'),
                               ({**good,'built':(now-datetime.timedelta(hours=121)).isoformat()},'EXISTING_DB_AGE_INVALID_NO_UPDATE')):
                with self.assertRaises(Stop) as failure:validate_db(value,root,now=now)
                self.assertEqual(failure.exception.code,code)

    def test_no_update_hash_age_path_schema_and_180s_contract_preserved_together(self):
        self.assertEqual(DB_STATUS_TIMEOUT,180)
        config=db_config(Path('/synthetic-only'))
        self.assertFalse(config['db']['auto-update'])
        self.assertTrue(config['db']['validate-by-hash-on-start'])
        self.assertTrue(config['db']['validate-age'])
        self.assertFalse(config['external-sources']['enable'])
        now=datetime.datetime(2026,11,29,tzinfo=datetime.timezone.utc)
        with self.assertRaises(Stop) as failure:
            validate_db({'valid':True,'schemaVersion':'6.1.2','built':now.isoformat()},Path('/synthetic-only'),now=now)
        self.assertEqual(failure.exception.code,'EXISTING_DB_SCHEMA_UNSUPPORTED')

if __name__=='__main__':unittest.main(verbosity=2)
