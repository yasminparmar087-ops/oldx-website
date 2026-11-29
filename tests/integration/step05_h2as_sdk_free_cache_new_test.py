"""NEW H2AS offline SQLite fixtures only; never open real SDK credential files."""
import contextlib,datetime,hashlib,io,json,os,sqlite3,subprocess,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
BASE=Path(__file__).resolve().parents[2];sys.path.insert(0,str(BASE/"scripts"))
import step05_h2as_sdk_free_user_cache_assessment_once_20261129 as d
NOW=datetime.datetime(2026,11,29,12,0,0,tzinfo=datetime.timezone.utc)
OWNER="UNIT_OWNER"
TOKEN="UNIT_ACCESS_TOKEN_"+"t"*70
def fixture(root,*,kind="authorized_user",expiry=600,owner=OWNER):
    root.mkdir(mode=0o700)
    user={"type":kind,"client_id":"UNIT_CLIENT","client_secret":"UNIT_CLIENT_SECRET","refresh_token":"UNIT_REFRESH_SECRET",
        "revoke_uri":"UNIT_UNUSED","scopes":["https://www.googleapis.com/auth/cloud-platform"],
        "token_uri":"https://oauth2.googleapis.com/token","universe_domain":"googleapis.com"}
    con=sqlite3.connect(root/"credentials.db");con.execute("CREATE TABLE credentials (account_id TEXT PRIMARY KEY,value BLOB)")
    con.execute("INSERT INTO credentials VALUES (?,?)",(owner,json.dumps(user)));con.commit();con.close()
    con=sqlite3.connect(root/"access_tokens.db")
    con.execute("CREATE TABLE access_tokens (account_id TEXT PRIMARY KEY,access_token TEXT,token_expiry TIMESTAMP,rapt_token TEXT,id_token TEXT,regional_access_boundary TEXT,regional_access_boundary_expiry TIMESTAMP)")
    con.execute("INSERT INTO access_tokens VALUES (?,?,?,?,?,?,?)",(OWNER,TOKEN,(NOW+datetime.timedelta(seconds=expiry)).replace(tzinfo=None).isoformat(" "),"UNIT_RAPT","UNIT_ID",None,None))
    con.commit();con.close()
    for p in root.iterdir():p.chmod(0o600)
    return user
class H2AS(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.count=0
    def tearDown(self):self.tmp.cleanup()
    def cache(self,**kw):
        self.count+=1;p=self.root/("cache"+str(self.count));fixture(p,**kw);return p
    def change_user(self,p,edit):
        con=sqlite3.connect(p/"credentials.db");value=json.loads(con.execute("SELECT value FROM credentials").fetchone()[0]);edit(value)
        con.execute("UPDATE credentials SET value=?",(json.dumps(value),));con.commit();con.close()
    def test_01_exact_sdk_source_contract_and_default_off(self):
        self.assertEqual(d.SDK_SOURCE["lib/googlecloudsdk/core/credentials/creds.py"],"af6b60dd4e30c7438af090b0556812814881967a90f483a3c294db96da7bc878")
        self.assertEqual(len(d.AR_RECEIPT_SHA),64);self.assertEqual(len(d.HELPER_BLOB),40)
        with patch.object(d,"parent",side_effect=AssertionError("NO_CREDENTIAL_ACCESS")),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(d.cli([]),0)
        self.assertEqual(out.getvalue(),"H2AS=OFF_NEW_READONLY_CACHE_APPROVAL_REQUIRED\n")
    def test_02_exact_source_schema_reads_only_valid_user_associated_cache_without_sdk_import(self):
        p=self.cache();before={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in p.iterdir()};modules=set(sys.modules)
        self.assertEqual(d.validated_user_token(p,OWNER,NOW),TOKEN)
        self.assertFalse(any(n.startswith(("googlecloudsdk","google.auth","google.oauth2")) for n in set(sys.modules)-modules))
        self.assertEqual(before,{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in p.iterdir()})
        self.assertEqual(set(f.name for f in p.iterdir()),{"credentials.db","access_tokens.db"})
    def test_03_wrong_owner_and_non_user_type_stop_before_token_use(self):
        p=self.cache(owner="OTHER_UNIT_OWNER")
        with self.assertRaisesRegex(d.Stop,"CACHE_MISSING"):d.validated_user_token(p,OWNER,NOW)
        p=self.cache(kind="service_account")
        with self.assertRaisesRegex(d.Stop,"USER_METADATA"):d.validated_user_token(p,OWNER,NOW)
    def test_04_ambiguous_universe_row_and_wrong_metadata_reject(self):
        p=self.cache();con=sqlite3.connect(p/"credentials.db");row=con.execute("SELECT value FROM credentials").fetchone()[0]
        con.execute("INSERT INTO credentials VALUES (?,?)",(OWNER+"#googleapis.com",row));con.commit();con.close()
        with self.assertRaisesRegex(d.Stop,"OWNER_AMBIGUOUS"):d.validated_user_token(p,OWNER,NOW)
        for key,value in (("universe_domain","UNAPPROVED"),("token_uri","https://UNAPPROVED"),("refresh_token",""),("scopes",[])):
            p=self.cache();self.change_user(p,lambda user:user.__setitem__(key,value))
            with self.assertRaisesRegex(d.Stop,"USER_METADATA"):d.validated_user_token(p,OWNER,NOW)
    def test_05_duplicate_json_keys_unknown_fields_or_malformed_metadata_reject(self):
        for bad in ('{"type":"authorized_user","type":"service_account"}','NOT_JSON'):
            p=self.cache();con=sqlite3.connect(p/"credentials.db");con.execute("UPDATE credentials SET value=?",(bad,));con.commit();con.close()
            with self.assertRaises(d.Stop):d.validated_user_token(p,OWNER,NOW)
        p=self.cache();self.change_user(p,lambda user:user.__setitem__("credential_source",{"UNIT":"NO"}))
        with self.assertRaises(d.Stop):d.validated_user_token(p,OWNER,NOW)
    def test_06_missing_expired_too_long_and_non_timestamp_cache_stop(self):
        for seconds in (-1,60,4000):
            p=self.cache(expiry=seconds)
            with self.assertRaisesRegex(d.Stop,"EXPIRED"):d.validated_user_token(p,OWNER,NOW)
        for field,value in (("access_token",None),("token_expiry","UNSUPPORTED_TIMESTAMP")):
            p=self.cache();con=sqlite3.connect(p/"access_tokens.db");con.execute("UPDATE access_tokens SET "+field+"=?",(value,));con.commit();con.close()
            with self.assertRaises(d.Stop):d.validated_user_token(p,OWNER,NOW)
    def test_07_regional_boundary_not_silently_discarded(self):
        p=self.cache();con=sqlite3.connect(p/"access_tokens.db");con.execute("UPDATE access_tokens SET regional_access_boundary='UNIT_BOUNDARY'");con.commit();con.close()
        with self.assertRaisesRegex(d.Stop,"USER_METADATA"):d.validated_user_token(p,OWNER,NOW)
    def test_08_wal_shm_journal_even_empty_block_before_sqlite_open_no_checkpoint(self):
        for suffix in ("-wal","-shm","-journal"):
            p=self.cache();side=Path(str(p/"credentials.db")+suffix);side.write_bytes(b"");side.chmod(0o600)
            with patch.object(d,"SQLITE_CONNECT",side_effect=AssertionError("NO_SQLITE")),self.assertRaisesRegex(d.Stop,"WAL_OR_JOURNAL"):d.validated_user_token(p,OWNER,NOW)
            self.assertTrue(side.exists())
    def test_09_wrong_schema_trigger_or_extra_column_is_not_guessed(self):
        for ddl in ("ALTER TABLE access_tokens ADD COLUMN UNKNOWN TEXT",
            "CREATE TRIGGER UNIT_TRIGGER AFTER UPDATE ON access_tokens BEGIN SELECT 1; END"):
            p=self.cache();con=sqlite3.connect(p/"access_tokens.db");con.execute(ddl);con.commit();con.close()
            with self.assertRaisesRegex(d.Stop,"SCHEMA_UNSUPPORTED"):d.validated_user_token(p,OWNER,NOW)
    def test_10_readonly_connection_authorizer_denies_mutation_and_extension(self):
        p=self.cache();before=(p/"credentials.db").read_bytes()
        c=d.open_cache(p/"credentials.db","credentials",d.CREDENTIAL_COLUMNS)
        try:
            for sql in ("UPDATE credentials SET account_id='CHANGED'","CREATE TABLE OTHER(x)","SELECT load_extension('UNAPPROVED')"):
                with self.assertRaises(sqlite3.DatabaseError):c.execute(sql)
        finally:c.close()
        self.assertEqual((p/"credentials.db").read_bytes(),before)
    def test_11_changed_file_or_wrong_file_mode_reject_and_no_source_rollback(self):
        p=self.cache();real=d.metadata;calls=[]
        def meta(path):
            result=real(path);calls.append(True)
            return result if len(calls)<=2 else (*result[:-1],result[-1]+1)
        with patch.object(d,"metadata",side_effect=meta),self.assertRaisesRegex(d.Stop,"CHANGED_DURING_READ"):d.validated_user_token(p,OWNER,NOW)
        p=self.cache();(p/"credentials.db").chmod(0o644)
        with self.assertRaisesRegex(d.Stop,"CACHE_MISSING"):d.validated_user_token(p,OWNER,NOW)
    def test_12_sdk_source_drift_stops_without_importing_or_reading_credentials(self):
        sdk=self.root/"sdk";sdk.mkdir();(sdk/"VERSION").write_text("594.0.1")
        contract={}
        for rel in d.SDK_SOURCE:
            p=sdk/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b"UNIT_SOURCE_ONLY");contract[rel]=d.sha(p.read_bytes())
        with patch.object(d,"SDK_SOURCE",contract):
            d.source_contract(types.SimpleNamespace(SDK=sdk))
            next(iter(contract));(sdk/next(iter(contract))).write_bytes(b"CHANGED")
            with self.assertRaisesRegex(d.Stop,"SOURCE_CONTRACT"):d.source_contract(types.SimpleNamespace(SDK=sdk))
    def test_13_protocol_rejects_tokens_paths_and_extra_keys(self):
        private=TOKEN+" PRIVATE_PATH"
        for raw in (private.encode(),json.dumps({**d.packet("CACHE_VALID_LOCAL_USER_ONLY"),"token":TOKEN}).encode(),
            json.dumps({"protocol":"H2AS_V1","state":private,"security":"HOLD","production":"OFF_NO_GO"}).encode()):
            value=d.decode(raw);self.assertEqual(value,d.packet("ASSESSMENT_UNKNOWN"));self.assertNotIn(TOKEN,json.dumps(value))
    def test_14_real_cpython_frozen_guard_allows_exact_immutable_reader_but_denies_sockets_subprocess_writes(self):
        p=self.cache();script=BASE/"scripts/step05_h2as_sdk_free_user_cache_assessment_once_20261129.py"
        # Ordinary Python + fabricated SQLite cache ONLY; no SDK interpreter/import.
        code="import importlib.util,sys,os,json,datetime; s=importlib.util.spec_from_file_location('reader',sys.argv[1]);d=importlib.util.module_from_spec(s);s.loader.exec_module(d);ar,h=d.dependencies();h.CONFIG=d.Path(sys.argv[2]);packets=[];o=ar.Observation(packets.append);ar.install_observer(h,o);now=datetime.datetime(2026,11,29,12,0,0,tzinfo=datetime.timezone.utc);t=d.validated_user_token(h.CONFIG,'UNIT_OWNER',now);ok=t.startswith('UNIT_');t=None\ntry:sys.audit(sys.argv[3],'UNIT_PRIVATE_ARGUMENT')\nexcept h.Stop:pass\nos.write(1,json.dumps({'valid':ok,'denied':bool(packets),'sdkImported':any(n.startswith('googlecloudsdk') for n in sys.modules)}).encode());os._exit(0)"
        for event in ("socket.__new__","subprocess.Popen","os.mkdir"):
            out=subprocess.run([sys.executable,"-I","-B","-c",code,str(script),str(p),event],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
            self.assertEqual(out.returncode,0,out.stderr.decode());self.assertEqual(json.loads(out.stdout),{"valid":True,"denied":True,"sdkImported":False})
            self.assertNotIn(TOKEN.encode(),out.stdout+out.stderr)
    def test_15_new_marker_and_no_old_h2ar_replay_or_credential_access_by_default(self):
        self.assertNotEqual(d.MARKER.name,".oldx-step05-h2ar-sdk-audit-name-once-20261129")
        marker=self.root/"as";marker.write_text("UNIT_CONSUMED")
        with patch.multiple(d,ROOT=self.root,MARKER=marker,CHILD_MARKER=self.root/"child",EVIDENCE=self.root/"evidence"),patch("platform.system",return_value="Linux"),patch("platform.release",return_value="microsoft"),patch.object(d,"dependencies",side_effect=AssertionError("NO_RETRY")):
            with self.assertRaises(d.Stop):d.parent()
        self.assertEqual(marker.read_text(),"UNIT_CONSUMED")

    def test_16_prior_consumed_diagnostic_scope_attempt_and_socket_result_are_bound(self):
        ar=types.SimpleNamespace(SCOPE="oldx.h2ar.sdk-first-denied-name.v1",EVIDENCE=self.root/"ar-evidence",
            MARKER=self.root/"ar-parent",CHILD_MARKER=self.root/"ar-child",OLD_NAMES=(),private_read=lambda p:Path(p).read_bytes())
        ar.EVIDENCE.mkdir()
        value={"scope":ar.SCOPE,"result":"DENIED","firstDeniedEvent":"socket.__new__","helperBlob":d.HELPER_BLOB,"runnerSha256":"a"*64}
        raw=json.dumps(value).encode();(ar.EVIDENCE/"receipt.json").write_bytes(raw)
        parent={"scope":ar.SCOPE,"attempt":"b"*32,"runnerSha256":"a"*64,"helperBlob":d.HELPER_BLOB}
        ar.MARKER.write_text(json.dumps(parent));ar.CHILD_MARKER.write_text(json.dumps({"scope":ar.SCOPE,"attempt":"b"*32}))
        with patch.object(d,"AR_RECEIPT_SHA",d.sha(raw)):
            self.assertEqual(d.prior(ar),d.sha(raw))
            ar.CHILD_MARKER.write_text(json.dumps({"scope":ar.SCOPE,"attempt":"c"*32}))
            with self.assertRaises(d.Stop):d.prior(ar)
        self.assertEqual(ar.MARKER.read_text(),json.dumps(parent))
    def test_17_parent_assessment_keeps_token_identity_paths_and_old_attempts_private(self):
        ar,_=d.dependencies();p=self.cache();(p/"configurations").mkdir()
        (p/"active_config").write_text("default");(p/"active_config").chmod(0o600)
        cfg=p/"configurations/config_default";cfg.write_text("[core]\naccount=UNIT_OWNER\nproject=oldx-staging\n");cfg.chmod(0o600)
        helper=types.SimpleNamespace(CONFIG=p,OWNER=OWNER)
        marker=self.root/"as-parent";evidence=self.root/"as-evidence";calls=[]
        def run(*args):calls.append(True);return d.packet("CACHE_VALID_LOCAL_USER_ONLY")
        with patch.multiple(d,ROOT=self.root,MARKER=marker,CHILD_MARKER=self.root/"as-child",EVIDENCE=evidence),patch("platform.system",return_value="Linux"),patch("platform.release",return_value="microsoft"),patch.object(d,"dependencies",return_value=(ar,helper)),patch.object(d,"source_contract"),patch.object(d,"prior",return_value=d.AR_RECEIPT_SHA),patch.object(d,"run_child",side_effect=run),contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(d.cli(["--owner-approved-h2as-readonly-cache-assessment-once"]),0)
            before=marker.read_bytes()
            with self.assertRaises(d.Stop):d.parent()
        self.assertEqual(marker.read_bytes(),before);self.assertEqual(calls,[True])
        report=(evidence/"receipt.json").read_text()
        for private in (TOKEN,OWNER,str(self.root),"credentials.db","config_default"):
            self.assertNotIn(private,report+output.getvalue()+before.decode())
if __name__=="__main__":unittest.main()
