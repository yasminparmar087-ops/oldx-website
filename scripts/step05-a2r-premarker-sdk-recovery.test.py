"""A2R pre-marker SDK recovery: NEW minimal offline tests, no Cloud access."""
import importlib.util
import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

F=Path(__file__).with_name('step05-a2r-deployer-four-sa-readonly.py')
spec=importlib.util.spec_from_file_location('a2r_recovery',F)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class A2RNewPremarkerRecoveryTests(unittest.TestCase):
    def test_sdk_env_ignores_absent_bundled_interpreter_and_stale_override(self):
        self.assertFalse(hasattr(m,'PY'))
        with patch.dict(m.os.environ, {'CLOUDSDK_PYTHON':'/missing/bundledpythonunix/bin/python3'}):
            env=m.sdk_env()
        self.assertNotIn('CLOUDSDK_PYTHON',env)
        self.assertEqual(env['CLOUDSDK_CONFIG'],str(m.CONFIG))
        self.assertEqual(env['HOME'],'/root')
    def test_preflight_does_not_require_bundled_python(self):
        class Fake:
            def __init__(self,**kw):
                self.kw=kw
            def __getattr__(self,name):
                if name=='stat':
                    return lambda: SimpleNamespace(st_uid=0)
                return lambda: self.kw.get(name,False)
        root=Fake(is_dir=True)
        cli=Fake(is_file=True)
        cfg=Fake(is_dir=True)
        mark=Fake()
        with (patch.object(m,'SDK_ROOT',root),patch.object(m,'CLI',cli),
              patch.object(m,'CONFIG',cfg),patch.object(m,'MARK',mark),
              patch.object(m,'trusted_file',return_value=None),
              patch.object(m.os,'geteuid',return_value=0),
              patch.object(m.os,'access',return_value=True),
              patch.object(m.platform,'system',return_value='Linux'),
              patch.object(m.platform,'release',return_value='microsoft-standard'),
              patch.dict(m.os.environ,{'WSL_DISTRO_NAME':'OLDX-Ubuntu-24.04'})):
            self.assertIsNone(m.preflight())
    def test_one_pinned_owner_auth_call_only(self):
        calls=[]
        def fake(args,timeout=30):
            calls.append((args,timeout))
            return 'a'*52
        with patch.object(m,'sdk_call',side_effect=fake):
            self.assertEqual(m.owner_token(),'a'*52)
        self.assertEqual(calls,[
          (['--quiet','--project=oldx-staging',
            '--account=yasminparmar087@gmail.com',
            'auth','print-access-token'],45)])
    def test_bad_token_fails_without_cloud(self):
        with patch.object(m,'sdk_call',return_value='invalid'):
            with self.assertRaises(m.Stop):
                m.owner_token()

if __name__=='__main__':
    unittest.main()
