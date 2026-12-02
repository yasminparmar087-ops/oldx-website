"""A2O focused offline-only scope/JSON response-shape tests."""
import importlib.util
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

PATH=Path(__file__).with_name('step05-a2o-mediator-referrers-shape-readonly.py')
spec=importlib.util.spec_from_file_location('a2o',PATH)
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class A2OTests(unittest.TestCase):
    def doc(self, *, include=True, value=None):
        obj={'schemaVersion':2, 'mediaType':mod.INDEX}
        if include: obj['manifests']=value
        return json.dumps(obj).encode()
    def test_default_off_does_not_read(self):
        with patch.object(mod, 'read_one', side_effect=AssertionError('forbidden')):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(mod.main([]),2)
    def test_missing(self):
        self.assertEqual(mod.inspect_shape(self.doc(include=False))['manifests_shape'],'MISSING')
    def test_null(self):
        self.assertEqual(mod.inspect_shape(self.doc())['manifests_shape'],'NULL')
    def test_empty_list(self):
        x=mod.inspect_shape(self.doc(value=[]))
        self.assertEqual(x['manifests_shape'],'LIST')
        self.assertEqual(x['manifest_count'],'0')
    def test_oversized_list(self):
        x=mod.inspect_shape(self.doc(value=[{}]*201))
        self.assertEqual(x['manifest_count'],'GT_200')
    def test_object(self):
        self.assertEqual(mod.inspect_shape(self.doc(value={} ))['manifests_shape'],'OBJECT')
    def test_invalid_json_rejected(self):
        with self.assertRaises(mod.Stop): mod.inspect_shape(b'{oops')
    def test_exact_mediator_one_subject(self):
        self.assertEqual(mod.URL.count('/referrers/'),1)
        self.assertIn('oldx-c2-mediator-h2ah',mod.URL)
        self.assertIn('11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0',mod.URL)
    def test_mocked_result_not_claim_signature_pass(self):
        with patch.object(mod,'read_one',return_value=mod.inspect_shape(self.doc(value=[]))):
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(mod.main([mod.APPROVAL]),0)
        self.assertIn('A2O_SIGNATURE_AND_BUILD_PROVENANCE=UNVERIFIED',output.getvalue())
        self.assertNotIn('Authorization',output.getvalue())

if __name__=='__main__': unittest.main()
