"""A2N offline tests: no gcloud, HTTP, Docker, Cloud or registry invocation."""
import io
import json
import urllib.error
from contextlib import redirect_stdout
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

mod = runpy.run_path(str(Path(__file__).with_name("step05-a2n-four-referrers-readonly.py")))
Stop = mod["Stop"]

class SourceOnlyTests(unittest.TestCase):
    def obj(self, descriptors):
        return json.dumps({"schemaVersion": 2, "mediaType": mod["INDEX_MEDIA"],
                           "manifests": descriptors}).encode()
    def desc(self, typ="application/vnd.dev.sigstore.bundle.v0.3+json"):
        return {"mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:" + "a" * 64, "artifactType": typ}
    def test_default_off_no_token_request(self):
        main = mod["main"]
        with patch.dict(main.__globals__, {"acquire_token": lambda: self.fail("auth called")}):
            self.assertEqual(main([]), 2)
    def test_exact_four_published_subjects(self):
        self.assertEqual(set(mod["CHILDREN"]), {"mediator","gateway","backend","reader"})
        self.assertEqual(len(set(v[1] for v in mod["CHILDREN"].values())), 4)
        for _, dgst in mod["CHILDREN"].values():
            self.assertTrue(mod["DIGEST"].fullmatch("sha256:"+dgst))
    def test_empty_index_not_claimed_proven(self):
        self.assertEqual(mod["summarize_index"](self.obj([]))[0], 0)
    def test_signature_type_is_only_hint(self):
        count, summary = mod["summarize_index"](self.obj([self.desc()]))
        self.assertEqual(count, 1)
        self.assertEqual(summary["signature_hints"], 1)
    def test_bad_digest_rejected(self):
        with self.assertRaises(Stop):
            mod["summarize_index"](self.obj([dict(self.desc(), digest="sha256:bad")]))
    def test_unknown_media_type_rejected(self):
        bad = json.dumps({"schemaVersion":2,"mediaType":"wrong", "manifests":[]}).encode()
        with self.assertRaises(Stop):
            mod["summarize_index"](bad)
    def test_four_known_https_gets_only_and_not_verified(self):
        observed = []
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *_): return False
            def read(self, n): return self_doc
        class Opener:
            def open(self, request, timeout):
                observed.append((request.full_url, request.get_method(), timeout))
                return Response()
        self_doc = self.obj([])
        main = mod["main"]
        with patch.dict(main.__globals__, {"acquire_token":lambda: "synthetic-private-token"}), \
             patch.object(mod["urllib"].request, "build_opener", return_value=Opener()), \
             redirect_stdout(io.StringIO()) as out:
            result = main([mod["APPROVAL"]])
        self.assertEqual(result, 0)
        self.assertEqual(len(observed), 4)
        self.assertTrue(all(url.startswith("https://asia-south1-docker.pkg.dev/v2/oldx-staging/oldx-staging-images/") for url,_,_ in observed))
        self.assertTrue(all(method == "GET" and timeout == 30 for _,method,timeout in observed))
        self.assertIn("A2N_SIGNATURE_AND_BUILD_PROVENANCE=NOT_VERIFIED", out.getvalue())
        self.assertNotIn("synthetic-private-token", out.getvalue())

    def test_auth_error_fails_closed_without_raw_response(self):
        class Opener:
            def open(self, request, timeout):
                raise urllib.error.HTTPError(request.full_url, 403, "sensitive", None, None)
        main = mod["main"]
        with patch.dict(main.__globals__, {"acquire_token":lambda: "synthetic-private-token"}), \
             patch.object(mod["urllib"].request, "build_opener", return_value=Opener()), \
             redirect_stdout(io.StringIO()) as out:
            result = main([mod["APPROVAL"]])
        self.assertEqual(result, 2)
        self.assertIn("REGISTRY_AUTH_DENIED_HTTP_403", out.getvalue())
        self.assertNotIn("sensitive", out.getvalue())

    def test_redirect_denied(self):
        self.assertIsNone(mod["NoRedirect"]().redirect_request(None,None,302,"",{},"https://evil.example"))

if __name__ == "__main__":
    unittest.main()
