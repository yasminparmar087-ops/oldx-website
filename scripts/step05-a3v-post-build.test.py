"""Offline regressions for the consumed-job continuation."""
import base64
import gzip
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parent
RUNNER = runpy.run_path(str(ROOT / "step05-a3v-post-build.py"))
G = RUNNER["verify_journal"].__globals__
REPORT = runpy.run_path(str(ROOT / "step05-a3v-post-build-report.py"))


class PostBuildTests(unittest.TestCase):
    def test_journal_reuses_only_exact_success(self):
        recipe = json.loads(RUNNER["RECIPE"].read_bytes())
        job, child = RUNNER["JOB"], RUNNER["CHILD"]
        build = {"id": job, "status": "SUCCESS", "projectId": RUNNER["PROJECT"],
                 "serviceAccount": recipe["serviceAccount"], "images": recipe["images"],
                 "sourceProvenance": {"resolvedGitSource": recipe["source"]["gitSource"]},
                 "steps": [{**step, "status": "SUCCESS"} for step in recipe["steps"]],
                 "results": {"images": [{"name": recipe["images"][0], "digest": child}]}}
        entries = {
            1: {"phase": "MANAGED_MARKER_CONSUMED", "approval": RUNNER["APPROVAL"]},
            2: {"phase": "SUBMIT_INTENT", "requestSha256": RUNNER["RECIPE_SHA"]},
            4: {"phase": "SUBMIT_ACK", "job": job},
            5: {"phase": "BUILD_TERMINAL_RESPONSE", "build": build},
            6: {"phase": "BUILD_SMOKE_AND_PUBLICATION_REPORTED", "child": child},
            7: {"phase": "STOP_NO_RETRY", "reason": "REGISTRY_BLOB_REDIRECT_UNVERIFIED"},
        }
        with tempfile.TemporaryDirectory() as work, patch.dict(G, protected=lambda _: True):
            path = Path(work)
            read = lambda entry, *args, **kwargs: json.dumps(entries[int(entry.stem)]).encode()
            RUNNER["verify_journal"](path, recipe, read)
            build["results"]["images"][0]["digest"] = "sha256:" + "0" * 64
            with self.assertRaisesRegex(RUNNER["Stop"], "RECOVERY_BUILD_OUTPUT_UNVERIFIED"):
                RUNNER["verify_journal"](path, recipe, read)

    def test_registry_transport_never_follows_redirect(self):
        requests = []

        class Response:
            status = 307

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

        class Connection:
            def __init__(self, host, **_):
                self.host = host

            def request(self, method, path, *, headers):
                requests.append((self.host, method, path))

            def getresponse(self):
                return Response()

            def close(self):
                pass

        with patch.object(RUNNER["http"].client,
                          "HTTPSConnection", Connection):
            api = RUNNER["HTTP"]("synthetic")
            self.assertEqual(api.get(RUNNER["REGISTRY"], "/exact"), (307, b""))
            with self.assertRaisesRegex(RUNNER["Stop"], "REGISTRY_HOST_UNVERIFIED"):
                api.get("storage.example.invalid", "/exact")
        self.assertEqual(requests, [(RUNNER["REGISTRY"], "GET", "/exact")])

    def test_docker_archive_checks_both_config_layouts_and_rejects_wrong_bytes(self):
        config = b'{"test":true}'
        sha = RUNNER["digest"](config)
        for name in (f"{sha}.json", f"blobs/sha256/{sha}"):
            for contents in (config, b"wrong"):
                with self.subTest(name=name, contents=contents):
                    file = io.BytesIO()
                    with tarfile.open(fileobj=file, mode="w") as archive:
                        entry = tarfile.TarInfo(name)
                        entry.size = len(contents)
                        archive.addfile(entry, io.BytesIO(contents))
                    file.seek(0)
                    if contents == config:
                        self.assertEqual(RUNNER["archive_config"](file, "sha256:" + sha), config)
                    else:
                        with self.assertRaisesRegex(RUNNER["Stop"], "ARCHIVED_CONFIG_DIGEST_MISMATCH"):
                            RUNNER["archive_config"](file, "sha256:" + sha)

    def test_pinned_syft_metadata_and_grype_db_envelope(self):
        config = b'{"test":true}'
        config_id = "sha256:" + RUNNER["digest"](config)
        ref = RUNNER["REFERENCE"]
        sbom = {"artifacts": [{}], "descriptor": {"version": "1.57.1"},
                "source": {"metadata": {"userInput": ref, "imageID": config_id, "os": "linux",
                                        "architecture": "amd64", "config": base64.b64encode(config).decode()}}}
        built = datetime.now(timezone.utc).replace(microsecond=0)
        status = {"valid": True, "built": built.isoformat(), "schemaVersion": "v6.1.3"}
        scan = {"matches": [{"vulnerability": {"severity": "High"}}],
                "descriptor": {"version": "0.122.1", "db": {"status": status, "providers": {}}}}
        args = (json.dumps(sbom).encode(), json.dumps(scan).encode(), ref, config_id)
        self.assertEqual(RUNNER["scan_summary"](*args, (built, "6.1.3"))["severity"], {"High": 1})
        with self.assertRaisesRegex(RUNNER["Stop"], "SCAN_DB_CHANGED"):
            RUNNER["scan_summary"](*args, (built, "6.1.2"))

    def test_final_base_accepts_pinned_scanner_output_and_rejects_drift(self):
        verifier = runpy.run_path(str(ROOT / "step05-v2-verify-built-base.py"))
        policy = runpy.run_path(str(ROOT / "step05-a3v-managed-provenance.py"))
        request = json.loads((ROOT.parent / "deployment/four-role/v2-custom-base-final-request.json").read_bytes())
        reference = request["images"][0].rsplit(":", 1)[0] + "@sha256:" + "a" * 64
        config = b'{"test":true}'
        config_id = RUNNER["digest"](config)
        metadata = {"userInput": reference, "imageID": "sha256:" + config_id,
                    "os": "linux", "architecture": "amd64", "config": base64.b64encode(config).decode()}
        sbom = {"artifacts": [{}], "descriptor": {"name": "syft", "version": "1.57.1"},
                "source": {"metadata": metadata}}
        now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
        db = {"valid": True, "built": (now - timedelta(hours=48)).isoformat(), "schemaVersion": "v6.1.3"}
        scan = {"matches": [{"vulnerability": {"severity": "Medium"}}],
                "descriptor": {"name": "grype", "version": "0.122.1", "db": {"status": db}}}

        def verify(sbom, scan):
            verifier["verify_scans"](policy, json.dumps(sbom).encode(), json.dumps(scan).encode(),
                                     reference, config_id, now)

        verify(sbom, scan)
        with self.assertRaisesRegex(Exception, "SBOM_IDENTITY_UNVERIFIED"):
            verify({**sbom, "source": {"metadata": {**metadata, "imageID": "sha256:" + "b"*64}}}, scan)
        with self.assertRaisesRegex(Exception, "SBOM_CONFIG_MISMATCH"):
            verify({**sbom, "source": {"metadata": {**metadata, "config": "e30="}}}, scan)
        for severity in ("High", "Critical", "Unknown"):
            with self.subTest(severity=severity), self.assertRaisesRegex(ValueError, "UNRESOLVED_FINDING"):
                verify(sbom, {**scan, "matches": [{"vulnerability": {"severity": severity}}]})
        db["valid"] = False
        with self.assertRaisesRegex(ValueError, "SCANNER_OR_DB_CUSTODY"):
            verify(sbom, scan)
        db.update(valid=True, built=(now - timedelta(hours=48, seconds=1)).isoformat())
        with self.assertRaisesRegex(ValueError, "SCAN_DB_AGE_UNVERIFIED"):
            verify(sbom, scan)

    def test_owner_base_model_binds_one_staging_build_key_review_and_both_actions(self):
        verifier = runpy.run_path(str(ROOT / "step05-v2-verify-built-base.py"))
        policy = runpy.run_path(str(ROOT / "step05-a3v-managed-provenance.py"))
        sha = policy["digest"]
        build = {"id": verifier["OWNER_BUILD"], "projectId": "oldx-staging",
                 "serviceAccount": "projects/oldx-staging/serviceAccounts/oldx-step04-build@oldx-staging.iam.gserviceaccount.com"}
        ref = "asia-south1-docker.pkg.dev/oldx-staging/example/base@sha256:" + "a" * 64
        key, ack, request = ("b" * 64, "c" * 64, "d" * 64)
        records = {name: b"synthetic test input" for name in verifier["OWNER_EVIDENCE"].values()}

        def put(name, value):
            records[name] = json.dumps(value).encode()
            return sha(records[name])

        for name, permission, target in (
            ("token", "iam.serviceAccounts.getAccessToken", build["serviceAccount"]),
            ("occurrence", "containeranalysis.occurrences.create", "projects/oldx-staging"),
        ):
            records[f"{name}-audit.json"] = b'[{"syntheticTest":true}]'
            put(f"{name}-attribution.json", {
                "buildId": build["id"], "child": ref, "actor": verifier["SERVICE_AGENT"],
                "permission": permission, "target": target, "disposition": "ATTRIBUTED_SUCCESS",
                "auditEvidenceSha256": sha(records[f"{name}-audit.json"]),
            })
        review = put("owner-evidence-review.json", {
            "buildId": build["id"], "child": ref, "technicalReviewer": "ChatGPT",
            **{field: sha(records[name]) for field, name in verifier["OWNER_EVIDENCE"].items()},
        })
        approval = put("owner-verification-approval.json", {
            "policy": verifier["OWNER_POLICY"], "policyApprovalComment": "7583358762",
            "accountableOwner": "Yasmin Parmar", "project": "oldx-staging", "buildId": build["id"],
            "child": ref, "requestSha256": request, "buildAckSha256": ack,
            "ownerReceiptKeySha256": key, "keyPurpose": "Step05 private staging base receipt only",
            "dedicatedOwnerCustodyVerified": True, "commonOwnerControlRiskAccepted": True,
            "independentThirdPartyVerification": False, "evidenceReviewSha256": review,
        })

        def verify(**changes):
            args = dict(policy=policy, load=lambda name, *args: records[name], approval_pin=approval,
                        key_pin=key, ack_pin=ack, build=build, request_sha=request, reference=ref)
            return verifier["owner_receipt_fields"](**{**args, **changes})

        self.assertEqual(verify(), {
            "verificationModel": verifier["OWNER_POLICY"], "ownerApprovalSha256": approval,
            "evidenceReviewSha256": review, "independentThirdPartyVerification": False,
        })
        for changes in ({"key_pin": ack}, {"ack_pin": key}, {"reference": ref + "0"},
                        {"build": {**build, "projectId": "oldx-production"}},
                        {"build": {**build, "id": "wrong-build"}}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "OWNER_VERIFICATION_SCOPE"):
                verify(**changes)
        with self.assertRaisesRegex(ValueError, "OWNER_APPROVAL_PIN"):
            verify(approval_pin=request)
        for name in ("ai-technical-review.md", "token-audit.json", "occurrence-audit.json"):
            original = records[name]
            records[name] = b"changed"
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "OWNER_EVIDENCE_REVIEW_BINDING|OWNER_PAB_ACTION_ATTRIBUTION"):
                verify()
            records[name] = original

    def test_final_base_accepts_only_verified_docker_id_forms(self):
        collector = runpy.run_path(str(ROOT / "step05-v2-collect-final-base.py"))
        config = "sha256:" + "a" * 64
        media = "application/vnd.docker.distribution.manifest.v2+json"
        raw = json.dumps({"mediaType": media, "config": {"digest": config}}).encode()
        child = "sha256:" + RUNNER["digest"](raw)
        reference = "asia-south1-docker.pkg.dev/oldx-staging/example/base@" + child
        identity = {"RepoDigests": [reference], "Os": "linux", "Architecture": "amd64"}
        descriptor = {"digest": child, "mediaType": media, "size": len(raw)}

        def check(**fields):
            return collector["local_image_identity"]([{**identity, **fields}], reference, raw, json.loads)

        self.assertEqual(check(Id=config), "CONFIG_ID")
        self.assertEqual(check(Id=child, Descriptor=descriptor), "MANIFEST_ID")
        for fields, reason in (
            ({"Id": child}, "LOCAL_MANIFEST_DESCRIPTOR"),
            ({"Id": child, "Descriptor": {**descriptor, "size": len(raw) + 1}}, "LOCAL_MANIFEST_DESCRIPTOR"),
            ({"Id": child, "Descriptor": {**descriptor, "mediaType": "index"}}, "LOCAL_MANIFEST_DESCRIPTOR"),
            ({"Id": child, "Descriptor": {**descriptor, "digest": config}}, "LOCAL_MANIFEST_DESCRIPTOR"),
            ({"Id": "sha256:" + "b" * 64, "Descriptor": descriptor}, "LOCAL_DIGEST_CUSTODY"),
            ({"Id": child, "Descriptor": descriptor, "RepoDigests": []}, "LOCAL_DIGEST_CUSTODY"),
            ({"Id": config, "Architecture": "arm64"}, "LOCAL_DIGEST_CUSTODY"),
        ):
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, reason):
                check(**fields)

    def test_archive_scan_checks_config_ordered_layers_and_truthful_source(self):
        verifier = runpy.run_path(str(ROOT / "step05-v2-verify-built-base.py"))
        policy = runpy.run_path(str(ROOT / "step05-a3v-managed-provenance.py"))
        sha = policy["digest"]
        raw_layers = [b"first test layer", b"second test layer"]
        config = json.dumps({"rootfs": {"diff_ids": ["sha256:" + sha(raw) for raw in raw_layers]}}).encode()
        config_id = sha(config)
        reference = "asia-south1-docker.pkg.dev/oldx-staging/example/base@sha256:" + "a" * 64

        def write_archive(path, *, layers=None, config_data=config, order=None):
            paths = ["blob-1.tar", "blob-2.tar"]
            manifest = [{"Config": "config.json", "Layers": order or paths}]
            with tarfile.open(path, "w") as archive:
                for name, raw in zip(["manifest.json", "config.json", *paths],
                                     [json.dumps(manifest).encode(), config_data,
                                      *(layers or [raw_layers[0], gzip.compress(raw_layers[1])])]):
                    item = tarfile.TarInfo(name)
                    item.size = len(raw)
                    archive.addfile(item, io.BytesIO(raw))
            path.chmod(0o600)

        with tempfile.TemporaryDirectory() as work:
            archive = Path(work) / "image.tar"
            write_archive(archive)
            self.assertEqual(verifier["archive_custody"](archive, config_id, policy["decode"]),
                             (config, sha(archive.read_bytes())))
            archive_sha = sha(archive.read_bytes())
            for changes, reason in (({"config_data": b"{}"}, "SCAN_ARCHIVE_CONFIG"),
                                    ({"layers": [b"tampered", raw_layers[1]]}, "SCAN_ARCHIVE_LAYER_DIFFID"),
                                    ({"order": ["blob-2.tar", "blob-1.tar"]}, "SCAN_ARCHIVE_LAYER_DIFFID")):
                with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, reason):
                    write_archive(archive, **changes)
                    verifier["archive_custody"](archive, config_id, policy["decode"])

        path = "/var/tmp/oldx-pinned-scan-approved/image.tar"
        metadata = {"userInput": path, "imageID": "sha256:" + config_id, "os": "linux",
                    "architecture": "amd64", "config": base64.b64encode(config).decode()}
        sbom = {"artifacts": [{}], "descriptor": {"name": "syft", "version": "1.57.1"},
                "source": {"metadata": metadata}}
        raw = json.dumps(sbom).encode()
        now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
        grype = json.dumps({"matches": [], "descriptor": {"name": "grype", "version": "0.122.1",
                           "db": {"status": {"valid": True, "built": now.isoformat(), "schemaVersion": "v6.1.3"}}}}).encode()
        record = {"child": reference, "configSha256": config_id, "archiveSha256": archive_sha,
                  "sourcePath": path, "sbomSha256": sha(raw)}
        verifier["verify_scans"](policy, raw, grype, reference, config_id, now,
                                 archive_record=record, archive_sha=archive_sha)
        with self.assertRaisesRegex(ValueError, "SBOM_ARCHIVE_CUSTODY"):
            verifier["verify_scans"](policy, raw, grype, reference, config_id, now,
                                     archive_record=record, archive_sha="0" * 64)
        metadata["userInput"] = "docker:" + reference
        forged = json.dumps(sbom).encode()
        with self.assertRaisesRegex(ValueError, "SBOM_ARCHIVE_INPUT"):
            verifier["verify_scans"](policy, forged, grype, reference, config_id, now,
                                     archive_record={**record, "sbomSha256": sha(forged)}, archive_sha=archive_sha)

    def test_base_inventory_applies_whiteouts_without_excluding_real_container_paths(self):
        reconcile = runpy.run_path(str(ROOT / "step05-v2-reconcile-final-base.py"))
        collector = runpy.run_path(str(ROOT / "step05-v2-collect-final-base.py"))

        def layer(entries):
            file = io.BytesIO()
            with tarfile.open(fileobj=file, mode="w") as tar:
                for path, payload in entries:
                    item = tarfile.TarInfo(path)
                    item.size = len(payload)
                    tar.addfile(item, io.BytesIO(payload))
            return file.getvalue()

        first = layer([("nodejs/old", b"lower"), ("etc/hosts", b"actually shipped"),
                       ("etc/removed", b"lower")])
        second = gzip.compress(layer([("nodejs/.wh..wh..opq", b""), ("nodejs/bin/node", b"node"),
                                      ("etc/.wh.removed", b"")]))
        with tempfile.TemporaryDirectory() as work:
            image = Path(work) / "image.tar"
            with tarfile.open(image, "w") as tar:
                for name, data in (
                    ("manifest.json", b'[{"Layers":["one","two"]}]'), ("one", first), ("two", second),
                ):
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    tar.addfile(item, io.BytesIO(data))
            files, whiteouts = reconcile["image_files"](image, json.loads, collector["safe_path"])
        self.assertEqual(set(files), {"etc/hosts", "nodejs/bin/node"})
        self.assertEqual(whiteouts, ["nodejs/.wh..wh..opq", "etc/.wh.removed"])

    def test_base_sbom_supplement_keeps_raw_source_and_binds_locked_file_ownership(self):
        verifier = runpy.run_path(str(ROOT / "step05-v2-verify-built-base.py"))
        policy = runpy.run_path(str(ROOT / "step05-a3v-managed-provenance.py"))
        digest = "b" * 64
        original = {"source": {"type": "image", "metadata": {"userInput": "/private/image.tar"}},
                    "distro": {}, "artifacts": [{"id": "original", "type": "binary", "name": "node"}]}
        raw = json.dumps(original).encode()
        closure = {"stable": {"codename": "trixie"}, "runtimePackages": ["libfixture"],
                   "packages": {"libfixture": {"Version": "1:2.0-1", "Architecture": "amd64", "SHA256": digest}}}
        record = {"sbomSha256": policy["digest"](raw),
                  "packages": {"libfixture": {"debSha256": digest, "version": "1:2.0-1",
                                              "architecture": "amd64", "source": "fixture",
                                              "sourceVersion": "1:2.0-1"}},
                  "files": [{"source": "libfixture", "path": "/usr/lib/fixture.so", "kind": "sha256",
                             "value": "c" * 64}]}
        fixed, added = verifier["supplemented_scan_sbom"](policy, raw, record, closure)
        self.assertEqual(added, ["libfixture"])
        result = json.loads(fixed)
        self.assertEqual(result["source"], original["source"])
        self.assertEqual(result["artifacts"][0], original["artifacts"][0])
        self.assertEqual(result["artifacts"][1]["metadata"]["files"][0]["digest"]["value"], "c" * 64)
        record["packages"]["libfixture"]["debSha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "SUPPLEMENT_PACKAGE_PIN"):
            verifier["supplemented_scan_sbom"](policy, raw, record, closure)

    def test_corrected_pab_disposition_requires_exact_evidence_and_successful_correlation(self):
        verifier = runpy.run_path(str(ROOT / "step05-v2-verify-built-base.py"))
        policy = runpy.run_path(str(ROOT / "step05-a3v-managed-provenance.py"))
        check = verifier["candidate_pab_disposition"]
        encode = lambda obj: json.dumps(obj, sort_keys=True).encode()
        files = {name: name.encode() for name, _ in verifier["PAB_INPUTS"].values()}
        pins = {key: (name, policy["digest"](files[name]))
                for key, (name, _) in verifier["PAB_INPUTS"].items()}
        start, finish = verifier["PAB_WINDOW"]
        ref, build_id = verifier["RISK_IMAGE"], verifier["OWNER_BUILD"]
        field = "occurrence-audit-corrected.json"
        args = dict(scope=verifier["RISK_SCOPE"], build={"id": build_id, "projectId": "oldx-staging"},
                    reference=ref, now=datetime.fromisoformat(verifier["PAB_START"]))
        row = {"logName": "projects/oldx-staging/logs/cloudaudit.googleapis.com%2Fdata_access",
               "timestamp": start, "insertId": "exact-event", "protoPayload": {
                   "serviceName": "containeranalysis.googleapis.com",
                   "methodName": "grafeas.v1.Grafeas.CreateOccurrence",
                   "authenticationInfo": {"principalEmail": verifier["SERVICE_AGENT"]},
                   "authorizationInfo": [{"permission": "containeranalysis.occurrences.create", "granted": True}],
                   "request": {"occurrence": {"resourceUri": ref}},
                   "metadata": {"buildId": build_id}}}
        with patch.dict(check.__globals__, PAB_INPUTS=pins):
            files[field] = b"[]"
            outcome = check(policy, files.__getitem__, **args)
            self.assertEqual(outcome["tokenAttribution"], "UNATTRIBUTED")
            self.assertEqual(outcome["occurrenceAttribution"], "UNATTRIBUTED")
            self.assertEqual(outcome["correctedOccurrenceAuditSha256"], policy["digest"](b"[]"))
            for override, reason in (
                ({"reference": ref + "0"}, "PAB_CANDIDATE_SCOPE"),
                ({"scope": "staging-enabled"}, "PAB_CANDIDATE_SCOPE"),
                ({"now": datetime.fromisoformat(verifier["RISK_END"])}, "PAB_APPROVAL_WINDOW"),
            ):
                with self.subTest(override=override), self.assertRaisesRegex(ValueError, reason):
                    check(policy, files.__getitem__, **{**args, **override})
            files["token-audit.json"] = b"modified"
            with self.assertRaisesRegex(ValueError, "PAB_RETAINED_EVIDENCE_PIN"):
                check(policy, files.__getitem__, **args)
            files["token-audit.json"] = b"token-audit.json"
            files[field] = encode([row])
            self.assertEqual(check(policy, files.__getitem__, **args)["occurrenceAttribution"], "ATTRIBUTED_SUCCESS")
            for payload_change in ({"status": {"code": 7}}, {"metadata": {}},
                                   {"authenticationInfo": {"principalEmail": "other"}},
                                   {"request": {"occurrence": {"resourceUri": "other"}}}):
                mismatched = {**row, "protoPayload": {**row["protoPayload"], **payload_change}}
                files[field] = encode([mismatched])
                self.assertEqual(check(policy, files.__getitem__, **args)["occurrenceAttribution"], "UNATTRIBUTED")
            for rows, reason in (([row]*11, "SHAPE"), ([row]*2, "DUPLICATE"),
                                 ([{**row, "timestamp": "2026-12-10T12:29:33Z"}], "OUTSIDE_SCOPE"),
                                 ([{**row, "logName": "other"}], "AUDIT_LOG")):
                with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                    verifier["corrected_occurrence_matches"](policy, encode(rows))
            self.assertEqual(verifier["corrected_occurrence_matches"](policy, encode([{**row, "timestamp": finish}])),
                             [{**row, "timestamp": finish}])

    def test_candidate_risk_accepts_only_exact_scope_window_and_finding_rows(self):
        verifier = runpy.run_path(str(ROOT / "step05-v2-verify-built-base.py"))
        policy = runpy.run_path(str(ROOT / "step05-a3v-managed-provenance.py"))
        check = verifier["candidate_risk_disposition"]
        digest = policy["digest"]
        high = [{"vulnerability": {"id": cve, "severity": "High"},
                 "artifact": {"name": name, "version": version}}
                for cve, name, version in verifier["RISK_HIGH_ROWS"]]
        other = [{"vulnerability": {"severity": severity}}
                 for severity, count in verifier["RISK_TOTALS"].items() if severity != "High"
                 for _ in range(count)]
        encode = lambda obj: json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
        sbom, scan = b"synthetic test SBOM", encode({"matches": high + other})
        begin = datetime.fromisoformat(verifier["RISK_START"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(verifier["RISK_END"].replace("Z", "+00:00"))
        base = dict(scope=verifier["RISK_SCOPE"], build_id=verifier["OWNER_BUILD"],
                    reference=verifier["RISK_IMAGE"], config_id=verifier["RISK_CONFIG"],
                    sbom_raw=sbom, grype_raw=scan, now=begin)

        with patch.dict(check.__globals__, RISK_SBOM=digest(sbom), RISK_SCAN=digest(scan),
                        RISK_HIGH=digest(encode(high))):
            result = check(policy, **base)
            self.assertEqual(result["ownerApprovalComment"], "7589462843")
            self.assertEqual(result["findingCounts"]["High"], 10)
            for override, reason in (
                ({"scope": "private-enabled-staging"}, "RISK_APPROVAL_SCOPE"),
                ({"build_id": "different-build"}, "RISK_APPROVAL_SCOPE"),
                ({"now": end}, "RISK_APPROVAL_WINDOW"),
                ({"now": begin - timedelta(seconds=1)}, "RISK_APPROVAL_WINDOW"),
                ({"reference": base["reference"] + "0"}, "RISK_CANDIDATE_IDENTITY"),
                ({"config_id": "0" * 64}, "RISK_CANDIDATE_IDENTITY"),
                ({"sbom_raw": sbom + b"!"}, "RISK_SCAN_BYTES"),
                ({"grype_raw": scan + b" "}, "RISK_SCAN_BYTES"),
            ):
                with self.subTest(override=override), self.assertRaisesRegex(ValueError, reason):
                    check(policy, **{**base, **override})
            wrong_file = {**high[0], "artifact": {**high[0]["artifact"], "locations": [{"path": "/different"}]}}
            altered_rows = encode({"matches": [wrong_file, *high[1:], *other]})
            critical = {"vulnerability": {"severity": "Critical"}}
            altered_severity = encode({"matches": [*high, critical, *other[1:]]})
            for wrong, reason in ((altered_rows, "RISK_EXACT_HIGH_ROWS"),
                                  (altered_severity, "RISK_FINDING_COUNTS")):
                with patch.dict(check.__globals__, RISK_SCAN=digest(wrong)), self.assertRaisesRegex(ValueError, reason):
                    check(policy, **{**base, "grype_raw": wrong})

    def test_automatic_reporting_uses_existing_outbox_and_rejects_raw_payload(self):
        ns = REPORT["load_reporter"](RUNNER["BASE_REPORTER"].read_bytes())
        validate = REPORT["validate"]
        with patch.dict(validate.__globals__, ns=ns, core_validate=ns["validate"]):
            ns.update(validate=validate, comment=REPORT["comment"])
            receipt = {"schema": "oldx.task36.report.v1", "event_id": str(uuid.uuid4()),
                       "stage": "A3V_POST_BUILD", "origin": "ACTUAL_LOCAL", "status": "HOLD",
                       "exit_code": 1, "phase": "IMAGE_CUSTODY", "reason": "ARCHIVED_CONFIG_DIGEST_MISMATCH"}
            self.assertEqual(validate(receipt), receipt)
            with self.assertRaises(ValueError):
                validate({**receipt, "reason": "https://storage.example/?token=private"})
            calls = []

            def api(args, payload=None):
                calls.append(args)
                if payload is None:
                    return b"synthetic"
                return json.dumps({"id": 123, **json.loads(payload), "user": {"login": "synthetic"}}).encode()

            with tempfile.TemporaryDirectory() as work:
                path = Path(work) / (receipt["event_id"] + ".json")
                self.assertEqual(ns["handle"](path, receipt, api, reconcile=False), "SENT")
                self.assertEqual(ns["handle"](path, receipt, api, reconcile=False), "ALREADY_SENT")
            self.assertEqual(len(calls), 2)
            self.assertIn(RUNNER["CHILD"], REPORT["comment"](receipt))


if __name__ == "__main__":
    unittest.main()
