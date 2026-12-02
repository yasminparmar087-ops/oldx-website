# Bajuto Step 05 — corrected A2J publication closed; next digest-specific security gate (2 Dec 2026)

## Frozen owner evidence; preserve the success

The owner-approved SHA-guarded publisher at `f40be980461052bdc7f48958895c1c7a30e47c75` completed on the root WSL host with `FOUR_PUBLISHED_SECURITY_HOLD`, source `ce36252695a94b06322d087255a8709d953f59b5`, production `OFF`. The publisher returned success only after the local exact ID, nonroot and default-OFF configuration guards plus tag / immutable digest / config-digest readbacks for all four roles. This is owner screenshot and publisher-result evidence, not independent SBOM, attestation or security-policy PASS. [Owner result](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7350942109).

A **separate, non-executable release evidence file** freezes the exact four current-source Linux/amd64 child refs: [`deployment/four-role/a2j-four-immutable-images-pinned-proposal.json`](../deployment/four-role/a2j-four-immutable-images-pinned-proposal.json). It is `executionAllowed:false`, `production:false`; it is NOT a Cloud Run apply target. The separate older H2AJ proposal contains November-source images and remains history only. Current `deployment/four-role/manifest.json` still retains `executionAllowed:false`, OFF roles and unrelated unknown hosted fields. Do not update the deployable manifest or make service names public from this evidence alone.

| Role | Private current-source Linux/amd64 child digest |
| --- | --- |
| Mediator | `sha256:11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0` |
| Gateway | `sha256:ca9dbf5fa1b27507ca5ad4110e7e3f3ad11000346c00fe502c5644d0afb55478` |
| Backend | `sha256:86dbc6eb814cce9ecd31780767026aefcc89c712efe50182cac9c27d6707f5ea` |
| Reader | `sha256:d0a60f94215234070eae1240fefe8f743492c5398e4a329695e7c0127bb3de7e` |

## No-repeat security boundary

A2J local builds and nonroot OFF tests **PASS** for all four. A2J publication **PASS** for all four. Both one-shot markers are consumed and preserved; do not rerun, reset, delete, rebuild, tag or push any image. Old H2AJ publication PASS was for materially **different** source; H2AK was consumed *partially* in an old Mediator scan/runtime attempt and is NOT a scan of these new four A2J images. Do not replay H2AK or reuse old Grype results as new A2J findings.

Only NEW next work: independent digest-bound SBOM and vulnerability review, attestation/provenance disposition, then separate hosted IAM/routing/config and OFF acceptance. No Cloud Run deploy, no Firebase synthetic user/data, no IAM changes and no public ingress. G2/G4/G8/security/hosted HOLD, production OFF.

## Immediate **read-only**, zero-mutation WSL preflight

Run once in the owner's existing `OLDX-Ubuntu-24.04` **root WSL shell**; this reads ONLY the saved success journal and installed program availability. No Docker invocation, network, registry, scanner, cloud, auth, package update or source mutation. It does **not** consume a new one-shot marker and is NOT a security scan.

```bash
python3 - <<'PY'
import json, os, re, shutil, stat
from pathlib import Path

expected = {
 "mediator": "sha256:11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0",
 "gateway": "sha256:ca9dbf5fa1b27507ca5ad4110e7e3f3ad11000346c00fe502c5644d0afb55478",
 "backend": "sha256:86dbc6eb814cce9ecd31780767026aefcc89c712efe50182cac9c27d6707f5ea",
 "reader": "sha256:d0a60f94215234070eae1240fefe8f743492c5398e4a329695e7c0127bb3de7e",
}
p = Path('/root/.oldx-step05-a2j-retained-publication-once-20261202')
try:
 assert os.geteuid() == 0
 st = p.lstat()
 assert stat.S_ISREG(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o600
 raw = p.read_bytes()
 assert 0 < len(raw) <= 30000
 records = [json.loads(x) for x in raw.splitlines() if x.strip()]
 assert len(records) == 10
 assert records[0].get('outcome') == 'CONSUMED'
 assert records[0].get('sourceRevision') == 'ce36252695a94b06322d087255a8709d953f59b5'
 assert re.fullmatch(r'a2j-ce36252695a9-[0-9a-f]{24}', records[0].get('tag',''))
 assert records[-1].get('outcome') == 'FOUR_PUBLISHED_SECURITY_HOLD'
 assert records[-1].get('digests') == expected
 for i, (role, digest) in enumerate(expected.items()):
  a, b = records[1 + 2*i:3 + 2*i]
  assert a.get('outcome') == 'ABOUT_TO_PUSH' and a.get('role') == role
  assert b.get('outcome') == 'DIGEST_AND_CONFIG_BOUND' and b.get('role') == role
  assert a.get('ref','').endswith(':' + records[0]['tag'])
  assert b.get('image','').endswith('@' + digest)
  assert re.fullmatch(r'sha256:[a-f0-9]{64}', b.get('localImageId',''))
  assert re.fullmatch(r'sha256:[a-f0-9]{64}', b.get('configDigest',''))
 print('A2J_JOURNAL_EXACT_FOUR_AND_SOURCE=PASS')
 for name in ('docker','grype','syft'):
  print(name.upper() + '_INSTALLED=' + ('YES' if shutil.which(name) else 'NO'))
 print('NEXT_STEP=NEW_DIGEST_ONLY_SECURITY_PLAN')
 print('CLOUD_MUTATION=NONE PRODUCTION=OFF')
except (AssertionError, OSError, ValueError, TypeError, KeyError) as ex:
 print('STOP_READ_ONLY_JOURNAL_UNVERIFIED=' + type(ex).__name__)
 raise SystemExit(2)
PY
```

## Next distinct, **separately authorized** security scan

- Verify the exact private journal-bound local aliases still resolve to the *same retained* A2J image IDs. No Docker pull or tag is needed. A published digest and local ID are different identifiers; preserve the journal's published child/config binding and do not claim a local-only scan is an independently re-downloaded registry scan.
- Inventory installed, trustworthy `syft` and `grype` only after the zero-mutation preflight. If Syft is absent, do **not** install a random binary; prepare a pinned verified installer or an existing scanner alternative under its own approval. If Grype database is stale/unavailable, report it rather than mark PASS.
- For each new digest exactly once, generate a *private* root-owned Syft JSON SBOM from the exact bound existing Docker image, scan that SBOM with Grype, record scanner version, DB date, package count, CRITICAL/HIGH/MEDIUM/LOW counts, full private report SHA256, source-to-OCI journal binding and explicit per-role outcome. Use `docker:` source for local image catalog, `sbom:` source for the same SBOM; do not silently pull from remote or scan mutable `latest` tags. Stop on first unknown/scan mismatch and preserve partial evidence with no automatic retry. A scanner report alone is NOT an independently signed build provenance or a risk waiver. See official [Syft SBOM guide](https://oss.anchore.com/docs/guides/sbom/getting-started/) and [Grype targets](https://oss.anchore.com/docs/guides/vulnerability/scan-targets/).
- After results, triage new applicable CVEs against the exact existing G2/G4/G8 decision register, record residuals and require explicit release/security disposition. Keep independent provenance/signature gate open unless separate verifiable attestation exists; `docker push --platform` does not itself prove an attestation.
- Only after exact image security review, independently scoped identity, secrets/trust numeric versions, internal route/DNS/egress/Invoker gates and distinct owner approval: private hosted default-OFF deployment and HTTP. Synthetic enabled seller/buyer checks are a further independent approval; production remains OFF.

## Not yet asserted

A2J local and publication PASS is **not** an image CVE clearance, fresh SBOM PASS, signed SLSA, complete Cloud Run IAM policy, end-to-end private routing, hosted acceptance or product launch GO. No new security scan, Syft/Grype command, registry read, Docker operation, Cloud mutation or broad old-test rerun was performed while writing this source-only release record.
