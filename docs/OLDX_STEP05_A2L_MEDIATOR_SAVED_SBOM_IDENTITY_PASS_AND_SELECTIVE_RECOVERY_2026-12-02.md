# OLDX / Bajuto Step05 A2L — Mediator saved SBOM bound; selective remaining scans (2 Dec 2026)

## Owner actual evidence at 22:09 IST

Owner root WSL read-only screenshot: saved Mediator SBOM SHA256 PASS (`56c52cbf1a36cca58b59d41eb04cf58b35b0d7758b3b8d8ce3d464f2e6bf0c4d`), 86 packages, native Syft `source.metadata` keys `architecture,config,imageID,imageSize,labels,layers,manifest,manifestDigest,mediaType,os,repoDigests,tags,userInput`. Compared with original one-shot A2J publisher journal: `SOURCE_TAG_MATCH=True`, `SOURCE_IMAGE_ID_MATCH=True`, `PUBLISHED_CHILD_DIGEST_MATCH=False`, `SAVED_MEDIATOR_SBOM_IDENTITY=PASS`; no write, rescan or Cloud mutation. The metadata's local manifest digest is not automatically the published child manifest digest; the separate publisher journal had bound remote child manifest and config to retained local image. Do not equate raw local manifest and registry child digests or claim independent registry rescan/provenance.

## Exact no-repeat status

`A2K` first attempt was consumed and STOPped following completed Mediator Syft SBOM due to wrong JSON path `source.target.userInput`, not bad Syft output. Original A2K journal has `CONSUMED, START(mediator)` only. No Mediator Grype scan, and no Gateway/Backend/Reader SBOM/Grype scans in this A2K attempt. DO NOT invoke consumed A2K script, do not delete old markers, do not regenerate Mediator SBOM, do not rebuild/push any image.

Next selective A2L must reuse the existing exact Mediator SBOM bytes and run one Grype analysis on them; it may generate new Syft+Grype only for Gateway, Backend, Reader, with exact original A2J source and child digest/local tags+IDs, default-OFF/nonroot image inspection, protected binaries, per-role fsynced progress, private root-only reports, new separate marker before first scanner, and no scanner/Cloud execution before an explicit finite owner consent. A2L source-only preparation is permitted but not a scan execution. Fail closed and never automatically repeat a consumed step.

Independent signed build provenance, G2/G4/G8 remaining CVE policy, staging hosted enablement and production all remain HOLD / OFF. A2J four builds, OFF local tests and four image publication remain PASS / no-repeat.

## Owner decision — 2 Dec 2026 ~22:14 IST (Task 33 continuation)

Owner replied `manjuri chhe` after the A2L selective recovery proposal. **Approved exactly one owner-local A2L run**: reuse already hash-verified Mediator SBOM without repeating Mediator Syft; Grype only on saved Mediator SBOM; new Syft+Grype for Gateway, Backend and Reader; retain separate consumed A2L one-shot marker and private per-role scan evidence. Run nine NEW focused offline tests and syntax/hash checks before entering the one-shot scan. Do not repeat A2J build/push, consumed A2K or completed Mediator Syft; no automatic retry on any partial/consumed A2L attempt. No cloud, IAM, Firebase, hosted, or production enablement approved. Current state **A2L_APPROVED_OWNER_WSL_EXECUTION_PENDING**, not scan PASS. Runner Git blob `9c0976b7a17cd9c1727967cbd2a17006b07191b7`; test blob `40fbfeb444c045537319d5c52b39edc932359327`; pinned source revision `1653481aed6a1fdc3c682330534f15f6ff0b2284`. G2/G4/G8/independent provenance/hosted HOLD, production OFF.

## 2 Dec 2026 22:22 IST — Owner screenshot: A2L selective run ACTUAL SUCCESS; scans completed, risk review pending

Owner's WSL root screenshot shows `A2L_GITHUB_SOURCE_HASHES=PASS`, `A2L_PYTHON_SYNTAX=PASS`, nine focused offline tests `Ran 9 tests ... OK`, `A2L_FOCUSED_TESTS=PASS`, then these four fresh A2J-image-local security report summaries:

| Role | Syft packages | Grype matches | HIGH | CRITICAL |
| --- | ---: | ---: | ---: | ---: |
| mediator | 86 | 57 | 18 | 0 |
| gateway | 16 | 57 | 18 | 0 |
| backend | 202 | 57 | 18 | 0 |
| reader | 16 | 57 | 18 | 0 |

Terminal ends with `A2L_RESULT=REUSED_MEDIATOR_SBOM_FOUR_GRYPE_THREE_NEW_SYFT_COMPLETE_SECURITY_HOLD`, `CLOUD_ACTIONS=NONE PRODUCTION=OFF`, `A2L_COMMAND_EXIT_SUCCESS`, shell prompt returned. Intermediate `DEFAULT_OFF_EXPLICIT_A2L_OWNER_APPROVAL_REQUIRED` comes from offline test of guard; not an execution failure. This is **owner terminal screenshot evidence**, not an independent reading of all private per-role files. Existing saved Mediator SBOM was reused; all four Grype analyses completed; the other three new Syft outputs completed. **A2L consumed SUCCESS — DO NOT EXECUTE IT AGAIN**, do not remove any A2K/A2L markers or repeat build/push/scan.

Crucial caveat: identical counts (57 matches, 18 HIGH, 0 CRITICAL) across four packages counts (86, 16, 202, 16) require a **read-only comparison of saved `/root/oldx-step05-a2l-selective-new-a2j-scan-evidence-20261202/{role}.grype.json` report IDs, affected packages and database metadata** before any vulnerability/risk disposition. Report counts alone are not policy/security PASS or independent provenance proof. Next action only local file READ of existing reports/journal; no Grype/Syft/Docker/Cloud action or retry. G2/G4/G8, provenance, hosted and production HOLD/OFF; Step05 ACTIVE/NOT COMPLETE.

## 2 Dec 2026 ~22:26 IST — Owner A2L saved Grype four-role READ-ONLY comparison ACTUAL PASS; 18 HIGH common signatures

Owner root WSL screenshot executed the prior read-only Python comparison on the four **already-saved** A2L Grype JSON reports; no Syft/Grype/Docker/Cloud runs. Each report shows 57 total Grype matches and 18 HIGH, and `ALL_FINDING_SIGNATURES_EQUAL=True`, `HIGH_SIGNATURES_EQUAL=True`, `SHARED_UNIQUE_HIGH_FINDINGS=18`, `{MEDIATOR,GATEWAY,BACKEND,READER}_ROLE_ONLY_HIGH=0`. These comparisons mean equality of the **(CVE ID, severity, artifact name, artifact version)** tuples; NOT bytewise equality of reports or verified common-layer provenance. Report file SHA256 prefixes differ (mediator `b55226fd0069c832`, gateway `193d0e0f2131fe0d`, backend `4fb3da6741c58cf9`, reader `72689a3184d669ef`). Script printed `DB_SCHEMA=None DB_BUILT=None` from a narrow field lookup; earlier Grype report parser required nonempty `descriptor.db`, so **do not infer database missing or invalid**. Scanned packages 86/16/202/16 and four Grype reports already completed; no repeat.

**18 HIGH package-version signatures represent 12 distinct CVE IDs** in screenshot, all shared by role: `CVE-2026-102010` (gcc-14-base/libgcc-s1/libgomp1/libstdc++6), `CVE-2026-107493`, `107494`, `107496`, `121482`, `124709`, `84786`, `88823`, `95691`, `95692` (libssl3t64), `CVE-2026-84243` (libc6), and `CVE-2026-95619` (four gcc packages). Screenshot values: gcc-14 `14.2.0-19`, libssl3t64 `3.5.9-1~deb13u1`, libc6 `2.41-12+deb13u5`. The CVE count is *not* 18 separate IDs or 72 independent root causes. No G2/G4/G8/security/provenance clearance, hosted or production change. A2L is complete/consumed, do not rerun.

**Next only** one local read-only triage of saved Grype reports' actual `descriptor.db` key names, vulnerability `fix.state`/`fix.versions`, and CVE-by-source-package classification, followed by targeted Debian official source tracking / remediation decisions. Do not repeat scans or builds/pushes or assume a shared base without layer-level evidence. Production OFF, Step05 ACTIVE/HOLD.

## 2 Dec 2026 ~22:30 IST — A2L owner screenshot FIX TRIAGE ACTUAL COMPLETE; official Debian cross-check

**Observed in owner WSL screenshot** using prior saved Mediator `mediator.grype.json` ONLY: `REPORT_MATCHES=57`, `HIGH_MATCHES=18`, `DISTINCT_HIGH_CVES=12`, `GRYPE_DB_METADATA_KEYS=['providers','status']`, all 12 vulnerabilities output `FIX_STATE=wont-fix` and `FIX_VERSIONS=NONE_REPORTED`, end marker `READ_ONLY_HIGH_FIX_TRIAGE=COMPLETE` / `NO_SCAN_NO_BUILD_NO_CLOUD_ACTION`. This is **Grype's existing local database classification**, not proof permanent unfixed status or project-level risk acceptance; local DB is from 2026-11-28, valid at prior readiness check.

HIGH breakdown: **GCC14** `CVE-2026-102010` + `CVE-2026-95619` (4 binary packages for each = 8 matches; installed `14.2.0-19`); **OpenSSL** `CVE-2026-107493`, `107494`, `107496`, `121482`, `124709`, `84786`, `88823`, `95691`, `95692` (9 matches; `libssl3t64=3.5.9-1~deb13u1`); **glibc** `CVE-2026-84243` (1 match; `libc6=2.41-12+deb13u5`). All four roles previously showed the same 18 package-version HIGH signatures; do not infer four times separate remediation.

**Read-only external cross-check on 2026-12-02 using official Debian Security Tracker:** 
- https://security-tracker.debian.org/tracker/source-package/gcc-14: Trixie `14.2.0-19` lists both `102010` and `95619` as vulnerable/no DSA, while newer forky/sid source versions are marked fixed. Do not substitute a testing/unstable package into current image by default.
- https://security-tracker.debian.org/tracker/source-package/openssl: all nine listed above are vulnerable in Trixie (no DSA, postponed); individual issues require their own applicability review.
- https://security-tracker.debian.org/tracker/source-package/glibc: `CVE-2026-84243` Trixie vulnerable/no DSA; sid fixed. **No vetted Trixie package-only immediate fix verified for these 12**; not a universal future/no-fix claim.
- Reports' `descriptor.db` has `providers,status` keys, explaining earlier `DB_SCHEMA=None/DB_BUILT=None` in simplified reader; no scan or DB failure inferred.

**Decision:** freeze successfully consumed A2J build/publish and A2L SBOM+Grype evidence. NO more duplicate local scans/rebuilds/pushes, no dependency upgrades in existing candidate, do NOT waiver all HIGH solely based on `wont-fix`. Separate source-only applicability/risk review and independent build provenance gate remain open. For speed, advance **other unproven Step05 gates in parallel**, by read-only/source-only inventory of independent attestation, exact service IAM/Invoker, numeric pinned secrets/controller trust and internal run.app/VPC routing; request explicit scoped approval before any cloud mutation, hosted enablement, synthetic write or production action. G2/G4/G8/security/hosted HOLD; production OFF, Step05 ACTIVE.

