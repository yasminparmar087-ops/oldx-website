# A4C actual four-image custody and scans PASS — 5 Dec 2026 15:22 IST

Owner screenshots show DB refresh EXIT=0, file cap 8192 MiB, DB built 2026-12-05T06:20:24+00:00, schema 6.1.10; Syft 1.57.1, Grype 0.122.1. All four exact pulls, local identity, raw config, source custody, OCI layers, SBOM and Grype scans completed. A4C_CUSTODY_SCAN_BATCH=PASS_4_OF_4; SECURITY_ACCEPTANCE_PENDING; PRODUCT=OFF; PRODUCTION=OFF. All four report criticalOrWebsocketMatches=0 and websocketVersionMatch=true. Mediator and Backend installed driver 0.8.3/extensions 0.3.0, Reader/Gateway no such npm packages.

Role | packages | Critical | High | Medium | Low | Negligible | Unknown | total
---|---:|---:|---:|---:|---:|---:|---:|---:
Mediator | 86 | 0 | 18 | 21 | 7 | 11 | 1 | 58
Backend | 202 | 0 | 18 | 22 | 7 | 11 | 1 | 59
Reader | 16 | 0 | 18 | 21 | 7 | 11 | 1 | 58
Gateway | 16 | 0 | 18 | 21 | 7 | 11 | 1 | 58

Old Mediator scan 63 matches/1 Critical/22 High; new scan 58/0 Critical/18 High, no websocket findings. Successful remediation for scanned candidates, not blanket security clearance. Equal severity counts across roles do not establish identical finding IDs or package identities. Exact residual High/Unknown and any other fixable findings must be extracted from retained hash-bound reports and reviewed before private OFF deployment approval. Do not add per-image counts as unique CVEs.

Preserve /root/.local/state/oldx-a4c-four-custody-scans-20261205 and /root/.local/state/oldx-a4c-grype-db-recovery-20261205; A4B one-shot consumed, A4C signed 4/4 and scans 4/4 complete. Never replay successful builds, signatures, image pulls, context generation, DB refresh or scans merely for review. Next read-only local extraction from saved JSON: validate four scan hashes, candidate digests, DB timestamp, zero Critical and zero websocket matches; group High/Unknown and all fix-available matches by vulnerability/package/version/fix and show affected roles, identify backend-only Medium; no secret payloads, cloud actions or deploys. Review official evidence for residuals and exact private OFF staging disposition. Separate deployment approval, secret authority and enabled acceptance still pending. No cloud actions performed by chat. Step05 ACTIVE; Product/Production OFF.
