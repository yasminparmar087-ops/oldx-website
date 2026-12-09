# Bajuto — Owner-approved security fast-launch direction (2026-12-09)

Status: OWNER APPROVED — planning, risk policy and authorized source-only prioritization. Recorded from the owner's explicit chat approval on 9 December 2026 (15:17 IST context). This is not a candidate-specific residual-risk acceptance or an operational authorization.

## Seven approved decisions

1. Use available authenticated official Node.js and Debian security fixes directly.
2. Do not wait indefinitely for Google Distroless to incorporate fixes.
3. Prefer the existing prepared custom base or another verified secure compatible alternative when needed; do not redesign the backend.
4. Do not require every CVE to be fixed before launch. Evaluate the actual candidate's affected packages, reachability, exploitability, privileges, data impact and compensating controls. Time-bound, documented, controlled residual risks may be proposed for separate exact release acceptance. Unknown, uncontrolled or material exploitable risks are not automatically accepted.
5. Prioritize Step05 completion and make ordinary in-scope technical decisions independently.
6. Reuse verified evidence and successful tests; run only affected checks and required final acceptance. No speculative infrastructure or repeated historical probes.
7. Maintain post-launch security monitoring, timely patches and tested rollback.

## Execution order (reuse existing four-milestone scope freeze)

Baseline reviewed: ebc92806763120edb155d56a1ed1c2e412278928; see [current handoff](OLDX_CURRENT_HANDOFF.md), [scope freeze](BAJUTO_STEP05_FAST_TRACK_SCOPE_FREEZE_PROPOSAL_2026-12-05.md), [Node intake](BAJUTO_TASK37_V2_AUTHORITY_AND_NODE_REFRESH_2026-12-05.md).

- In parallel, review the official Node December security advisory and authenticated artifacts; refresh the existing Debian closure for official fixed glibc 2.41-12+deb13u6 (DSA-6693-1), with repository signature, freshness, package dependency/ABI and exact closure verification. Do not treat package-level fix as image-level proof. The announced December Node24 patched release was not confirmed at the time of recording. Prefer signed official fixed supported versions and existing custom-base intake; if unavailable, prepare a bounded evidence-backed alternative for separate review, not an indefinite wait or an unreviewed downgrade. Existing Node freshness and base admission gates stay binding until an exact alternative is independently reviewed and separately approved.
- Close the retained Storage isolation and final admission blockers using the existing private packet. Reconcile inherited policies, groups, denies, PAB, conditions and exact permissions, then obtain the scoped Publisher readback within the separately approved UTC window. Bind the reviewed disposition, exact digest and approval to the existing runner. Unknown results remain HOLD; no broader permissions or replay of completed probes.
- Once exact prerequisites and separate approvals exist, use the prepared base-only request and independent verification, then one coherent four-role build (Reader, Backend, Gateway, Mediator) at the final source revision. Record signed provenance, digest, SBOM, scan and focused acceptance evidence. Use candidate-specific residual-risk register (CVE/package/version, evidence of exposure, controls, owner, deadline, monitoring and patch/rollback trigger); no blanket acceptance.
- Reuse existing bounded hosted OFF acceptance, scoped authorization, fixture/activation evidence, cleanup and rollback gates. Continue independently authorized Step06–12 source work when available; latest handoff reports no further confirmed independently actionable mandatory UI change. Prepare Step13–15 only within existing dependencies and approvals. Preserve customer V3.8 and Admin V1.2.

## Binding boundaries

G2 HOLD remains until its exact gate is dispositioned under existing approval rules; Step05 ACTIVE, Product and Production OFF. Existing security, privacy, identity, Storage isolation, independent trust/custody, signing, scan, hosted acceptance and operational approval boundaries are unchanged. No live IAM/role/secret changes, resource provisioning, build submission, deployment, activation, destructive operation, production GO or enabled residual-risk acceptance is granted by this direction. No claim of new test or runtime evidence. Monitoring alone does not mitigate an exploitable material vulnerability. Prefer consolidated exact owner decisions rather than repetitive small requests.

Official references: https://nodejs.org/en/blog/vulnerability/december-2026-security-releases ; https://security-tracker.debian.org/tracker/DSA-6693-1 ; https://security-tracker.debian.org/tracker/CVE-2026-84243 .
