# Task 37 — A3V Stage 3 actual hosted health PASS, cleanup verified (2026-12-05 IST)

Owner screenshot at 10:00 IST shows actual execution of the separately approved hash-pinned A3V runner and baseline, bound to the Stage 2 release receipt SHA256 1585d59c375ad8cf208ffa1503f662fa9b2784502caa9f8d99602ca310806c45.

Exact observed output:
- A3V_ONE_SHOT_MARKER=CONSUMED
- A3V_HEALTH=PASS
- A3V_EVIDENCE=SAVED
- A3V_OUTCOME_CLASS=OFF_HEALTH
- A3V_HTTP_STATUS=200
- A3V_IAM_CLEANUP=VERIFIED
- A3V_WORKFLOW_CLEANUP=VERIFIED
- A3V_FORWARD_STOP=NONE
- A3V_CLEANUP_STOP=NONE

A3V Stage 1 COMPLETE_WITH_LIMITS (owner accepted exact digest risk only for private OFF staging); Stage 2 PASS_PRIVATE_OFF_READY; Stage 3 PASS with verified cleanup. Candidate digest sha256:5f145c0589407ffc321ef2f39026d7dd4067d5b04bd140bbc36096c7950babe3, revision oldx-c2-gateway-h2ah-a3v-20261205, project oldx-staging, asia-south1. The new /health route is verified through the private authenticated Workflows path; historical /healthz HTML 404 root cause is not definitively proven. Owner-local marker /root/.oldx-step05-a3v-private-off-health-once-20261203 and .jsonl journal must be preserved. Do not repeat A3V, prior builds, scans, deployments or hosted attempts. No new Cloud action from this chat.

Step05 ACTIVE: reconcile canonical remaining gate inventory and exact evidence before assigning next work. Wider effective inherited IAM, six role-to-role Invoker edges, secret custody, other image provenance/security and G2/G4/G8 and product end-to-end/production gates are not cleared by this test. Product OFF, Production OFF. No production release approval or public access. Source-only continuation permitted within prior bounds; separate approval for new live changes.
