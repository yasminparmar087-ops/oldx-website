# Bajuto Step 05 — owner live authorization for reviewed post-A3O private/OFF runner

**Owner approval:** user explicitly replied `ha manjuri chhe` on 2026-12-03 IST to the assistant's immediately preceding SHA-specific request for ONE post-A3O staging private/OFF hosted health run.

**Verified runner commit at approval:** `0f844deca0a9be801ccd53dedd67f4268c2d96e2` on `security-hardening-review`. **Approved source only:** `scripts/step05-post-a3o-private-off-health-once.py` SHA256 `a0f9e447347aa00916ae37d484909a373ac015b05826e30650aa4a4d294df0e5`. GitHub source and documented SHA verified at approval, 10 new auth synthetic mocks PASS, prior 31 focused tests preserved; **actual live health not yet executed**. No authorizations for later changed source hash.

## Precisely approved scope

One staging test in `oldx-staging/asia-south1`, existing immutable private/default-OFF Cloud Run Gateway `oldx-c2-gateway-h2ah`, existing Mediator caller. One unique temporary Workflow `oldx-step05-post-a3o-gateway-off-health` containing ONE authenticated OIDC `GET /healthz` using default Gateway URI as audience; at most one execution, source/journal/identity guards, bounded operation/execution polling and one verified safe cleanup. At most one **if needed** exact Gateway-only `roles/run.invoker` binding subject to service URI host/path and expiry within 20 minutes, exactly-one read-only `iamPolicies.lintPolicy` first if needed, v3/ETag CAS and verified removal. At least 8-minute IAM propagation wait for new grant; total 20-minute deadline with cleanup budget; no retries after any ambiguous mutation. The user accepts possible minor staging Cloud charges and possibility a separately approved reconciliation may be needed if cleanup remains uncertain. User authorizes the documented **exclusive operator window** for the temporary Workflow and Gateway service-local IAM policy while running: do not use Codex or another session to touch these resources during the one-shot.

No broad IAM, public invocation, other six service Invoker edges, API enablement, Cloud Run redeployment, secret changes, Product ON or Production. Preserve A3G/A3H/A3I/A3J/A3K/A3L/A3M/A3N/A3O markers/evidence and current GitHub checkpoint; the A3O marker already CONSUMED and cannot be reused.

## Owner-run command shape (one source download, then exact SHA check, then owner CLI)

The user has been running in root WSL at `/mnt/c/Users/Yasmin Parmar/Desktop`, not necessarily in the Codex repo root. Download the **unchanged approved commit's** runner to that Desktop. If hash check fails, STOP without running. Do not paste raw journal, policy, Gateway URL or tokens into chat; share only sanitized `POST_A3O_` summary or screenshot without sensitive data.

```bash
(
 set -euo pipefail
 cd '/mnt/c/Users/Yasmin Parmar/Desktop'
 test "$(id -u)" -eq 0 || { echo POST_A3O_STOP=ROOT_REQUIRED; exit 1; }
 test ! -e step05-post-a3o-private-off-health-once.py || { echo POST_A3O_STOP=LOCAL_FILE_EXISTS; exit 1; }
 curl --fail --location --silent --show-error --retry 0 --max-time 45 'https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/0f844deca0a9be801ccd53dedd67f4268c2d96e2/scripts/step05-post-a3o-private-off-health-once.py' -o step05-post-a3o-private-off-health-once.py
 printf '%s\n' 'a0f9e447347aa00916ae37d484909a373ac015b05826e30650aa4a4d294df0e5  step05-post-a3o-private-off-health-once.py' | sha256sum -c -
 python3 -I -B step05-post-a3o-private-off-health-once.py --owner-approved-one-post-a3o-private-off-health --exclusive-workflow-and-gateway-policy-window
)
```

**Current status on creation:** `OWNER_LIVE_SHA_APPROVED_NOT_EXECUTED`, `STEP05_ACTIVE`, `PRODUCT_OFF`, `PRODUCTION_OFF`. Live readiness, application response, cleanup remain to be reported by actual owner run. On any `POST_A3O_STOP` or pending cleanup: do **not rerun** command or clear marker; preserve root-only journal and prepare separate read-only reconciliation based on safe summary.
