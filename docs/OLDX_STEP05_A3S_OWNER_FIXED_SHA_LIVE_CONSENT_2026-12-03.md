# Bajuto Step05 — owner approved fixed-path exact-SHA private/OFF live attempt (2026-12-03)

Owner replied **"ha manjuri chhe"** immediately following the assistant's explicit request for **one** staging live attempt using the corrected runner. This consent is distinct from the earlier consumed approval for the wrong-path runner. Project `oldx-staging`, region `asia-south1`, exact existing private default-OFF Gateway `oldx-c2-gateway-h2ah`.

**Approved source:** `scripts/step05-post-a3o-private-off-health-once.py` at immutable Git commit `97cde6b65f3f52ce99647c04986004a77b5dc0a6`. **Exact SHA256**: `ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b`. Difference from previous source: only one corrected A3I owner-root receipt path. A3S owner's independent offline strict `read_inventory(correct_path)` PASS, no Cloud/SDK/file-write effects; A3Q TLS context PASS; prior A3P showed new post-A3O marker/journal absent at check time. Current status: **approved NOT EXECUTED in ChatGPT**.

One new one-shot attempt: exactly one unique temporary Workflow, one OIDC GET of the existing Gateway `/healthz`, only if necessary a narrowly conditional Gateway service-local Mediator `roles/run.invoker` grant (exact host/path/expiry no more than 20 minutes, one official IAM lint, at least eight minutes propagation wait), one execution, root-only journal of bounded evidence before cleanup, ETag-guarded IAM removal and guarded Workflow deletion. Owner commits to exclusive operator window for temporary Workflow and Gateway direct policy from preflight through cleanup, accepts possible small staging charges and separate reconciliation if uncertain cleanup. No public invocation, Product ON, Production, additional IAM, secrets, redeploy, API enablement, or repeat of A3G–A3O one-shots.

**Root WSL one-shot command** from previously working Desktop; save new runner under distinct filename, do not overwrite older approved Desktop source; marker/journal are checked and not reset:
```bash
(
 set -euo pipefail
 cd '/mnt/c/Users/Yasmin Parmar/Desktop'
 test "$(id -u)" -eq 0 || { echo POST_A3O_STOP=ROOT_REQUIRED; exit 1; }
 marker=/root/.oldx-step05-post-a3o-private-off-health-once-20261203
 if [ -e "$marker" ] || [ -L "$marker" ] || [ -e "$marker.jsonl" ] || [ -L "$marker.jsonl" ]; then
   echo POST_A3O_STOP=EXISTING_MARKER_OR_JOURNAL_NO_RETRY
   exit 1
 fi
 f=step05-post-a3o-private-off-health-fixed-20261203.py
 if [ -e "$f" ] || [ -L "$f" ]; then
   echo POST_A3O_STOP=LOCAL_DOWNLOAD_FILE_EXISTS
   exit 1
 fi
 curl --fail --location --silent --show-error --retry 0 --max-time 45 \
 'https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/97cde6b65f3f52ce99647c04986004a77b5dc0a6/scripts/step05-post-a3o-private-off-health-once.py' -o "$f"
 printf '%s\n' 'ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b  step05-post-a3o-private-off-health-fixed-20261203.py' | sha256sum -c -
 python3 -I -B "$f" --owner-approved-one-post-a3o-private-off-health --exclusive-workflow-and-gateway-policy-window
)
```
On any STOP/cleanup PENDING: preserve marker, journal, Gateway policy, and Workflow, do not retry; need new separately authorized reconciliation if resources remain. Share only safe `POST_A3O_` summary, not root journal, credentials, Gateway URI/ETag or IAM details.

**Owner approval is for this exact SHA and one invocation only.** Other Step05 hosted/security exit gates remain HOLD. Product and Production OFF.
