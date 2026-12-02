# Step 05 — Retained A2J image publication

Source preparation started at verified review HEAD `28022e125bbcf9024c9d53489e97639fd16a7581`. The four eligible images are the retained Linux/amd64 candidates built and OFF-tested at `ce36252695a94b06322d087255a8709d953f59b5`. The owner’s saved evidence records Mediator, Gateway, Backend and Reader PASS, with clean shutdown and exact cleanup. H2AJ published November source `f567aa6ccef7a71b6032dc1bdb9f2bcf0a8587d4`. H2AK consumed its partial security and runtime attempt. [A2J owner receipt](OLDX_STEP05_A2J_OWNER_LOCAL_FOUR_ROLE_PASS_2026-12-02.md) · [H2AJ registry receipt](OLDX_STEP05_H2AJ_OWNER_ACTUAL_FOUR_IMAGES_REGISTRY_PASS_2026-11-28.md) · [H2AK partial receipt](OLDX_STEP05_H2AK_CONSUMED_MEDIATOR_CLEANUP_MASKED_H2AL_READ_ONLY_DIAG_2026-11-28.md)

## Publication scope and STOP conditions

The publisher uses the existing four H2AJ repository targets and H2V registry manifest readback. It requires the exact A2J consumed marker, the owner's privately pinned hash of the complete A2J summary, all four retained IDs and their source provenance hashes. Before claiming a fresh publication marker, it compares each currently retained image against the saved ID, attempt and role labels, Linux/amd64, nonroot entrypoint and explicit OFF config. Missing evidence or a missing image stops before any tag or push.

A separate owner approval is required for one publication attempt on the original OLDX WSL host. The scope includes the exact owner/project check and short-lived SDK credential, one repository identity read, four fresh tag absence reads, up to four single-platform pushes to `oldx-staging/asia-south1/oldx-staging-images`, and two manifest readbacks per attempted push that succeeds. Admission requires 4 GiB root free and caps the sum of the four Docker-reported image sizes at 2 GiB. These sizes are an admission limit. Actual transferred bytes and Artifact Registry storage charges depend on compression, layer reuse and the registry. Each push has a 10-minute client timeout, and the publisher has a 70-minute outer timeout. Provider or daemon retries and cancellation are outside these bounds.

The journal consumes `/root/.oldx-step05-a2j-retained-publication-once-20261202` before the first tag, then records the exact ref before each push. A role advances only after the registry tag and the independently addressed digest return the same raw manifest SHA-256 and its binding matches the verified local config ID or exact local Linux/amd64 manifest descriptor. The publisher rejects historical H2AJ child digests and duplicate role digests. Expected output is four digest-pinned role refs, with their config digests and A2J source provenance in the private journal. [Docker platform push behavior](https://docs.docker.com/reference/cli/docker/image/push/)

On timeout, auth failure, digest drift or any unknown outcome, stop at the current role. Preserve the journal, all historical evidence, any local publication aliases and any uploaded artifacts. Reconcile only the journaled refs under separate approval. Keep the hosted manifest OFF and leave any partial publication unreferenced. Registry deletion, tag removal, retries, rebuilding and rollback of any future deployed revision each require separate scope and approval. Temporary Docker authentication is removed on normal exit and handled failures. A forced interruption can leave a root-private short-lived auth file behind.

## Future owner command

Run only after explicit approval of the exact publication commit, private A2J summary hash, retained image scope and cost bounds above. Replace the first argument with the full publication commit posted in Issue #17 and the second with the saved A2J `summarySha256`. Keep the hash and resulting journal private. No command in this block was executed during source preparation.

```bash
bash -s -- '<publication-commit-from-issue-17>' '<private-a2j-summary-sha256>' <<'BASH'
set -euo pipefail
umask 077
runner_sha=$1
summary_sha=$2
[[ "$runner_sha" =~ ^[0-9a-f]{40}$ && "$summary_sha" =~ ^[0-9a-f]{64}$ ]]
[[ "$EUID" == 0 && "${WSL_DISTRO_NAME:-}" == OLDX-Ubuntu-24.04 ]]
release_dir=$(mktemp -d /root/oldx-a2j-publication-source-XXXXXXXX)
cd "$release_dir"
git -c core.hooksPath=/dev/null init -q
GIT_TERMINAL_PROMPT=0 timeout 180s git -c credential.helper= fetch --no-tags --depth=1 \
  https://github.com/yasminparmar087-ops/oldx-website.git "$runner_sha"
[[ "$(git rev-parse FETCH_HEAD)" == "$runner_sha" ]]
for file in step05-a2j-publish.py \
  step05_h2aj_four_off_images_reconciled_once_20261128.py \
  step05_h2v_one_existing_h2u_image_private_registry_push_once_20261127.py
do
  git show "$runner_sha:scripts/$file" > "$file"
done
sha256sum --check --strict <<'SHA256'
0d6f3fbbbc8d64bcaad243b9dd5dc58711a70603182b18d0f4a4e878652f2e95  step05-a2j-publish.py
22c486f3be15525f2a53971cfe00d7c1deb87acd033434170107e4ed657e5de8  step05_h2aj_four_off_images_reconciled_once_20261128.py
9648df25c1ff182de188facded8308702451eceae9e79055487aaa55bb0a2c70  step05_h2v_one_existing_h2u_image_private_registry_push_once_20261127.py
SHA256
timeout --kill-after=10s 70m /usr/bin/python3 -E -s -B step05-a2j-publish.py \
  --approve-four-retained-a2j-pushes-once "$summary_sha"
BASH
```

## Acceptance after publication

Publication preserves the local evidence binding. Independent provenance review and fresh digest-specific SBOM/vulnerability policy review remain required before any manifest digest pin or hosted rollout. A platform-specific push does not generate Buildx attestations. Publication authorizes no risk exception. Hosted approval also requires the deployer identity, scoped Invoker and secret/trust bindings, private routing and hosted OFF verification. The current manifest retains `executionAllowed:false`, all four roles OFF, internal ingress and the dedicated VPC/subnet pins. G2/G4/G8, security and hosted acceptance remain HOLD. Production remains OFF. [Hosted gates](OLDX_STEP05_POST_NETWORK_PIN_HOSTED_GATES_2026-12-02.md)

## Source verification

Six focused offline tests cover the exact approval, saved evidence, OFF image identity, containerd platform selection, immutable manifest readback and historical or mismatched digests. The owner command was checked with Bash syntax parsing. Actual owner-host image retention, engine compatibility and registry readback remain unverified.
