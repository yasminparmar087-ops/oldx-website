# A3V approved frontend recovery owner execution

Owner approval `befa92e31f470d75938315eecfe7ecd1123f60ab` authorizes one new managed Gateway build in `oldx-staging/asia-south1`. The approved request SHA256 is `d9236197ac3fd419c254e883e1a7d14f4812ebf8651d716cefca1264bfe55f61`. The sole output is the private Gateway tag `a3v-b116858-frontend-recovery-once`. The managed review workspace could prepare and check the launcher, but its UID 1001 cannot reach the protected owner-root Cloud SDK profile or Docker socket. The new build has not been submitted. [Complete approved packet](BAJUTO_TASK36_A3V_MANAGED_FRONTEND_RECOVERY_APPROVAL_2026-12-04.md)

## Windows execution

Download [the Windows CMD launcher](../scripts/step05-a3v-frontend-recovery-owner-root.cmd) and verify its bytes in Windows CMD before opening it.

```cmd
certutil -hashfile step05-a3v-frontend-recovery-owner-root.cmd SHA256
```

Expected CMD SHA256 is `42f901d164f1faf8507acd4b6ef9ade836459f56a437e27dc3db7ef8d28d47dc`. Run it once on the owner Windows host. It launches the existing `OLDX-Ubuntu-24.04` distribution as root without a checkout update or setup. It verifies the [owner-root Python launcher](../scripts/step05-a3v-frontend-recovery-owner-root.py) against SHA256 `9b200fc6e939c6b6917fc45824c3bf9956de56484550d01467338f84d45c1f32`, then stages the exact approved assets from the immutable approval commit in a root-private temporary directory. The launcher checks the hashes of the reused runner, new request, new verifier, existing key, reporter and scanner binaries. Product and Production remain OFF.

The fresh exclusive attempt marker and private receipts live under `/root/.local/state/oldx-a3v-frontend-recovery-once-20261204`. Prior consumed markers remain in place. After the submission intent is written there, the runner sends one regional build POST and polls only the returned job. A terminal failure saves the exact private response for diagnosis. If the outcome or report delivery is ambiguous, use the preserved receipt to reconcile it. The consumed attempt must never be replayed. Terminal reporting uses the existing non-root GitHub session and sends only the Task 36 allowlisted status to Issue #17. Even after build, smoke, publication, signed verification and scan, Stage 1 remains HOLD until the exact-digest security disposition is accepted.

## Compatibility and offline evidence

- The previous build reached the managed worker and failed Dockerfile parsing. The approved build-arg fixes the frontend selection while preserving the packaged context and isolation guards. Actual frontend resolution still depends on managed BuildKit and Docker Hub access.
- The existing submitter, API and first four registry checks retain the previously working request shapes. The final three project and service-agent checks use the successful GA CLI route with explicit project, billing project and exact permissions. The final candidate-tag check is scoped to the new tag. [Prior CLI evidence](BAJUTO_TASK36_A3V_ACCESS_ACTUAL_PASS_2026-12-04.md) · [Google CLI reference](https://cloud.google.com/sdk/gcloud/reference/policy-intelligence/troubleshoot-policy/iam)
- The launcher performs one bounded read-only Grype status validation with the previously proven 180-second budget. The existing database must pass current validity and age checks. The post-build verification uses a fresh token for an ephemeral root-private Docker config, checks digest and config custody independently, and accepts Syft 1.57.1 native source metadata and Grype 0.122.1 only. Actual Cloud Build success serialization and provider provenance remain unverified and fail closed on unexpected evidence.
- Five new offline tests passed. They cover the Windows bootstrap and exact pins, the four REST and three CLI permission shapes, Syft native metadata and digest mismatch, one mocked POST with a private terminal failure receipt, and sanitized non-root reporting. No old tests, installations, database updates or previous scans were run. No recovery marker was claimed, IAM changed or deployment attempted.
