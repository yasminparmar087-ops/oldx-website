# A3V Managed Stage 1 Windows launcher

**HOLD before submission.** The Windows entry point was run once through Windows CMD on the existing `OLDX-Ubuntu-24.04` distribution as `bajuto-dev` (UID 1001). Windows opened the correct Linux checkout, the helper hash passed, and four missing path labels were emitted. The existing non-root reporter published and verified one sanitized HOLD. The reviewed Cloud runner was not invoked and no Cloud call or marker claim occurred. Prior admission and reporting PASS remain recorded. [Sanitized Issue #17 result](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7390337645)

| Path required | Observed blocker | Shortest safe remediation |
| --- | --- | --- |
| `A3V_GCLOUD` | The visible native SDK at `/mnt/d/Temp/google-cloud-sdk/bin/gcloud` is group- and world-writable. No suitable executable was found in the checked user and Linux tool locations. | Point to an existing trusted Linux SDK in a protected user or system directory. If none exists, install a verified Google SDK release into the owner's Linux home without sudo. |
| `A3V_SDK_CONFIG` | No `CLOUDSDK_CONFIG` override or `~/.config/gcloud` directory was present for the designated user. The documented earlier profile is root-private. | Use an existing owner-only non-root profile if one is available. Otherwise authenticate the owner interactively into a fresh private user-local SDK profile using the existing Google account and grants. |
| `A3V_SYFT`, `A3V_GRYPE` | Neither was on PATH or found in the checked readable user and OLDX locations. Historical copies are at root-private paths. | Point to existing protected non-root copies if available. Otherwise obtain the exact previously pinned Linux/amd64 binaries from verified release artifacts and place them in the Linux user's `~/.local/bin`. The reviewed runner checks their hashes before any Cloud call. |

Availability of a valid existing Grype cache, non-root Docker verifier access and live scoped permissions remains unverified. The existing runner checks those when the paths are resolved. Keep the build on HOLD if any are unavailable. Preserve the root profile, all markers and all prior evidence.

## Double-click entry point

Open the verified checkout in Windows Explorer at:

```text
\\wsl.localhost\OLDX-Ubuntu-24.04\home\bajuto-dev\workspace\oldx-website
```

Double-click `A3V-Managed-Stage1.cmd`. It starts the fixed distribution and non-root user, verifies the Linux helper, and uses its standard user-home and PATH discovery. For existing custom locations, the four Windows environment variables named above can be set to absolute Linux paths before opening the launcher. The CMD file forwards them to WSL, without passing credential values. The tool and its parent directories must be protected against writes by other users. The SDK config must already be private and owned by the designated user.

The helper verifies the pinned reviewed runner and reporter. It has no build or Cloud permission logic of its own. If all four paths resolve, it calls the existing runner with the exact recorded approval. The runner owns the one-shot marker and actual attempt reporting. The helper uses one fixed sanitized host-HOLD event for pre-marker failures. If a delivery is uncertain, keep its outbox record for the existing reconciliation path. Never delete the build marker or switch users to restart a consumed attempt.

The CMD file SHA256 is `9d2cdefb4037cdd3e93122307ff9e0ef50a3132b0a25544aafe427e471fd91ad`. The already-reviewed Python runner remains `8041388ba9ee5467885144905adbf5a8032a4a3c7c608c685bf6c659c95af070`. No prior tests or admission checks ran. Windows CMD reported its normal UNC current-directory fallback during the actual launcher run. The launch was unaffected because WSL used an explicit Linux working directory. Product and Production remain OFF. [Approved managed execution handoff](BAJUTO_TASK36_A3V_MANAGED_EXECUTION_HANDOFF_2026-12-04.md)
