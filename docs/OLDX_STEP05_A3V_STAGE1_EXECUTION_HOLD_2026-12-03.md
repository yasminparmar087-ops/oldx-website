# Step 05 A3V Stage 1 execution HOLD

Owner approval covers one Gateway-only Linux/amd64 build, local OFF smoke, private publication, digest-specific security review, and independent signed provenance. The reviewed build source remains `b1168587a1e939f60b17de9ba5624e369b539676`. The approval checkpoint fetched for this attempt was `ddb043f`. [Approved Stage 1 scope](OLDX_STEP05_A3V_STAGE1_OWNER_APPROVED_GATEWAY_BUILD_SECURITY_PROVENANCE_2026-12-03.md)

## Actual admission results

- Managed workspace user `bajuto-dev` could locate the Docker client, but the read-only daemon capability check failed with socket permission denied, including outside the command sandbox. The workspace cannot assume root. The owner-root SDK config, retained private evidence and pinned scanner binaries could not be validated from this environment. No credential was retrieved.
- Workspace ext4 reported 926 GiB available and D: 9p reported 57 GiB. These figures do not establish capacity on the Docker daemon's data filesystem. D: has capacity for suitable scratch, but the checked mount representation does not establish permission enforcement for root-private evidence. Keep private receipts on owner Linux storage.
- Retained GitHub A2J publication and scan evidence documents the earlier source and images. Those markers and results were preserved. Its source-provenance checksum cannot establish a new signed attestation. No existing trusted builder and verifier policy for this new child digest was established from the available approval or public receipts. [A2J publication evidence](OLDX_STEP05_A2J_POSTPUBLICATION_SECURITY_GATES_2026-12-02.md) · [Independent provenance inventory](OLDX_STEP05_A2N_CURRENT_A2J_INDEPENDENT_PROVENANCE_INVENTORY_2026-12-02.md)

| Stage 1 item | Observed outcome |
| --- | --- |
| Gateway build | NOT STARTED |
| Local OFF smoke | NOT RUN |
| Private publication and immutable child readback | NOT RUN, no new digest |
| Syft SBOM and Grype scan | NOT RUN, no new reports or finding counts |
| Independent signed provenance | UNVERIFIED |
| Release disposition | HOLD |

No Stage 1 marker was claimed. No Docker build, image push, old test, old scan or Cloud operation ran. Stage 2 and Stage 3 remain gated. Product and Production remain OFF.

## One owner WSL admission check

Run the following in the previously configured **owner root WSL**. It checks the new stage's native Docker capability and actual data-disk capacity, existing SDK/config paths, and previously pinned scanner binaries. It does not acquire a token, use credentials, inspect owner-private reports, build, scan or claim a marker. Even if this succeeds, supply the approved trusted builder and independent verifier policy for the new image before consuming the build marker. Share only the emitted status lines.

```bash
(
  set -eu
  [ "$(id -u)" = 0 ] || { printf '%s\n' A3V_OWNER_PREFLIGHT=ROOT_REQUIRED; exit 1; }
  if ! info=$(timeout 12 /usr/bin/docker info --format '{{.OSType}} {{.Architecture}} {{.DockerRootDir}}' 2>/dev/null); then
    printf '%s\n' A3V_OWNER_PREFLIGHT=DOCKER_UNAVAILABLE; exit 1
  fi
  case "$info" in
    'linux x86_64 /'*) data_root=${info#linux x86_64 } ;;
    'linux amd64 /'*) data_root=${info#linux amd64 } ;;
    *) printf '%s\n' A3V_OWNER_PREFLIGHT=DOCKER_PLATFORM_OR_STORAGE_UNKNOWN; exit 1 ;;
  esac
  if ! python3 -I -c 'import shutil,sys; sys.exit(shutil.disk_usage(sys.argv[1]).free < 24 * 1024**3)' "$data_root" 2>/dev/null; then
    printf '%s\n' A3V_OWNER_PREFLIGHT=DOCKER_STORAGE_INSUFFICIENT_OR_UNKNOWN; exit 1
  fi
  if ! [ -x /root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud ] ||
     ! [ -d /root/oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config ]; then
    printf '%s\n' A3V_OWNER_PREFLIGHT=PINNED_SDK_OR_CONFIG_UNAVAILABLE; exit 1
  fi
  if ! printf '%s\n' \
    'de3982edbbc250c4a40764c7b1f30bbf54b681f9b99391ee6b85bfdfa5d4dffe  /root/oldx-tools/a2j-scanner-tools/syft' \
    '322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b  /root/oldx-tools/grype-v0.122.1/grype' |
    sha256sum --check --status 2>/dev/null; then
    printf '%s\n' A3V_OWNER_PREFLIGHT=PINNED_SCANNERS_UNAVAILABLE; exit 1
  fi
  printf '%s\n' A3V_OWNER_PREFLIGHT=LOCAL_TOOL_AND_STORAGE_ADMISSION_PASS A3V_STAGE1=HOLD_PENDING_TRUSTED_BUILDER_AND_VERIFIER
)
```
