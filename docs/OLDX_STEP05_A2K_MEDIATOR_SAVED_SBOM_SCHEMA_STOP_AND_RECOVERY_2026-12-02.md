# OLDX / Bajuto Step05 A2K — first Mediator Syft SBOM retained; schema-path stop (2 Dec 2026)

## Owner actual read-only findings — 22:05 IST

- `A2K_MARKER=CONSUMED` and `A2K_PHASES=CONSUMED,START`. This is a one-shot already attempted; **NEVER rerun A2K**, reset its marker, or repeat the first Mediator Syft scan.
- Existing `/root/oldx-step05-a2k-new-four-digest-scan-evidence-20261202/mediator.syft.json` is 1,301,545 bytes, complete parseable JSON, 86 packages. Owner terminal printed SHA256 `56c52cbf1a36cca58b59d41eb04cf58b35b0d7758b3b8d8ce3d464f2e6bf0c4d`. This is a saved SBOM file and potential reusable evidence, not a reviewed vulnerability scan.
- `SOURCE_KEYS=id,metadata,name,type,version`; `TARGET_KEYS=` empty. `source.name` and `source.id` are present but do not equal the A2J journal local full tag or local image ID. `source.target.userInput_PRESENT=False`, `source.target.imageID_PRESENT=False`.
- Cause of the previous `SYFT_SOURCE_LOCAL_TAG_MISMATCH` is now demonstrably a **wrong JSON field lookup in the A2K runner**: it required `source.target.userInput`, but this document has `source.metadata` and no `source.target`. Do **not** infer the wrong image was scanned from this false-negative alone.
- Independent upstream Syft native JSON documentation shows image provenance under `source.metadata.imageID`, `source.metadata.manifestDigest`, etc., rather than `source.target`: https://oss.anchore.com/docs/guides/sbom/json/ . The Syft image metadata structure also includes `userInput`: https://pkg.go.dev/github.com/anchore/syft@v1.57.0/syft/source . **Actual saved metadata values have NOT been compared yet.**

## Safe next diagnostic (no more scans)

Read the existing saved Mediator SBOM only, then compare `source.metadata.userInput`, `source.metadata.imageID`, and related manifest/config bindings to the private A2J publication journal; output only key names and boolean matches, not full internal tag or sensitive metadata. Confirm the stored SBOM SHA256 matches the owner's 22:05 report, owner-only 0600 and consumed A2K marker with only START for Mediator. DO NOT run Docker, Syft, Grype, Cloud, change markers, or save a modified SBOM.

After evidence proves the exact source image: separately prepare a **distinct** selective continuation which reads (does not rescan) this Mediator SBOM, performs its first Grype analysis, and generates Syft+Grype only for Gateway/Backend/Reader, recording per-role complete receipts. Run only after offline tests plus a new finite owner approval. New source must handle native Syft source.metadata; never rerun the consumed original A2K command or count pending scans as done.

State: Mediator_Syft_SBOM_SAVED_UNVERIFIED_IMAGE_BINDING; Mediator_Grype=NOT_RUN; Gateway/Backend/Reader_SBOM_AND_GRYPE=NOT_RUN; A2K_MARKER=CONSUMED; A2J_IMAGES_BUILD+PUBLISHED=PASS_DO_NOT_REPEAT; G2/G4/G8/provenance/hosted=HOLD; Production=OFF.
