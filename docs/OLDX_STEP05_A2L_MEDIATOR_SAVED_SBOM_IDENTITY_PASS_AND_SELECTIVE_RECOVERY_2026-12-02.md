# OLDX / Bajuto Step05 A2L — Mediator saved SBOM bound; selective remaining scans (2 Dec 2026)

## Owner actual evidence at 22:09 IST

Owner root WSL read-only screenshot: saved Mediator SBOM SHA256 PASS (`56c52cbf1a36cca58b59d41eb04cf58b35b0d7758b3b8d8ce3d464f2e6bf0c4d`), 86 packages, native Syft `source.metadata` keys `architecture,config,imageID,imageSize,labels,layers,manifest,manifestDigest,mediaType,os,repoDigests,tags,userInput`. Compared with original one-shot A2J publisher journal: `SOURCE_TAG_MATCH=True`, `SOURCE_IMAGE_ID_MATCH=True`, `PUBLISHED_CHILD_DIGEST_MATCH=False`, `SAVED_MEDIATOR_SBOM_IDENTITY=PASS`; no write, rescan or Cloud mutation. The metadata's local manifest digest is not automatically the published child manifest digest; the separate publisher journal had bound remote child manifest and config to retained local image. Do not equate raw local manifest and registry child digests or claim independent registry rescan/provenance.

## Exact no-repeat status

`A2K` first attempt was consumed and STOPped following completed Mediator Syft SBOM due to wrong JSON path `source.target.userInput`, not bad Syft output. Original A2K journal has `CONSUMED, START(mediator)` only. No Mediator Grype scan, and no Gateway/Backend/Reader SBOM/Grype scans in this A2K attempt. DO NOT invoke consumed A2K script, do not delete old markers, do not regenerate Mediator SBOM, do not rebuild/push any image.

Next selective A2L must reuse the existing exact Mediator SBOM bytes and run one Grype analysis on them; it may generate new Syft+Grype only for Gateway, Backend, Reader, with exact original A2J source and child digest/local tags+IDs, default-OFF/nonroot image inspection, protected binaries, per-role fsynced progress, private root-only reports, new separate marker before first scanner, and no scanner/Cloud execution before an explicit finite owner consent. A2L source-only preparation is permitted but not a scan execution. Fail closed and never automatically repeat a consumed step.

Independent signed build provenance, G2/G4/G8 remaining CVE policy, staging hosted enablement and production all remain HOLD / OFF. A2J four builds, OFF local tests and four image publication remain PASS / no-repeat.
