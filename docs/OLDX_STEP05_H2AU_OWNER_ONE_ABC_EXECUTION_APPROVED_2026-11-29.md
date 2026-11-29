# BAJUTO Step05 H2AU — Owner explicitly approves ONE bounded A+B+C execution

Date: 2026-11-29 IST. Branch `security-hardening-review`.

Owner's explicit fresh reply: **"ha manjuri chhe"** to the directly preceding H2AU-specific request for one combined execution of **A + B + C**. This consent is specific to H2AU and is not reused from H2AT.

Canonical source-only packet and exactly one WSL command: [H2AU preflight bound fix source receipt](OLDX_STEP05_H2AU_PREFLIGHT_BOUND_FIX_SOURCE_RECEIPT_2026-11-29.md), immutable commit `3b55e4a831c0d0d6e66ee0bf67d2ad19d809cc80`. Branch HEAD was rechecked at that source commit before this checkpoint. Earlier GitHub verification matched all **16/16** expected source/test blobs; 15 named source/proposal files in the **command** have exact Git blob checks and pins. The command was re-opened from the canonical source in this turn, no changes.

## Exact approved scopes

**A — preflight/auth:** One H2AU-only preflight and exclusive local marker/private receipt, bounded source preloads of the 15 immutable files, original source/history/SDK/cache/tool/image verification. On preflight PASS only, **one** supported scoped existing Owner USER token-cache load/refresh via native SDK594.0.1 against the already isolated `oldx-staging` default config. Google OAuth network requests and credential cache/config-store writes may occur; SDK-internal HTTP retries possible. No browser re-login, impersonation, ADC, billing or Cloud project/IAM/Firebase changes. Time bound <=90s for supported SDK subprocess, stop on ambiguity/failure.

**B — four proofs:** Only after approved A and guarded valid cached USER token, at most four HTTPS GETs (one for each already pinned Mediator/Gateway/Backend/Reader immutable OCI child manifest; raw SHA/config validation, bounded bytes). No additional HTTP retry/redirection, registry layer pulls/pushes/builds/tags/HEAD, no old H2AP/H2AQ/H2AT retry.

**C — conditional local runtime:** Only after all four proofs PASS, one OFF-only local runtime for Mediator and then conditional one new Grype scan and OFF runtime each for Gateway/Backend/Reader. Reuse historical Mediator scan (57 findings/18 HIGH/0 Critical), do not rescan. Existing local images/Grype DB only, >=4 GiB evidence space, bounded local child execution and owned cleanup. STOP on uncertainty/failure.

**Not approved:** production activation, live Firebase/Auth/Rules/IAM/KMS/Cloud Run/Billing setting changes, new paid cloud compute resource, permanent security/CVE acceptance, arbitrary credential actions or other prior one-shot attempts. Registry GET metering may apply. Preserve all old H2AJ/H2AN/H2AM/H2AP/H2AO/H2AQ/H2AR/H2AS/H2AT markers, private evidence and pins; no retry, marker deletion, force pushes or repeated old tests.

The GitHub commit is a documentation-only approval checkpoint; no user machine command/SDK/registry/Docker/Cloud operation has been executed by this action. The owner can execute only the **canonical one hash-verified WSL command** in the H2AU receipt. On any STOP, only inspect resulting private summary or safe stage/type without rerunning H2AU.

Step05 ACTIVE; security G2/G4/G8/hosted HOLD; production OFF/NO-GO.
