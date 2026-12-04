# A3V managed Gateway frontend recovery

**Source-only candidate. Stage 1 HOLD pending fresh owner approval.** The owner reported that the actual managed attempt passed Step 0 context preparation and the packaged provenance hash check. Step 1 failed during Dockerfile parsing at line 98 with `Unknown flag: network`. The earlier build markers remain consumed. Preserve the existing owner admission, reporting, tool, database, access and Step 0 PASS records. The reported failure supplies no accepted Gateway digest, worker-local smoke, signed build provenance or scan evidence. [Terminal HOLD and consumed marker receipt](BAJUTO_TASK36_A3V_BUILD_TERMINAL_HOLD_2026-12-04.md)

## Frontend and Dockerfile review

The failing instruction is the non-root exec-form `RUN --network=none` import guard. The old recipe requests BuildKit but leaves frontend selection implicit. The error establishes that the selected parser rejected the flag. The worker daemon version and whether it used an older built-in frontend or a legacy parser remain unverified.

Add one Docker build argument, `BUILDKIT_SYNTAX=docker.io/docker/dockerfile:1.4.3@sha256:ad87fb03593d1b71f9a1cfc1406c4aafcb253b1dabebf569768d6e6166836f34`. BuildKit supports selecting the external frontend this way, including in its v0.8.3 source. Dockerfile syntax 1.4 supports the features used here. The verified Docker Hub index digest is `sha256:9ba7531bd80fb0a858632727cf7a112fbfd19b17e94c4e84ced81e24ef1a0dbc`. The argument pins its Linux/amd64 child. Registry metadata checks hashed the raw index, child manifest and config. The config declares Linux/amd64 and frontend network-none support. No layers were fetched. [Docker frontend selection](https://docs.docker.com/build/buildkit/frontend/) · [BuildKit v0.8.3 frontend selector](https://github.com/moby/buildkit/blob/v0.8.3/frontend/dockerfile/builder/build.go) · [Docker Hub tag metadata](https://hub.docker.com/v2/repositories/docker/dockerfile/tags/1.4.3)

Review covered the single digest-pinned Linux/amd64 `FROM`, `WORKDIR`, literal `ENV`, JSON `COPY` with numeric `--chown=65532:65532` and octal `--chmod=0555`, numeric `USER`, exec-form isolated `RUN`, `EXPOSE`, `STOPSIGNAL`, and JSON `ENTRYPOINT` and `CMD`. `RUN --network` and literal `COPY --chmod` require Dockerfile syntax 1.3 or newer. The whole Dockerfile remains byte-identical to the reviewed GitSource. The recipe preserves `DOCKER_BUILDKIT=1`, build-wide `--network=none`, and the isolated, read-only non-root smoke with all capabilities dropped, no new privileges and existing resource limits. Frontend resolution is a builder registry fetch separate from the isolated RUN. Managed frontend resolution and execution remain unverified. If the worker rejects the frontend or its capabilities, the single build fails without a fallback. [Dockerfile reference](https://docs.docker.com/reference/dockerfile/)

## Exact candidate pins

| Input | Value |
| --- | --- |
| Request | [Frontend recovery request](../deployment/four-role/a3v-managed-gateway-frontend-recovery.request.json) |
| Request SHA256 | `d9236197ac3fd419c254e883e1a7d14f4812ebf8651d716cefca1264bfe55f61` |
| Direct GitSource | `b1168587a1e939f60b17de9ba5624e369b539676` |
| Sole output | `asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-c2-gateway-h2ah:a3v-b116858-frontend-recovery-once` |
| Verifier | [Recovery provenance verifier](../scripts/step05-a3v-managed-frontend-recovery-provenance.py) |
| Verifier SHA256 | `fa3d0d2ddcd6a4aecb97f1fe33778a6817c11c495273829169d89e64cdb0d05c` |

The request changes only frontend selection, the output tag and the Cloud Build identification tag. Build account, pinned worker images, context, base image, server, policy trust key, runtime checks and both time budgets retain their original pins and scope. The policy changes only the request filename and SHA256. Its exact signed-step comparison binds the new frontend argument and output to the authenticated inline config. The public registry metadata check is separate evidence from future Google-signed build provenance. [Original managed scope and preserved pins](BAJUTO_TASK36_A3V_MANAGED_BUILD_APPROVAL_PACKET_2026-12-04.md)

Five new focused offline tests passed. They cover the exact recipe and verifier deltas, the reviewed Dockerfile and isolated import guard, mock Docker argument delivery and failure before smoke, and rejection of signed inline configs with an omitted or floating frontend selector. The prior suites, context materialization, installations, database updates, permission diagnostics and scans were not repeated. This source batch made no build submission, marker claim, IAM change or deployment. Product and Production stay OFF.

## Fresh owner decision

> I approve one new Gateway-only managed Cloud Build in oldx-staging/asia-south1 for request SHA256 d9236197ac3fd419c254e883e1a7d14f4812ebf8651d716cefca1264bfe55f61, the exact GitSource and unique private output above, and the existing named builder. I approve one worker-local OFF smoke, automatic private publication, bounded exact-job status and exact candidate metadata reads, independent digest-specific verification using the pinned recovery policy and existing key, and one new exact-child private SBOM and Grype assessment if a child is produced. I accept the prior USD 0.12 compute estimate plus possible ancillary charges. I authorize no retry, permission changes, API enablement, deployment, Workflow execution, Product or Production activation.

This decision is pending. After approval, execution requires a reviewed recovery-specific submitter bound to the fresh approval, request, verifier and unique marker/receipt paths. The previous launchers remain tied to the consumed attempt. Keep earlier markers and evidence intact. Stop if existing access, exact candidate-tag absence or the new submission state is ambiguous. Preserve Stages 2 and 3 gates.

## Owner decision — approved

Owner explicitly replied: “હા, નવા A3V frontend recovery approval packet મુજબ એક Gateway Cloud Build માટે મંજૂરી છે. ઝડપથી આગળ વધો.” This approves exactly the fresh scope quoted above, request SHA256 `d9236197ac3fd419c254e883e1a7d14f4812ebf8651d716cefca1264bfe55f61`, one new unique output, same source, builder, worker smoke, independent provenance and digest scan, stated cost estimate plus ancillary charges. Supersedes the earlier pending consent sentence only. Previous attempt remains consumed; no retry or reset. Prepare a recovery-specific reviewed one-shot submitter, with the previously approved bounded owner-root route and sanitized non-root reporting, fresh exclusive marker and receipt paths, preserved previous markers, and successful CLI method for project/agent access checks where required. No build is claimed by this update. Product/Production OFF, Stage 2/3 gated.
