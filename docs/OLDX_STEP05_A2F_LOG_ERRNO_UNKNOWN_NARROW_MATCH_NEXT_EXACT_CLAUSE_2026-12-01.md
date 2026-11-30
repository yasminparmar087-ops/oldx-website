# BAJUTO Step05 — A2F saved logging startup errno classifier UNKNOWN, do not infer ENOENT/ENOSPC

Owner root WSL screenshot ~02:06 IST Dec 1 2026 shows previously authorized **read-only** classifier against original saved private `command-NNNN-base-runtime-START.json`. Final JSON:
```json
{"check":"A2F_LOG_ERRNO","savedReceiptVerified":true,"errno":"UNKNOWN","dockerWrites":false}
```
Input was authenticated locally by expected truncated SHA256 `1470b564d836`, exact A2F marker scope/code SHA `feda69fd2f671e776e7c5c438c67e2b58aa6984e` and START exit1. The regex searched for a fixed list of errno aliases/messages **at the end of a line or entire stderr**, so UNKNOWN means **none matched in that narrow format**. It does **NOT** prove the absence of an errno elsewhere in stderr, nor does it establish any specific failing path/permission/filesystem or say the logger flags are invalid.

Earlier independently verified original A2F START signature `LOG_DRIVER_INITIALIZATION, LOG_FILE_ERROR, LOG_DRIVER_MENTIONED` and last correctly owned saved State.Error also contains `SHIM_OR_CONTAINERD, LOG_DRIVER`; Docker CREATE succeeded; runtime START failed exit1; retained A2F container `created`, Exit128, OOMKilled false, logs exit1/unknown; cleanup UNKNOWN because session wrongly requires logs success before nonforce rm; A2F marker is consumed, no Mediator or later role builds done.

## Next concentrated diagnostic, not more one-off guesswork

Rather than another narrow regex/dynamic image test, read the **exact saved START stderr locally**, strip generic `Error response from daemon:` and redact all absolute host/Docker paths, image/container IDs, usernames, auth/credentials, then emit a short **sanitized 1-line causal clause** so a human and the local Codex CLI can identify the precise logger file-open failure detail. Verify original private marker/source/receipt hash first. If the message has sensitive/unrecognized content, fail closed (no raw output). Do not invoke Docker/Cloud or modify evidence. Preserve no-extra-cost requirement and limit user interactions.

After evidence, separately request exact stopped-resource cleanup approval and consolidate code fix for failed-start `docker logs` diagnostic not blocking safe nonforce cleanup, plus any source or environment logging repair supported by extracted message. Do not blindly change Docker's valid `local` log driver or daemon settings, do not set unprivileged Codex to root/Docker group, and do not rerun consumed A2F marker. One subsequent fresh execution must use new source SHA and owner approval.

Step05 ACTIVE / Security HOLD / production OFF.
