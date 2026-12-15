#!/bin/bash
# Owner Ubuntu. Fetch only the pinned verifier sources from GitHub before offline verification.
set -euo pipefail
umask 077
[[ $1 =~ ^[a-f0-9]{40}$ ]]
journals=("$HOME"/step05-review-*/build-7674783913-7710136757)
[[ ${#journals[@]} == 1 && -d ${journals[0]} && ! -L ${journals[0]} ]]
journal=${journals[0]}
receipt=${journal%/*}/retrospective-14877bee-e02c-471c-bc20-db78a48c7405.json
tmp=$(mktemp -d /var/tmp/step05-proof-XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
mkdir -p scripts deployment/four-role input/billing
for f in scripts/step05-{mvp-provenance,a3v-managed-provenance,a4c-four-signed-provenance}.py deployment/four-role/a3v-google-hosted-worker-v1.pem; do
    curl -qfsS --connect-timeout 10 --max-time 60 "https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/$1/$f" -o "$f"
done
sha256sum -c - <<'PINS'
ca11e87be398279f922856c895afe0e4dcd6e8805fe5bb7e6f9dbdaac0d4f2fc  scripts/step05-mvp-provenance.py
8e039920ace1ad9a2adf3fb19e438f4531e2e7bc3adac1df4ee95de1bb012f6c  scripts/step05-a3v-managed-provenance.py
82792223d968be490acca486929fe0faca228019c57dad45040ea9ddf023f6ce  scripts/step05-a4c-four-signed-provenance.py
f210fd55df9c83fccc07bbd10c615ebcf695da79f6a2a3213abc4ad0f89e9877  deployment/four-role/a3v-google-hosted-worker-v1.pem
PINS
(
    cd "$journal"
    files=(packet.json source.tgz intent.json approval.json accepted.json build.json base-manifest.json closed.json billing/unlinked)
    roles=(*/provenance.json)
    [[ ${#roles[@]} == 4 ]]
    for f in "${roles[@]}"; do
        role=${f%/*}
        [[ $role =~ ^[a-z0-9-]+$ && ! -L $role ]]
        files+=("$f" "$role/manifest.json")
        for child in platform attestation; do
            if [[ -f $role/$child.json ]]; then files+=("$role/$child.json"); fi
        done
    done
    for f in "${files[@]}"; do
        [[ -f $f && ! -L $f ]]
        mkdir -p "$tmp/input/$(dirname "$f")"
        cp -- "$f" "$tmp/input/$f"
    done
)
runner=()
if (( EUID == 0 )); then
    chgrp -R "$(id -gn bajuto-dev)" .
    runner=(runuser -u bajuto-dev --)
fi
chmod -R u=rX,g=rX,o= scripts deployment input
chmod 750 .
"${runner[@]}" env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/python3 -IB scripts/step05-mvp-provenance.py retrospective input > result
# Publish a complete receipt without overwriting any previous result.
stage=$(mktemp "${receipt}.XXXXXXXX")
cp result "$stage"
ln -T "$stage" "$receipt" || cmp "$stage" "$receipt"
rm -- "$stage"
echo "Retrospective PASS 4/4, execution and deployment OFF"
sha256sum "$receipt"
