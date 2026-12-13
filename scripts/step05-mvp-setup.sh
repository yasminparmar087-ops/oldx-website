#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
sdk=${BAJUTO_SDK:-"$HOME/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk"}
py="$sdk/platform/bundledpythonunix/bin/python3"
test -x "$py"
if [[ ! -e gcrane && ! -e "$HOME"/step05-setup-7667499077/started ]]; then
  test "$(uname -sm)" = "Linux x86_64"
  archive=$(mktemp)
  curl --proto '=https' --proto-redir '=https' -fsSL --max-time 120 \
    https://github.com/google/go-containerregistry/releases/download/v0.22.1/go-containerregistry_Linux_x86_64.tar.gz -o "$archive"
  echo "0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0  $archive" | sha256sum -c -
  tar -xOzf "$archive" gcrane > gcrane
  echo "c7d662822f636cfa90506b83b570a13848e3f9a90eaea8458a986b9b44478573  gcrane" | sha256sum -c -
  chmod 700 gcrane
fi
touch ../started
exec "$py" -IB step05-mvp-setup.py "$sdk"
