#!/usr/bin/env bash
# Runs only against a freshly created, loopback-only disposable fixture. The
# optional binary path avoids a second download; the Go test still checks SHA.
set -euo pipefail
if (( $# > 1 )); then echo "usage: $0 [official-garm-v0.2.2-binary]" >&2; exit 2; fi
test "$(uname -s):$(uname -m)" = "Linux:x86_64" || { echo 'Linux amd64 required' >&2; exit 2; }
test "$(go env CGO_ENABLED)" = 1 || { echo 'CGO with a C compiler is required' >&2; exit 2; }
if (( $# )); then
  binary="$(realpath -- "$1")"
else
  work="$(mktemp -d)"
  trap 'rm -rf -- "$work"' EXIT
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --output "$work/garm.tgz" https://github.com/cloudbase/garm/releases/download/v0.2.2/garm-linux-amd64.tgz
  (cd "$work"; echo '43daaa4f76af2749beaf962778b031ee5b68f773fdea8c4108548eac1ecd3538  garm.tgz' | sha256sum --check; tar xzf garm.tgz garm)
  binary="$work/garm"
fi
cd "$(dirname "$0")/../.."
GARM_STOCK_022_BINARY="$binary" go test -race -v -count=1 -timeout=4m ./integration/stock-provider-installed
