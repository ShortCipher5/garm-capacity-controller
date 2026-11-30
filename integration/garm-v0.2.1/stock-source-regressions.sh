#!/usr/bin/env bash
# Tests unmodified stock label matching and bootstrap token expiry using only synthetic data.
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=${1:?Usage: stock-source-regressions.sh DISPOSABLE-CHECKOUT}
cd "$work"
revision=$(git rev-parse HEAD)
case "$revision" in
  154638445c3949c1958b01812f69d9a1e4d82684|fdb779af3b7e467cb71c6a77be2187e41bdfcef8) ;;
  *) printf 'Unsupported stock GARM source: %s\n' "$revision" >&2; exit 1 ;;
esac
label_test=database/sql/stock_pool_label_qualification_test.go
timeout_test=auth/stock_bootstrap_timeout_qualification_test.go
for fixture in "$label_test" "$timeout_test"; do
  if [[ -e "$fixture" || -L "$fixture" ]]; then
    echo "Refusing to replace existing test fixture: $fixture" >&2
    exit 1
  fi
done
logs=$(mktemp -d)
trap 'rm -f -- "$label_test" "$timeout_test" "$logs/label.log" "$logs/auth.log"; rmdir -- "$logs"' EXIT
cp "$here/stock-pool-label-test.go.txt" "$label_test"
go test -v -mod=vendor -tags testing -race -count=1 -timeout=2m \
  -run '^TestPoolsTestSuite$/^TestStockPoolRequiresEveryWorkflowLabel$' ./database/sql | tee "$logs/label.log"
grep -Eq '^[[:space:]]*--- PASS: TestPoolsTestSuite/TestStockPoolRequiresEveryWorkflowLabel[[:space:]]' "$logs/label.log"
cp "$here/stock-bootstrap-timeout-test.go.txt" "$timeout_test"
GCC_FIXTURE_BOOTSTRAP_MINUTES=$(python3 - "$here/stock-incus-contract.toml" <<'PYTOML'
import sys
import tomllib
with open(sys.argv[1], "rb") as source:
    print(tomllib.load(source)["pool"]["runner_bootstrap_timeout"])
PYTOML
)
GCC_FIXTURE_BOOTSTRAP_MINUTES="$GCC_FIXTURE_BOOTSTRAP_MINUTES" \
  go test -v -mod=vendor -tags testing -race -count=1 -timeout=2m \
    -run '^TestStockBootstrapTimeoutUsesMinutes$' ./auth | tee "$logs/auth.log"
grep -Eq '^--- PASS: TestStockBootstrapTimeoutUsesMinutes[[:space:]]' "$logs/auth.log"
