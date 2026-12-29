#!/usr/bin/env bash
# Called only for the disposable build, before any site configuration exists.
set -euo pipefail
work=$1
results=$2
revision=$(git rev-parse HEAD)
container=
cleanup_inventory() {
  if [[ -n $container ]]; then docker rm -v "$container" >/dev/null; fi
}
trap cleanup_inventory EXIT
inventory_binary() {
  local binary=$1 hash cgo=1
  if [[ ${binary##*/} = capacity-ci-history-init ]]; then cgo=0; fi
  hash=$(sha256sum "$binary")
  CGO_ENABLED=$cgo python3 -B deploy/runtime/release_inventory.py "$binary" "${hash%% *}" "$revision" \
    "$results/base-images.json" >"$work/inventory.json"
  mv "$work/inventory.json" "$results/inventory-${binary##*/}.json"
}
inventory_image() {
  local image=$1 name=$2
  # Do not run image entry points to inspect artifacts.
  container=$(docker create --network none --entrypoint /bin/false "$image")
  docker cp "$container:/usr/local/bin/$name" "$work/$name"
  cleanup_inventory
  container=
  inventory_binary "$work/$name"
}
inventory_image capacity-gateway:qualification capacity-gateway
inventory_image capacity-ledger:qualification capacity-ledger
inventory_image "$3" capacity-stock-ingress
inventory_image "$4" capacity-ci-history-init
inventory_binary "$work/provider/capacity-provider"
