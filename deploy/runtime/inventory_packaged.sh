#!/usr/bin/env bash
# Inspect stopped containers and flat exports before creating site fixtures.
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
  local binary=$1 key=$2 metadata=$3 hash cgo=1
  case ${binary##*/} in capacity-ci-history-init|ancillary-proof) cgo=0;; esac
  hash=$(sha256sum "$binary")
  CGO_ENABLED=$cgo python3 -B deploy/runtime/release_inventory.py "$binary" "${hash%% *}" "$revision" \
    "$results/base-images.json" --metadata "$metadata" >"$work/inventory.json"
  mv "$work/inventory.json" "$results/inventory-$key.json"
}
inventory_image() {
  local image=$1 name=$2 metadata="$work/meta-$2"
  mkdir "$metadata"
  container=$(docker create --network none --entrypoint /bin/false "$image")
  docker inspect --format '{{.Image}}' "$container" >"$metadata/image"
  docker cp "$container:/usr/local/bin/$name" "$work/$name"
  docker cp "$container:/var/lib/dpkg/status" "$metadata/status"
  if [[ $name == capacity-gateway ]]; then
    docker cp "$container:/usr/local/share/capacity-admin" "$metadata/assets"
    docker build -f "$work/locked.Dockerfile" --target web-attribution --output "type=local,dest=$metadata" .
  fi
  cleanup_inventory
  container=
  inventory_binary "$work/$name" "$name" "$metadata"
}
inventory_image capacity-gateway:qualification capacity-gateway
inventory_image capacity-ledger:qualification capacity-ledger
inventory_image "$3" capacity-stock-ingress
inventory_image "$4" capacity-ci-history-init
inventory_binary "$work/provider/capacity-provider" capacity-provider "$work/provider"
for target in stock-recovery-tool stock-reader; do
  docker build -f "$work/locked.Dockerfile" --target "$target" --iidfile "$work/iid" .
  inventory_image "$(cat "$work/iid")" "capacity-${target%-tool}"
done
for target in native-owner-artifacts writer-recovery-artifacts native-bundle-tool native-runtime-assets-helper ancillary-proof-artifact; do
  dest="$work/export-$target"
  options=()
  if [[ $target == ancillary-proof-artifact ]]; then
    options+=(--build-context ancillary-proof-source=deploy/runtime/ancillary-proof)
  fi
  docker build -f "$work/locked.Dockerfile" --target "$target" "${options[@]}" --output "type=local,dest=$dest" .
  if [[ -f $dest/SHA256SUMS ]]; then (cd "$dest" && sha256sum -c SHA256SUMS); fi
  for binary in "$dest"/*; do
    [[ ${binary##*/} == SHA256SUMS ]] && continue
    inventory_binary "$binary" "$target-${binary##*/}" "$dest"
  done
done
