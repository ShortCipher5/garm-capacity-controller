#!/usr/bin/env bash
# Hosted OpenZFS experiment. Never run against a deployment.
set -euo pipefail
umask 077
export LC_ALL=C
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${ImageOS:-} == ubuntu24 && ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 && $(id -u) != 0 ]]
[[ ${GITHUB_EVENT_NAME:-} == pull_request || ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]]
[[ ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ]]
[[ $# == 3 && -n ${RUNNER_TEMP:-} ]]
for bin in "$@"; do [[ $bin == "$RUNNER_TEMP"/gcc-modern-* && -f $bin && -x $bin && ! -L $bin ]]; done
cd "$(dirname "$0")"
timeout 12 sudo -n modprobe zfs
[[ -c /dev/zfs ]]
# Use the scoped, signed package setup already proven in the private probe.
bash ./install-noble-incus-702.sh --native-owner
sudo -n systemctl stop incus.socket incus.service
expected=$'zfs-2.2.2-0ubuntu9.5\nzfs-kmod-2.4.1-1ubuntu5.1'
observed=$(timeout 12 sudo -n zfs version)
[[ $observed == "$expected" ]] || { printf 'Different experiment tuple:\n%s\n' "$observed" >&2; exit 1; }
registry=/var/lib/garm-capacity
mount=/run/garm-ctl
[[ ! -e $registry && ! -L $registry && ! -e $mount && ! -L $mount ]]
work=$(sudo -n mktemp -d /var/lib/gcc-zfs-artifact.XXXXXXXX)
suffix=${work##*.}; pool=gccartifact-${suffix,,}
pool_created=false
registry_created=false
cleanup() {
  local rc=$? fail=0
  trap - EXIT; set +e
  if [[ $pool_created == true ]]; then
    timeout 20 sudo -n zpool destroy "$pool" || fail=1
  fi
  if [[ -d $mount && ! -L $mount ]]; then sudo -n rmdir -- "$mount" || fail=1; fi
  if [[ $registry_created == true ]]; then
    sudo -n rmdir -- "$registry/host-artifact-birth" "$registry" || fail=1
  fi
  if (( fail == 0 )); then sudo -n rm -rf -- "$work" || fail=1; fi
  if (( rc != 0 )); then exit "$rc"; fi
  exit "$fail"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
sudo -n install -d -m 0700 "$registry"
registry_created=true
sudo -n install -d -m 0700 "$registry/host-artifact-birth"
for b in zfs zpool; do
  found=$(readlink -f "$(command -v "$b")")
  [[ $found == /usr/* && $(stat -Lc '%u' "$found") == 0 ]]
  sudo -n install -m 0500 "$found" "$work/$b"
done
sudo -n install -m 0500 "$1" "$work/artifact.test"
sudo -n install -m 0500 "$2" "$work/zfs-exec"
sudo -n install -m 0500 "$3" "$work/quota-read"
printf 'synthetic diagnostic image\n' | sudo -n tee "$work/runtime.raw" >/dev/null
sudo -n chmod 0400 "$work/runtime.raw"
sudo -n truncate -s 2G "$work/vdev"
if sudo -n zpool list -H -o name | grep -Fxq -- "$pool"; then exit 1; fi
timeout 20 sudo -n zpool create -o cachefile=none -O mountpoint=none -O canmount=off "$pool" "$work/vdev"
pool_created=true
timeout 15 sudo -n zfs create -u -o mountpoint=none -o canmount=off -o zoned=off "$pool/test-parent"
sudo -n timeout 100 unshare --mount --propagation private \
  env GCC_HOSTED_MODERN_ZFS=true GCC_MODERN_ZFS_ARTIFACTS="$work" GCC_MODERN_ZFS_POOL="$pool" \
  "$work/artifact.test" -test.v -test.run '^(TestHostedModernArtifactPrimitives|TestHostedModernDelegation)$' | tee /dev/stderr |
  awk '/^--- PASS: TestHostedModernArtifactPrimitives / { a=1 }
       /^--- PASS: TestHostedModernDelegation / { b=1 }
       END { exit !(a && b) }'

