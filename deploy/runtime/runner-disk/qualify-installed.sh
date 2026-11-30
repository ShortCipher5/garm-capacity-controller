#!/usr/bin/env bash
# Runs only in a disposable and isolated hosted job; no production endpoints or keys.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${RUNNER_OS:-} == Linux && $(id -u) != 0 ]]
[[ $# == 2 && -f $1 && -f $2 ]]
root=$(mktemp -d /tmp/gcc-installed-disk-XXXXXXXX)
trap 'sudo -n rm -rf -- "$root"' EXIT
sudo -n chown root:root "$root"
sudo -n install -m 0555 "$1" "$root/fixture"
sudo -n install -m 0555 "$2" "$root/capacity-runner-disk-telemetry"
# Root-owned immutable fixture executables; private /etc and tmpfs ensure
# the test cannot read or modify real installation material. Mounts die on exit.
sudo -n env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GCC_INSTALLED_DISK_FIXTURE="$root" \
 unshare --mount --propagation private bash -euc '
 root=$GCC_INSTALLED_DISK_FIXTURE
 mkdir -p "$root/daemon/storage-pools/pool"
 chmod 0755 "$root"
 truncate -s 64M "$root/ext4"
 mkfs.ext4 -q -F "$root/ext4"
 mount -o loop,nosuid,nodev,noexec "$root/ext4" "$root/daemon/storage-pools/pool"
 mount -t tmpfs -o nosuid,nodev,noexec tmpfs /etc
 exec setpriv --no-new-privs "$root/fixture" -test.run "^TestInstalledOriginalEndToEnd$" -test.v
 '
