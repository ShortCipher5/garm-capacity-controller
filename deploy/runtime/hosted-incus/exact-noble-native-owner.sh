#!/usr/bin/env bash
# Disposable GitHub-hosted diagnostic; never run against a host deployment.
set -euo pipefail
umask 077
export LC_ALL=C
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${ImageOS:-} == ubuntu24 && ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 && $(id -u) != 0 ]]
[[ ${GITHUB_EVENT_NAME:-} == pull_request || ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]]
[[ ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ]]
[[ -z ${INCUS_DIR:-} && -z ${INCUS_CONF:-} && -z ${INCUS_REMOTE:-} ]]
[[ $# == 1 && $1 == /* && -f $1 && -x $1 && ! -L $1 ]]
typed_test=$1
cd "$(dirname "$0")"
printf 'Phase: verify ZFS for running Ubuntu kernel %s\n' "$(uname -r)"
if ! timeout 12 sudo -n modprobe zfs; then
  echo 'BLOCKED [running-kernel ZFS]: native module absent or cannot load on this runner; no package or quota qualification ran' >&2
  exit 1
fi
[[ -c /dev/zfs ]] || { echo 'BLOCKED [running-kernel ZFS]: /dev/zfs unavailable' >&2; exit 1; }
bash ./install-noble-incus-702.sh --native-owner
printf 'Phase: start isolated private daemon and measure its stopped quota readback\n'
# Nothing talks to the package daemon after this point. The experiment uses a
# different, private state directory and a root-only Unix socket path.
sudo -n systemctl stop incus.socket incus.service
work=$(mktemp -d /tmp/gcc-owner702.XXXXXXXX)
native=$(sudo -n mktemp -d /run/gcc-owner702.XXXXXXXX)
suffix=${work##*.}; suffix=${suffix,,}
pool=gcc702-$suffix
guest=gcc-owner-$suffix
group=root
[ "$(sudo -n stat -c '%u:%a' "$native")" = 0:700 ]
inc() { sudo -n timeout --kill-after=5s 65s env INCUS_DIR="$native" INCUS_CONF="$native/client" incus "$@" </dev/null; }
daemon_started=false; zpool_created=false; incus_pool_created=false; guest_created=false
cleanup() {
  local rc=$? failed=0
  trap - EXIT; set +e
  if [[ $guest_created == true ]]; then inc delete "$guest" --project default --force >/dev/null || failed=1; fi
  if [[ $incus_pool_created == true ]]; then inc storage delete "$pool" >/dev/null || failed=1; fi
  if [[ $daemon_started == true ]]; then
    sudo -n timeout 20 systemctl stop "gcc-owner702-$suffix.service" || failed=1
  fi
  if [[ $zpool_created == true ]]; then
    if sudo -n zpool list -H -o name | grep -Fxq -- "$pool"; then
      sudo -n timeout 25 zpool destroy "$pool" || failed=1
    fi
  fi
  if (( failed == 0 )); then
    sudo -n rm -rf -- "$native" "$work" || failed=1
  fi
  if (( rc != 0 )); then exit "$rc"; fi
  exit "$failed"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
daemon=$(systemctl show --value -p ExecStart incus.service | sed -n 's/^{ path=\([^ ;]*\) ;.*/\1/p')
[[ $daemon == /opt/incus/lib/systemd/incusd || $daemon == /usr/lib/incus/incusd || $daemon == /usr/sbin/incusd ]]
[[ -x $daemon && $(stat -Lc '%u' "$daemon") == 0 ]]
sudo -n systemd-run --quiet --unit "gcc-owner702-$suffix" --setenv="INCUS_DIR=$native" "$daemon" --group "$group"
daemon_started=true
inc admin waitready
pid=$(systemctl show --value -p MainPID "gcc-owner702-$suffix.service")
[[ $pid =~ ^[1-9][0-9]*$ ]]
sudo -n python3 - "$native/unix.socket" "$pid" <<'SOCKET'
import socket, struct, sys
with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(5)
    client.connect(sys.argv[1])
    peer, uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if (peer, uid) != (int(sys.argv[2]), 0):
        raise SystemExit("private daemon socket peer did not match expected root process")
SOCKET
[[ -S $native/unix.socket ]] || sudo -n test -S "$native/unix.socket"
[[ -z $(inc config get core.https_address) && -z $(inc config get cluster.https_address) ]]
sudo -n zfs version >"$work/zfs-version"
truncate -s 2G "$work/vdev"
if sudo -n zpool list -H -o name | grep -Fxq -- "$pool"; then exit 1; fi
sudo -n zpool create -o cachefile=none -O mountpoint=none "$pool" "$work/vdev"
zpool_created=true
inc storage create "$pool" zfs source="$pool"
incus_pool_created=true
fingerprint=$(inc image info images:alpine/3.22 | awk '/^Fingerprint: / {print $2}')
[[ $fingerprint =~ ^[a-f0-9]{64}$ ]]
sudo -n timeout --kill-after=10s 180s env INCUS_DIR="$native" INCUS_CONF="$native/client" incus image copy "images:$fingerprint" local:
inc init "$fingerprint" "$guest" --project default --storage "$pool" --no-profiles \
  -d root,size=256MiB \
  -c limits.cpu=1 -c limits.memory=256MiB -c limits.memory.enforce=hard -c limits.memory.swap=false \
  -c security.privileged=false -c security.nesting=false -c security.idmap.isolated=true \
  -c security.guestapi=false -c boot.autostart=false -c boot.autorestart=false
guest_created=true
# Observation phase: only read-only APIs, no guest start, no operation history.
get() {
  sudo -n curl --disable --noproxy '*' --silent --show-error --fail --max-time 15     --max-filesize 1048576 --unix-socket "$native/unix.socket" "http://localhost$1" >"$work/$2"
}
get /1.0 root.json
get "/1.0/instances/$guest" instance.json
get "/1.0/storage-pools/$pool" pool.json
get "/1.0/storage-pools/$pool/volumes/container/$guest" volume.json
sudo -n zfs get -Hp -o name,property,value guid,type,quota,refquota "$pool/containers/$guest" >"$work/zfs.tsv"
get "/1.0/storage-pools/$pool" pool-after.json
get "/1.0/instances/$guest" instance-after.json
sudo -n zfs get -Hp -o name,property,value guid,type,quota,refquota "$pool/containers/$guest" >"$work/zfs-after.tsv"
get /1.0 root-after.json
python3 ./probe-native-owner-702.py "$work" "$pool" "$guest" "$fingerprint"
timeout 45 sudo -n env GCC_OWNER702_TEST=true GCC_OWNER702_SOCKET="$native/unix.socket" \
  GCC_OWNER702_PID="$pid" GCC_OWNER702_POOL="$pool" GCC_OWNER702_GUEST="$guest" GCC_OWNER702_IMAGE="$fingerprint" \
  "$typed_test" -test.v -test.run '^TestHostedPrivateOwnerReadContract702$' | tee "$work/typed.log"
grep -Eq '^--- PASS: TestHostedPrivateOwnerReadContract702 \(' "$work/typed.log"
