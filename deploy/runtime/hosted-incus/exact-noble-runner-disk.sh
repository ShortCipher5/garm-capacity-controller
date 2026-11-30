#!/usr/bin/env bash
# Disposable external Incus dir-pool accounting and custody fixture.
# Never run on a configured workstation, self-hosted runner, or real daemon.
set -euo pipefail
export LC_ALL=C
umask 077
die() { printf 'native Incus runner disk fixture: %s\n' "$*" >&2; exit 1; }
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
   ${ImageOS:-} == ubuntu24 && ${RUNNER_OS:-} == Linux && ${RUNNER_ARCH:-} == X64 &&
   $(uname -m) == x86_64 && $(id -u) != 0 ]] || die 'requires disposable hosted Ubuntu x64'
[[ ${GITHUB_EVENT_NAME:-} == pull_request || ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]] || die 'unsupported event'
[[ ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ]] || die 'unidentified hosted job'
: "${RUNNER_TEMP:?need the hosted runner temporary directory}"
[[ "$RUNNER_TEMP" == /* && -d "$RUNNER_TEMP" && ! -L "$RUNNER_TEMP" ]] || die 'invalid temporary directory'
[[ -z ${INCUS_DIR:-} && -z ${INCUS_CONF:-} && -z ${INCUS_REMOTE:-} ]] || die 'will not use external daemon configuration'
[[ $# == 2 && $1 == "$RUNNER_TEMP/"* && ( $2 == packaged || $2 == direct ) ]] ||
  die 'expected local custody test binary and exact daemon mode'
test_binary=$1
daemon_mode=$2
[[ "$test_binary" == "$RUNNER_TEMP/gcc-runner-disk-custody.test" && -x "$test_binary" && -f "$test_binary" &&
   ! -L "$test_binary" && -O "$test_binary" && $(realpath -e "$test_binary") == "$test_binary" ]] ||
  die 'missing or invalid owned custody test binary'
cd "$(dirname "$0")"
bash ./install-noble-incus-702.sh
inc() { sudo -n timeout --kill-after=10s 60s incus "$@" </dev/null; }
[[ $(inc remote get-default) == local ]]
[[ $(inc query /1.0/storage-pools | jq -er 'length') == 0 ]] || die 'expected fresh daemon with no existing pools'
[[ $(inc query /1.0/projects | jq -er 'length') == 1 ]] || die 'unexpected existing projects'
[[ -z $(inc config get core.https_address) ]] || die 'unexpected existing listener'

# In the direct experiment, run the same verified executable under a new
# transient systemd UNIT, not the package socket. SO_PEERCRED for a listener
# opened by PID 1 cannot authenticate the service accepting its connections.
unit=incus.service
direct_stop() { sudo -n timeout 30 systemctl stop "$unit"; }
if [[ "$daemon_mode" == direct ]]; then
  packaged_pid=$(systemctl show --value --property=MainPID incus.service)
  [[ "$packaged_pid" =~ ^[1-9][0-9]*$ ]]
  binary=$(sudo -n readlink -e "/proc/$packaged_pid/exe")
  owner=$(dpkg-query -S "$binary")
  [[ "$binary" == /opt/incus/*/incusd && ( "$owner" == "incus-base: $binary" || "$owner" == "incus-base:amd64: $binary" ) ]] ||
    die 'running daemon is not the independently verified package executable'
  original_hash=$(sudo -n sha256sum "/proc/$packaged_pid/exe" | cut -d' ' -f1)
  [[ "$original_hash" =~ ^[a-f0-9]{64}$ ]]
  timeout 45 sudo -n systemctl stop incus.socket incus.service
  [[ $(systemctl is-active incus.socket || true) == inactive ]] || die 'packaged socket is still active'
  unit="gcc-direct-incus-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT.service"
  [[ $(systemctl show --value --property=LoadState "$unit") == not-found ]] ||
    die 'unexpected competing direct unit'
  trap 'direct_stop' EXIT
  # No listener FD or override is injected; the audited executable owns its
  # own Unix socket. Give it the conventional bundled helpers and libraries.
  timeout 35 sudo -n systemd-run --quiet --unit "$unit" --property=Delegate=yes \
    --property=KillMode=mixed --setenv=PATH=/opt/incus/bin:/opt/incus/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    --setenv=LD_LIBRARY_PATH=/opt/incus/lib --setenv=HOME=/var/lib/incus \
    --setenv=INCUS_LXC_HOOK=/opt/incus/share/lxc/hooks \
    --setenv=INCUS_LXC_TEMPLATE_CONFIG=/opt/incus/share/lxc/config \
    --setenv=INCUS_EXEC_PATH="$binary" -- "$binary" --group incus-admin
  timeout 90 sudo -n incus admin waitready
  [[ $(systemctl is-active incus.socket || true) == inactive ]] || die 'direct daemon unexpectedly activated a package socket'
fi
# Use the daemon mount namespace, whether or not the package uses a private
# one. Opening these paths from the GitHub shell would not prove what it sees.
daemon_pid=$(systemctl show --value --property=MainPID "$unit")
[[ "$daemon_pid" =~ ^[1-9][0-9]*$ ]] || die 'expected live native Incus service'
daemon_identity() {
  inc query /1.0 | jq -er --argjson pid "$daemon_pid" '
    select(.auth == "trusted" and .environment.server == "incus"
      and .environment.server_clustered == false and .environment.server_pid == $pid
      and .environment.server_version == "7.0.2")
    | .environment.certificate_fingerprint'
}
pin=$(daemon_identity)
[[ "$pin" =~ ^[a-f0-9]{64}$ ]] || die 'API did not identify exact local systemd-owned Incus 7.0.2'
if [[ "$daemon_mode" == packaged ]]; then
  # Select the expected executable from the independently verified package
  # inventory, not by hashing the live process to obtain its own expectation.
  mapfile -t packaged_candidates < <(dpkg-query -L incus-base |
    awk '/^\/opt\/incus\/[a-z0-9-]+\/incusd$/')
  [[ ${#packaged_candidates[@]} == 1 ]] || die 'pinned Incus package does not identify exactly one daemon executable'
  packaged_exe=${packaged_candidates[0]}
  packaged_owner=$(dpkg-query -S "$packaged_exe")
  [[ ( "$packaged_owner" == "incus-base: $packaged_exe" || "$packaged_owner" == "incus-base:amd64: $packaged_exe" ) &&
     -f "$packaged_exe" && -x "$packaged_exe" && ! -L "$packaged_exe" &&
     $(sudo -n readlink -e "/proc/$daemon_pid/exe") == "$packaged_exe" ]] ||
    die 'systemd MainPID does not run the expected pinned package executable'
  expected_hash=$(sha256sum "$packaged_exe" | cut -d' ' -f1)
  live_hash=$(sudo -n sha256sum "/proc/$daemon_pid/exe" | cut -d' ' -f1)
  [[ "$expected_hash" =~ ^[a-f0-9]{64}$ && "$live_hash" == "$expected_hash" ]] ||
    die 'packaged MainPID executable differs from the independent package pin'
else
  expected_hash=$(sudo -n sha256sum "/proc/$daemon_pid/exe" | cut -d' ' -f1)
  [[ "$expected_hash" =~ ^[a-f0-9]{64}$ && "$expected_hash" == "$original_hash" ]] ||
    die 'daemon executable changed'
fi
namespace=$(sudo -n stat -Lc '%i' "/proc/$daemon_pid/ns/mnt")
[[ "$namespace" =~ ^[1-9][0-9]*$ ]] || die 'daemon mount namespace identity unavailable'
in_daemon_mounts() { sudo -n nsenter -t "$daemon_pid" -m -- "$@"; }

work=$(mktemp -d "$RUNNER_TEMP/gcc-incus-disk.XXXXXXXX")
suffix=${work##*.}; suffix=${suffix,,}
pool="gcc-disk-pool-$suffix"
project="gcc-disk-project-$suffix"
guest="gcc-disk-guest-$suffix"
alias="gcc-disk-alpine-$suffix"
original_mount="$work/external"
source="$original_mount/runner-pool"
replacement="$work/replacement"
canonical="/var/lib/incus/storage-pools/$pool"
pool_owned=false; project_owned=false; guest_owned=false; image_owned=false
declare -a loops=()
cleanup() {
  local rc=$? local_fail=0 loop path
  trap - EXIT
  set +e
  if [[ "$guest_owned" == true ]]; then inc delete "$guest" --project "$project" --force >/dev/null || local_fail=1; fi
  if [[ "$project_owned" == true ]]; then inc project delete "$project" >/dev/null || local_fail=1; fi
  if [[ "$image_owned" == true ]]; then inc image delete "$alias" >/dev/null || local_fail=1; fi
  if [[ "$pool_owned" == true ]]; then inc storage delete "$pool" >/dev/null || local_fail=1; fi
  for path in "$replacement" "$original_mount"; do
    if in_daemon_mounts findmnt --noheadings --mountpoint "$path" >/dev/null; then
      in_daemon_mounts umount "$path" || local_fail=1
    fi
  done
  for loop in "${loops[@]}"; do sudo -n losetup --detach "$loop" || local_fail=1; done
  # The fixture owns only this new temporary subtree, never /var/lib/incus.
  if [[ "$work" == "$RUNNER_TEMP"/gcc-incus-disk.* && -d "$work" && ! -L "$work" && "$local_fail" == 0 ]]; then
    rm -f -- "$work/custody.log" "$original_mount.img" "$replacement.img" || local_fail=1
    rmdir -- "$original_mount" "$replacement" "$work" || local_fail=1
  fi
  if [[ "$daemon_mode" == direct ]]; then direct_stop || local_fail=1; fi
  if (( local_fail )); then echo 'Native Incus disk fixture cleanup failed' >&2; fi
  if (( rc )); then exit "$rc"; fi
  if (( local_fail )); then exit 1; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

[[ -c /dev/loop-control ]] || sudo -n modprobe loop
mkdir -m 0700 "$original_mount" "$replacement"
make_ext4() {
  local path=$1 size=$2 loop
  truncate -s "$size" "$path.img"
  loop=$(sudo -n losetup --find --show "$path.img")
  [[ "$loop" =~ ^/dev/loop[0-9]+$ ]] || die 'unexpected loop block device'
  [[ $(sudo -n losetup --noheadings --output BACK-FILE "$loop") == "$path.img" ]] ||
    die 'new loop device does not refer to the owned disposable image'
  loops+=("$loop")
  # Disable lazy background inode-table allocation for deterministic counters.
  sudo -n mkfs.ext4 -q -F -m 1 -E lazy_itable_init=0,lazy_journal_init=0 "$loop"
  in_daemon_mounts mount -t ext4 -o nodev,nosuid "$loop" "$path"
  [[ $(in_daemon_mounts findmnt -n -o FSTYPE --mountpoint "$path") == ext4 ]]
}
make_ext4 "$original_mount" 512M
make_ext4 "$replacement" 768M
# ext4 puts lost+found at volume root; assign a dedicated empty pool source.
in_daemon_mounts mkdir -m 0711 "$source"

inc storage create "$pool" dir "source=$source" >/dev/null
pool_owned=true
inc query "/1.0/storage-pools/$pool" | jq -e --arg pool "$pool" --arg source "$source" \
  '.name == $pool and .driver == "dir" and .status == "Created" and .config.source == $source'

inc remote list --format=csv | python3 -c '
import csv, sys
rows = [row for row in csv.reader(sys.stdin) if row and row[0] == "images"]
if len(rows) != 1 or rows[0][1].rstrip("/") != "https://images.linuxcontainers.org" or rows[0][2:5] != ["simplestreams", "none", "YES"]:
    raise SystemExit("unexpected image origin")'
image=$(inc image info images:alpine/3.22 | awk '/^Fingerprint: / {print $2}')
[[ "$image" =~ ^[a-f0-9]{64}$ ]] || die 'did not resolve a full disposable image fingerprint'
sudo -n timeout --kill-after=10s 160s incus image copy "images:$image" local: --alias "$alias" >/dev/null
image_owned=true
[[ $(inc image info "$alias" | awk '/^Fingerprint: / {print $2}') == "$image" ]]
printf 'Fixture guest image (resolved then fetched by full fingerprint): %s\n' "$image"
printf 'Fixture hosted kernel: %s, native Incus: 7.0.2\n' "$(uname -r)"
inc project create "$project" -c features.images=false >/dev/null
project_owned=true
controller_id=11111111-1111-4111-8111-111111111111
garm_pool_id=22222222-2222-4222-8222-222222222222
inc init "$image" "$guest" --project "$project" --storage "$pool" --no-profiles \
  -c security.privileged=false -c limits.cpu=1 -c limits.memory=256MiB \
  -c "user.runner-controller-id=$controller_id" -c "user.runner-pool-id=$garm_pool_id" >/dev/null
guest_owned=true
inc query "/1.0/instances/$guest?project=$project" | jq -e --arg pool "$pool" '
  .type == "container" and .profiles == [] and .expanded_config["security.privileged"] == "false"
  and ([.expanded_devices[]] | length == 1 and (.[0] | .type == "disk" and .path == "/" and .pool == $pool and (.source // "") == ""))'
inc start "$guest" --project "$project"

[[ $(in_daemon_mounts findmnt -n -o FSTYPE --target "$canonical") == ext4 ]]
[[ $(in_daemon_mounts stat -Lc '%d:%i' "$source") == "$(in_daemon_mounts stat -Lc '%d:%i' "$canonical")" ]]
[[ $(in_daemon_mounts stat -Lc '%d' "$canonical") != "$(in_daemon_mounts stat -Lc '%d' /)" ]]
[[ $(in_daemon_mounts stat -Lc '%d' "$canonical") != "$(in_daemon_mounts stat -Lc '%d' "$replacement")" ]]

# Prove a write in that effective guest root affects the daemon's actual
# external mount. This benchmark is independent of the sender implementation.
bytes_available() { in_daemon_mounts stat -f -c '%S %a' "$1" | awk '{printf "%.0f\n", $1*$2}'; }
before=$(bytes_available "$canonical")
inc exec "$guest" --project "$project" -- sh -ec 'dd if=/dev/zero of=/root/fixture-payload bs=1M count=16; sync'
after=$(bytes_available "$canonical")
(( before - after >= 16*1024*1024 )) || die 'guest data did not allocate space on the actual external mount'

# Anchor the test to this daemon's own reported identity (the directory
# check is a lower-level custody predicate, not a runtime route proof).
[[ $(daemon_identity) == "$pin" && $(sudo -n stat -Lc '%i' "/proc/$daemon_pid/ns/mnt") == "$namespace" ]] ||
  die 'exact daemon identity or namespace changed before qualification'
in_daemon_mounts env GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  GCC_HOSTED_INCUS_DISK_FIXTURE="$GITHUB_RUN_ID/$GITHUB_RUN_ATTEMPT" GCC_HOSTED_INCUS_POOL="$pool" \
  GCC_HOSTED_INCUS_POOL_SOURCE="$source" GCC_HOSTED_INCUS_OTHER_EXT4="$replacement" \
  GCC_HOSTED_INCUS_CERT_FP="$pin" GCC_HOSTED_INCUS_MOUNT_NS="$namespace" \
  GCC_HOSTED_INCUS_DAEMON_MODE="$daemon_mode" GCC_HOSTED_INCUS_DAEMON_SHA="$expected_hash" GCC_HOSTED_INCUS_DAEMON_PID="$daemon_pid" \
  GCC_HOSTED_INCUS_PROJECT="$project" GCC_HOSTED_INCUS_GUEST="$guest" \
  GCC_HOSTED_INCUS_CONTROLLER="$controller_id" GCC_HOSTED_INCUS_GARM_POOL="$garm_pool_id" \
  timeout 90 "$test_binary" -test.run '^TestHostedIncusPoolDirectoryCustody$' -test.v | tee "$work/custody.log"
[[ $(daemon_identity) == "$pin" && $(sudo -n stat -Lc '%i' "/proc/$daemon_pid/ns/mnt") == "$namespace" ]] ||
  die 'exact daemon identity or namespace changed during qualification'
grep -Eq '^--- PASS: TestHostedIncusPoolDirectoryCustody \(' "$work/custody.log"
# Files and routing remain usable after restoring the disposable mount.
inc exec "$guest" --project "$project" -- test -s /root/fixture-payload
echo 'PASS exact external ext4 custody with a real Incus guest, mount replacement, and detach'
