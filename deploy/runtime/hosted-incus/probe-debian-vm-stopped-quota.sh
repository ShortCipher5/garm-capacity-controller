#!/bin/sh
# Boot-only proof has already verified the VM-local module and device.
set -eu
umask 077
export LC_ALL=C
test "$(id -u)" = 0
test "$(cat /sys/class/block/vda/serial)" = GCC-DISPOSABLE-ROOT
test "$(ls /sys/class/net)" = lo
test "$(uname -r)" = 6.12.118+deb13-amd64
test "$(stat -f -c %T /sys/fs/cgroup)" = cgroup2fs
case "${1-}" in
    '') driver=zfs; test -c /dev/zfs ;;
    dir-smoke) driver=dir; test ! -e /dev/zfs ;;
    *) exit 2 ;;
esac
test ! -e /var/lib/incus/unix.socket
test ! -e /run/incus/unix.socket
test ! -e /var/lib/incus/unix.socket.user
test ! -e /run/incus/unix.socket.user
input=/var/lib/gcc-vm-native/fixture-image/usr/bin/busybox
test -x "$input"
runtime=/usr/local/sbin/gcc-vm-running-quota
d=$(mktemp -d /var/lib/gcc-stopped-quota.XXXXXXXX)
suffix=${d##*.}
suffix=$(printf %s "$suffix" | tr '[:upper:]' '[:lower:]')
pool="gccpool-$suffix"
name="gcc-stopped-$suffix"
export INCUS_DIR="$d/incus" INCUS_CONF="$d/client"
pool_created=false
incus_pool=false
guest_created=false
image_created=false
running_checked=false
phase=prepare-private-quota
pid=
inc() { timeout 30 incus "$@" </dev/null; }
verify_empty_inventory() {
    python3 - "$1" "$2" <<'PY_CLEANUP_INVENTORY'
import json
import sys

endpoint, response_file = sys.argv[1:]
allowed = ("instances", "storage-pools", "images")
if endpoint not in allowed:
    raise SystemExit("unexpected fixture cleanup endpoint")

def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate response field")
        result[key] = value
    return result

try:
    with open(response_file, encoding="utf-8") as source:
        response = json.load(source, object_pairs_hook=unique_fields)
except (OSError, ValueError):
    raise SystemExit(f"cleanup inventory {endpoint}: missing or invalid raw JSON")
if not isinstance(response, dict) or (
    response.get("type"), response.get("status"), response.get("status_code"),
    response.get("error_code"), response.get("error"), response.get("operation")
) != ("sync", "Success", 200, 0, "", ""):
    raise SystemExit(f"cleanup inventory {endpoint}: unsuccessful raw response")
if type(response["status_code"]) is not int or type(response["error_code"]) is not int:
    raise SystemExit(f"cleanup inventory {endpoint}: invalid status-code type")
if "metadata" not in response:
    raise SystemExit(f"cleanup inventory {endpoint}: missing metadata")
metadata = response["metadata"]
# In Incus 6.0.4 storagePoolsGet returns nil []string when the last pool
# is gone. Instance and image listings use non-nil slices and must be [].
if metadata != [] and not (endpoint == "storage-pools" and metadata is None):
    raise SystemExit(f"cleanup inventory {endpoint}: collection is not explicitly empty")
print(f"Verified cleanup inventory {endpoint}: empty")
PY_CLEANUP_INVENTORY
}

cleanup() {
    result=$?
    trap - EXIT
    set +e
    if test "$guest_created" = true; then
        if test -x "$runtime"; then inc delete --force "$name" || result=1
        else inc delete "$name" || result=1; fi
    fi
    if test -x "$runtime" && test "$image_created" = true; then inc image delete "$name" || result=1; fi
    if test "$incus_pool" = true; then inc storage delete "$pool" || result=1; fi
    if test -x "$runtime" && test "$running_checked" = true; then
        for endpoint in instances storage-pools images; do
            if inc query --raw "/1.0/$endpoint" >"$d/removed-$endpoint.json"; then
                verify_empty_inventory "$endpoint" "$d/removed-$endpoint.json" || result=1
            else
                echo "cleanup inventory $endpoint: raw query failed" >&2
                result=1
            fi
        done
    fi
    if test -n "$pid"; then
        kill "$pid" || result=1
        for i in 1 2 3 4 5; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 1
        done
        if kill -0 "$pid" 2>/dev/null; then result=1; fi
        wait "$pid" || :
    fi
    if test "$pool_created" = true; then
        pools=$(zpool list -H -o name) || result=1
        if printf '%s\n' "$pools" | grep -Fxq -- "$pool"; then timeout 20 zpool destroy "$pool" || result=1; fi
        pools=$(zpool list -H -o name) || result=1
        if printf '%s\n' "$pools" | grep -Fxq -- "$pool"; then result=1; fi
    fi
    if test "$result" -ne 0; then
        if test -f "$d/daemon.log"; then
            if test -x "$runtime"; then
                tail -c 8192 "$d/daemon.log" |
                    LC_ALL=C tr -cd '\11\12\40-\176' |
                    sed -E 's@/var/lib/gcc-stopped-quota\.[[:alnum:]]+@<fixture-dir>@g;
                            s@gcc-stopped-[[:alnum:]]+@<fixture-instance>@g;
                            s@gccpool-[[:alnum:]]+@<fixture-pool>@g' >&2
            else
                tail -n 40 "$d/daemon.log" >&2
            fi
        fi
        echo "GCC_VM_NATIVE_STAGE_FAILED stage=$phase rc=$result"
        exit "$result"
    fi
    if test -x "$runtime"; then
        test "$running_checked" = true || exit 1
        if test "$driver" = dir; then echo GCC_VM_INCUS_DIR_START_STOP_OK
        else echo GCC_VM_RUNNING_DUMMY_QUOTA_OK; fi
    else
        echo GCC_VM_STOPPED_DUMMY_QUOTA_OK
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$INCUS_DIR" "$INCUS_CONF" "$d/rootfs" "$d/rootfs/bin" "$d/rootfs/dev" "$d/rootfs/run"
if test "$driver" = zfs; then
    truncate -s 2G "$d/loop-pool"
    if zpool list -H -o name | grep -Fxq -- "$pool"; then exit 1; fi
    timeout 20 zpool create -o cachefile=none -O mountpoint=none "$pool" "$d/loop-pool"
    pool_created=true
fi
if test -x "$runtime"; then
    # Request upstream INFO instance logs only for the running fixture.
    /usr/libexec/incus/incusd --verbose --group root >"$d/daemon.log" 2>&1 &
else
    /usr/libexec/incus/incusd --group root >"$d/daemon.log" 2>&1 &
fi
pid=$!
timeout 25 incus admin waitready
test -S "$INCUS_DIR/unix.socket"
test ! -e /var/lib/incus/unix.socket
test ! -e /run/incus/unix.socket
test ! -e /var/lib/incus/unix.socket.user
test ! -e /run/incus/unix.socket.user
https_address=$(inc config get core.https_address)
cluster_address=$(inc config get cluster.https_address)
test -z "$https_address"
test -z "$cluster_address"
inc query /1.0 >"$d/server.json"
python3 - "$d/server.json" <<'PY'
import json, sys
x = json.load(open(sys.argv[1], encoding="utf-8"))
assert x["auth"] == "trusted" and x["environment"]["server_version"] == "6.0.4"
assert x["environment"]["server_clustered"] is False
PY
if test "$driver" = zfs; then inc storage create "$pool" zfs source="$pool"
else test -x "$runtime"; inc storage create "$pool" dir; fi
incus_pool=true
cp "$input" "$d/rootfs/bin/busybox"
ln -s busybox "$d/rootfs/bin/sh"
if test -x "$runtime"; then
    mkdir "$d/rootfs/sbin" "$d/rootfs/etc" "$d/rootfs/proc" "$d/rootfs/sys" "$d/rootfs/tmp"
    printf '#!/bin/sh\nexec /bin/busybox sleep 3600\n' > "$d/rootfs/sbin/init"
    chmod 0755 "$d/rootfs/sbin/init"
    chmod 1777 "$d/rootfs/tmp"
fi
printf 'architecture: x86_64\ncreation_date: 1763164800\nproperties:\n  description: signed Debian BusyBox stopped fixture\n' >"$d/metadata.yaml"
tar -C "$d" -cf "$d/metadata.tar" metadata.yaml
tar -C "$d/rootfs" -cf "$d/rootfs.tar" .
inc image import "$d/metadata.tar" "$d/rootfs.tar" --alias "$name"
image_created=true
fingerprint=$(inc image info "$name" | sed -n 's/^Fingerprint: //p')
case "$fingerprint" in '') exit 1 ;; esac
set --
if test "$driver" = zfs; then set -- -d root,size=256MiB; fi
inc init "$name" "$name" --storage "$pool" --no-profiles "$@" \
    -c security.privileged=false -c security.nesting=false -c security.guestapi=false -c limits.cpu=1 \
    -c limits.memory=128MiB -c boot.autostart=false
guest_created=true
inc query "/1.0/instances/$name" >"$d/instance.json"
inc query "/1.0/storage-pools/$pool/volumes/container/$name" >"$d/volume.json"
if test "$driver" = zfs; then
    zfs get -Hp -o property,value guid,type,quota,refquota "$pool/containers/$name" >"$d/zfs.tsv"
fi
python3 - "$d" "$pool" "$name" "$fingerprint" "$driver" <<'PY'
import json, re, sys, uuid
from pathlib import Path
d, pool, name, fingerprint, driver = sys.argv[1:]
root = Path(d)
def read(filename):
    return json.loads((root / filename).read_text())
assert re.fullmatch(r"[0-9a-f]{64}", fingerprint)
x = read("instance.json")
assert (x["name"], x["type"], x["status"], x["status_code"], x["profiles"]) == (name, "container", "Stopped", 102, [])
devices = {"root": {"type":"disk", "path":"/", "pool":pool}}
if driver == "zfs":
    devices["root"]["size"] = "256MiB"
assert x["devices"] == x["expanded_devices"] == devices
cfg = x["expanded_config"]
assert cfg["volatile.base_image"] == fingerprint
assert all(cfg[key] == "false" for key in ("security.privileged", "security.nesting", "security.guestapi"))
assert not cfg.get("raw.lxc") and not cfg.get("raw.idmap")
for k in ("volatile.uuid", "volatile.uuid.generation"):
    assert str(uuid.UUID(cfg[k])) == cfg[k] and uuid.UUID(cfg[k]).int > 0
v = read("volume.json")
assert (v["name"], v["type"], v["content_type"]) == (name, "container", "filesystem")
if driver == "dir":
    print("Verified stopped UUID and configured root-only dir volume; no quota claim")
    sys.exit(0)
pairs = [line.split("\t") for line in (root / "zfs.tsv").read_text().splitlines()]
props = dict(pairs)
assert len(pairs) == len(props) == 4 and re.fullmatch(r"[1-9][0-9]*", props["guid"])
assert props["type"] == "filesystem" and props["quota"] == str(256 << 20)
print("Verified stopped UUID, default-project ZFS filesystem and exact 256 MiB quota")
print("Configured devices: bounded root disk only; no ZFS device/management socket. Runtime absence NOT verified; dummy never booted.")
PY
inc file pull "$name/bin/busybox" "$d/readback-busybox"
cmp "$input" "$d/readback-busybox"

if test -x "$runtime"; then
    phase=running-dummy-quota
    "$runtime" "$name" "$pool" "$d" "$driver"
    running_checked=true
    phase=verify-running-quota-cleanup
fi
