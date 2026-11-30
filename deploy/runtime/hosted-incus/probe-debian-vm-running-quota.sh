#!/bin/sh
# Called only inside the offline qualification VM after stopped proof passes.
set -eu
umask 077
export LC_ALL=C
test "$#" -eq 3
name=$1 pool=$2 d=$3
case "$name" in gcc-stopped-*) ;; *) exit 2 ;; esac
case "$pool" in gccpool-*) ;; *) exit 2 ;; esac
case "$d" in /var/lib/gcc-stopped-quota.*) ;; *) exit 2 ;; esac
test "$(cat /sys/class/block/vda/serial)" = GCC-DISPOSABLE-ROOT
test "$(ls /sys/class/net)" = lo
test "$INCUS_DIR" = "$d/incus"
test -S "$INCUS_DIR/unix.socket"
dataset="$pool/containers/$name"
inc() { timeout 30 incus "$@" </dev/null; }
inside() { timeout 120 incus exec "$name" --env LC_ALL=C -- "$@" </dev/null; }

inc start "$name"
inc query "/1.0/instances/$name" >"$d/running.json"
python3 - "$d/instance.json" "$d/running.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f: before = json.load(f)
with open(sys.argv[2]) as f: after = json.load(f)
assert after["status"] == "Running" and after["status_code"] == 103
assert after["expanded_devices"] == before["expanded_devices"]
assert after["expanded_config"]["volatile.uuid"] == before["expanded_config"]["volatile.uuid"]
assert all(after["expanded_config"][key] == "false"
           for key in ("security.privileged", "security.nesting", "security.guestapi"))
PY

inside /bin/sh -eu -c '
for p in /dev/zfs /dev/incus/sock /dev/lxd/sock /run/incus/unix.socket /run/incus/unix.socket.user \
         /var/lib/incus/unix.socket /var/lib/incus/unix.socket.user; do
    test ! -e "$p" && test ! -L "$p" || exit 1
done
test "$(/bin/busybox ls /sys/class/net)" = lo
'
before=$(zfs get -Hp -o value used "$dataset")
guid=$(zfs get -Hp -o value guid "$dataset")
case "$before:$guid" in *[!0-9:]*) exit 1 ;; esac
test "$guid" = "$(awk '$1=="guid" {print $2}' "$d/zfs.tsv")"
test "$(zfs get -Hp -o value quota "$dataset")" = 268435456

# Two normal application writes, bounded to 352 MiB of random data on the
# synthetic guest's root volume. No device/admin interface is exercised.
inside /bin/busybox dd if=/dev/urandom of=/quota-under.bin bs=1048576 count=32 conv=fsync
test "$(inside /bin/busybox stat -c %s /quota-under.bin)" = 33554432
rc=0
inside /bin/busybox dd if=/dev/urandom of=/quota-over.bin bs=1048576 count=320 conv=fsync \
    >"$d/above-quota.log" 2>&1 || rc=$?
test "$rc" -eq 1
grep -Eq 'Disk quota exceeded|No space left on device' "$d/above-quota.log"
partial=$(inside /bin/busybox stat -c %s /quota-over.bin)
test "$partial" -ge 134217728
test "$partial" -lt 335544320
timeout 20 zpool sync "$pool"
after=$(zfs get -Hp -o value used "$dataset")
test "$after" -gt "$before"
test "$after" -le 268435456
test "$(zfs get -Hp -o value quota "$dataset")" = 268435456
test "$(zfs get -Hp -o value guid "$dataset")" = "$guid"
inc stop --force "$name"
inc query "/1.0/instances/$name" >"$d/stopped-after.json"
python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); assert (v["status"],v["status_code"])==("Stopped",102)' "$d/stopped-after.json"
printf 'Verified offline running guest socket/device absence and actual 256 MiB quota on the same dataset\n'
