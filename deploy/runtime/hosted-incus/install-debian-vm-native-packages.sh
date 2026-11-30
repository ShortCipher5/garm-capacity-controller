#!/bin/sh
# Only invoked by the synthetic offline VM's first-boot systemd service.
set -eu
umask 077
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
state=/var/lib/gcc-vm-native
media=/run/gcc-vm-packages
abi=6.12.118+deb13-amd64
zfs=2.3.9-0+deb13u1
dkms_version=2.3.9
dkms_flag=/etc/dkms/no-autoinstall
incus=6.0.4-2+deb13u12
phase=guest-preflight
fail() {
  rc=$?
  trap - EXIT
  if test "$rc" -ne 0; then
    echo "GCC_VM_NATIVE_STAGE_FAILED stage=$phase rc=$rc"
    systemctl --no-block poweroff || :
  fi
  exit "$rc"
}
trap fail EXIT
test "$(id -u)" = 0
test "$(cat /sys/class/block/vda/serial)" = GCC-DISPOSABLE-ROOT
test "$(ls /sys/class/net)" = lo
case "$#" in 1) ;; *) exit 2 ;; esac
assert_packages() {
  test "$(dpkg-query -W -f='${Version}' "linux-image-$abi")" = 6.12.118-1
  test "$(dpkg-query -W -f='${Version}' "linux-headers-$abi")" = 6.12.118-1
  test "$(dpkg-query -W -f='${Version}' zfs-dkms)" = "$zfs"
  test "$(dpkg-query -W -f='${Version}' zfsutils-linux)" = "$zfs"
  test "$(dpkg-query -W -f='${Version}' incus-base)" = "$incus"
  test "$(dpkg-query -W -f='${Version}' incus-client)" = "$incus"
}
dkms_module_file() {
  module_file=$(modinfo -k "$abi" -n zfs)
  dkms_root=$(readlink -f "/lib/modules/$abi/updates/dkms")
  module_file=$(readlink -f "$module_file")
  case "$module_file" in "$dkms_root/zfs.ko"|"$dkms_root/zfs.ko".*) ;; *) return 1 ;; esac
  test -f "$module_file" && test -s "$module_file" || return 1
  printf '%s\n' "$module_file"
}
ensure_zfs_loaded() {
  if test -d "$1"; then
    printf '%s\n' autoloaded
  else
    "$2" zfs || return $?
    printf '%s\n' explicitly-loaded
  fi
}
case "$1" in
capture-baseline)
  phase=baseline-device-present
  test -b /dev/vdb
  phase=baseline-device-serial
  test "$(cat /sys/class/block/vdb/serial)" = GCC-DPKG-STATUS
  phase=baseline-device-size
  test "$(blockdev --getsize64 /dev/vdb)" = 2097152
  phase=baseline-device-enclosure
  test ! -e /dev/sr0
  test ! -e "$state"
  phase=capture-baseline
  cp /var/lib/dpkg/status /run/gcc-baseline-dpkg-status
  n=$(wc -c </run/gcc-baseline-dpkg-status)
  test "$n" -ge 1024 && test "$n" -le 2096640 || exit 1
  h=$(sha256sum </run/gcc-baseline-dpkg-status | cut -d ' ' -f 1)
  printf 'GCC_DPKG_STATUS_V1 %s %s\n' "$n" "$h" |
    dd of=/dev/vdb bs=512 count=1 conv=sync,fsync status=none
  dd if=/run/gcc-baseline-dpkg-status of=/dev/vdb bs=512 seek=1 conv=notrunc,fsync status=none
  cmp /run/gcc-baseline-dpkg-status /var/lib/dpkg/status
  echo GCC_VM_BASELINE_STATUS_EXPORTED
  systemctl --no-block poweroff
  ;;
install-offline)
  test ! -e /dev/zfs
  test ! -e "$state"
  mkdir -m 0700 "$state" "$media"
  phase=package-media
  mount -t iso9660 -o ro,nodev,nosuid,noexec /dev/sr0 "$media"
  cd "$media"
  # Optical `sr` on this guest kernel does not necessarily advertise the
  # block RO bit. QEMU opens the ISO read-only; independently require the
  # exact mounted source, filesystem, and VFS safety options before reading it.
  set -- $(findmnt -rn -o SOURCE,FSTYPE,VFS-OPTIONS --mountpoint "$media")
  test "$#" -eq 3
  test "$1" = /dev/sr0
  test "$2" = iso9660
  for expected in ro nodev nosuid noexec; do
    case ",$3," in *",$expected,"*) ;; *) exit 1 ;; esac
  done
  phase=verify-signed-archive
  test -f provenance/verified.lock.json
  test -f provenance/trixie.InRelease
  test -f provenance/trixie-security.InRelease
  test -f provenance/offline-apt-plan.txt
  grep -Exq '[a-f0-9]{64}' provenance/baseline.sha256
  test "$(cat provenance/baseline.sha256)" = "$(sha256sum </var/lib/dpkg/status | cut -d ' ' -f 1)"
  test ! -e /dev/vdb
  awk 'NF!=2 || length($1)!=64 || $1 !~ /^[a-f0-9]+$/ ||
       $2 !~ /^(packages|fixtures)\/[A-Za-z0-9_.%+~:-]+\.deb$/ || seen[$2]++ {exit 1}
       END{if(NR<6)exit 1}' SHA256SUMS
  sha256sum --strict --quiet -c SHA256SUMS
  test "$(awk '$2 ~ /^packages\// {n++} END{print n+0}' SHA256SUMS)" = "$(find packages -maxdepth 1 -type f -name '*.deb' | wc -l)"
  fixture_count=$(awk '$2 ~ /^fixtures\// {n++} END{print n+0}' SHA256SUMS)
  if test -x /usr/local/sbin/gcc-vm-stopped-quota; then
    test "$fixture_count" = 1
    grep -Fxq 'busybox-static=1:1.37.0-6+b9' provenance/fixture.lock
    set -- fixtures/busybox-static_*.deb
    test "$#" -eq 1
    test -f "$1"
    test "$(find fixtures -mindepth 1 -maxdepth 1 | wc -l)" -eq 1
    test "$(dpkg-deb -f "$1" Package)" = busybox-static
    test "$(dpkg-deb -f "$1" Version)" = '1:1.37.0-6+b9'
    dpkg-deb -x "$1" "$state/fixture-image"
    test -x "$state/fixture-image/usr/bin/busybox"
  else
    test "$fixture_count" = 0
    test ! -e fixtures
    test ! -e provenance/fixture.lock
  fi
  # Keep the daemon and related socket masked across the next boot. No
  # package maintainer script is allowed to start a service during install.
  test ! -e /usr/sbin/policy-rc.d
  test ! -L /usr/sbin/policy-rc.d
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
  chmod 0755 /usr/sbin/policy-rc.d
  phase=disable-incus-services
  systemctl mask incus.service incus.socket incus-startup.service incus-user.service incus-user.socket
  systemctl mask zfs.target zfs-load-module.service zfs-import-cache.service zfs-import-scan.service \
    zfs-mount.service zfs-share.service zfs-volume-wait.service
  phase=install-offline-packages
  echo "Stage inside VM: installing only preverified .deb files with network absent"
  set --
  # Both simulation and install consume the same install-only arguments.
  for package in packages/*.deb; do
    case "$package" in packages/busybox-static_*) exit 1 ;; esac
    set -- "$@" "$media/$package"
  done
  test "$#" -ge 6
  mkdir -m 0700 "$state/offline-lists" "$state/offline-archives" "$state/local-apt-methods"
  # Actual APT 3 must run its acquire stage to turn local archive names
  # into absolute paths for dpkg. Offer only local transport methods, no
  # package sources/cache, and the already hash-checked read-only ISO paths.
  for method in file copy store; do
    test -x "/usr/lib/apt/methods/$method"
    ln -s "/usr/lib/apt/methods/$method" "$state/local-apt-methods/$method"
  done
  offline_apt() {
    apt-get -q -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=/dev/null \
      -o "Dir::State::lists=$state/offline-lists" -o "Dir::Cache::archives=$state/offline-archives" \
      -o "Dir::Bin::Methods=$state/local-apt-methods" -o Dpkg::Use-Pty=0 -o Dpkg::Progress-Fancy=0 \
      --no-install-recommends --no-remove --yes "$@"
  }
  phase=offline-solvability
  offline_apt --simulate --no-download install "$@"
  printf 'GCC_VM_NATIVE_PROGRESS exact-baseline-preflight-pass\n'
  phase=install-offline-packages
  # DKMS 3.2.2 common.postinst checks this before adding/building modules.
  # Defer compilation to an explicit ABI-bound stage; don't edit the package.
  mkdir -p /etc/dkms
  test ! -e "$dkms_flag"
  test ! -L "$dkms_flag"
  (set -C; : > "$dkms_flag")
  printf 'GCC_VM_NATIVE_PROGRESS apt-enter\n'
  offline_apt install "$@"
  printf 'GCC_VM_NATIVE_PROGRESS apt-exit\n'
  assert_packages
  test -s "/boot/vmlinuz-$abi"
  test -d "/lib/modules/$abi/build"
  phase=assert-deferred-dkms
  test -f "$dkms_flag"
  test -s "/usr/src/zfs-$dkms_version/dkms.conf"
  test ! -e "/var/lib/dkms/zfs/$dkms_version/source"
  grep -Fq "$abi" /boot/grub/grub.cfg
  phase=poweroff-after-install
  cd /
  umount "$media"
  touch "$state/closure-prepared"
  sync
  echo GCC_VM_SIGNED_NATIVE_PACKAGES_INSTALLED
  systemctl --no-block poweroff
  ;;
build-module)
  phase=verify-build-enclosure
  test -f "$state/closure-prepared"
  test ! -e "$state/closure-installed"
  test ! -e /dev/sr0
  test ! -e /dev/vdb
  test "$(uname -r)" = "$abi"
  test -f "$dkms_flag"
  test -s "/usr/src/zfs-$dkms_version/dkms.conf"
  test ! -e "/var/lib/dkms/zfs/$dkms_version/source"
  assert_packages
  phase=register-dkms
  dkms add -m zfs -v "$dkms_version"
  phase=build-dkms
  dkms_builddir="/var/lib/dkms/zfs/$dkms_version/build"
  printf 'GCC_VM_NATIVE_PROGRESS dkms-build-enter\n'
  dkms build -m zfs -v "$dkms_version" -k "$abi" &
  compile_pid=$!
  (
    elapsed=0
    while kill -0 "$compile_pid" 2>/dev/null; do
      sleep 60
      kill -0 "$compile_pid" 2>/dev/null || break
      elapsed=$((elapsed + 60))
      conf_bytes=$(stat -c %s "$dkms_builddir/config.log" 2>/dev/null || printf 0)
      make_bytes=$(stat -c %s "$dkms_builddir/make.log" 2>/dev/null || printf 0)
      printf 'GCC_VM_DKMS_PROGRESS elapsed=%ss config=%s make=%s\n' "$elapsed" "$conf_bytes" "$make_bytes"
    done
  ) &
  watch_pid=$!
  if wait "$compile_pid"; then rc=0; else rc=$?; fi
  kill "$watch_pid" 2>/dev/null || :
  wait "$watch_pid" 2>/dev/null || :
  if test "$rc" -ne 0; then
    tail -n 40 "$dkms_builddir/make.log" >&2 || :
    exit "$rc"
  fi
  printf 'GCC_VM_NATIVE_PROGRESS dkms-build-exit\n'
  phase=install-dkms
  dkms install -m zfs -v "$dkms_version" -k "$abi"
  phase=record-installed-zfs-module
  module_file=$(dkms_module_file)
  set -- $(modinfo -F vermagic "$module_file")
  test "$1" = "$abi"
  sha256sum < "$module_file" | cut -d ' ' -f 1 > "$state/dkms-zfs.sha256"
  grep -Exq '[a-f0-9]{64}' "$state/dkms-zfs.sha256"
  printf 'GCC_VM_NATIVE_PROGRESS dkms-exit\n'
  phase=poweroff-after-dkms
  rm /usr/sbin/policy-rc.d "$dkms_flag"
  touch "$state/closure-installed"
  sync
  echo GCC_VM_NATIVE_DKMS_INSTALLED
  systemctl --no-block poweroff
  ;;
check-kernel)
  phase=verify-rebooted-kernel
  test -f "$state/closure-installed"
  test ! -e /dev/sr0
  test "$(uname -r)" = "$abi"
  assert_packages
  phase=verify-dkms-file
  module_file=$(dkms_module_file)
  set -- $(modinfo -F vermagic "$module_file")
  test "$1" = "$abi"
  grep -Exq '[a-f0-9]{64}' "$state/dkms-zfs.sha256"
  test "$(sha256sum < "$module_file" | cut -d ' ' -f 1)" = "$(cat "$state/dkms-zfs.sha256")"
  # Debian's modules-load.d can load this module during kernel boot even
  # with ZFS services masked. Both legitimate paths require the same proof.
  phase=load-exact-zfs-module
  load_mode=$(ensure_zfs_loaded /sys/module/zfs modprobe)
  printf 'GCC_VM_NATIVE_PROGRESS zfs-%s\n' "$load_mode"
  phase=verify-live-zfs-module
  test "$(cat /sys/module/zfs/initstate)" = live
  installed_version=$(modinfo -F version "$module_file")
  test -n "$installed_version"
  test "$(cat /sys/module/zfs/version)" = "$installed_version"
  installed_srcversion=$(modinfo -F srcversion "$module_file")
  if test -n "$installed_srcversion" || test -e /sys/module/zfs/srcversion; then
    test -n "$installed_srcversion"
    test "$(cat /sys/module/zfs/srcversion)" = "$installed_srcversion"
  fi
  phase=verify-zfs-character-device
  test -c /dev/zfs
  test ! -L /dev/zfs
  test -r /sys/class/misc/zfs/dev
  major=$(stat -Lc %t /dev/zfs)
  minor=$(stat -Lc %T /dev/zfs)
  device_id=$(printf '%d:%d' "0x$major" "0x$minor")
  test "$device_id" = "$(cat /sys/class/misc/zfs/dev)"
  test -L "/sys/dev/char/$device_id"
  test "$(readlink -f "/sys/dev/char/$device_id")" = "$(readlink -f /sys/class/misc/zfs)"
  phase=verify-zfs-versions
  zfs version > "$state/zfs-version"
  cat "$state/zfs-version"
  test "$(cat "$state/zfs-version")" = "$(printf 'zfs-%s\nzfs-kmod-%s' "$zfs" "$zfs")"
  phase=verify-no-incus-sockets
  test ! -e /var/lib/incus/unix.socket
  test ! -e /run/incus/unix.socket
  test ! -e /var/lib/incus/unix.socket.user
  test ! -e /run/incus/unix.socket.user
  printf 'GCC_VM_NATIVE_PROGRESS zfs-module-verified\n'
  echo GCC_VM_NATIVE_KERNEL_DEVICE_OK
  if test -x /usr/local/sbin/gcc-vm-stopped-quota; then
    exec /usr/local/sbin/gcc-vm-stopped-quota
  fi
  ;;
*) exit 2 ;;
esac
