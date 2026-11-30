#!/bin/sh
# Only invoked by the synthetic offline VM's first-boot systemd service.
set -eu
umask 077
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
state=/var/lib/gcc-vm-native
media=/run/gcc-vm-packages
abi=6.12.118+deb13-amd64
zfs=2.3.9-0+deb13u1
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
case "$1" in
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
  awk 'NF!=2 || length($1)!=64 || $1 !~ /^[a-f0-9]+$/ || $2 !~ /^packages\/[A-Za-z0-9_.%+~:-]+\.deb$/ {exit 1} END{if(NR<6)exit 1}' SHA256SUMS
  sha256sum --strict --quiet -c SHA256SUMS
  test "$(wc -l <SHA256SUMS)" = "$(find packages -maxdepth 1 -type f -name '*.deb' | wc -l)"
  # Keep the daemon and related socket masked across the next boot. No
  # package maintainer script is allowed to start a service during install.
  test ! -e /usr/sbin/policy-rc.d
  test ! -L /usr/sbin/policy-rc.d
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
  chmod 0755 /usr/sbin/policy-rc.d
  phase=disable-incus-services
  systemctl mask incus.service incus.socket incus-startup.service incus-user.service incus-user.socket
  phase=install-offline-packages
  echo "Stage inside VM: installing only preverified .deb files with network absent"
  set --
  for package in packages/*.deb; do set -- "$@" "$media/$package"; done
  test "$#" -ge 6
  printf 'GCC_VM_NATIVE_PROGRESS apt-enter\n'
  apt-get -q -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- \
    -o Dpkg::Use-Pty=0 -o Dpkg::Progress-Fancy=0 \
    --no-download --no-install-recommends --no-remove --yes install "$@"
  printf 'GCC_VM_NATIVE_PROGRESS apt-exit\n'
  assert_packages
  test -s "/boot/vmlinuz-$abi"
  test -d "/lib/modules/$abi/build"
  phase=build-dkms
  echo "Stage inside VM: match DKMS build to exact guest kernel ABI"
  dkms autoinstall -k "$abi"
  printf 'GCC_VM_NATIVE_PROGRESS dkms-exit\n'
  set -- $(modinfo -k "$abi" -F vermagic zfs)
  test "$1" = "$abi"
  grep -Fq "$abi" /boot/grub/grub.cfg
  phase=poweroff-after-install
  cd /
  umount "$media"
  rm /usr/sbin/policy-rc.d
  touch "$state/closure-installed"
  sync
  echo GCC_VM_SIGNED_NATIVE_PACKAGES_INSTALLED
  systemctl --no-block poweroff
  ;;
check-kernel)
  phase=verify-rebooted-kernel
  test -f "$state/closure-installed"
  test ! -e /dev/sr0
  test "$(uname -r)" = "$abi"
  assert_packages
  set -- $(modinfo -F vermagic zfs)
  test "$1" = "$abi"
  phase=verify-vm-local-zfs
  modprobe zfs
  test -c /dev/zfs
  test -r /sys/class/misc/zfs/dev
  major=$(stat -Lc %t /dev/zfs)
  minor=$(stat -Lc %T /dev/zfs)
  test "$(printf '%d:%d' "0x$major" "0x$minor")" = "$(cat /sys/class/misc/zfs/dev)"
  zfs version | tee "$state/zfs-version"
  test "$(cat "$state/zfs-version")" = "$(printf 'zfs-%s\nzfs-kmod-%s' "$zfs" "$zfs")"
  test ! -e /var/lib/incus/unix.socket
  test ! -e /run/incus/unix.socket
  test ! -e /var/lib/incus/unix.socket.user
  test ! -e /run/incus/unix.socket.user
  printf 'GCC_VM_NATIVE_PROGRESS zfs-module-verified\n'
  echo GCC_VM_NATIVE_KERNEL_DEVICE_OK
  ;;
*) exit 2 ;;
esac
