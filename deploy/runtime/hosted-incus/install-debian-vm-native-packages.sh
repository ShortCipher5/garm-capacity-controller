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
fail() {
  rc=$?
  trap - EXIT
  if test "$rc" -ne 0; then
    echo "GCC_VM_NATIVE_STAGE_FAILED rc=$rc"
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
  test ! -e /dev/zfs && test ! -e "$state"
  mkdir -m 0700 "$state" "$media"
  mount -t iso9660 -o ro,nodev,nosuid,noexec /dev/sr0 "$media"
  cd "$media"
  test "$(cat /sys/class/block/sr0/ro)" = 1
  test -f provenance/verified.lock.json && test -f provenance/trixie.InRelease && test -f provenance/trixie-security.InRelease
  awk 'NF!=2 || length($1)!=64 || $1 !~ /^[a-f0-9]+$/ || $2 !~ /^packages\/[A-Za-z0-9_.%+~:-]+\.deb$/ {exit 1} END{if(NR<6)exit 1}' SHA256SUMS
  sha256sum --strict --quiet -c SHA256SUMS
  test "$(wc -l <SHA256SUMS)" = "$(find packages -maxdepth 1 -type f -name '*.deb' | wc -l)"
  # Keep the daemon and related socket masked across the next boot. No
  # package maintainer script is allowed to start a service during install.
  test ! -e /usr/sbin/policy-rc.d && test ! -L /usr/sbin/policy-rc.d
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
  chmod 0755 /usr/sbin/policy-rc.d
  systemctl mask incus.service incus.socket incus-startup.service
  echo "Stage inside VM: installing only preverified .deb files with network absent"
  set --
  for package in packages/*.deb; do
    case "$package" in
      packages/busybox-static_*.deb)
        test -x /usr/local/sbin/gcc-vm-stopped-quota
        dpkg-deb -x "$media/$package" "$state/fixture-image"
        test "$(dpkg-deb -f "$media/$package" Version)" = '1:1.37.0-6+b9'
        test -x "$state/fixture-image/usr/bin/busybox"
        ;;
      *) set -- "$@" "$media/$package" ;;
    esac
  done
  test "$#" -ge 6
  apt-get -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- \
    --no-download --no-install-recommends --no-remove --yes install "$@"
  assert_packages
  test -s "/boot/vmlinuz-$abi" && test -d "/lib/modules/$abi/build"
  echo "Stage inside VM: match DKMS build to exact guest kernel ABI"
  dkms autoinstall -k "$abi"
  set -- $(modinfo -k "$abi" -F vermagic zfs)
  test "$1" = "$abi"
  grep -Fq "$abi" /boot/grub/grub.cfg
  cd /
  umount "$media"
  rm /usr/sbin/policy-rc.d
  touch "$state/closure-installed"
  sync
  echo GCC_VM_SIGNED_NATIVE_PACKAGES_INSTALLED
  systemctl --no-block poweroff
  ;;
check-kernel)
  test -f "$state/closure-installed" && test ! -e /dev/sr0
  test "$(uname -r)" = "$abi"
  assert_packages
  set -- $(modinfo -F vermagic zfs)
  test "$1" = "$abi"
  modprobe zfs
  test -c /dev/zfs && test -r /sys/class/misc/zfs/dev
  major=$(stat -Lc %t /dev/zfs)
  minor=$(stat -Lc %T /dev/zfs)
  test "$(printf '%d:%d' "0x$major" "0x$minor")" = "$(cat /sys/class/misc/zfs/dev)"
  zfs version | tee "$state/zfs-version"
  test "$(cat "$state/zfs-version")" = "$(printf 'zfs-%s\nzfs-kmod-%s' "$zfs" "$zfs")"
  test ! -e /var/lib/incus/unix.socket && test ! -e /run/incus/unix.socket
  echo GCC_VM_NATIVE_KERNEL_DEVICE_OK
  if test -x /usr/local/sbin/gcc-vm-stopped-quota; then
    exec /usr/local/sbin/gcc-vm-stopped-quota
  fi
  ;;
*) exit 2 ;;
esac
