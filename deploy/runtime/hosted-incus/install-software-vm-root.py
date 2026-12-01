"""Install and boot a fresh Debian root from the already-verified installer ISO."""
import gzip
import hashlib
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import time

PRESEED = r"""
d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us
d-i netcfg/enable boolean false
d-i netcfg/get_hostname string gcc-isolated-guest
d-i netcfg/get_domain string local
d-i hw-detect/load_firmware boolean false
d-i clock-setup/utc boolean true
d-i clock-setup/ntp boolean false
d-i time/zone string UTC
d-i passwd/root-login boolean false
# With root login disabled user-setup creates the normal account regardless
# of make-user=false. Preseed the required account, but give it no login.
d-i passwd/make-user boolean true
d-i passwd/user-fullname string Disposable locked fixture
d-i passwd/username string gcc-fixture
d-i passwd/user-password-crypted password !
d-i partman-auto/disk string /dev/vda
d-i partman-auto/method string regular
d-i partman-auto/choose_recipe select atomic
d-i partman-partitioning/confirm_write_new_label boolean true
d-i partman/choose_partition select finish
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true
d-i partman-md/device_remove_md boolean false
d-i partman-lvm/device_remove_lvm boolean false
d-i base-installer/install-recommends boolean false
d-i apt-setup/use_mirror boolean false
d-i apt-setup/services-select multiselect
d-i pkgsel/run_tasksel boolean false
d-i pkgsel/upgrade select none
popularity-contest popularity-contest/participate boolean false
d-i grub-installer/only_debian boolean true
d-i grub-installer/bootdev string /dev/vda
d-i debian-installer/add-kernel-opts string console=ttyS0,115200n8
d-i finish-install/reboot_in_progress note
d-i debian-installer/exit/poweroff boolean true
d-i preseed/late_command string sh /gcc-install-finish.sh
""".lstrip()

LATE = r"""#!/bin/sh
set -eu
test -s /target/etc/debian_version
in-target usermod -G '' -s /usr/sbin/nologin gcc-fixture
awk -F: '($1=="root" || $1=="gcc-fixture") {
  if ($2 !~ /^[!*]/) exit 1
  seen++
} END { if (seen!=2) exit 1 }' /target/etc/shadow
mkdir -p /target/usr/local/sbin /target/etc/systemd/system/multi-user.target.wants
cp /gcc-vm-firstboot.sh /target/usr/local/sbin/gcc-vm-firstboot
chmod 0755 /target/usr/local/sbin/gcc-vm-firstboot
cp /gcc-vm-serial-relay.sh /target/usr/local/sbin/gcc-vm-serial-relay
chmod 0755 /target/usr/local/sbin/gcc-vm-serial-relay
ln -s /dev/null /target/etc/systemd/system/serial-getty@ttyS0.service
cp /gcc-vm-firstboot.service /target/etc/systemd/system/gcc-vm-firstboot.service
ln -s ../gcc-vm-firstboot.service /target/etc/systemd/system/multi-user.target.wants/gcc-vm-firstboot.service
if test -f /gcc-vm-native-packages.sh; then
    cp /gcc-vm-native-packages.sh /target/usr/local/sbin/gcc-vm-native-packages
    chmod 0755 /target/usr/local/sbin/gcc-vm-native-packages
fi
if test -f /gcc-vm-stopped-quota.sh; then
    cp /gcc-vm-stopped-quota.sh /target/usr/local/sbin/gcc-vm-stopped-quota
    chmod 0755 /target/usr/local/sbin/gcc-vm-stopped-quota
fi
if test -f /gcc-vm-running-quota.sh; then
    cp /gcc-vm-running-quota.sh /target/usr/local/sbin/gcc-vm-running-quota
    chmod 0755 /target/usr/local/sbin/gcc-vm-running-quota
fi
if test -f /gcc-vm-incus-dir-smoke; then
    touch /target/usr/local/sbin/gcc-vm-incus-dir-smoke
fi
printf '\nGCC_OFFLINE_ROOT_INSTALL_COMPLETE\n' > /dev/ttyS0
"""

FIRSTBOOT = r"""#!/bin/sh
set -eu
test ! -t 0
test ! -t 1
test ! -t 2
test "$(readlink /etc/systemd/system/serial-getty@ttyS0.service)" = /dev/null
if ( : </dev/tty ) 2>/dev/null; then exit 1; fi
export TERM=dumb
printf 'GCC_VM_NATIVE_PROGRESS noninteractive-guest-ready\n'
if test -e /var/lib/gcc-vm-native/closure-installed; then
    exec /usr/local/sbin/gcc-vm-native-packages check-kernel
fi
if test -e /var/lib/gcc-vm-native/closure-prepared; then
    if test -f /usr/local/sbin/gcc-vm-incus-dir-smoke; then
        exec /usr/local/sbin/gcc-vm-stopped-quota dir-smoke
    fi
    exec /usr/local/sbin/gcc-vm-native-packages build-module
fi
kernel=$(uname -r)
test -d "/lib/modules/$kernel"
test -s "/boot/vmlinuz-$kernel"
test "$(stat -f -c %T /sys/fs/cgroup)" = cgroup2fs
case "$(findmnt -n -o SOURCE /)" in /dev/vda*) ;; *) exit 1 ;; esac
test "$(cat /sys/class/block/vda/serial)" = GCC-DISPOSABLE-ROOT
test ! -e /dev/zfs
test ! -e /run/incus/unix.socket
test ! -e /var/lib/incus/unix.socket
test ! -e /run/garm-ctl
awk -F: '($1=="root" || $1=="gcc-fixture") {
  if ($2 !~ /^[!*]/) exit 1
  seen++
} END { if (seen!=2) exit 1 }' /etc/shadow
test "$(getent passwd gcc-fixture | cut -d: -f7)" = /usr/sbin/nologin
test "$(id -Gn gcc-fixture)" = gcc-fixture
test "$(cat /sys/class/net/lo/type)" = 772
test "$(ls /sys/class/net)" = lo
dpkg-query -W -f='GCC_BASE_PACKAGE ${Package} ${Version}\n' base-files "linux-image-$kernel"
printf 'GCC_PERSISTENT_SIGNED_ROOT_BOOTED %s\n' "$kernel"
if test -x /usr/local/sbin/gcc-vm-native-packages; then
    if test -b /dev/vdb; then
        exec /usr/local/sbin/gcc-vm-native-packages capture-baseline
    fi
    exec /usr/local/sbin/gcc-vm-native-packages install-offline
fi
"""

# Only the output relay opens the VM serial endpoint; the actual guest
# commands have no controlling terminal, no input, and pipes for output.
SERIAL_RELAY = r"""#!/bin/bash
set -euo pipefail
exec 3>/dev/ttyS0
/usr/bin/setsid --wait /usr/local/sbin/gcc-vm-firstboot </dev/null 2>&1 3>&- | /bin/cat >&3
"""

UNIT = """[Unit]
Description=Disposable VM first boot evidence
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/gcc-vm-serial-relay
StandardInput=null
StandardOutput=null
StandardError=journal

[Install]
WantedBy=multi-user.target
"""

def overlay(files):
    out = bytearray()
    for inode, (name, data) in enumerate([*files, ("TRAILER!!!", "")], 1):
        name_b, data_b = name.encode() + b"\0", data.encode()
        mode = stat.S_IFREG | 0o600 if name != "TRAILER!!!" else 0
        fields = (inode, mode, 0, 0, 1, 0, len(data_b), 0, 0, 0, 0, len(name_b), 0)
        out.extend(b"070701" + b"".join(f"{field:08x}".encode() for field in fields))
        out.extend(name_b)
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(data_b)
        out.extend(b"\0" * (-len(out) % 4))
    return gzip.compress(out, mtime=0)


INSTALLER_FAILURES = (
    b"Full name for the new user:",
    b"Username for your account:",
    b"Choose a password for the new user:",
    b"Root password:",
    b"Installation step failed",
    b"Unable to install GRUB",
)

# Only fixed milestone labels from the known offline installer, never live
# terminal escapes or package output. A heartbeat does not extend the deadline.
INSTALLER_PROGRESS = (
    (b"Partitioning disks", "partitioning the disposable disk"),
    (b"Unpacking the base system", "unpacking Debian base"),
    (b"Configuring the base system", "configuring Debian base"),
    (b"Selecting the kernel to install", "selecting the signed kernel"),
    (b"Configuring linux-image-6.12.57+deb13-amd64", "configuring the signed kernel and initramfs"),
    (b"Select and install software", "installing selected base software"),
    (b"Install the GRUB boot loader", "installing the local bootloader"),
    (b"GCC_OFFLINE_ROOT_INSTALL_COMPLETE", "installer hook complete; awaiting clean poweroff"),
)
INSTALL_SECONDS = 1800
PROGRESS_SECONDS = 120


def update_installer_progress(tail, highest, emitted, elapsed):
    stage = max((i for i, (needle, _) in enumerate(INSTALLER_PROGRESS) if needle in tail), default=highest)
    if stage > highest or elapsed - emitted >= PROGRESS_SECONDS:
        highest = max(highest, stage)
        label = INSTALLER_PROGRESS[highest][1] if highest >= 0 else "waiting for offline installer"
        print(f"Installer +{elapsed}s: {label}", flush=True)
        return highest, elapsed
    return highest, emitted


def run_guest(args, marker, seconds, *, installer=False, require_poweroff=True):
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          stdin=subprocess.DEVNULL,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as proc:
        tail = bytearray()
        matched = False
        printed_native_progress = set()
        started = time.monotonic()
        deadline = started + seconds
        highest, emitted = -1, 0
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                while time.monotonic() < deadline:
                    if not sel.select(timeout=1):
                        if installer:
                            highest, emitted = update_installer_progress(
                                tail, highest, emitted, int(time.monotonic() - started)
                            )
                        continue
                    part = os.read(proc.stdout.fileno(), 16384)
                    if not part:
                        if matched and proc.wait(timeout=10) == 0:
                            return
                        raise RuntimeError("guest exited before verification or did not shut down normally")
                    tail.extend(part)
                    matched = matched or any(marker.fullmatch(line.strip()) for line in tail.splitlines())
                    if installer:
                        unexpected = next((p for p in INSTALLER_FAILURES if p in tail), None)
                        if unexpected:
                            raise RuntimeError(f"unexpected interactive installer prompt: {unexpected.decode()}")
                        highest, emitted = update_installer_progress(
                            tail, highest, emitted, int(time.monotonic() - started)
                        )
                    if not installer:
                        for line in tail.splitlines(keepends=True):
                            key = bytes(line).strip()
                            if line.endswith(b"\n") and re.fullmatch(
                                rb"(?:GCC_VM_NATIVE_PROGRESS (?:noninteractive-guest-ready|exact-baseline-preflight-pass|apt-enter|apt-exit|dkms-build-enter|dkms-build-exit|dkms-exit|zfs-autoloaded|zfs-explicitly-loaded|zfs-module-verified)|GCC_VM_DKMS_PROGRESS elapsed=[0-9]{1,5}s config=[0-9]{1,10} make=[0-9]{1,10})",
                                key,
                            ) and key not in printed_native_progress:
                                print(key.decode("ascii"), flush=True)
                                printed_native_progress.add(key)
                    if len(tail) > 32768:
                        del tail[:-16384]
                    for line in tail.splitlines(keepends=True):
                        if line.endswith(b"\n") and re.fullmatch(
                            rb"GCC_VM_NATIVE_STAGE_FAILED(?: stage=[a-z0-9-]{1,64})? rc=[0-9]{1,3}",
                            line.strip(),
                        ):
                            raise RuntimeError("inside-VM native package stage failed: " + line.strip().decode("ascii"))
                    if matched and not require_poweroff:
                        for line in tail.splitlines():
                            if marker.fullmatch(line.strip()) or line.strip().startswith(b"GCC_BASE_PACKAGE "):
                                print(line.decode("ascii"))
                        return  # second boot only: the image is disposable
            phase = "offline installer" if installer else "persistent VM stage"
            raise TimeoutError(f"{phase} exceeded its fixed {seconds}s deadline")
        except BaseException:
            print(tail[-12000:].decode("utf-8", errors="replace"))
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


BASELINE_DISK_BYTES = 2 << 20
BASELINE_HEADER_BYTES = 512
ROOT_VIRTIO_SERIAL = "GCC-DISPOSABLE-ROOT"
BASELINE_VIRTIO_SERIAL = "GCC-DPKG-STATUS"
NATIVE_COMPILE_SECONDS = 3000
RUNNING_QUOTA_JOB_SECONDS = 150 * 60
RUNNING_QUOTA_COMPILE_CAP = 85 * 60
RUNNING_QUOTA_VERIFY_SECONDS = 540
# Allow for Actions setup before the first step plus QEMU exit, cleanup and summary.
RUNNING_QUOTA_MARGIN_SECONDS = 5 * 60


def compile_budget(runtime_quota, started, now):
    if not runtime_quota:
        return NATIVE_COMPILE_SECONDS
    if not started or not re.fullmatch(r"[0-9]{1,16}", started) or int(started) > now:
        raise ValueError("invalid running-quota job clock")
    available = (RUNNING_QUOTA_JOB_SECONDS - (now - int(started))
                 - RUNNING_QUOTA_VERIFY_SECONDS - RUNNING_QUOTA_MARGIN_SECONDS)
    if available < 1:
        raise ValueError("no compile time left after reserving quota verification and cleanup")
    return min(RUNNING_QUOTA_COMPILE_CAP, int(available))


def read_baseline_disk(capture, status):
    if capture.is_symlink() or not capture.is_file() or capture.stat().st_size != BASELINE_DISK_BYTES:
        raise ValueError("unexpected VM baseline export device")
    with capture.open("rb") as stream:
        header = stream.read(BASELINE_HEADER_BYTES)
        match = re.fullmatch(rb"GCC_DPKG_STATUS_V1 ([1-9][0-9]{0,6}) ([a-f0-9]{64})\n\x00+", header)
        if match is None:
            raise ValueError("invalid native VM baseline status header")
        length = int(match[1])
        if not (1024 <= length <= BASELINE_DISK_BYTES - BASELINE_HEADER_BYTES):
            raise ValueError("native VM baseline status outside capture bounds")
        data = stream.read(length)
        if len(data) != length or hashlib.sha256(data).hexdigest().encode("ascii") != match[2]:
            raise ValueError("native VM baseline status digest mismatch")
        if not data.startswith(b"Package: ") or b"\x00" in data or sum(
            row.startswith(b"Status: install ok installed") for row in data.splitlines()
        ) < 30:
            raise ValueError("native VM exported no installed Debian package baseline")
    with status.open("xb") as output:
        output.write(data)
    print(f"Captured exact Debian dpkg status: {length} bytes, SHA256 {match[2].decode('ascii')}", flush=True)


def main():
    iso = sys.argv[1]
    runtime_quota = len(sys.argv) == 3 and sys.argv[2] == "--native-running-quota"
    runtime_smoke = len(sys.argv) == 3 and sys.argv[2] == "--native-running-smoke"
    quota = runtime_quota or runtime_smoke or (len(sys.argv) == 3 and sys.argv[2] == "--native-quota")
    native = quota or (len(sys.argv) == 3 and sys.argv[2] == "--native-packages")
    if os.getuid() == 0 or iso != "debian-13.2.0-amd64-netinst.iso" or (len(sys.argv) != 2 and not native):
        raise SystemExit("unexpected fixture ISO or identity")
    initial = [
        ("preseed.cfg", PRESEED), ("gcc-install-finish.sh", LATE),
        ("gcc-vm-firstboot.sh", FIRSTBOOT), ("gcc-vm-serial-relay.sh", SERIAL_RELAY),
        ("gcc-vm-firstboot.service", UNIT),
    ]
    if native:
        package_script = Path(__file__).with_name("install-debian-vm-native-packages.sh")
        offline = Path(os.environ["RUNNER_TEMP"]) / "gcc-debian-vm-offline-bundle.iso"
        initial.append(("gcc-vm-native-packages.sh", package_script.read_text()))
        if quota:
            probe = Path(__file__).with_name("probe-debian-vm-stopped-quota.sh")
            initial.append(("gcc-vm-stopped-quota.sh", probe.read_text()))
        if runtime_smoke:
            initial.append(("gcc-vm-incus-dir-smoke", ""))
        if runtime_quota or runtime_smoke:
            runtime_probe = Path(__file__).with_name("probe-debian-vm-running-quota.sh")
            initial.append(("gcc-vm-running-quota.sh", runtime_probe.read_text()))
    with open("installer-extra.img", "xb") as merged:
        initrd = Path("initrd.gz").read_bytes()
        merged.write(initrd)
        merged.write(bytes(-len(initrd) % 4))
        merged.write(overlay(initial))
    with open("guest-root.raw", "xb") as disk:
        disk.truncate((10 if native else 6) * 1024**3)
    base = [
        "/usr/bin/qemu-system-x86_64", "-accel", "tcg,thread=multi", "-machine", "pc",
        "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
        "-nic", "none", "-no-reboot", "-m", "1536", "-smp", "2",
        "-drive", "file=guest-root.raw,format=raw,if=none,id=root",
        "-device", f"virtio-blk-pci,drive=root,serial={ROOT_VIRTIO_SERIAL}",
    ]
    print("Stage: offline installation to fresh private emulated disk", flush=True)
    run_guest(
        base + ["-kernel", "kernel", "-initrd", "installer-extra.img",
                "-drive", f"file={iso},media=cdrom,readonly=on,if=ide",
                "-append", "auto=true priority=critical console=ttyS0,115200n8 preseed/file=/preseed.cfg"],
        re.compile(rb"GCC_OFFLINE_ROOT_INSTALL_COMPLETE"), INSTALL_SECONDS, installer=True,
    )
    if not native:
        print("Stage: boot persistent root with install media detached", flush=True)
        run_guest(base + ["-boot", "c"],
                  re.compile(rb"GCC_PERSISTENT_SIGNED_ROOT_BOOTED [a-zA-Z0-9.+_-]+"), 140,
                  require_poweroff=False)
        return
    print("Stage: capture exact installed package baseline from same offline guest", flush=True)
    capture = Path("guest-dpkg-capture.raw")
    with capture.open("xb") as disk:
        disk.truncate(BASELINE_DISK_BYTES)
    run_guest(base + ["-boot", "c",
                       "-drive", f"file={capture},format=raw,if=none,id=status",
                       "-device", f"virtio-blk-pci,drive=status,serial={BASELINE_VIRTIO_SERIAL}"],
              re.compile(rb"GCC_VM_BASELINE_STATUS_EXPORTED"), 180)
    baseline = Path.cwd() / "guest-dpkg.status"
    read_baseline_disk(capture, baseline)
    fixture = Path(__file__).resolve().parent
    resolver_mode = "--retain-for-quota-vm-status" if quota else "--retain-for-vm-status"
    subprocess.run(["/bin/bash", str(fixture / "resolve-debian-vm-bundle.sh"),
                    resolver_mode, str(baseline)], check=True, timeout=825 if quota else 785)
    subprocess.run([sys.executable, str(fixture / "make-debian-vm-bundle-iso.py")], check=True, timeout=55)
    if not offline.is_file() or offline.is_symlink() or offline.stat().st_mode & 0o222:
        raise SystemExit("missing read-only preverified Debian package ISO")
    print("Stage: install only the signed offline closure inside persistent Debian VM", flush=True)
    run_guest(base + ["-boot", "c", "-drive", f"file={offline},media=cdrom,readonly=on,if=ide"],
              re.compile(rb"GCC_VM_SIGNED_NATIVE_PACKAGES_INSTALLED"), 1120)
    if runtime_smoke:
        print("Stage: same signed Incus userspace and exact kernel; dir launch without DKMS", flush=True)
        run_guest(base + ["-boot", "c"], re.compile(rb"GCC_VM_INCUS_DIR_START_STOP_OK"), 300,
                  require_poweroff=False)
        return
    # Separate signed package install from DKMS configure/compile. The build
    # gets a fresh boot on the target ABI, with no package media or NIC.
    cpu_count = max(1, min(4, len(os.sched_getaffinity(0))))
    cpu_limit = Path("/sys/fs/cgroup/cpu.max")
    if cpu_limit.is_file():
        cpu_quota, period = cpu_limit.read_text().split()
        if cpu_quota != "max":
            cpu_count = max(1, min(cpu_count, int(cpu_quota) // int(period)))
    compile_vm = base.copy()
    compile_vm[compile_vm.index("-smp") + 1] = str(cpu_count)
    compile_seconds = compile_budget(runtime_quota, os.environ.get("QUOTA_JOB_STARTED"), time.monotonic())
    print(f"Stage: build and install only the pinned ZFS DKMS module "
          f"(TCG vCPUs={cpu_count}, compile budget={compile_seconds}s)", flush=True)
    run_guest(compile_vm + ["-boot", "c"], re.compile(rb"GCC_VM_NATIVE_DKMS_INSTALLED"),
              compile_seconds)
    print("Stage: fresh reboot, verify exact kernel and load VM-local ZFS", flush=True)
    if runtime_quota:
        quota_witness, final_budget = rb"GCC_VM_RUNNING_DUMMY_QUOTA_OK", RUNNING_QUOTA_VERIFY_SECONDS
    elif quota:
        quota_witness, final_budget = rb"GCC_VM_STOPPED_DUMMY_QUOTA_OK", 300
    else:
        quota_witness, final_budget = rb"GCC_VM_NATIVE_KERNEL_DEVICE_OK", 180
    run_guest(base + ["-boot", "c"], re.compile(quota_witness), final_budget,
              require_poweroff=False)


if __name__ == "__main__":
    main()
