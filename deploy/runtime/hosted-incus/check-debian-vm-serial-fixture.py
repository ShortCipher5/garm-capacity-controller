"""Check guest scripts and serial relay offline before starting an expensive VM."""
import ast
from contextlib import redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import re
import runpy
import shlex
import subprocess
import sys
import tempfile
from types import SimpleNamespace


home = Path(__file__).resolve().parent
tree = ast.parse((home / "install-software-vm-root.py").read_text())
names = {"LATE", "FIRSTBOOT", "SERIAL_RELAY", "UNIT"}
fixture = {
    node.targets[0].id: ast.literal_eval(node.value)
    for node in tree.body
    if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
    and node.targets[0].id in names
}
assert fixture.keys() == names
for key in ("LATE", "FIRSTBOOT"):
    subprocess.run(("/bin/sh", "-n"), input=fixture[key], text=True, check=True)
subprocess.run(("/bin/bash", "-n"), input=fixture["SERIAL_RELAY"], text=True, check=True)
pkg = home / "install-debian-vm-native-packages.sh"
subprocess.run(("/bin/sh", "-n", str(pkg)), check=True)
assert "ln -s /dev/null /target/etc/systemd/system/serial-getty@ttyS0.service\n" in fixture["LATE"]
assert all(f"test ! -t {fd}\n" in fixture["FIRSTBOOT"] for fd in range(3))
for setting in ("StandardInput=null", "StandardOutput=null", "StandardError=journal"):
    assert setting in fixture["UNIT"].splitlines()
assert "TTYPath=" not in fixture["UNIT"]
for arg in ("Dpkg::Use-Pty=0", "Dpkg::Progress-Fancy=0", "--no-download"):
    assert arg in pkg.read_text()

with tempfile.TemporaryDirectory(prefix="gcc-serial-fixture-") as work:
    root = Path(work)
    relay, target, output, unit = (root / x for x in (
        "relay.sh", "guest-firstboot.sh", "serial.out", "gcc-vm-firstboot.service",
    ))
    src = fixture["SERIAL_RELAY"]
    serial = "exec 3>/dev/ttyS0"
    start = "/usr/local/sbin/gcc-vm-firstboot"
    assert src.count(serial) == src.count(start) == 1
    relay.write_text(src.replace(serial, f"exec 3>{shlex.quote(str(output))}")
                     .replace(start, shlex.quote(str(target))))
    relay.chmod(0o700)
    target.write_text(
        "#!/bin/sh\nset -eu\ntest ! -t 0\ntest ! -t 1\ntest ! -t 2\n"
        "test ! -e /proc/self/fd/3\n"
        "if ( : </dev/tty ) 2>/dev/null; then exit 48; fi\n"
        "if IFS= read -r line; then exit 49; fi\n"
        "printf 'diagnostic stdout\\n'; printf 'diagnostic stderr\\n' >&2\nexit 42\n"
    )
    target.chmod(0o700)
    unit.write_text(fixture["UNIT"].replace("/usr/local/sbin/gcc-vm-serial-relay", str(relay), 1))
    subprocess.run(("systemd-analyze", "--man=no", "--generators=no", "verify", str(unit)), check=True)
    command = subprocess.run((str(relay),), input="unexpected terminal input\n", text=True)
    assert command.returncode == 42
    assert output.read_text() == "diagnostic stdout\ndiagnostic stderr\n"
print("PASS: guest shell and systemd unit syntax; no TTY or stdin data; serial output and nonzero exit reach the relay")

# Exercise the actual monitor with a real child/pipe. Capping host reads
# forces sentinel splits regardless of runner timing or pipe coalescing.
run_guest = runpy.run_path(str(home / "install-software-vm-root.py"))["run_guest"]
chunks = []


def small_read(fd, count):
    part = os.read(fd, min(count, 11))
    chunks.append(part)
    return part


run_guest.__globals__["os"] = SimpleNamespace(read=small_read)
witness = b"GCC_VM_SIGNED_NATIVE_PACKAGES_INSTALLED"
apt_enter = b"GCC_VM_NATIVE_PROGRESS apt-enter"
apt_exit = b"GCC_VM_NATIVE_PROGRESS apt-exit"
serial = b"\r\n".join((apt_enter, apt_enter, b"GCC_VM_NATIVE_PROGRESS ignored",
                      apt_exit, apt_enter, witness, b""))
stdout = io.StringIO()
with redirect_stdout(stdout):
    run_guest((sys.executable, "-c", f"import os; os.write(1, {serial!r})"),
              re.compile(witness), 10)
assert b"".join(chunks) == serial
assert sum(bool(part) for part in chunks) > 5 and max(map(len, chunks)) <= 11
assert stdout.getvalue().encode("ascii").splitlines() == [apt_enter, apt_exit]
print("PASS: real streamed VM monitor handles split, repeated and unallowlisted native progress markers")

# Do not react to an error prefix until its first diagnostic line is full.
# The same real pipe and forced 11-byte reads split stage and exit-status fields.
diagnostic = b"GCC_VM_NATIVE_STAGE_FAILED stage=baseline-device-serial rc=1"
later = b"GCC_VM_NATIVE_STAGE_FAILED stage=not-first rc=2"
chunks.clear()
stdout = io.StringIO()
with redirect_stdout(stdout):
    try:
        run_guest((sys.executable, "-c", f"import os; os.write(1, {diagnostic + bytes([13, 10]) + later + bytes([10])!r})"),
                  re.compile(witness), 10)
    except RuntimeError as exc:
        assert str(exc) == "inside-VM native package stage failed: " + diagnostic.decode("ascii"), str(exc)
    else:
        raise AssertionError("the first complete guest error line did not fail the monitor")
assert len(chunks) >= 5 and b"\r\n" in b"".join(chunks)
assert diagnostic.decode("ascii") in stdout.getvalue()
print("PASS: streamed failure retains the entire first split diagnostic, including stage and rc")

# QEMU GET_ID returns at most VIRTIO_BLK_ID_BYTES from the configured
# serial; emulate its bounded response and enforce matching guest guards.
virtio_id_bytes = 20
for serial_key, block in (("ROOT_VIRTIO_SERIAL", "vda"), ("BASELINE_VIRTIO_SERIAL", "vdb")):
    serial_id = run_guest.__globals__[serial_key]
    identity = serial_id.encode("ascii")
    assert 0 < len(identity) <= virtio_id_bytes
    observed = (identity + b"\x00")[:virtio_id_bytes].rstrip(b"\x00").decode("ascii")
    assert f'test "$(cat /sys/class/block/{block}/serial)" = {observed}\n' in pkg.read_text()
    assert f'serial={{{serial_key}}}' in (home / "install-software-vm-root.py").read_text()
assert run_guest.__globals__["ROOT_VIRTIO_SERIAL"] != run_guest.__globals__["BASELINE_VIRTIO_SERIAL"]
print("PASS: root and status virtio serial IDs survive the 20-byte ABI and match guest guards")

# Exact-size, digest-bound status transport over the emulated second disk.
reader = runpy.run_path(str(home / "install-software-vm-root.py"))["read_baseline_disk"]
with tempfile.TemporaryDirectory(prefix="gcc-baseline-export-") as folder:
    work = Path(folder)
    disk = work / "status.raw"
    copy = work / "status"
    data = b"".join(
        f"Package: gcc-base-{i}\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n".encode()
        for i in range(35)
    )
    header = f"GCC_DPKG_STATUS_V1 {len(data)} {hashlib.sha256(data).hexdigest()}\n".encode()
    with disk.open("xb") as out:
        out.write(header.ljust(512, b"\x00") + data)
        out.truncate(2 << 20)
    reader(disk, copy)
    assert copy.read_bytes() == data
    with disk.open("r+b") as out:
        out.seek(520)
        out.write(b"\x00")
    try:
        reader(disk, work / "bad.status")
    except ValueError as err:
        assert "digest mismatch" in str(err)
    else:
        raise AssertionError("accepted altered exported dpkg status")

# Model the real systemd-sysv/util-linux failure without downloads or host
# installs. The old empty-baseline closure lacks an installed reverse dep.
with tempfile.TemporaryDirectory(prefix="gcc-offline-apt-reverse-") as folder:
    work = Path(folder)
    status = work / "installed.status"
    empty = work / "empty.status"
    lists = work / "empty-lists"
    lists.mkdir()
    empty.touch()
    status.write_text(
        "Package: gcc-old-shared\nStatus: install ok installed\nVersion: 1\n"
        "Architecture: amd64\nMaintainer: Fixture <test@example.invalid>\nDescription: test\n\n"
        "Package: gcc-installed-consumer\nStatus: install ok installed\nVersion: 1\n"
        "Architecture: amd64\nDepends: gcc-old-shared (= 1)\n"
        "Maintainer: Fixture <test@example.invalid>\nDescription: test\n\n"
    )

    def archive(name, version, requires=None, conflicts=None):
        package = work / (name + "-tree")
        meta = package / "DEBIAN"
        meta.mkdir(parents=True)
        (meta / "control").write_text(
            f"Package: {name}\nVersion: {version}\nArchitecture: amd64\n"
            "Maintainer: Fixture <test@example.invalid>\nDescription: test\n"
            + (f"Depends: {requires}\n" if requires else "")
            + (f"Conflicts: {conflicts}\n" if conflicts else "")
        )
        output = work / f"{name}.deb"
        subprocess.run(("/usr/bin/dpkg-deb", "--build", "--root-owner-group", str(package), str(output)),
                       check=True, capture_output=True, timeout=10)
        return str(output)

    shared = archive("gcc-old-shared", "2")
    consumer = archive("gcc-installed-consumer", "2", "gcc-old-shared (= 2)")
    target = archive("gcc-new-target", "1", "gcc-old-shared (= 2)")

    def solve(db, debs):
        return subprocess.run((
            "/usr/bin/apt-get", "-q", "-o", "Dir::Etc::sourcelist=/dev/null",
            "-o", "Dir::Etc::sourceparts=/dev/null", "-o", f"Dir::State::lists={lists}",
            "-o", f"Dir::State::status={db}", "-o", f"Dir::State::extended_states={work / 'ext'}",
            "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=",
            "--simulate", "--no-download", "--no-install-recommends", "--no-remove", "--yes", "install",
            *debs,
        ), text=True, capture_output=True, timeout=15)

    legacy = [shared, target]
    assert solve(empty, legacy).returncode == 0
    denied = solve(status, legacy)
    assert denied.returncode != 0, denied.stdout
    detail = denied.stderr + denied.stdout
    assert "gcc-installed-consumer" in detail and "gcc-old-shared" in detail, detail
    qualified = solve(status, [consumer, *legacy])
    assert qualified.returncode == 0, qualified.stderr
    assert "Inst gcc-installed-consumer [1] (2" in qualified.stdout
    assert "Remv " not in qualified.stdout
    fixture_package = archive("gcc-fixture-conflicts", "1", conflicts="gcc-old-shared")
    assert solve(status, [consumer, *legacy, fixture_package]).returncode != 0
    assert solve(status, [consumer, *legacy]).returncode == 0
print("PASS: exact baseline export rejects corruption and offline APT rejects omitted installed reverse dependencies")

# Use real APT and dpkg against a non-root temporary package database only.
# On Debian 13 the old --no-download path reproduces the missing filename.
with tempfile.TemporaryDirectory(prefix="gcc-apt-absolute-path-") as folder:
    assert os.getuid() != 0
    work = Path(folder)
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise AssertionError("APT package root regression must be unprivileged")
    image, target = work / "build", work / "target"
    marker_path = Path("usr/share/gcc-apt-test/witness")
    state = target / "var/lib/dpkg/status"
    for directory in (image / "DEBIAN", (image / marker_path).parent,
                      state.parent / "updates", state.parent / "info",
                      work / "lists/partial", work / "archives/partial",
                      work / "empty-config", work / "empty-sources", work / "log", work / "methods"):
        directory.mkdir(parents=True)
    state.touch()
    (image / "DEBIAN/control").write_text(
        "Package: gcc-apt-absolute-fixture\nVersion: 1.0\nArchitecture: amd64\n"
        "Maintainer: GCC Fixture <fixture@example.invalid>\nDescription: isolate local paths\n"
    )
    (image / marker_path).write_text("only local source\n")
    archive = work / "verified-local.deb"
    subprocess.run(("/usr/bin/dpkg-deb", "--build", str(image), str(archive)),
                   capture_output=True, check=True, timeout=10)
    for method in ("file", "copy", "store"):
        source = Path("/usr/lib/apt/methods") / method
        assert source.is_file() and os.access(source, os.X_OK)
        (work / "methods" / method).symlink_to(source)
    config = work / "apt.conf"
    config.write_text(f'''Dir::Etc::parts "{work / 'empty-config'}";
Dir::Etc::main "/dev/null";
Dir::Etc::sourcelist "/dev/null";
Dir::Etc::sourceparts "{work / 'empty-sources'}";
Dir::State::lists "{work / 'lists'}";
Dir::State::status "{state}";
Dir::State::extended_states "{work / 'extended'}";
Dir::Cache::archives "{work / 'archives'}";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Dir::Log "{work / 'log'}";
Dir::Bin::Methods "{work / 'methods'}";
DPkg::Options {{ "--root={target}"; "--force-not-root"; "--log={work / 'log/dpkg.log'}"; }};
DPkg::Use-Pty "false";
''')

    def run_local_apt(*mode):
        return subprocess.run((
            "/usr/bin/apt-get", "-qy", "--no-install-recommends", "--no-remove",
            *mode, "install", str(archive),
        ), env={"APT_CONFIG": str(config), "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            check=False, text=True, capture_output=True, timeout=20)

    sim = run_local_apt("--simulate", "--no-download")
    assert sim.returncode == 0 and not (target / marker_path).exists(), sim.stderr
    apt_version = subprocess.check_output(("/usr/bin/apt-get", "--version"), text=True).splitlines()[0]
    if apt_version.startswith("apt 3.0.3 "):
        old = run_local_apt("--no-download")
        assert old.returncode == 100 and "Pathname to install is not absolute" in old.stderr, old.stderr
        assert not (target / marker_path).exists()
    new = run_local_apt()
    assert new.returncode == 0 and "Need to get 0 B/" in new.stdout, new.stderr + new.stdout
    assert (target / marker_path).read_text() == "only local source\n"
print("PASS: real unprivileged APT/dpkg processes the absolute verified local archive without network bytes")

installer_globals = run_guest.__globals__
source = (home / "install-software-vm-root.py").read_text()
assert installer_globals["NATIVE_COMPILE_SECONDS"] == 3000
budget = installer_globals["compile_budget"]
assert budget(False, None, 10000) == 3000  # native/stopped probes unchanged
assert budget(True, "1000", 1000 + 38*60) == 5100  # observed pre-compile duration
assert budget(True, "1000", 1000 + 70*60 + .25) == 3959  # reserve witness and cleanup
for start, now in ((None, 1000), ("bad", 1000), ("1001", 1000), ("1000", 1000 + 136*60)):
    try:
        budget(True, start, now)
    except ValueError:
        pass
    else:
        raise AssertionError("invalid/exhausted compile clock did not fail closed")
workflow = (home.parents[2] / ".github/workflows/experimental-vm-local-incus-running-quota.yml").read_text()
dir_job, running_job = workflow.split("  running-quota:\n")
# This workflow is opt-in. Keep the input list finite and assert the actual
# event, same-repository checks and exact label for each job, not just that
# the strings occur somewhere. A stacked budget-only PR must be eligible.
events, jobs = workflow.split("\njobs:\n", 1)
triggers = events.split("\non:\n", 1)[1].split("\npermissions:\n", 1)[0].splitlines()
triggers = [line for line in triggers if not line.lstrip().startswith("#")]
assert triggers[:4] == ["  workflow_dispatch:", "  pull_request:", "    types: [labeled]", "    paths:"]
qualified_inputs = {
    ".github/workflows/experimental-vm-local-incus-running-quota.yml",
    "deploy/runtime/hosted-incus/check-debian-vm-serial-fixture.py",
    "deploy/runtime/hosted-incus/install-software-vm-root.py",
    "deploy/runtime/hosted-incus/probe-debian-vm-running-quota.sh",
}
assert sorted(triggers[4:]) == sorted("      - " + path for path in qualified_inputs)
same_repo = "github.event.pull_request.head.repo.full_name == github.repository"
dir_guard = "github.event_name == 'pull_request' && " + same_repo + " && github.event.label.name == 'run-disposable-incus-dir-smoke'"
quota_guard = "github.event_name == 'workflow_dispatch' || (" + same_repo + " && github.event.label.name == 'run-disposable-running-quota-probe')"
assert jobs.splitlines()[:3] == ["  dir-smoke:", "    if: " + dir_guard, "    runs-on: ubuntu-24.04"]
assert running_job.splitlines()[:2] == ["    if: " + quota_guard, "    runs-on: ubuntu-24.04"]
assert events.endswith("\npermissions:\n  contents: read\nconcurrency:\n  group: experimental-vm-local-running-quota-${{ github.ref }}\n  cancel-in-progress: true")
# Host update retries transient fetch failures without weakening trust or extending
# the existing wall clock. Package policy/install retain the shared zero retries.
preflight = (home / "software-vm-preflight.sh").read_text()
host_update = next(line for line in preflight.splitlines() if "APT::Update::Error-Mode" in line)
assert shlex.split(host_update) == [
    "timeout", "180", "sudo", "-n", "apt-get", "${opts[@]}",
    "-o", "Acquire::Retries=2", "-o", "APT::Update::Error-Mode=any", "update", "-q",
]
for guard in ('"Acquire::Retries=0"', '"Acquire::AllowInsecureRepositories=false"',
              '"APT::Get::AllowUnauthenticated=false"'):
    assert guard in preflight
assert preflight.count("Signed-By: $root") == 2
assert preflight.count("Acquire::Retries=2") == 1

assert "QUOTA_JOB_STARTED" not in dir_job
assert "    timeout-minutes: 150\n" in running_job
assert running_job.index("QUOTA_JOB_STARTED") < running_job.index("actions/checkout@")
assert 'compile_budget(runtime_quota, os.environ.get("QUOTA_JOB_STARTED"), time.monotonic())' in source
assert 'rb"GCC_VM_RUNNING_DUMMY_QUOTA_OK", RUNNING_QUOTA_VERIFY_SECONDS' in source

assert 're.compile(rb"GCC_VM_SIGNED_NATIVE_PACKAGES_INSTALLED"), 1120)' in source
assert 'run_guest(compile_vm + ["-boot", "c"], re.compile(rb"GCC_VM_NATIVE_DKMS_INSTALLED"),' in source
assert fixture["FIRSTBOOT"].index("closure-installed") < fixture["FIRSTBOOT"].index("closure-prepared")
guest = pkg.read_text()
suppression = guest.index('  (set -C; : > "$dkms_flag")')
install = guest.index('  offline_apt install "$@"')
build = guest.index('  dkms build -m zfs -v "$dkms_version" -k "$abi"')
assert suppression < install < build
assert guest.count('  dkms build -m zfs -v "$dkms_version" -k "$abi"') == 1
assert guest.count('  dkms install -m zfs -v "$dkms_version" -k "$abi"') == 1
assert 'dkms autoinstall' not in guest
assert guest.index('  test "$(uname -r)" = "$abi"', guest.index("\nbuild-module)")) < build
assert guest.index("  echo GCC_VM_NATIVE_DKMS_INSTALLED") < guest.index("  load_mode=$(ensure_zfs_loaded")
progress = b"GCC_VM_DKMS_PROGRESS elapsed=60s config=128 make=512"
chunks.clear()
stdout = io.StringIO()
with redirect_stdout(stdout):
    serial = b"\n".join((progress, progress, b"GCC_VM_DKMS_PROGRESS elapsed=60s config=secret make=512",
                         b"GCC_VM_NATIVE_DKMS_INSTALLED", b""))
    run_guest((sys.executable, "-c", f"import os; os.write(1, {serial!r})"),
              re.compile(rb"GCC_VM_NATIVE_DKMS_INSTALLED"), 10)
assert stdout.getvalue().encode("ascii").splitlines() == [progress]
print("PASS: isolated exact-ABI DKMS phase, pipeline/witness ordering and bounded numeric progress")

# Exercise both paths through the actual shell helper with an inert fake
# loader and no host module or device operations.
helpers = re.search(r"(?m)^ensure_zfs_loaded\(\) \{\n(?:.+\n)*?^\}\n", guest)
assert helpers is not None
with tempfile.TemporaryDirectory(prefix="gcc-zfs-autoload-") as folder:
    root = Path(folder)
    live = root / "live"
    trace = root / "load-trace"
    live.mkdir()
    def loader(mode):
        command = helpers[0] + '''
set -eu
stub_loader() {
  test "$1" = zfs
  printf '%s\n' "$1" > "$trace"
  return "$result"
}
ensure_zfs_loaded "$1" stub_loader
'''
        return subprocess.run(("/bin/sh", "-c", command, "fixture", str(live)),
                              env={"PATH": "/usr/bin:/bin", "trace": str(trace), "result": str(mode)},
                              text=True, capture_output=True, timeout=5)

    observed = loader(27)
    assert (observed.returncode, observed.stdout) == (0, "autoloaded\n")
    assert not trace.exists()
    live.rmdir()
    observed = loader(0)
    assert (observed.returncode, observed.stdout) == (0, "explicitly-loaded\n")
    assert trace.read_text() == "zfs\n"
    observed = loader(27)
    assert (observed.returncode, observed.stdout) == (27, "")
    assert "test ! -e /dev/zfs" not in guest[guest.index("\ncheck-kernel)"):]
    assert guest.index('touch "$state/closure-installed"') > guest.index('"$state/dkms-zfs.sha256"')
    assert 'test "$(cat /sys/module/zfs/version)" = "$installed_version"' in guest
    assert '"/sys/dev/char/$device_id"' in guest
print("PASS: preloaded and explicit ZFS branches are equivalent and loader failure stays fatal")

# Ensure the separate extract-only package cannot join the APT arguments or
# enable the guest-facing or default management socket on the test instance.
subprocess.run(("/bin/sh", "-n", str(home / "probe-debian-vm-stopped-quota.sh")), check=True)
resolver = (home / "resolve-debian-vm-bundle.sh").read_text()
assert '(cd fixture && timeout 40 apt-get download' in resolver
assert 'install "$work"/archive/*.deb' in resolver
assert '  offline_apt --simulate --no-download install "$@"' in guest
assert '  offline_apt install "$@"' in guest
assert '  for package in packages/*.deb; do' in guest
assert '    set -- fixtures/busybox-static_*.deb' in guest
probe = (home / "probe-debian-vm-stopped-quota.sh").read_text()
assert "security.guestapi=false" in probe and 'test ! -e /run/incus/unix.socket.user' in probe
print("PASS: conflicting fixture is excluded from APT and no guest-facing API socket is configured")
