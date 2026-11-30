"""Check guest scripts and serial relay offline before starting an expensive VM."""
import ast
from pathlib import Path
import shlex
import subprocess
import tempfile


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
