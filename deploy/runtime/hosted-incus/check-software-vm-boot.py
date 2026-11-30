"""Boot guest userspace under pure software emulation, without any I/O devices."""
import os
import selectors
import subprocess
import time

args = [
    "/usr/bin/qemu-system-x86_64", "-accel", "tcg,thread=single", "-machine", "pc",
    "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "stdio",
    "-nic", "none", "-no-reboot", "-m", "768", "-smp", "1",
    "-kernel", "kernel", "-initrd", "initrd.gz",
    "-append", "console=ttyS0,115200n8 rdinit=/bin/sh panic=-1",
]
# No disks, shared folders, KVM, passthrough, guest networking or secret environment.
witness = b"GCC_DEBIAN_13_2_TCG_USERSPACE_OK"
output = bytearray()
ready = False
sent = False
deadline = time.monotonic() + 95
with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.STDOUT, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as proc:
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ)
            while time.monotonic() < deadline:
                if not sel.select(timeout=1):
                    continue
                data = os.read(proc.stdout.fileno(), 8192)
                if not data:
                    raise SystemExit("software VM exited before guest userspace evidence")
                output.extend(data)
                if len(output) > 1024 * 1024:
                    raise SystemExit("software VM serial output exceeded the limit")
                ready |= b"Run /bin/sh as init process" in output
                if ready and not sent:
                    # Do not place the contiguous witness in the input: serial
                    # echo alone cannot make the exact witness line appear.
                    proc.stdin.write(b"printf '%s%s\\n' 'GCC_' 'DEBIAN_13_2_TCG_USERSPACE_OK'\n")
                    proc.stdin.flush()
                    sent = True
                if sent and b"Linux version " in output and any(
                    line.strip() == witness for line in output.splitlines()
                ):
                    print("PASS: signed Debian 13.2.0 installer kernel reached offline serial userspace under QEMU TCG")
                    break
            else:
                raise SystemExit("timed out waiting for signed Debian guest userspace")
    except BaseException:
        print(output[-4096:].decode("utf-8", errors="replace"))
        raise
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
