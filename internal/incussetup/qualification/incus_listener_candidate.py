"""Manual evidence only inside the disposable Debian onboarding guest.

No assertion here qualifies Incus to collect host pressure or accepts PID 1
as an Incus listener. No service configuration changes or guest reboot.
"""
import http.client
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess

_SOCKET = "/var/lib/incus/unix.socket"
_MAX_REPLY = 64 * 1024


def output(argv, timeout=5):
    return subprocess.check_output(argv, timeout=timeout, text=True).strip()


def unit(name, property_name):
    return output(["/usr/bin/systemctl", "show", "--property=" + property_name, "--value", name])


def process_identity():
    main = unit("incus.service", "MainPID")
    if not re.fullmatch(r"[0-9]{1,10}", main) or int(main) <= 1:
        raise RuntimeError("no exact service MainPID")
    stat = Path("/proc", main, "stat").read_text()
    # /proc/<pid>/stat comm may contain spaces or parentheses; field 22
    # is index 19 starting at the state field after the final ") ".
    fields = stat.rsplit(") ", maxsplit=1)[-1].split()
    if not stat.startswith(main + " (") or len(fields) < 20 or not fields[19].isdigit():
        raise RuntimeError("invalid service process stat")
    return int(main), int(fields[19])


def socket_identity():
    active, sub = (unit("incus.socket", key) for key in ("ActiveState", "SubState"))
    if not all(re.fullmatch(r"[a-z-]{1,32}", v) for v in (active, sub)):
        raise RuntimeError("invalid socket unit state")
    return active, sub


def observe():
    # Warm the installed daemon using only its ordinary fixed readiness read.
    subprocess.run(["/usr/bin/incus", "admin", "waitready", "--timeout", "20"],
                   timeout=24, check=True, stdout=subprocess.DEVNULL)
    before = process_identity(), socket_identity()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(3)
        stream.connect(_SOCKET)

        def peer():
            size = struct.calcsize("iII")
            return struct.unpack("iII", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size))

        peer_before = peer()
        stream.sendall(b"GET /1.0 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        with http.client.HTTPResponse(stream) as response:
            response.begin()
            raw = response.read(_MAX_REPLY + 1)
            if response.status != 200 or len(raw) > _MAX_REPLY:
                raise RuntimeError("bounded Incus API read failed")
        peer_after = peer()
    after = process_identity(), socket_identity()
    if before != after or peer_before != peer_after:
        raise RuntimeError("service or kernel peer changed during sample")
    identity = json.loads(raw)
    meta = identity.get("metadata", {})
    version = meta.get("environment", {}).get("server_version", "")
    if (identity.get("type") != "sync" or meta.get("auth") != "trusted" or
            not re.fullmatch(r"[A-Za-z0-9.+~:-]{1,80}", version)):
        raise RuntimeError("unexpected Incus API identity")
    (main, ticks), (active, sub) = before
    pid, uid, gid = peer_before
    finding = "pid1-not-qualified" if pid == 1 else "other-peer-not-qualified"
    if pid == main:
        finding = "mainpid-match-candidate-only"
    return {"main_pid": main, "main_start_ticks": ticks, "peer_pid": pid, "peer_uid": uid,
            "peer_gid": gid, "incus_socket_active": active, "incus_socket_substate": sub,
            "incus_api_version": version, "finding": finding}


def main():
    distro = Path("/etc/os-release").read_text().splitlines()
    if os.geteuid() != 0 or "ID=debian" not in distro or 'VERSION_ID="13"' not in distro:
        raise RuntimeError("expected disposable Debian 13 root guest")
    pkg = output(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}|${Version}", "incus"])
    match = re.fullmatch(r"ii \|([A-Za-z0-9.+~:-]{1,128})", pkg)
    if not match:
        raise RuntimeError("expected installed distro Incus package")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot):
        raise RuntimeError("invalid disposable boot identity")
    initial = observe()
    subprocess.run(["/usr/bin/systemctl", "restart", "incus.service"], timeout=24, check=True)
    restarted = observe()
    if (Path("/proc/sys/kernel/random/boot_id").read_text().strip() != boot or
            (initial["main_pid"], initial["main_start_ticks"]) ==
            (restarted["main_pid"], restarted["main_start_ticks"]) or
            initial["incus_api_version"] != restarted["incus_api_version"]):
        raise RuntimeError("expected a fresh service process on the same boot")
    print(json.dumps({"scope": "disposable-debian13-local-observation-only",
                      "package_version": match.group(1), "same_boot": True,
                      "before": initial, "after_restart": restarted,
                      "direct_listener_qualified": False, "reboot_tested": False},
                     sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
