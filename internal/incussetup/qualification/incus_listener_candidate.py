"""Manual evidence only inside the disposable Debian onboarding guest.

No assertion here qualifies Incus to collect host pressure or accepts PID 1
as an Incus listener. No service lifecycle command, service configuration change, or guest reboot.
"""
import http.client
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import sys

_SOCKET = "/var/lib/incus/unix.socket"
_MAX_REPLY = 64 * 1024
_COMMAND_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}


def output(argv, timeout=5):
    return subprocess.check_output(argv, timeout=timeout, text=True, env=_COMMAND_ENV).strip()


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


def wait_for_exact_socket():
    # Incus CLI honors INCUS_SOCKET and INCUS_DIR. Never inherit an
    # alternative endpoint, user configuration or other ambient inputs.
    with tempfile.TemporaryDirectory(prefix="incus-listener-candidate-") as empty_home:
        subprocess.run(["/usr/bin/incus", "admin", "waitready", "--timeout", "20"],
                       timeout=24, check=True, stdout=subprocess.DEVNULL,
                       env=dict(_COMMAND_ENV, HOME=empty_home, INCUS_CONF=empty_home, INCUS_SOCKET=_SOCKET))


def installed_package_version():
    pkg = output(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}|${Version}", "incus"])
    match = re.fullmatch(r"ii \|([A-Za-z0-9.+~:-]{1,128})", pkg)
    if not match:
        raise RuntimeError("expected installed distro Incus package")
    return match.group(1)


def observed_version_pair(observation):
    return observation["dpkg_package_version"], observation["incus_api_version"]


def require_unchanged_version_pair(before, after):
    # Report exact distinct version strings without assuming how Debian
    # revision/epoch syntax maps to the server's upstream version.
    if observed_version_pair(before) != observed_version_pair(after):
        raise RuntimeError("observed package/API version pair changed")


def observe():
    if unit("incus.service", "ActiveState") != "active":
        raise RuntimeError("Incus service is not active; observation refused")
    wait_for_exact_socket()
    package_before = installed_package_version()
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
    if before != after or peer_before != peer_after or installed_package_version() != package_before:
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
            "dpkg_package_version": package_before, "incus_api_version": version, "finding": finding}


def snapshot():
    distro = Path("/etc/os-release").read_text().splitlines()
    if os.geteuid() != 0 or "ID=debian" not in distro or 'VERSION_ID="13"' not in distro:
        raise RuntimeError("expected disposable Debian 13 root guest")
    boot_path = Path("/proc/sys/kernel/random/boot_id")
    boot = boot_path.read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot):
        raise RuntimeError("invalid disposable boot identity")
    observation = observe()
    if boot_path.read_text().strip() != boot:
        raise RuntimeError("boot changed during observation")
    return {"boot_id": boot, "observation": observation}


def compare(raw):
    # Input comes only from the two already bounded snapshots in the runner's
    # private qualification scratch. Boot IDs are never copied to the report.
    records = raw.splitlines()
    if len(raw) > 8192 or len(records) != 2:
        raise RuntimeError("expected two bounded listener snapshots")
    before, after = map(json.loads, records)
    if before["boot_id"] != after["boot_id"]:
        raise RuntimeError("expected unchanged boot")
    initial, restarted = before["observation"], after["observation"]
    if ((initial["main_pid"], initial["main_start_ticks"]) ==
            (restarted["main_pid"], restarted["main_start_ticks"])):
        raise RuntimeError("expected a fresh service process on the same boot")
    require_unchanged_version_pair(initial, restarted)
    return {"scope": "disposable-debian13-local-observation-only", "same_boot": True,
            "before": initial, "after_restart": restarted,
            "direct_listener_qualified": False, "reboot_tested": False}


def main(args):
    if not args:
        out = snapshot()
    elif args == ["--compare"]:
        out = compare(sys.stdin.buffer.read(8193))
    else:
        raise RuntimeError("unsupported qualification mode")
    print(json.dumps(out, sort_keys=True), flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
