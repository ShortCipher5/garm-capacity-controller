"""Read-only companion for an independently enrolled prepared stock Incus host.

The controller supplies the reviewed boot/host, the enrolled listener endpoint,
and its server leaf fingerprint. This cannot commission an endpoint, qualify a
collector, prove storage ownership, or authorize any host-changing operation.
"""
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import sys
import time


def unique_object(items):
    out = {}
    for key, value in items:
        if key in out:
            raise ValueError("duplicate fields")
        out[key] = value
    return out


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def ready_fingerprint(value):
    return (type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None
            and value != "0" * 64)


def checked_endpoint(listen):
    if type(listen) is not str or len(listen) > 64:
        raise ValueError("invalid private listener")
    address, port = listen.rsplit(":", 1)
    ip = ipaddress.ip_address(address.strip("[]"))
    ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16") if ip.version == 4 else ("fc00::/7",)
    if ("%" in address or not any(ip in ipaddress.ip_network(cidr) for cidr in ranges)
            or re.fullmatch(r"[1-9][0-9]{0,4}", port) is None or int(port) > 65535
            or listen != (f"[{ip}]" if ip.version == 6 else str(ip)) + ":" + port):
        raise ValueError("invalid private listener")
    return str(ip), int(port)


def actual_listener_leaf(address, port):
    # An unauthenticated TLS context is intentional: no application data or
    # client credentials are sent, then the enrolled DER digest is checked.
    # An API-reported fingerprint cannot substitute for this live handshake.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as raw:
        raw.settimeout(3)
        raw.connect((address, port))
        with ctx.wrap_socket(raw) as conn:
            der = conn.getpeercert(binary_form=True)
    if not der or len(der) > 8192:
        raise ValueError("invalid listener certificate")
    return der


def daemon_identity(server, expected_version, expected_leaf, listen):
    env = server["environment"]
    pem = env["certificate"]
    if (server["auth"] != "trusted" or env["server"] != "incus"
            or env["server_clustered"] is not False
            or env["server_version"] != expected_version
            or env["certificate_fingerprint"] != expected_leaf
            or server["config"]["core.https_address"] != listen
            or type(pem) is not str or not 0 < len(pem) <= 12000):
        raise ValueError("configured daemon identity changed")
    der = ssl.PEM_cert_to_DER_cert(pem)
    if not 0 < len(der) <= 8192 or sha256(der) != expected_leaf:
        raise ValueError("reported leaf does not match enrolled leaf")
    return der


def unix_api(path):
    # The protected root-side Unix endpoint is rechecked around the sampled
    # reads. Limit endpoints to the three fixed inventory queries below.
    if path not in ("/1.0", "/1.0/profiles/default", "/1.0/storage-pools?recursion=1"):
        raise ValueError("unknown witness endpoint")
    conn = _recipe["UnixHTTP"]("localhost")
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        raw = response.read(_recipe["LIMIT"] + 1)
        if response.status != 200 or len(raw) > _recipe["LIMIT"]:
            raise ValueError("invalid inventory response")
        env = json.loads(raw, object_pairs_hook=unique_object)
        if env["type"] != "sync" or env["status_code"] != 200:
            raise ValueError("invalid inventory envelope")
        return env["metadata"]
    finally:
        conn.close()


def stock_layout(profile, pools):
    if profile["name"] != "default" or not isinstance(profile["devices"], dict) or type(pools) is not list:
        raise ValueError("unexpected stock layout")
    roots = [d["pool"] for d in profile["devices"].values()
             if d["type"] == "disk" and d.get("path") == "/"]
    if (len(roots) != 1 or type(roots[0]) is not str
            or re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", roots[0]) is None):
        raise ValueError("no exact default root pool")
    matching = [p for p in pools if p["name"] == roots[0]]
    if len(matching) != 1 or (matching[0]["status"], matching[0]["driver"]) != ("Created", "dir"):
        raise ValueError("unqualified stock pool")
    return roots[0]


def read_scope(baseline):
    read = _recipe["clean_fixed_bytes"]
    def now():
        return datetime.datetime.now(datetime.timezone.utc)
    exact = _recipe["clean_expected"](now, {"baseline": baseline}, False)
    if (sha256(read("/etc/garm/tier2-clean-host.json", 16 << 10)) != exact["host_provision_sha256"]
            or sha256(read("/etc/machine-id", 128)) != exact["machine_id_sha256"]
            or read("/proc/sys/kernel/random/boot_id", 64) != (exact["boot_id"] + "\n").encode("ascii")):
        raise ValueError("prepared host or boot changed")


def observe(request, read=unix_api, listener=actual_listener_leaf):
    if set(request) != {"baseline", "nonce", "listen", "leaf_sha256", "server_version"}:
        raise ValueError("unexpected request")
    listen, leaf, version = (request[key] for key in ("listen", "leaf_sha256", "server_version"))
    address, port = checked_endpoint(listen)
    if (not ready_fingerprint(request["nonce"]) or not ready_fingerprint(leaf)
            or type(version) is not str or len(version) > 80
            or re.fullmatch(r"[67]\.[0-9]+(?:\.[0-9]+)?(?:[-+][A-Za-z0-9.+~-]+)?", version) is None
            or not _recipe["os_supported"]()):
        raise ValueError("unqualified request")
    baseline = request["baseline"]
    read_scope(baseline)
    stable_socket = _recipe["incus_socket_identity"]()
    if stable_socket is None:
        raise ValueError("daemon socket absent")
    packages = _recipe["clean_packages"](baseline)
    def inspect():
        live_der = daemon_identity(read("/1.0"), version, leaf, listen)
        root = stock_layout(read("/1.0/profiles/default"), read("/1.0/storage-pools?recursion=1"))
        if _recipe["incus_socket_identity"]() != stable_socket:
            raise ValueError("daemon socket changed")
        return live_der, root

    der, pool = inspect()
    if listener(address, port) != der:
        raise ValueError("actual listener leaf differs")
    if _recipe["clean_packages"](baseline) != packages or inspect() != (der, pool):
        raise ValueError("configured facts changed")
    # A second pinned handshake closes the window around package and layout
    # rereads. These observations do not lock out independent operators.
    if listener(address, port) != der or _recipe["incus_socket_identity"]() != stable_socket:
        raise ValueError("actual listener or daemon socket changed")
    read_scope(baseline)
    return {"nonce": request["nonce"], "server_version": version,
            "leaf_sha256": leaf, "root_pool": pool, "package_state_sha256": packages}


# Keep a strictly smaller remote observation limit than the caller's SSH cap.
# Socket read timeouts alone are inactivity limits, not an overall deadline.
REMOTE_BUDGET_SECONDS = 22.0


class WitnessDeadline(TimeoutError):
    pass


def bounded_observation(work, seconds=REMOTE_BUDGET_SECONDS):
    deadline = time.monotonic() + seconds

    def expired(_signal, _frame):
        raise WitnessDeadline("prepared configured observation deadline")

    # This fixed helper is submitted as a fresh single-threaded Python process.
    # Refuse an inherited timer rather than taking ownership of another alarm.
    if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
        raise WitnessDeadline("unexpected active timer")
    previous = signal.signal(signal.SIGALRM, expired)
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WitnessDeadline("prepared configured observation deadline")
        signal.setitimer(signal.ITIMER_REAL, remaining)
        result = work()
        if time.monotonic() >= deadline:
            raise WitnessDeadline("prepared configured observation deadline")
        return result
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def read_request():
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384:
        raise ValueError("unqualified request")
    return observe(json.loads(raw, object_pairs_hook=unique_object))


def main():
    if os.geteuid() != 0:
        raise ValueError("unqualified runtime")
    # The timer includes input, both TLS handshakes, the buffered HTTP body
    # reads, fixed package queries, and the final protected boot/host reread.
    result = bounded_observation(read_request)
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Prepared configured facts unavailable.")
