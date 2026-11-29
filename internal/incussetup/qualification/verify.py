"""Runs inside the fresh guest only; uses the same stdin contract as the SSH entrypoint."""
import base64
import hashlib
import socket
import shutil
import tarfile
import time
import ssl
import tempfile
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess


# Run the unmodified entrypoint. If a failure is intentionally redacted, report only
# fixture code locations/types, not exception messages, arguments or local variables.
TRACE_ENTRYPOINT = """
import runpy, sys, subprocess
# The fresh guest has no credentials. Still emit only diagnostic categories
# from this one fixed command, never raw command output or server details.
original_run = subprocess.run
def observe_minimal(argv, *args, **kw):
    if argv != ['/usr/bin/incus', 'admin', 'init', '--minimal']:
        return original_run(argv, *args, **kw)
    kw['stderr'] = subprocess.PIPE
    try:
        return original_run(argv, *args, **kw)
    except subprocess.CalledProcessError as e:
        stderr = (e.stderr or b'').lower()
        print('Minimal init failure categories:',
              [word for word in ('dnsmasq', 'bridge', 'ipv6', 'ipv4', 'apparmor', 'firewall', 'nft',
                                 'sysctl', 'storage', 'network', 'permission denied', 'not found',
                                 'unsupported', 'address already in use', 'profile')
               if word.encode() in stderr], file=sys.stderr)
        raise
subprocess.run = observe_minimal
seen = []
def trace(frame, event, arg):
    if event == 'exception' and frame.f_code.co_filename == '/root/recipe.py':
        where = (frame.f_code.co_name, frame.f_lineno, arg[0].__name__)
        if not seen or seen[-1] != where:
            seen.append(where)
    return trace
sys.settrace(trace)
try:
    runpy.run_path('/root/recipe.py', run_name='__main__')
except SystemExit as e:
    if e.code:
        print('Fixture stages:', seen[-10:], file=sys.stderr)
    raise
"""

def call(mode, state="", version="", success=True, connector=None):
    nonce = os.urandom(32).hex()
    r = subprocess.run(["/usr/bin/python3", "-I", "-c", TRACE_ENTRYPOINT],
                       input=json.dumps([mode, state, version, nonce] + ([connector] if connector else [])), capture_output=True,
                       text=True, timeout=300, check=False)
    if not success:
        assert r.returncode != 0 and not r.stdout, "uncertain intent must not be replayed"
        return
    if r.returncode != 0:
        if mode == "apply" and state == "missing":
            inspect_failed_install()
        raise RuntimeError("guest setup did not produce a verified result: " + r.stderr[:1800])
    data = json.loads(r.stdout)
    assert data["nonce"] == nonce and data["placement_eligible"] is False
    return data


def inspect_failed_install():
    # Diagnose without issuing another apply or modifying a partial installation.
    import runpy
    recipe = runpy.run_path("/root/recipe.py")
    for cmd in (["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev} ${Version}", "dnsmasq-base"],
                ["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev} ${Version}", "incus"],
                ["/usr/bin/systemctl", "is-active", "incus.socket", "incus.service"]):
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        print("Fixture diagnostic:", cmd[1], p.returncode, p.stdout[:100].strip(), flush=True)
    for path in ("", "/projects", "/profiles", "/storage-pools", "/instances?all-projects=true",
                 "/networks?recursion=1", "/images", "/certificates", "/profiles/default"):
        try:
            data = recipe["api"](path)
            if path == "":
                data = (data.get("auth"), sorted(data.get("config", {})),
                        {k: data.get("environment", {}).get(k) for k in
                         ("server", "server_clustered", "server_version")})
            elif path == "/profiles/default":
                data = (data.get("name"), sorted(data.get("devices", {})), sorted(data.get("config", {})))
            elif path == "/networks?recursion=1":
                data = [(n.get("name"), n.get("managed")) for n in data]
            elif path in ("/images", "/certificates", "/instances?all-projects=true"):
                data = len(data)
            print("Fixture local API:", path, str(data)[:240], flush=True)
        except Exception as e:
            print("Fixture local API:", path, type(e).__name__, flush=True)


def inventory(path):
    return json.loads(subprocess.check_output(["/usr/bin/incus", "query", "/1.0/" + path], timeout=20))


def qualify_stale_base():
    # Only runs in a disposable guest. Show bounded package metadata or guard labels,
    # not host configuration, package sources, command output or any credentials.
    import apt
    import apt_pkg
    import runpy
    recipe = runpy.run_path("/root/recipe.py")
    paths = ("/var/lib/incus", "/var/lib/lxd", "/var/snap/lxd", "/usr/bin/incus",
             "/usr/local/bin/incus", "/opt/incus", "/usr/libexec/incus")
    assert not any(os.path.lexists(p) for p in paths), "retained Incus/LXD paths in fixture"
    for name in ("incus", "incus-base", "incus-client", "lxd"):
        p = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}", name],
                           capture_output=True, timeout=10, check=False)
        assert p.returncode == 1, "retained dpkg record for " + name
    apt_pkg.config.set("APT::Install-Recommends", "false")
    cache = apt.Cache()
    pkg = cache["incus"] if "incus" in cache else None
    assert pkg is not None and pkg.candidate, "no Incus candidate"
    print("Incus candidate:", pkg.candidate.version, [(o.origin, o.codename, o.trusted)
          for o in pkg.candidate.origins], flush=True)
    recipe["mark_missing_packages"](cache)
    rejected = [p for p in cache.get_changes() if not recipe["new_distro_dependencies"]([p])]
    assert not cache.broken_count and rejected, "unexplained refusal on this Debian image"

    # Debian publishes base-image snapshots separately from security updates. Verify
    # refusal on a stale image before bringing ONLY the affected base packages current.
    # This OS maintenance belongs to the fixture, never to the operator's recipe.
    def signed_upgrade(p):
        return (p.is_installed and p.marked_upgrade and not p.marked_delete and p.candidate and
                p.candidate.origins and all(recipe["distro_origin"](o) for o in p.candidate.origins))
    assert all(signed_upgrade(p) for p in rejected), "not just signed base-package upgrades"
    changes = {p.name: p.candidate.version for p in rejected}
    result = call("apply", "missing", pkg.candidate.version)
    assert (result["outcome"], result["state"]) == ("changed", "manual_review")
    assert Path("/var/lib/garm-capacity-incus-onboarding/operation").read_bytes() == b""
    print("PASS refused unreviewed base-package updates:", ", ".join(sorted(changes)), flush=True)
    # Re-solve the maintenance operation alone. No new package, Incus install,
    # removal, downgrade or unrelated upgrade can qualify by this path.
    base = apt.Cache()
    for name in changes:
        base[name].mark_install(auto_fix=False, auto_inst=True)
    updates = base.get_changes()
    assert not base.broken_count and all(signed_upgrade(p) for p in updates)
    assert {p.name: p.candidate.version for p in updates} == changes
    subprocess.run(["/usr/bin/apt-get", "-y", "--only-upgrade", "--no-remove",
                    "--no-install-recommends", "install", *[k + "=" + v for k, v in sorted(changes.items())]],
                   check=True, timeout=120, env=recipe["ENV"])



def qualify_project_guest(work, project, request):
    # A tiny locally built, disposable image. Never fetch tenant workloads,
    # change privileged/nesting settings or give this container host credentials.
    root = work / "image" / "rootfs"
    for sub in ("bin", "sbin", "dev", "proc", "sys", "etc", "tmp", "run", "root"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    # Extract the signed distro package only into this fixture; installing it on
    # the guest could conflict with its existing dynamic busybox/initramfs.
    subprocess.run(["/usr/bin/apt-get", "download", "busybox-static"], cwd=work,
                   check=True, stdout=subprocess.DEVNULL, timeout=100)
    [pkg] = list(work.glob("busybox-static_*.deb"))
    assert subprocess.check_output(["/usr/bin/dpkg-deb", "-f", str(pkg), "Package"], text=True).strip() == "busybox-static"
    extract = work / "busybox-package"
    subprocess.run(["/usr/bin/dpkg-deb", "-x", str(pkg), str(extract)], check=True)
    # The Debian package also ships a non-executable initramfs hook named busybox.
    busybox = extract / "usr/bin/busybox"
    assert busybox.is_file() and not busybox.is_symlink() and os.access(busybox, os.X_OK)
    shutil.copy2(busybox, root / "bin/busybox")
    (root / "bin/sh").symlink_to("busybox")
    (root / "sbin/init").write_text("#!/bin/sh\nwhile :; do /bin/busybox sleep 5; done\n")
    (root / "sbin/init").chmod(0o755)
    # Keep even the fixture traffic on the new private runner bridge.
    script = root / "sbin/fixture-dhcp"
    script.write_text("#!/bin/sh\ncase $1 in bound|renew) "
                      "/bin/busybox ifconfig eth0 \"$ip\" netmask \"$subnet\" || exit 1; "
                      "set -- $router; /bin/busybox ping -c 1 -W 4 \"$1\" >/dev/null && "
                      "echo ready >/run/network-verified;; esac\n")
    script.chmod(0o755)
    (root.parent / "metadata.yaml").write_text("architecture: x86_64\ncreation_date: 1700000000\n")
    archive = work / "fixture.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        bundle.add(root.parent / "metadata.yaml", arcname="metadata.yaml")
        bundle.add(root, arcname="rootfs")
    def cli(*args):
        subprocess.run(["/usr/bin/incus", *args, "--project", project], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=45)
    # Put --project before '--' when passing guest arguments.
    def guest(*args):
        subprocess.run(["/usr/bin/incus", "exec", "qualification-guest", "--project", project, "--", *args],
                       check=True, stdin=subprocess.DEVNULL, timeout=25)
    cli("image", "import", str(archive), "--alias", "qualification-image")
    cli("launch", "qualification-image", "qualification-guest", "-c", "limits.cpu=1", "-c", "limits.memory=128MiB")
    guest("/bin/busybox", "ip", "link", "set", "eth0", "up")
    guest("/bin/busybox", "udhcpc", "-i", "eth0", "-n", "-q", "-t", "4", "-T", "2", "-s", "/sbin/fixture-dhcp")
    guest("/bin/busybox", "test", "-s", "/run/network-verified")
    status, inst = request("/1.0/instances/qualification-guest?project=" + project, True)
    assert status == 200 and inst["metadata"]["config"]["limits.cpu"] == "1"
    assert inst["metadata"]["expanded_devices"]["root"]["pool"] and inst["metadata"]["expanded_devices"]["eth0"]["network"]
    for _ in range(8):
        status, state = request("/1.0/instances/qualification-guest/state?project=" + project, True)
        m = state.get("metadata") or {}
        if status == 200 and m.get("status") == "Running" and m.get("memory", {}).get("usage", 0) > 0 and m.get("cpu", {}).get("usage", 0) > 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError("Scoped client did not observe guest resource metrics")
    cli("delete", "-f", "qualification-guest")
    cli("image", "delete", "qualification-image")
    print("PASS scoped disposable guest root storage, private bridge DHCP and measured CPU/RAM", flush=True)


def qualify_private_bootstrap(a, work):
    # This VM/leaf exists for this Actions job only. Generate a new client
    # locally; the production recipe only receives its public DER.
    key, cert = work / "client.key", work / "client.crt"
    subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=fixture-project-observer", "-keyout", str(key),
                    "-out", str(cert), "-addext", "basicConstraints=critical,CA:FALSE",
                    "-addext", "extendedKeyUsage=clientAuth"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())
    # Only the guest's private address on the disposable bridge; no wildcard bind.
    routes = json.loads(subprocess.check_output(["/usr/sbin/ip", "-j", "-4", "route", "get", "192.0.2.1"]))
    ip = routes[0]["prefsrc"]
    assert ipaddress.IPv4Address(ip).is_private and not ipaddress.IPv4Address(ip).is_loopback
    fp = hashlib.sha256(der).hexdigest()
    connector = {"project": "qualification-runners", "listen": ip + ":8443", "fingerprint": fp,
                 "public_der": base64.b64encode(der).decode("ascii")}
    b = call("apply", "missing", a["server_version"], connector=connector)
    assert b["outcome"] == "verified"
    # Learn the disposable CA through the trusted local API in this fixture;
    # enforce normal chain + hostname verification, and compare full leaf against SSH readback.
    import runpy
    server = runpy.run_path("/root/recipe.py")["api"]("")["environment"]
    assert server["certificate_fingerprint"] == b["server_certificate_sha256"]
    assert base64.b64decode(b["enrolled_public_der"], validate=True) == ssl.PEM_cert_to_DER_cert(server["certificate"])
    ca = work / "daemon.crt"
    ca.write_text(server["certificate"])
    dns = [v for k, v in ssl._ssl._test_decode_cert(str(ca))["subjectAltName"] if k == "DNS" and "*" not in v][0]
    def request(path, use_cert):
        context = ssl.create_default_context(cafile=str(ca))
        if use_cert:
            context.load_cert_chain(str(cert), str(key))
        with socket.create_connection((ip, 8443), timeout=5) as raw, context.wrap_socket(raw, server_hostname=dns) as tls:
            assert hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() == b["server_certificate_sha256"]
            # Read resources for the approved project, not the default project.
            import http.client
            tls.sendall(("GET " + path + " HTTP/1.1\r\nHost: " + ip + ":8443\r\nConnection: close\r\n\r\n").encode("ascii"))
            res = http.client.HTTPResponse(tls)
            res.begin()
            doc = json.loads(res.read(4 << 20))
            return res.status, doc
    resource_path = "/1.0/resources?project=" + connector["project"]
    status, doc = request(resource_path, True)
    assert status == 200 and doc["type"] == "sync" and doc["metadata"]["cpu"]["total"] > 0
    # /resources is a server-level entitlement for Incus TLS; do not claim
    # a restriction that does not exist. Prove scope via the actual trust record.
    grant = inventory("certificates/" + fp)
    assert grant["restricted"] is True and grant["projects"] == [connector["project"]] and grant["type"] == "client"
    assert inventory("projects/" + connector["project"])["config"]["restricted"] == "true"
    assert request("/1.0/projects/default", True)[0] in (403, 404)
    # The same private listener must reject unauthenticated access to resources.
    try:
        assert request(resource_path, False)[0] in (401, 403)
    except ssl.SSLError:
        pass  # some daemon configurations reject the client in the handshake
    qualify_project_guest(work, connector["project"], request)
    print("PASS private scoped client trust, verified TLS listener and authenticated resources", flush=True)
    return b

def main():
    assert os.geteuid() == 0
    a = call("inspect")
    if a["state"] == "manual_review":
        qualify_stale_base()
        a = call("inspect")
    assert a["state"] == "missing" and a["server_version"], a["state"]
    print("Reviewed signed native candidate:", a["server_version"], flush=True)
    with tempfile.TemporaryDirectory(prefix="connector-qualification-") as d:
        b = qualify_private_bootstrap(a, Path(d))
    assert (b["outcome"], b["state"]) == ("verified", "configured")
    assert re.fullmatch("[0-9a-f]{64}", b["server_certificate_sha256"])
    pools = inventory("storage-pools?recursion=1")
    assert len(pools) == 1 and pools[0]["driver"] == "dir", "minimal storage is not a directory pool"
    before = [pools, inventory("profiles/default"), inventory("networks?recursion=1")]
    c = call("apply", "configured", b["server_version"])
    assert c["outcome"] == "preserved" and c["server_certificate_sha256"] == b["server_certificate_sha256"]
    assert call("apply", "missing", a["server_version"])["outcome"] == "changed"
    assert before == [inventory("storage-pools?recursion=1"), inventory("profiles/default"), inventory("networks?recursion=1")]
    journal = Path("/var/lib/garm-capacity-incus-onboarding/operation")
    assert [r.split()[0] for r in journal.read_text().splitlines()] == ["unknown", "verified"]
    with journal.open("a") as out:
        out.write("unknown " + hashlib.sha256(b"interrupted fixture").hexdigest() + "\n")
    call("apply", "configured", b["server_version"], success=False)
    assert call("inspect")["state"] == "configured"
    print("PASS fresh Debian install, identity, preservation and interruption safety; no placement grant")


if __name__ == "__main__":
    main()
