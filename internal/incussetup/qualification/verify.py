"""Runs inside the fresh guest only; uses the same stdin contract as the SSH entrypoint."""
import hashlib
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

def call(mode, state="", version="", success=True):
    nonce = os.urandom(32).hex()
    r = subprocess.run(["/usr/bin/python3", "-I", "-c", TRACE_ENTRYPOINT],
                       input=json.dumps([mode, state, version, nonce]), capture_output=True,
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



def main():
    assert os.geteuid() == 0
    a = call("inspect")
    if a["state"] == "manual_review":
        qualify_stale_base()
        a = call("inspect")
    assert a["state"] == "missing" and a["server_version"], a["state"]
    print("Reviewed signed native candidate:", a["server_version"], flush=True)
    b = call("apply", "missing", a["server_version"])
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
