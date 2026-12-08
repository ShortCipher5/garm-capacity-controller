"""Fixed Debian 13 Incus onboarding recipe. This module is never imported from the host."""
import base64
import datetime
import hashlib
import ipaddress
import ssl
import fcntl
import http.client
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

SOCKET = "/var/lib/incus/unix.socket"
BASE = "/var/lib/garm-capacity-incus-onboarding"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C",
       "DEBIAN_FRONTEND": "noninteractive", "HOME": "/root"}
LIMIT = 1 << 20
BRIDGE_HELPER = "/usr/sbin/dnsmasq"
BRIDGE_PACKAGE = "dnsmasq-base"
RESOURCE_MONITOR_PARTS = ("usr", "local", "libexec", "capacity-host-inventory")
RESOURCE_MONITOR_COLLECTOR = "capacity-host-inventory/garm-host-pressure-v1"
INCUS_PACKAGES = ("incus", "incus-base", "incus-client", "lxd", "lxd-client")
RETAINED_INCUS_PATHS = (
    "/var/lib/incus", "/var/lib/lxd", "/var/snap/lxd", "/snap/lxd/current", "/etc/incus", "/etc/lxd",
    "/etc/default/incus", "/etc/default/lxd", "/usr/bin/incus", "/usr/bin/incusd", "/usr/bin/lxc",
    "/usr/local/bin/incus", "/usr/local/bin/incusd", "/opt/incus", "/usr/libexec/incus",
)
UNIT_PATHS = ("/etc/systemd/system", "/run/systemd/system", "/run/systemd/transient",
              "/run/systemd/generator", "/run/systemd/generator.early", "/run/systemd/generator.late",
              "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
INCUS_UNITS = ("incus.service", "incus.socket", "lxd.service", "lxd.socket", "snap.lxd.daemon.service",
               "snap.lxd.daemon.unix.socket")
INSPECTION_ERRORS = (OSError, ValueError, AttributeError, KeyError, TypeError, http.client.HTTPException,
                     subprocess.SubprocessError)
STATES = {"missing", "pristine", "pristine_missing_dnsmasq", "configured", "manual_review", "unsupported"}


class Unknown(Exception):
    pass


class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(5)
        self.sock.connect(SOCKET)


def api(path):
    conn = UnixHTTP("localhost")
    try:
        conn.request("GET", "/1.0" + path)
        resp = conn.getresponse()
        raw = resp.read(LIMIT + 1)
        if resp.status != 200 or len(raw) > LIMIT:
            raise Unknown()
        doc = json.loads(raw)
        if doc.get("type") != "sync" or doc.get("status_code") != 200:
            raise Unknown()
        return doc["metadata"]
    finally:
        conn.close()


def classify(server, pools, profile, fetch):
    # Existing non-empty installations are never reinitialized. Only classify as
    # locally configured when the default profile resolves a usable root pool.
    if server.get("auth") != "trusted" or server.get("environment", {}).get("server") != "incus":
        raise Unknown()
    version = server["environment"]["server_version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][A-Za-z0-9.+~-]+)?", version):
        raise Unknown()
    if version.split(".")[0] not in ("6", "7"):
        return "unsupported", version
    # Incus 6.0.4 returns a JSON null (nil Go slice) from both storage list
    # endpoints on a genuinely empty daemon. api() already requires a successful
    # sync response with an explicit metadata key. Cross-check the URL-only view;
    # never coerce a malformed payload or a disagreeing inventory to empty.
    if pools is None:
        if fetch("/storage-pools") not in (None, []):
            raise Unknown()
        pools = []
    if not isinstance(pools, list) or not isinstance(profile.get("devices"), dict):
        raise Unknown()
    roots = [v.get("pool") for v in profile["devices"].values()
             if v.get("type") == "disk" and v.get("path") == "/"]
    if len(roots) == 1 and isinstance(roots[0], str) and roots[0]:
        rows = [p for p in pools if isinstance(p, dict) and p.get("name") == roots[0]]
        if (len(rows) == 1 and rows[0].get("status") == "Created" and
                isinstance(rows[0].get("driver"), str) and rows[0]["driver"]):
            return "configured", version
    if (pools or profile["devices"] or profile.get("config") != {} or
            profile.get("name") != "default" or server.get("config") != {} or
            server["environment"].get("server_clustered") is not False):
        return "manual_review", version
    if (fetch("/projects") != ["/1.0/projects/default"] or
            fetch("/profiles") != ["/1.0/profiles/default"] or
            fetch("/instances?all-projects=true") != [] or fetch("/images") != [] or
            fetch("/certificates") != []):
        return "manual_review", version
    # The pool listing hides project-limited pools. Even the default project can
    # have limits or other non-default settings: do not initialize in that case.
    project = fetch("/projects/default")
    config = project.get("config") if isinstance(project, dict) else None
    if (not isinstance(config, dict) or project.get("name") != "default" or
            any(not k.startswith("features.") or v != "true" for k, v in config.items())):
        return "manual_review", version
    networks = fetch("/networks?recursion=1")
    if not isinstance(networks, list) or any(n.get("managed") is not False for n in networks):
        return "manual_review", version
    return "pristine", version


def os_supported():
    import platform
    rel = platform.freedesktop_os_release()
    return rel.get("ID") == "debian" and rel.get("VERSION_ID") == "13" and os.path.isdir("/run/systemd/system")


def configured_storage_driver(fetch, version, fingerprint):
    """Report one default-profile root driver from the same local daemon."""
    try:
        before = fetch("")["environment"]
        if (before.get("server_version"), before.get("certificate_fingerprint")) != (version, fingerprint):
            return None
        profile = fetch("/profiles/default")
        roots = [device.get("pool") for device in profile["devices"].values()
                 if device.get("type") == "disk" and device.get("path") == "/"]
        if len(roots) != 1 or type(roots[0]) is not str or not roots[0]:
            return None
        pools = fetch("/storage-pools?recursion=1")
        rows = [pool for pool in pools if pool.get("name") == roots[0]]
        if len(rows) != 1 or rows[0].get("status") != "Created":
            return None
        driver = rows[0].get("driver")
        if type(driver) is not str or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", driver):
            return None
        after = fetch("")["environment"]
        if (after.get("server_version"), after.get("certificate_fingerprint")) == (version, fingerprint):
            return driver
    except (AttributeError, KeyError, TypeError, Unknown, OSError, ValueError, http.client.HTTPException):
        return None
    return None


def distro_origin(origin):
    stable = origin.origin == "Debian" and origin.codename in (
        "trixie", "trixie-updates", "trixie-security")
    backports = origin.origin == "Debian Backports" and origin.codename == "trixie-backports"
    return origin.trusted and (stable or backports)


def new_distro_dependencies(changes):
    # The reviewed native top-level package cannot pull upgrades, removals or
    # packages available from a third-party or unauthenticated candidate.
    return all(not p.is_installed and p.marked_install and p.candidate and p.candidate.origins and
               all(distro_origin(o) for o in p.candidate.origins) for p in changes)


def mark_missing_packages(cache):
    # Match apt-get --no-install-recommends. Debian labels dnsmasq-base as a
    # recommendation, but upstream minimal initialization creates a DHCP bridge.
    for name in ("incus", "dnsmasq-base"):
        p = cache[name]
        if not p.is_installed:
            p.mark_install(auto_fix=False, auto_inst=True)


def candidate():
    # python3-apt uses the existing, signed distro cache. Never add keys, edit
    # apt sources, refresh a suite, or upgrade a working daemon here.
    try:
        import apt
        import apt_pkg
        apt_pkg.config.set("APT::Install-Recommends", "false")
        cache = apt.Cache()
        pkg = cache["incus"]
        c = pkg.candidate
        if not c or not re.fullmatch(r"[0-9][0-9a-zA-Z.+:~-]{0,79}", c.version):
            return ""
        if c.version.split(":")[-1].split(".")[0] not in ("6", "7"):
            return ""
        if not c.origins or not all(distro_origin(o) for o in c.origins):
            return ""
        mark_missing_packages(cache)
        if cache.broken_count or not new_distro_dependencies(cache.get_changes()):
            return ""
        return c.version
    except (ImportError, KeyError, SystemError):
        return ""


def bridge_package_query(*args):
    # Only the two fixed read-only dpkg-query operations below use this path.
    return subprocess.run(["/usr/bin/dpkg-query", *args], env=ENV,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=2, check=False)


def bridge_helper_identity():
    # lstat rejects a symlink even if its endpoint is executable. Debian places
    # the native helper here, also on merged-/usr installs.
    for parent in ("/", "/usr", "/usr/sbin"):
        p = os.lstat(parent)
        if not stat.S_ISDIR(p.st_mode) or p.st_uid or p.st_mode & 0o022:
            raise Unknown()
    try:
        f = os.lstat(BRIDGE_HELPER)
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(f.st_mode) or f.st_uid or f.st_gid or f.st_nlink != 1 or f.st_size <= 0 or
            f.st_mode & 0o7022 or not f.st_mode & stat.S_IXUSR):
        raise Unknown()
    return (f.st_dev, f.st_ino, f.st_mode, f.st_uid, f.st_gid, f.st_nlink, f.st_size, f.st_mtime_ns, f.st_ctime_ns)


def prepared_bridge_helper_state():
    """Return installed, absent, or unknown without running the helper.

    Local package ownership and stable file identity are readiness evidence,
    not a signed image/byte attestation. Foreign arch, diversion, partial
    packages, missing installed files and ambiguous output are manual cases.
    """
    try:
        chosen = shutil.which("dnsmasq", path=ENV["PATH"])
        before = bridge_helper_identity()
        arch = native_package_architecture()
        names = (BRIDGE_PACKAGE, BRIDGE_PACKAGE + ":" + arch)
        args = ("-W", "-f=${binary:Package}\t${Architecture}\t${Version}\t${Status}\n", BRIDGE_PACKAGE)
        package = bridge_package_query(*args)
        if (package.returncode == 1 and not package.stdout and
                package.stderr == b"dpkg-query: no packages found matching dnsmasq-base\n"):
            if chosen is None and before is None and bridge_helper_identity() is None and shutil.which("dnsmasq", path=ENV["PATH"]) is None:
                return "absent"
            return "unknown"
        if (chosen != BRIDGE_HELPER or before is None or package.returncode or package.stderr or
                not 0 < len(package.stdout) <= 256):
            return "unknown"
        fields = re.fullmatch(r"([^\t\n]+)\t([^\t\n]+)\t([0-9][0-9A-Za-z.+:~-]{0,79})\t((?:install|hold) ok installed)\n",
                              package.stdout.decode("ascii"))
        if not fields or fields[1] not in names or fields[2] != arch:
            return "unknown"
        owner = bridge_package_query("-S", BRIDGE_HELPER)
        if (owner.returncode or owner.stderr or
                owner.stdout not in tuple((name + ": " + BRIDGE_HELPER + "\n").encode("ascii") for name in names)):
            return "unknown"
        # A partial package transition must not be mistaken for a stable
        # prepared helper. Recheck metadata and the fixed executable path.
        after = bridge_package_query(*args)
        if (after.returncode or after.stderr or after.stdout != package.stdout or
                bridge_helper_identity() != before or shutil.which("dnsmasq", path=ENV["PATH"]) != BRIDGE_HELPER):
            return "unknown"
        return "installed"
    except (OSError, ValueError, Unknown, subprocess.SubprocessError):
        return "unknown"


def incus_socket_identity():
    """Check the fixed packaged daemon socket without following alias paths."""
    for name in ("/", "/var", "/var/lib", "/var/lib/incus"):
        try:
            node = os.lstat(name)
        except FileNotFoundError:
            return None
        if not stat.S_ISDIR(node.st_mode) or node.st_uid or node.st_mode & 0o022:
            raise Unknown()
    try:
        node = os.lstat(SOCKET)
    except FileNotFoundError:
        return None
    if not stat.S_ISSOCK(node.st_mode) or node.st_uid:
        raise Unknown()
    return node.st_dev, node.st_ino, node.st_ctime_ns


def retained_incus_path():
    # lstat also detects a dangling symlink or a masked unit. Permission,
    # I/O, or invalid path errors are unknown, not affirmative absence.
    candidates = (*RETAINED_INCUS_PATHS,
                  *(directory + "/" + unit for directory in UNIT_PATHS for unit in INCUS_UNITS))
    for name in candidates:
        try:
            os.lstat(name)
        except FileNotFoundError:
            continue
        return True
    return False


def inactive_incus_state():
    # Short, fixed, read-only queries. Exit 1 alone does not prove absence.
    # Incus packages or retained markers never become safe to initialize from
    # a failed daemon connection. Unknown packages are not clean declarations.
    retained = retained_incus_path()
    installed_daemon = partial_package = uncertain = False
    for pkg in INCUS_PACKAGES:
        p = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\n", pkg],
                           env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=2, check=False)
        absent = ("dpkg-query: no packages found matching " + pkg + "\n").encode("ascii")
        if p.returncode == 1 and not p.stdout and p.stderr == absent:
            continue
        if p.returncode or p.stderr or not re.fullmatch(rb"[uihrp][nciUFWtH][ R]\n", p.stdout):
            uncertain = True
            continue
        if p.stdout in (b"ii \n", b"hi \n"):
            installed_daemon |= pkg in ("incus", "incus-base")
            partial_package |= pkg in ("lxd", "lxd-client")
        else:
            partial_package = True
        retained = True
    if partial_package:
        return "retained_or_partial"
    if uncertain:
        return "local_inventory_unknown"
    if installed_daemon:
        return "daemon_inactive"
    return "retained_or_partial" if retained else "absent"


def inspect(on_missing_bridge_helper=None, on_reason=None):
    def observed(state, version, reason):
        if on_reason is not None:
            on_reason(reason)
        return state, version

    try:
        if not os_supported():
            return observed("unsupported", "", "unsupported_platform")
        before = incus_socket_identity()
    except (Unknown, *INSPECTION_ERRORS):
        return observed("manual_review", "", "local_inventory_unknown")

    if before is not None:
        try:
            server = api("")
            state, version = classify(server, api("/storage-pools?recursion=1"), api("/profiles/default"), api)
            helper = prepared_bridge_helper_state() if state == "pristine" else None
            if incus_socket_identity() != before:
                raise Unknown()
            # Only review-package absence after stable, authorized daemon reads.
            if state == "pristine":
                if helper == "absent":
                    if on_missing_bridge_helper is not None:
                        on_missing_bridge_helper(server, version)
                    if incus_socket_identity() != before:
                        raise Unknown()
                    return observed("pristine_missing_dnsmasq", version, "bridge_prerequisite_missing")
                if helper != "installed":
                    return observed("manual_review", version, "bridge_prerequisite_unverified")
                return observed("pristine", version, "ready_for_initialization")
            if state == "configured":
                return observed(state, version, "configured_preserve")
            if state == "unsupported":
                return observed(state, version, "unsupported_daemon_version")
            return observed("manual_review", version, "retained_or_partial")
        except (Unknown, *INSPECTION_ERRORS):
            return observed("manual_review", "", "daemon_unavailable")

    try:
        footprint = inactive_incus_state()
        if footprint != "absent":
            return observed("manual_review", "", footprint)
        version = candidate()
        if not version:
            return observed("manual_review", "", "no_supported_package_candidate")
        # A concurrent native setup invalidates even a valid cached candidate.
        if incus_socket_identity() is not None:
            return observed("manual_review", "", "daemon_unavailable")
        footprint = inactive_incus_state()
        if footprint != "absent":
            return observed("manual_review", "", footprint)
        return observed("missing", version, "clean_candidate")
    except (Unknown, *INSPECTION_ERRORS):
        return observed("manual_review", "", "local_inventory_unknown")



def inspect_bridge_apt_cache(cache, architecture):
    # This is display-only local APT evidence. Marking is in-memory; neither
    # the one-package projection nor APT's origin flags establish provenance.
    unavailable = {"status": "local_metadata_unavailable"}
    if (not re.fullmatch("[a-z0-9][a-z0-9-]{0,31}", architecture) or
            architecture in ("all", "any", "native", "source")):
        return unavailable
    if cache.dpkg_journal_dirty or cache.req_reinstall_pkgs or cache.broken_count:
        return {"status": "additional_changes_require_review"}
    p = cache["dnsmasq-base"]
    c = p.candidate
    if (p.name != "dnsmasq-base" or not c or not c.downloadable or c.architecture != architecture or
            not re.fullmatch(r"[0-9][0-9a-zA-Z.+:~-]{0,79}", c.version) or
            not c.origins or len(c.origins) > 8 or not all(distro_origin(o) for o in c.origins) or
            not re.fullmatch(r"[a-f0-9]{64}", c.record["SHA256"])):
        return unavailable
    if p.is_installed or p.has_config_files:
        return {"status": "additional_changes_require_review"}
    p.mark_install(auto_fix=False, auto_inst=True)
    changes = cache.get_changes()
    if (cache.broken_count or len(changes) != 1 or changes[0].name != "dnsmasq-base" or
            not new_distro_dependencies(changes) or changes[0].marked_reinstall or changes[0].marked_delete or
            changes[0].marked_downgrade or changes[0].marked_upgrade):
        return {"status": "additional_changes_require_review"}
    chosen = changes[0].candidate
    if chosen.version != c.version or chosen.architecture != architecture:
        return unavailable
    return {"status": "unverified_local_candidate", "version": c.version, "architecture": architecture}


def read_bridge_apt_hint():
    try:
        import apt
        import apt_pkg
        apt_pkg.config.set("APT::Install-Recommends", "false")
        apt_pkg.config.set("APT::Install-Suggests", "false")
        return inspect_bridge_apt_cache(apt.Cache(memonly=True), apt_pkg.config.find("APT::Architecture"))
    except Exception:
        # Never expose package database data, errors, stderr, or private source URLs.
        return {"status": "local_metadata_unavailable"}


def bridge_apt_daemon_fingerprint(server, version):
    env = server.get("environment", {})
    fp = env.get("certificate_fingerprint", "")
    if (server.get("auth") != "trusted" or env.get("server") != "incus" or
            env.get("server_version") != version or not re.fullmatch(r"[a-f0-9]{64}", fp)):
        return None
    return fp


def scoped_bridge_apt_hint(server, version, source, observe, fetch, clock):
    # Optional read-only evidence must not survive a changed daemon/state or
    # the bounded observation window. The SSH request's existing deadline
    # still controls transport; this is only an explicit acceptance cutoff.
    deadline = clock() + 2
    try:
        original = bridge_apt_daemon_fingerprint(server, version)
        if original is None:
            return None
        hint = source()
        if clock() >= deadline or observe() != ("pristine_missing_dnsmasq", version):
            return None
        if clock() >= deadline or bridge_apt_daemon_fingerprint(fetch(""), version) != original:
            return None
        return hint if clock() < deadline else None
    except Exception:
        return None


def native_package_architecture():
    # Fixed read-only local query, independent of the unverified apt candidate.
    p = subprocess.run(["/usr/bin/dpkg", "--print-architecture"], env=ENV,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, timeout=2, check=False)
    if p.returncode != 0 or not 0 < len(p.stdout) <= 33:
        raise Unknown()
    raw = p.stdout.decode("ascii")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}\n", raw):
        raise Unknown()
    arch = raw[:-1]
    if arch in ("all", "any", "native", "source"):
        raise Unknown()
    return arch


def scoped_bridge_review_identity(architecture, inspect_host, fetch, clock):
    # Capture the root used by each classification, never an unrelated root
    # before/after a state-only observation. Start before the first read.
    deadline = clock() + 2

    def observe_bound():
        root = None

        def capture(server, version):
            nonlocal root
            fingerprint = bridge_apt_daemon_fingerprint(server, version)
            if fingerprint is not None and fingerprint != "0" * 64:
                root = (version, fingerprint)

        state, version = inspect_host(capture)
        if state != "pristine_missing_dnsmasq" or root is None or root[0] != version:
            return None
        return root

    try:
        before = observe_bound()
        if before is None or clock() >= deadline:
            return None
        arch = architecture()
        if clock() >= deadline or observe_bound() != before or clock() >= deadline:
            return None
        version, fingerprint = before
        if bridge_apt_daemon_fingerprint(fetch(""), version) != fingerprint or clock() >= deadline:
            return None
        return (version, {"server_certificate_sha256": fingerprint, "native_architecture": arch})
    except Exception:
        return None

def run(argv, env=None):
    subprocess.run(argv, env=env or ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=240, check=True)


def install(version):
    # No added repos/keys, unattended system upgrade, forced removal, or downloaded script.
    run(["/usr/bin/apt-get", "-y", "--no-remove", "--no-install-recommends",
         "-o", "APT::Get::AllowUnauthenticated=false", "-o", "Acquire::AllowInsecureRepositories=false",
         "--no-upgrade", "install", "incus="+version, "dnsmasq-base"])
    # Only a newly installed package is started. Never wake a deliberately
    # stopped, pre-existing daemon while inspecting a host.
    run(["/usr/bin/systemctl", "start", "incus.socket"])
    with tempfile.TemporaryDirectory(prefix="incus-onboarding-") as d:
        run(["/usr/bin/incus", "admin", "waitready", "--timeout", "30"],
            dict(ENV, HOME=d, INCUS_CONF=d))


def initialize():
    # Do not inherit a user's default remote or writable CLI configuration.
    with tempfile.TemporaryDirectory(prefix="incus-onboarding-") as d:
        run(["/usr/bin/incus", "admin", "init", "--minimal"], dict(ENV, HOME=d, INCUS_CONF=d))


def checked_connector(spec):
    if not isinstance(spec, dict) or set(spec) != {"project", "listen", "fingerprint", "public_der"}:
        raise Unknown()
    project = spec["project"]
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,61}[a-z0-9]", project) or project == "default":
        raise Unknown()
    address, port = spec["listen"].rsplit(":", 1)
    ip = ipaddress.ip_address(address.strip("[]"))
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16") if ip.version == 4 else ("fc00::/7",)
    if (not any(ip in ipaddress.ip_network(network) for network in private) or
            not port.isascii() or not port.isdecimal() or not 0 < int(port) < 65536 or
            spec["listen"] != (str(ip) if ip.version == 4 else "[" + str(ip) + "]") + ":" + str(int(port))):
        raise Unknown()
    der = base64.b64decode(spec["public_der"], validate=True)
    if not 0 < len(der) <= 8192 or hashlib.sha256(der).hexdigest() != spec["fingerprint"]:
        raise Unknown()
    return str(ip), der


def set_private_listener(address):
    # Conditional PATCH only. Never overwrite a listener (including one added
    # concurrently) or treat an unknown response as permission to send again.
    conn = UnixHTTP("localhost")
    try:
        conn.request("GET", "/1.0")
        resp = conn.getresponse()
        etag = resp.getheader("ETag")
        raw = resp.read(LIMIT + 1)
        if resp.status != 200 or len(raw) > LIMIT or not etag:
            raise Unknown()
        root = json.loads(raw)
        server = root["metadata"]
        if (root.get("type") != "sync" or root.get("status_code") != 200 or server.get("auth") != "trusted" or
                server["environment"].get("server_clustered") is not False or
                server["config"].get("core.https_address") or server["config"].get("cluster.https_address")):
            raise Unknown()
        conn.request("PATCH", "/1.0", json.dumps({"config": {"core.https_address": address}}),
                     {"Content-Type": "application/json", "If-Match": etag})
        resp = conn.getresponse()
        raw = resp.read(LIMIT + 1)
        if resp.status != 200 or len(raw) > LIMIT or json.loads(raw).get("type") != "sync":
            raise Unknown()
    finally:
        conn.close()


def fresh_layout():
    # Accept the two devices of the minimal local layout, not arbitrary host
    # source paths, bridged physical interfaces, proxies or extra devices.
    devices = api("/profiles/default")["devices"]
    if not isinstance(devices, dict) or len(devices) != 2:
        raise Unknown()
    roots = [v for v in devices.values() if v.get("type") == "disk" and v.get("path") == "/"
             and set(v) == {"type", "path", "pool"}]
    nics = [v for v in devices.values() if v.get("type") == "nic" and v.get("name", "eth0") == "eth0"
            and set(v) <= {"type", "name", "network"} and v.get("network")]
    if len(roots) != 1 or len(nics) != 1:
        raise Unknown()
    pool, network = roots[0]["pool"], nics[0]["network"]
    if not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", n) for n in (pool, network)):
        raise Unknown()
    poolmeta, bridge = api("/storage-pools/" + pool), api("/networks/" + network)
    if (poolmeta.get("name") != pool or poolmeta.get("status") != "Created" or not poolmeta.get("driver") or
            bridge.get("name") != network or bridge.get("type") != "bridge" or bridge.get("managed") is not True or
            bridge.get("status") != "Created"):
        raise Unknown()
    return pool, network


def project_devices(project, pool, network, env):
    expected = {"root": {"type": "disk", "path": "/", "pool": pool},
                "eth0": {"type": "nic", "name": "eth0", "network": network}}
    def snapshot():
        p = api("/profiles/default?project=" + project)
        if p.get("name") != "default" or p.get("config") != {} or not isinstance(p.get("devices"), dict):
            raise Unknown()
        return p["devices"]
    initial = snapshot()
    if any(key not in expected or val != expected[key] for key, val in initial.items()):
        raise Unknown()
    for key, device in expected.items():
        if key not in initial:
            run(["/usr/bin/incus", "profile", "device", "add", "default", key, device["type"],
                 *[k+"="+v for k,v in device.items() if k != "type"], "--project", project], env)
    if snapshot() != expected:
        raise Unknown()


def bootstrap_connector(spec):
    ip, der = checked_connector(spec)
    project, fp = spec["project"], spec["fingerprint"]
    # Run exclusively within a previously reviewed missing/pristine transition.
    # Refuse any sign of another operator configuring this daemon. Nothing is
    # removed or adopted on conflict, including a certificate with other rights.
    root = api("")
    if (root.get("auth") != "trusted" or root["environment"].get("server_clustered") is not False or
            root["config"].get("core.https_address") or root["config"].get("cluster.https_address") or
            api("/projects") != ["/1.0/projects/default"] or api("/certificates") not in ([], None) or
            api("/instances?all-projects=true") not in ([], None)):
        raise Unknown()
    addrs = subprocess.check_output(["/usr/sbin/ip", "-j", "address", "show"], env=ENV, timeout=5)
    if len(addrs) > LIMIT or not any(addr.get("local") == ip for link in json.loads(addrs) for addr in link["addr_info"]):
        raise Unknown()
    pool, network = fresh_layout()
    with tempfile.TemporaryDirectory(prefix="incus-onboarding-") as d:
        env = dict(ENV, HOME=d, INCUS_CONF=d)
        certpath = os.path.join(d, "client.crt")
        with open(certpath, "x", encoding="ascii") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        # Never use a broad trust token or transfer the controller's private key.
        run(["/usr/bin/incus", "project", "create", project, "-c", "restricted=true", "-c", "features.networks=false",
             "-c", "features.profiles=true", "-c", "restricted.networks.access=" + network], env)
        p = api("/projects/" + project)
        if (p.get("name") != project or p["config"].get("restricted") != "true" or
                p["config"].get("features.networks") == "true" or p["config"].get("features.profiles") != "true" or
                p["config"].get("restricted.networks.access") != network):
            raise Unknown()
        project_devices(project, pool, network, env)
        run(["/usr/bin/incus", "config", "trust", "add-certificate", certpath,
             "--name", "onboarding-" + fp[:16], "--restricted", "--projects", project], env)
    def verify():
        cert = api("/certificates/" + fp)
        if not (cert.get("fingerprint") == fp and cert.get("restricted") is True and
                cert.get("type") == "client" and cert.get("projects") == [project]):
            raise Unknown()
    verify()
    set_private_listener(spec["listen"])
    verify()
    if api("")["config"].get("core.https_address") != spec["listen"]:
        raise Unknown()


def transition(expected, observe, install_pkg, init, before_write, configure=None):
    state, version = observe()
    if (state, version) != expected:
        return "changed", state, version
    if state == "configured":
        return "preserved", state, version
    if state not in ("missing", "pristine"):
        return "refused", state, version
    before_write()
    if state == "missing":
        install_pkg(version)
        state, version = observe()
    if configure is not None and state != "pristine":
        raise Unknown()  # installation unexpectedly produced a configured daemon
    if state == "pristine":
        init()
        state, version = observe()
    if state != "configured":
        raise Unknown()
    if configure is not None:
        configure()
    return "verified", state, version


def clean_fixed_bytes(path, limit):
    parts = path.split("/")[1:]
    held = []
    try:
        flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        held.append(os.open("/", flags))
        for name in parts[:-1]:
            if not protected_monitor_directory(os.fstat(held[-1]), 0):
                raise Unknown()
            held.append(os.open(name, flags, dir_fd=held[-1]))
        if not protected_monitor_directory(os.fstat(held[-1]), 0):
            raise Unknown()
        held.append(os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held[-1]))
        first = os.fstat(held[-1])
        if not stat.S_ISREG(first.st_mode) or first.st_uid or first.st_mode & 0o022 or first.st_nlink != 1:
            raise Unknown()
        with open("/proc/self/fd/" + str(held[-1]), "rb") as reader:
            value = reader.read(limit + 1)
            if not value or len(value) > limit or monitor_path_identity(os.fstat(reader.fileno())) != monitor_path_identity(first):
                raise Unknown()
        for index, name in reversed(tuple(enumerate(parts))):
            pinned = os.fstat(held[index + 1])
            if (monitor_path_identity(pinned) != monitor_path_identity(os.stat(name, dir_fd=held[index], follow_symlinks=False))
                    or index == len(parts) - 1 and monitor_path_identity(pinned) != monitor_path_identity(first)):
                raise Unknown()
        return value
    finally:
        for descriptor in reversed(held):
            os.close(descriptor)


def clean_expected(clock, clean, applying):
    keys = {"baseline", "review_nonce", "review_receipt"} if applying else {"baseline"}
    if not isinstance(clean, dict) or set(clean) != keys or not isinstance(clean["baseline"], dict):
        raise Unknown()
    baseline = clean["baseline"]
    pins = {"profile_sha256", "image_sha256", "inspection_sha256", "recipe_sha256",
            "host_provision_sha256", "machine_id_sha256"}
    if set(baseline) != pins | {"boot_id", "incus_version", "dnsmasq_base_version", "issued_at", "expires_at"}:
        raise Unknown()
    for field in pins:
        if not re.fullmatch(r"[a-f0-9]{64}", baseline[field]) or baseline[field] == "0" * 64:
            raise Unknown()
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", baseline["boot_id"]) or baseline["boot_id"].replace("-", "") == "0" * 32:
        raise Unknown()
    if (len(baseline["incus_version"]) > 80 or len(baseline["dnsmasq_base_version"]) > 80
            or baseline["incus_version"].endswith("-") or baseline["dnsmasq_base_version"].endswith("-")
            or not re.fullmatch(r"(?:[0-9]+:)?[67][.][0-9][0-9A-Za-z.+~-]*", baseline["incus_version"])
            or not re.fullmatch(r"(?:[0-9]+:)?[0-9][0-9A-Za-z.+~-]*", baseline["dnsmasq_base_version"])):
        raise Unknown()
    issued = datetime.datetime.fromisoformat(baseline["issued_at"])
    expires = datetime.datetime.fromisoformat(baseline["expires_at"])
    if not issued <= clock() < expires or expires - issued > datetime.timedelta(hours=24):
        raise Unknown()
    if applying and any(not re.fullmatch(r"[a-f0-9]{64}", clean[field]) or clean[field] == "0" * 64
                        for field in ("review_nonce", "review_receipt")):
        raise Unknown()
    return baseline


def clean_packages(baseline):
    if native_package_architecture() != "amd64":
        raise Unknown()
    for package, want in (("incus", baseline["incus_version"]),
                          ("dnsmasq-base", baseline["dnsmasq_base_version"])):
        row = bridge_package_query("-W", "-f=${binary:Package}\t${Architecture}\t${Version}\t${Status}\n", package)
        allowed = {f"{name}\tamd64\t{want}\t{status} ok installed\n".encode("ascii")
                   for name in (package, package + ":amd64") for status in ("install", "hold")}
        if row.returncode or row.stderr or row.stdout not in allowed:
            raise Unknown()
    audit = subprocess.run(["/usr/bin/dpkg", "--audit"], env=ENV, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3, check=False)
    if audit.returncode or audit.stdout or audit.stderr or prepared_bridge_helper_state() != "installed":
        raise Unknown()
    package_db = clean_fixed_bytes("/var/lib/dpkg/status", 16 << 20)
    if re.search(rb"(?m)^Triggers-(?:Pending|Awaited):", package_db):
        raise Unknown()
    return hashlib.sha256(package_db).hexdigest()


def clean_daemon_leaf(version):
    daemon = api("")["environment"]
    cert = daemon.get("certificate_fingerprint", "")
    pem = daemon.get("certificate", "")
    if (daemon.get("server_version") != version or not re.fullmatch(r"[0-9a-f]{64}", cert)
            or not isinstance(pem, str) or not 0 < len(pem) <= 12000):
        raise Unknown()
    der = ssl.PEM_cert_to_DER_cert(pem)
    if not 0 < len(der) <= 8192 or hashlib.sha256(der).hexdigest() != cert:
        raise Unknown()
    return cert, der


def clean_daemon_certificate(version):
    return clean_daemon_leaf(version)[0]


def clean_observation(clean, nonce, applying=False, readonly_diagnostics=False, with_identity=False):
    utc_now = lambda: datetime.datetime.now(datetime.timezone.utc)
    baseline = clean_expected(utc_now, clean, applying)
    provision_path = "/etc/garm/tier2-clean-host.json"
    provision = hashlib.sha256(clean_fixed_bytes(provision_path, 16 << 10)).hexdigest()
    if provision != baseline["host_provision_sha256"]:
        raise Unknown()
    machine = hashlib.sha256(clean_fixed_bytes("/etc/machine-id", 128)).hexdigest()
    # Kernel boot identity is a fixed procfs read, never a request path.
    boot = clean_fixed_bytes("/proc/sys/kernel/random/boot_id", 64).decode("ascii").rstrip("\n")
    def matching_scope():
        return (hashlib.sha256(clean_fixed_bytes(provision_path, 16 << 10)).hexdigest() == provision
                and hashlib.sha256(clean_fixed_bytes("/etc/machine-id", 128)).hexdigest() == machine
                and clean_fixed_bytes("/proc/sys/kernel/random/boot_id", 64).decode("ascii").rstrip("\n") == boot
                and clean_expected(utc_now, clean, applying) == baseline)

    if machine != baseline["machine_id_sha256"] or boot != baseline["boot_id"]:
        raise Unknown()
    daemon_socket = incus_socket_identity()
    if daemon_socket is None:
        if readonly_diagnostics and not applying and matching_scope() and incus_socket_identity() is None:
            return "manual_review", "", None  # not absence, no APT candidate lookup
        raise Unknown()
    state, version = inspect()
    if state != "pristine":
        if (readonly_diagnostics and not applying
                and state in ("configured", "pristine_missing_dnsmasq", "manual_review", "unsupported")
                and matching_scope() and incus_socket_identity() == daemon_socket):
            return state, version, None
        raise Unknown()
    package_state = clean_packages(baseline)
    cert = clean_daemon_certificate(version)
    if (incus_socket_identity() != daemon_socket or package_state != clean_packages(baseline)
            or not matching_scope()
            or clean_daemon_certificate(version) != cert or incus_socket_identity() != daemon_socket):
        raise Unknown()
    if clean_expected(utc_now, clean, applying) != baseline:
        raise Unknown()
    # Package, provisioning and boot checks can be slow. Re-read actual
    # pristine/default resources last and bracket that final inventory with
    # daemon identity; these reads cannot lock out independent operators.
    if (incus_socket_identity() != daemon_socket or inspect() != ("pristine", version)
            or clean_daemon_certificate(version) != cert or incus_socket_identity() != daemon_socket):
        raise Unknown()
    if clean_expected(utc_now, clean, applying) != baseline:
        raise Unknown()
    challenged = clean["review_nonce"] if applying else nonce
    receipt = hashlib.sha256(json.dumps(["garm-tier2-clean-bootstrap-observation/v1",
                                       baseline, challenged, daemon_socket, version, cert, package_state],
                                      sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
    if applying and receipt != clean["review_receipt"]:
        raise Unknown()
    observation = (state, version, receipt)
    return (*observation, (daemon_socket, cert, version)) if with_identity else observation


def clean_configured_reply(identity, include_leaf=False):
    daemon_socket, cert, version = identity
    if (incus_socket_identity() != daemon_socket or inspect() != ("configured", version)
            or configured_storage_driver(api, version, cert) != "dir"):
        raise Unknown()
    fingerprint, der = clean_daemon_leaf(version)
    if fingerprint != cert or incus_socket_identity() != daemon_socket:
        raise Unknown()
    reply = {"server_certificate_sha256": cert}
    if include_leaf:
        reply["enrolled_public_der"] = base64.b64encode(der).decode("ascii")
    return reply


def apply(expected, digest, connector=None, clean=None):
    # A fixed, root-only file records unknown BEFORE touching APT/Incus. A lost
    # response is not permission to repeat an install or delete partial state.
    try:
        os.mkdir(BASE, 0o700)
    except FileExistsError:
        pass
    d = os.open(BASE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(d)
        if st.st_uid or st.st_mode & 0o077:
            raise Unknown()
        f = os.open("operation", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=d)
        try:
            import stat
            s = os.fstat(f)
            if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_mode & 0o077 or s.st_nlink != 1:
                raise Unknown()
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            history = os.read(f, 65537)
            if len(history) > 64000:
                raise Unknown()
            # Unknown/partial intent requires operator examination. Inspection
            # remains available even if this file is damaged.
            if history and (not history.endswith(b"\n") or not history.splitlines()[-1].startswith(b"verified ")):
                raise Unknown()
            def record(tag, extra=""):
                raw = (tag + " " + digest + extra + "\n").encode("ascii")
                if os.write(f, raw) != len(raw):
                    raise Unknown()
                os.fsync(f)
                os.fsync(d)
                parent = os.open("/var/lib", os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(parent)
                finally:
                    os.close(parent)
            if clean is None:
                result = transition(expected, inspect, install, initialize, lambda: record("unknown"),
                                    (lambda: bootstrap_connector(connector)) if connector else None)
            else:
                # The same existing operation journal serializes normal and
                # clean initializers. Refuse without effects before the receipt
                # matches, then recheck again after persisting uncertain intent.
                if expected[0] != "pristine" or clean_observation(clean, digest, True)[:2] != expected:
                    raise Unknown()
                record("unknown")
                prepared = clean_observation(clean, digest, True, with_identity=True)
                if prepared[:2] != expected:
                    raise Unknown()
                original_daemon = prepared[3]
                initialize()
                verified_reply = clean_configured_reply(original_daemon)
                if connector is not None:
                    bootstrap_connector(connector)
                    verified_reply = clean_configured_reply(original_daemon, include_leaf=True)
                # Capture the already verified identity/leaves inside the
                # journal, never re-probe an arbitrary new daemon for reply.
                result = ("verified", "configured", expected[1], verified_reply)
            if result[0] == "verified":
                extra = ""
                if clean is not None and connector is not None:
                    extra = " " + verified_reply["server_certificate_sha256"] + " " + clean_recovery_scope(clean, connector)
                record("verified", extra)
            return result
        finally:
            os.close(f)
    finally:
        os.close(d)


def clean_recovery_scope(clean, connector):
    return hashlib.sha256(json.dumps([clean["baseline"], connector], sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


def completed_clean_certificate(history, digest, scope):
    records = history.splitlines()
    match = re.fullmatch(rb"verified " + digest.encode("ascii") + rb" ([a-f0-9]{64}) " +
                         scope.encode("ascii"), records[-1]) if records else None
    if len(history) > 64000 or not history.endswith(b"\n") or match is None or records[-2:-1] != [b"unknown " + digest.encode("ascii")]:
        raise Unknown()
    return match[1].decode("ascii")


def recover_clean(digest, clean, connector):
    checked_connector(connector)
    # A reader never creates a journal, adopts an incomplete operation, or
    # issues a connector or package command. The shared lock excludes apply.
    d = os.open(BASE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(d)
        if st.st_uid or st.st_mode & 0o077:
            raise Unknown()
        f = os.open("operation", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
        try:
            st = os.fstat(f)
            if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o077 or st.st_nlink != 1:
                raise Unknown()
            fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            expected_cert = completed_clean_certificate(os.read(f, 64001), digest, clean_recovery_scope(clean, connector))
            state, version, _ = clean_observation(clean, digest, readonly_diagnostics=True)
            if state != "configured":
                raise Unknown()
            identity = incus_socket_identity(), expected_cert, version
            reply = clean_configured_reply(identity, include_leaf=True)
            root = api("")
            project, fp = connector["project"], connector["fingerprint"]
            p, cert = api("/projects/" + project), api("/certificates/" + fp)
            pool, network = fresh_layout()
            profile = api("/profiles/default?project=" + project)
            if (root["config"].get("core.https_address") != connector["listen"] or root["config"].get("cluster.https_address") or
                    p.get("name") != project or p["config"].get("restricted") != "true" or
                    p["config"].get("features.networks") == "true" or p["config"].get("features.profiles") != "true" or
                    p["config"].get("restricted.networks.access") != network or
                    profile.get("config") != {} or profile.get("devices") != {
                        "root": {"type": "disk", "path": "/", "pool": pool},
                        "eth0": {"type": "nic", "name": "eth0", "network": network}} or
                    cert.get("fingerprint") != fp or cert.get("restricted") is not True or
                    cert.get("type") != "client" or cert.get("projects") != [project] or
                    clean_configured_reply(identity, include_leaf=True) != reply or
                    clean_observation(clean, digest, readonly_diagnostics=True)[:2] != (state, version)):
                raise Unknown()
            return version, reply
        finally:
            os.close(f)
    finally:
        os.close(d)


def protected_monitor_directory(identity, owner):
    return (stat.S_ISDIR(identity.st_mode) and identity.st_uid == owner
            and not identity.st_mode & 0o022)


def monitor_path_identity(identity):
    return (identity.st_dev, identity.st_ino, identity.st_uid, identity.st_gid,
            identity.st_mode, identity.st_nlink, identity.st_size,
            identity.st_mtime_ns, identity.st_ctime_ns)


def inspect_resource_monitor_hint(root="/", owner=0):
    """A fixed-slot metadata hint, not authenticated artifact or live health.

    The controller executes this whole recipe on an already-approved pinned
    SSH inspect target. Never open the leaf for input, follow an alias, run
    it, inspect its environment, or interpret a missing path as absence.
    root and owner are private fixture seams, never wire arguments.
    """
    held = []
    try:
        directory_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        held.append(os.open(root, directory_flags))
        if not protected_monitor_directory(os.fstat(held[-1]), owner):
            return None
        for name in RESOURCE_MONITOR_PARTS[:-1]:
            held.append(os.open(name, directory_flags, dir_fd=held[-1]))
            if not protected_monitor_directory(os.fstat(held[-1]), owner):
                return None
        leaf = RESOURCE_MONITOR_PARTS[-1]
        held.append(os.open(leaf, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=held[-1]))
        artifact = os.fstat(held[-1])
        if (not stat.S_ISREG(artifact.st_mode) or artifact.st_uid != owner
                or artifact.st_mode & 0o7022 or artifact.st_mode & 0o111 != 0o111
                or artifact.st_nlink != 1 or artifact.st_size <= 0):
            return None
        # Confirm every held inode is still named by the same parent dirfd.
        # File replacement or an ancestor move leaves this observation unknown.
        named = os.stat(leaf, dir_fd=held[-2], follow_symlinks=False)
        if monitor_path_identity(artifact) != monitor_path_identity(named):
            return None
        for index, name in reversed(tuple(enumerate(RESOURCE_MONITOR_PARTS[:-1]))):
            opened = os.fstat(held[index + 1])
            named = os.stat(name, dir_fd=held[index], follow_symlinks=False)
            if (not protected_monitor_directory(opened, owner)
                    or monitor_path_identity(opened) != monitor_path_identity(named)):
                return None
        if not protected_monitor_directory(os.fstat(held[0]), owner):
            return None
        return {"state": "present_unverified", "collector": RESOURCE_MONITOR_COLLECTOR}
    except (OSError, AttributeError, NotImplementedError):
        return None
    finally:
        for descriptor in reversed(held):
            os.close(descriptor)


def main(args):
    if os.geteuid() != 0 or not isinstance(args, list) or len(args) not in (4, 5, 6):
        raise Unknown()
    mode, expected, expected_version, nonce = args[:4]
    if mode == "recover-clean":
        if len(args) != 6 or expected_version != "" or not re.fullmatch("[a-f0-9]{64}", expected) or not re.fullmatch("[a-f0-9]{64}", nonce):
            raise Unknown()
        version, reply = recover_clean(expected, args[4], args[5])
        print(json.dumps(reply | {"outcome": "verified", "state": "configured", "server_version": version,
                                  "nonce": nonce, "placement_eligible": False}))
        return
    clean_mode = mode in ("inspect-clean", "apply-clean")
    clean = None
    if clean_mode:
        if len(args) < 5:
            raise Unknown()
        clean = args[4]
        mode = mode.removesuffix("-clean")
        connector = args[5] if len(args) == 6 else None
        clean_expected(lambda: datetime.datetime.now(datetime.timezone.utc), clean, mode == "apply")
        if mode == "inspect" and (expected != "" or expected_version != "" or connector is not None or len(args) != 5):
            raise Unknown()
    else:
        if len(args) > 5:
            raise Unknown()
        connector = args[4] if len(args) == 5 else None
    if connector is not None:
        if mode != "apply" or expected not in ("missing", "pristine"):
            raise Unknown()
        checked_connector(connector)
    if not clean_mode and len(args) == 5 and connector is None:
        raise Unknown()
    if mode not in ("inspect", "apply") or not re.fullmatch("[a-f0-9]{64}", nonce):
        raise Unknown()
    clean_receipt = None
    verified_clean_reply = None
    bridge_hint = None
    bridge_identity = None
    diagnostic_fingerprint = None
    preflight_reason = None
    if mode == "inspect" and clean_mode:
        state, version, clean_receipt = clean_observation(clean, nonce, readonly_diagnostics=True)
        result = ("observed", state, version)
    elif mode == "inspect":
        def observe_bridge(server, version):
            nonlocal bridge_hint, diagnostic_fingerprint
            diagnostic_fingerprint = bridge_apt_daemon_fingerprint(server, version)
            bridge_hint = scoped_bridge_apt_hint(server, version, read_bridge_apt_hint,
                                                 inspect, api, time.monotonic)
        def observe_reason(reason):
            nonlocal preflight_reason
            preflight_reason = reason
        result = ("observed", *inspect(observe_bridge, observe_reason))
        if result[1] == "pristine_missing_dnsmasq":
            bridge_identity = scoped_bridge_review_identity(native_package_architecture, inspect,
                                                             api, time.monotonic)
    else:
        if expected not in ("missing", "pristine", "configured") or not re.fullmatch(r"[0-9a-zA-Z.+:~-]{0,80}", expected_version):
            raise Unknown()
        if clean_mode:
            if expected != "pristine" or not expected_version:
                raise Unknown()
            if clean_observation(clean, nonce, True)[:2] != (expected, expected_version):
                raise Unknown()
            outcome, state, version, verified_clean_reply = apply((expected, expected_version), nonce, connector, clean)
            result = (outcome, state, version)
        else:
            result = apply((expected, expected_version), nonce, connector)
    reply = dict(zip(("outcome", "state", "server_version"), result))
    if mode == "inspect" and result[1] != "unsupported":
        monitor_hint = inspect_resource_monitor_hint()
        if monitor_hint is not None:
            reply["resource_monitor_hint"] = monitor_hint
    if clean_receipt is not None:
        reply["clean_baseline_receipt"] = clean_receipt
    if preflight_reason is not None:
        reply["incus_preflight_reason"] = preflight_reason
    if result[1] == "pristine_missing_dnsmasq" and bridge_hint is not None:
        reply["bridge_apt_hint"] = bridge_hint
    if (bridge_identity is not None and bridge_identity[0] == result[2] and
            bridge_identity[1]["server_certificate_sha256"] == diagnostic_fingerprint):
        reply.update(bridge_identity[1])
    if verified_clean_reply is not None:
        reply.update(verified_clean_reply)
    elif result[1] == "configured":
        env = api("")["environment"]
        fingerprint = env.get("certificate_fingerprint", "")
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint) or env.get("server_version") != result[2]:
            raise Unknown()
        reply["server_certificate_sha256"] = fingerprint
        if mode == "inspect":
            driver = configured_storage_driver(api, result[2], fingerprint)
            if driver is not None:
                reply["root_storage_driver"] = driver
        if connector is not None and result[0] == "verified":
            public = ssl.PEM_cert_to_DER_cert(env["certificate"])
            if not 0 < len(public) <= 8192 or hashlib.sha256(public).hexdigest() != fingerprint:
                raise Unknown()
            reply["enrolled_public_der"] = base64.b64encode(public).decode("ascii")
    print(json.dumps(reply | {"nonce": nonce, "placement_eligible": False}))


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read(16385)
        if len(raw) > 16384:
            raise Unknown()
        main(json.loads(raw))
    except Exception:
        sys.exit("Onboarding outcome unknown; inspect the target before acting.")
