#!/usr/bin/env python3
"""Reproduce/verify the fixed prepared-configured diagnostic release bytes."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

HERE = Path(__file__).resolve().parent
DEFAULT_SOURCE = HERE.parents[2]
NAME = "garm-prepared-configured-v1"
VERSION = 2
MANIFEST_NAME = f"manifest-v{VERSION}.json"
INSTALL_PATH = "/usr/local/libexec/" + NAME
# The fixed install path is part of the restricted execution contract.
# Pin the release bytes independently of the path and refuse republishing it.
HELPER_SHA256 = "b1ab0ce89e65a81d629180513a30b4b04adf2bf7c8b1e36c00c62b153c0c299d"
MANIFEST_SHA256 = "7034f14f4583c7dede16d70415e5b882b5902ca1ac1cde56027381f07bd4f1b8"

RECIPE = ("internal/incussetup/recipe.py",
          "dcc8566d379431b66d4528dc6e0646f538df4be3",
          "91352b199b341c4bbf33e678fedba982bb46426ab3702685649a17ea6d3e7bd4")
COMPANION = ("internal/incussetup/prepared_configured.py",
             "30541c45df67a8e8d4fa52c9f27e3f085e80a696",
             "fe6720ad6d612416131d02e549539e7586ed91a414a7d100344f61356e2fa638")

# Never embed the complete recipe, generic SSH runner, apply/shell dispatch,
# setup/connector methods, helpers found at runtime, or a module loader.
RECIPE_SYMBOLS = (
    "SOCKET", "ENV", "LIMIT", "BRIDGE_HELPER", "BRIDGE_PACKAGE", "Unknown", "UnixHTTP",
    "os_supported", "bridge_helper_identity", "prepared_bridge_helper_state",
    "incus_socket_identity", "native_package_architecture", "clean_fixed_bytes",
    "clean_expected", "clean_packages", "protected_monitor_directory", "monitor_path_identity",
)
COMPANION_SYMBOLS = (
    "unique_object", "sha256", "ready_fingerprint", "checked_endpoint", "actual_listener_leaf",
    "daemon_identity", "unix_api", "stock_layout", "read_scope", "observe",
    "REMOTE_BUDGET_SECONDS", "WitnessDeadline", "bounded_observation",
)
CAP = 16384
REQUEST_KEYS = ("baseline", "leaf_sha256", "listen", "nonce", "server_version")
BASELINE_KEYS = (
    "boot_id", "dnsmasq_base_version", "expires_at", "host_provision_sha256", "image_sha256",
    "incus_version", "inspection_sha256", "issued_at", "machine_id_sha256", "profile_sha256",
    "recipe_sha256",
)
READS = (
    ("/etc/garm/tier2-clean-host.json", 16 << 10),
    ("/etc/machine-id", 128),
    ("/proc/sys/kernel/random/boot_id", 64),
    ("/var/lib/dpkg/status", 16 << 20),
)
UNIX_GETS = ("/1.0", "/1.0/profiles/default", "/1.0/storage-pools?recursion=1")
DPKG_FORMAT = "-f=${binary:Package}\t${Architecture}\t${Version}\t${Status}\n"
COMMANDS = (
    ("/usr/bin/dpkg", "--print-architecture"),
    ("/usr/bin/dpkg", "--audit"),
    ("/usr/bin/dpkg-query", "-W", DPKG_FORMAT, "incus"),
    ("/usr/bin/dpkg-query", "-W", DPKG_FORMAT, "dnsmasq-base"),
    ("/usr/bin/dpkg-query", "-S", "/usr/sbin/dnsmasq"),
)

START = '''#!/usr/bin/python3 -IS
# Generated, immutable prepared-configured diagnostic v1. Do not edit.
import os
import sys


def _qualified_invocation(path, argv, euid, isolated, no_site):
    return (path == _INSTALL_PATH and argv == [_INSTALL_PATH] and euid == 0
            and isolated and no_site)


if __name__ == "__main__":
    if not _qualified_invocation(__file__, sys.argv, os.geteuid(),
                                 sys.flags.isolated, sys.flags.no_site):
        raise SystemExit("Prepared configured facts unavailable.")
    # Clear before SSL, subprocess and the other runtime modules are imported.
    os.environ.clear()


import datetime
import hashlib
import http.client
import ipaddress
import json
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess as _system_subprocess
import time
'''
# This constant must be evaluated before the invocation guard.
START = START.replace("import sys\n", "import sys\n\n_INSTALL_PATH = " + repr(INSTALL_PATH) + "\n", 1)

SUBPROCESS = '''
class _ReadOnlySubprocess:
    PIPE = _system_subprocess.PIPE
    DEVNULL = _system_subprocess.DEVNULL
    SubprocessError = _system_subprocess.SubprocessError

    @staticmethod
    def run(argv, *, env, stdin, stdout, stderr, timeout, check):
        key = tuple(argv)
        if (key not in _COMMANDS or env is not ENV or stdin != _system_subprocess.DEVNULL
                or stdout != _system_subprocess.PIPE
                or stderr not in (_system_subprocess.PIPE, _system_subprocess.DEVNULL)
                or type(timeout) is not int or not 0 < timeout <= 3 or check is not False):
            raise ValueError("unsupported package observation")
        # A writable system binary (or filesystem alias) is not a qualified
        # package observer, even for a fixed read action.
        for name in ("/", "/usr", "/usr/bin"):
            node = os.lstat(name)
            if not stat.S_ISDIR(node.st_mode) or node.st_uid != 0 or node.st_mode & 0o022:
                raise ValueError("unprotected package tool path")
        node = os.lstat(key[0])
        if (not stat.S_ISREG(node.st_mode) or node.st_uid != 0 or node.st_gid != 0
                or node.st_mode & 0o7022 or not node.st_mode & stat.S_IXUSR):
            raise ValueError("unprotected package tool")
        return _system_subprocess.run(key, env=ENV, stdin=stdin, stdout=stdout, stderr=stderr,
                                      timeout=timeout, check=False)


subprocess = _ReadOnlySubprocess


def bridge_package_query(*args):
    return subprocess.run(("/usr/bin/dpkg-query", *args), env=ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2, check=False)


def clean_fixed_bytes(path, limit):
    if (path, limit) not in _ALLOWED_READS:
        raise ValueError("unsupported prepared scope read")
    return _read_protected_bytes(path, limit)


def _readonly_baseline(clock, clean, applying):
    if applying is not False:
        raise ValueError("unsupported prepared scope action")
    return clean_expected(clock, clean)


_recipe = {
    "LIMIT": LIMIT, "UnixHTTP": UnixHTTP, "clean_expected": _readonly_baseline,
    "clean_fixed_bytes": clean_fixed_bytes, "clean_packages": clean_packages,
    "incus_socket_identity": incus_socket_identity, "os_supported": os_supported,
}
'''

FINISH = '''
def _reject_constant(_):
    raise ValueError("invalid request constant")


def _decode_request(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= _REQUEST_CAP:
        raise ValueError("invalid request size")
    request = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object,
                         parse_constant=_reject_constant)
    if type(request) is not dict or set(request) != set(_REQUEST_KEYS):
        raise ValueError("invalid request keys")
    if any(type(request[k]) is not str or not 0 < len(request[k]) <= 80
           for k in _REQUEST_KEYS if k != "baseline"):
        raise ValueError("invalid request fields")
    baseline = request["baseline"]
    if type(baseline) is not dict or set(baseline) != set(_BASELINE_KEYS):
        raise ValueError("invalid baseline keys")
    if (any(type(baseline[k]) is not str or not 0 < len(baseline[k]) <= 80 for k in _BASELINE_KEYS)
            or baseline["recipe_sha256"] != _RECIPE_SHA256):
        raise ValueError("invalid baseline fields")
    return request


def _fixed_read_request():
    return observe(_decode_request(sys.stdin.buffer.read(_REQUEST_CAP + 1)))


if __name__ == "__main__":
    try:
        facts = bounded_observation(_fixed_read_request)
        print(json.dumps(facts, separators=(",", ":")))
    except Exception:
        raise SystemExit("Prepared configured facts unavailable.") from None
'''


class Refused(RuntimeError):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def git_blob_sha1(data):
    h = hashlib.sha1(usedforsecurity=False)
    h.update(f"blob {len(data)}\0".encode("ascii"))
    h.update(data)
    return h.hexdigest()


def fixed_read(root, name, maximum, *, staging=False):
    path = root / name
    if path.parent.resolve() != path.parent:
        raise Refused("aliased input path")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as f:
        initial = os.fstat(f.fileno())
        if not stat.S_ISREG(initial.st_mode):
            raise Refused("input is not a regular file")
        if staging and (stat.S_IMODE(initial.st_mode) != 0o600 or initial.st_uid != os.geteuid() or initial.st_nlink != 1):
            raise Refused("staging file must be owner-only, non-executable and unaliased")
        raw = f.read(maximum + 1)
        last = os.fstat(f.fileno())
        current = path.lstat()
        key = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_ctime_ns, s.st_mtime_ns)
        if not 0 < len(raw) <= maximum or key(initial) != key(last) or key(last) != key(current):
            raise Refused("input changed or was outside the size bound")
        return raw


def load_pin(root, pin):
    path, oid, digest = pin
    data = fixed_read(root, path, 131072)
    if sha256(data) != digest or git_blob_sha1(data) != oid:
        raise Refused("pinned source mismatch: " + path)
    return data


def slice_nodes(data, symbols, renames=None):
    text = data.decode("utf-8")
    lines = text.splitlines(keepends=True)
    nodes = {}
    for node in ast.parse(text).body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
            name = node.name
            if node.decorator_list and name in symbols:
                raise Refused("decorated source outside fixed slice")
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in symbols:
                # Only a small literal constant can initialize at import.
                if name == "LIMIT":
                    if ast.dump(node.value) != ast.dump(ast.parse("1 << 20", mode="eval").body):
                        raise Refused("unexpected Incus body size expression")
                else:
                    ast.literal_eval(node.value)
        else:
            continue
        if name not in symbols:
            continue
        if name in nodes:
            raise Refused("redefined pinned name")
        segment = "".join(lines[node.lineno - 1:node.end_lineno]).rstrip("\n")
        if renames is not None and name in renames:
            prefix = f"def {name}("
            if not segment.startswith(prefix):
                raise Refused("pinned function signature changed")
            segment = "def " + renames[name] + "(" + segment[len(prefix):]
        if name == "clean_expected":
            # Keep the pinned validations, but remove even the unreachable
            # alternate apply request shape from the emitted helper.
            substitutions = (
                ("def clean_expected(clock, clean, applying):", "def clean_expected(clock, clean):"),
                ('    keys = {"baseline", "review_nonce", "review_receipt"} if applying else {"baseline"}',
                 '    keys = {"baseline"}'),
                ('    if applying and any(not re.fullmatch(r"[a-f0-9]{64}", clean[field]) or clean[field] == "0" * 64\n'
                 '                        for field in ("review_nonce", "review_receipt")):\n        raise Unknown()\n', ""),
            )
            for old, replacement in substitutions:
                if segment.count(old) != 1:
                    raise Refused("unexpected read-only baseline slice")
                segment = segment.replace(old, replacement, 1)
        nodes[name] = segment
    if set(nodes) != set(symbols):
        raise Refused("incomplete pinned read-only slice")
    return "\n\n\n".join(nodes[name] for name in symbols) + "\n"


def release_bytes(source):
    source = source.resolve(strict=True)
    recipe, companion = load_pin(source, RECIPE), load_pin(source, COMPANION)
    constants = {
        "_RECIPE_SHA256": RECIPE[2], "_REQUEST_CAP": CAP, "_REQUEST_KEYS": REQUEST_KEYS,
        "_BASELINE_KEYS": BASELINE_KEYS, "_ALLOWED_READS": READS, "_COMMANDS": COMMANDS,
    }
    preamble = "\n".join(f"{key} = {value!r}" for key, value in constants.items())
    # AST offsets select unchanged reviewed textual definitions. Neither file
    # is imported or executed by the assembler.
    code = (START + "\n\n" + preamble + "\n\n\n"
            + slice_nodes(recipe, RECIPE_SYMBOLS, {"clean_fixed_bytes": "_read_protected_bytes"})
            + "\n" + SUBPROCESS + "\n\n"
            + slice_nodes(companion, COMPANION_SYMBOLS) + "\n" + FINISH).encode("utf-8")
    compile(code, INSTALL_PATH, "exec", dont_inherit=True)
    manifest = {
        "schema": f"garm-tier2-prepared-diagnostic-helper-manifest/v{VERSION}",
        "version": VERSION,
        "sources": [{"path": pin[0], "git_blob_sha1": pin[1], "sha256": pin[2], "size": len(raw)}
                    for pin, raw in ((RECIPE, recipe), (COMPANION, companion))],
        "artifact": {"file": NAME, "path": INSTALL_PATH, "size": len(code), "sha256": sha256(code),
                     "uid": 0, "gid": 0, "mode": "0500", "interpreter": ["/usr/bin/python3", "-IS"],
                     "argv": [], "setuid": False},
        "constraints": {"stdin_max_bytes": CAP, "deadline_seconds": 22,
                        "read_only_package_commands": COMMANDS, "fixed_protected_reads": READS,
                        "incus_unix_socket": "/var/lib/incus/unix.socket", "incus_unix_get": UNIX_GETS,
                        "tls_listener": "same independently pinned leaf on configured private listener, no application data",
                        "requires_external_install_review": True},
    }
    raw_manifest = (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
    return {NAME: code, MANIFEST_NAME: raw_manifest}


def pinned_release(source):
    expected = release_bytes(source)
    if sha256(expected[NAME]) != HELPER_SHA256 or sha256(expected[MANIFEST_NAME]) != MANIFEST_SHA256:
        raise Refused(f"immutable v{VERSION} artifact or manifest diverged; review and bump the version")
    return expected


def stage(out, expected):
    directory = out.parent.resolve(strict=True) / out.name
    if (directory.name in ("", ".", "..")
            or directory.is_relative_to("/usr") or directory.is_relative_to("/etc")
            or directory.is_relative_to("/var") or directory.is_relative_to("/run")
            or directory.is_relative_to("/opt")):
        raise Refused("choose a new offline staging directory")
    os.mkdir(directory, 0o700)
    for name, raw in sorted(expected.items()):
        path = directory / name
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(raw)


def verify(out, expected):
    meta = out.lstat()
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o700):
        raise Refused("expected an owner-only staging directory")
    out = out.resolve(strict=True)
    if set(o.name for o in out.iterdir()) != set(expected):
        raise Refused("missing or extra staging files")
    for name, raw in expected.items():
        if fixed_read(out, name, len(raw), staging=True) != raw:
            raise Refused("artifact or manifest mismatch: " + name)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("render", "verify"))
    parser.add_argument("--source-root", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--bundle", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        expected = pinned_release(args.source_root)
        if args.mode == "render":
            stage(args.bundle, expected)
        verify(args.bundle, expected)
        print(HELPER_SHA256 + "  " + NAME)
        return 0
    except (OSError, ValueError, SyntaxError, Refused) as error:
        print(f"offline release refused: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
