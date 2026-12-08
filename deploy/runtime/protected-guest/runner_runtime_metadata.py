"""Compare pinned .NET runtime metadata from already reviewed runner staging."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from stage_runner import MAX_ARCHIVE, digest_stream, need, parse_lock, strict_json

RID = ".NETCoreApp,Version=v8.0/linux-x64"
PACK = "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/"
VERSION = re.compile(r"8\.0\.(?:0|[1-9][0-9]{0,5})")
FILES = (
    "bin/Runner.Listener.deps.json",
    "bin/libcoreclr.so",
    "bin/libhostpolicy.so",
    "bin/System.Private.CoreLib.dll",
)
CONFIG = "bin/Runner.Listener.runtimeconfig.json"
MAX_JSON = 8 << 20
MAX_RUNTIME = 128 << 20


def inspect(staged, lock_raw, lock_pin, archive_pin, expected_version):
    """Return metadata facts, never an upstream signature or execution verdict.

    staged maps exact canonical paths to bounded pre-read bytes from reviewed
    staging; callers still must stage the actual archive with stage_runner.
    archive_pin and lock_pin must arrive through independent review, not from
    these staged bytes or a builder's unreviewed output. expected_version is a
    separately reviewed comparison, not a default inferred from the SDK.
    """
    need(type(lock_raw) is bytes and len(lock_raw) <= 4 << 20, "oversize staging lock")
    need(type(expected_version) is str and VERSION.fullmatch(expected_version), "unreviewed runtime version")
    lock, _ = parse_lock(lock_raw, lock_pin)
    need(type(archive_pin) is str and archive_pin != "0" * 64
         and lock["archive_sha256"] == archive_pin, "wrong approved archive")
    inventory = lock["files"]
    required = set(FILES) | ({CONFIG} if CONFIG in inventory else set())
    need(type(staged) is dict and staged.keys() == required, "missing or unexpected runtime evidence")
    digests = {}
    for name in sorted(required):
        data = staged[name]
        cap = MAX_JSON if name.endswith(".json") else MAX_RUNTIME
        pin = inventory.get(name)
        need(pin is not None and type(data) is bytes and 0 < len(data) <= cap
             and len(data) == pin["size"], "missing or oversized runtime member")
        digest = hashlib.sha256(data).hexdigest()
        need(digest == pin["sha256"], "runtime member digest mismatch")
        digests[name] = digest

    def obj(value):
        need(type(value) is dict, "invalid runtime metadata shape")
        return value

    deps = obj(strict_json(staged[FILES[0]]))
    need(obj(deps.get("runtimeTarget")).get("name") == RID, "wrong runner runtime target")
    target = obj(obj(deps.get("targets")).get(RID))
    libraries = obj(deps.get("libraries"))
    key = PACK + expected_version
    for table in (target, libraries):
        need({k for k in table if k.startswith(PACK)} == {key}, "missing or inconsistent runtime pack")
    need(obj(libraries[key]).get("type") == "runtimepack", "wrong runtime pack type")
    pack = obj(target[key])
    for field, names in (("native", {"libcoreclr.so", "libhostpolicy.so"}),
                         ("runtime", {"System.Private.CoreLib.dll"})):
        assets = obj(pack.get(field))
        for name in names:
            need(sum(k.rsplit("/", 1)[-1] == name for k in assets) == 1,
                 "missing or ambiguous runtime pack asset")

    configuration_version = None
    if CONFIG in staged:
        config = obj(strict_json(staged[CONFIG]))
        options = obj(config.get("runtimeOptions"))
        need("tfm" not in options or options["tfm"] == "net8.0", "wrong runtime configuration target framework")
        need("framework" not in options and "frameworks" not in options, "runtime is framework-dependent")
        if "includedFrameworks" in options:
            frameworks = options["includedFrameworks"]
            need(type(frameworks) is list and len(frameworks) <= 16, "invalid runtime frameworks")
            core = [x.get("version") for x in map(obj, frameworks) if x.get("name") == "Microsoft.NETCore.App"]
            need(core == [expected_version], "inconsistent runtime configuration")
            configuration_version = expected_version

    return {"archive_sha256": archive_pin, "reviewed_lock_sha256": lock_pin,
            "runtime_target": RID, "runtime_pack": key, "runtimeconfig_version": configuration_version,
            "member_sha256": digests}

FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def open_input(path, *, dir_fd=None):
    fd = os.open(path, FILE_FLAGS, dir_fd=dir_fd)
    try:
        need(stat.S_ISREG(os.fstat(fd).st_mode), "nonregular runtime input")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def read_bounded(path, maximum, *, dir_fd=None):
    with open_input(path, dir_fd=dir_fd) as stream:
        need(os.fstat(stream.fileno()).st_size <= maximum, "oversized runtime input")
        data = stream.read(maximum + 1)
        need(len(data) <= maximum, "oversized runtime input")
        return data


def read_staging(staging, lock, lock_pin, archive, archive_pin, expected_version):
    """Read exact reviewed paths; caller supplies trusted directory ancestors."""
    lock_raw = read_bounded(lock, 4 << 20)
    reviewed, _ = parse_lock(lock_raw, lock_pin)
    need(archive_pin != "0" * 64 and reviewed["archive_sha256"] == archive_pin, "wrong approved archive")
    with open_input(archive) as stream:
        need(os.fstat(stream.fileno()).st_size <= MAX_ARCHIVE, "oversized runner archive")
        need(digest_stream(stream, MAX_ARCHIVE) == archive_pin, "runner archive SHA-256 mismatch")
    paths = list(FILES) + ([CONFIG] if CONFIG in reviewed["files"] else [])
    staged = {}
    rootfd = os.open(staging, DIR_FLAGS)
    try:
        binfd = os.open("bin", DIR_FLAGS, dir_fd=rootfd)
        try:
            for name in paths:
                cap = MAX_JSON if name.endswith(".json") else MAX_RUNTIME
                pin = reviewed["files"].get(name)
                need(pin is not None and 0 < pin["size"] <= cap, "missing or oversized runtime member")
                staged[name] = read_bounded(name.split("/", 1)[1], pin["size"], dir_fd=binfd)
        finally:
            os.close(binfd)
    finally:
        os.close(rootfd)
    return inspect(staged, lock_raw, lock_pin, archive_pin, expected_version)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("staging", "lock", "archive"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--expected-lock-sha256", required=True)
    parser.add_argument("--expected-archive-sha256", required=True)
    parser.add_argument("--expected-runtime-version", required=True)
    a = parser.parse_args()
    try:
        facts = read_staging(a.staging, a.lock, a.expected_lock_sha256, a.archive,
                             a.expected_archive_sha256, a.expected_runtime_version)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        parser.exit(1, f"Runner runtime metadata refused: {exc}\n")
    print(json.dumps(facts, sort_keys=True))


if __name__ == "__main__":
    main()
