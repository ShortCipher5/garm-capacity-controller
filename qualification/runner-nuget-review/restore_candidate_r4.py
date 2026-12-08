#!/usr/bin/env python3
"""Restore-only candidate capture, never a package, Runner, or production qualification."""
import base64
import hashlib
import json
import os
import re
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from enum import Enum
from pathlib import Path
from typing import NamedTuple

PROJECTS = ("Test", "Runner.Worker", "Runner.Common", "Runner.Sdk", "Sdk",
            "Runner.Listener", "Runner.Plugins")
PRISTINE = {
    "src/global.json": "63e95af852b2f08ec65591925ed5462c017af8bb",
    "src/NuGet.Config": "95143bd09a803cc97861d9c000a329e8cad323c5",
    "src/Directory.Build.props": "9c069b12f6f6f872343b8d831871219ec923ffae",
    "src/Test/Test.csproj": "843071c879f10991d6a2d8dbc4bf9fd3fd52f4e9",
    "src/Runner.Worker/Runner.Worker.csproj": "6a7f36efcc0a9067616a37144a16625ea782a781",
    "src/Runner.Common/Runner.Common.csproj": "9c087c87245393b062132d0242ae73c9723de3b2",
    "src/Runner.Sdk/Runner.Sdk.csproj": "3f58d58677a62196539f8b71462f515370e07800",
    "src/Sdk/Sdk.csproj": "45c8f8f1f1cfdf5b0ccd8046a98736c729ec6673",
    "src/Runner.Listener/Runner.Listener.csproj": "b5325000ef262b3bc88068b59ed59dee1ee9ff91",
    "src/Runner.Plugins/Runner.Plugins.csproj": "a786cf1cd1b0886ceb547ac9839fb1306347fe1a",
    "src/Test/L0/Worker/WorkerL0.cs": "28444baa24e70536f21bb0a9629cf6667a18e152",
}
PATCHED = {
    "src/Runner.Worker/Runner.Worker.csproj": "591d8344e67c2d12467ff206df2bd61fc589264d",
    "src/Test/Test.csproj": "1e91e38c712a9d00c0466774f7a5077eb26e7a96",
    "src/Test/L0/Worker/WorkerL0.cs": "97348dd1e623ed39260848784d209feef76f64c8",
    "src/Runner.Worker/GarmWorkerPreStepReview.cs": "6603f29b1a78591351a909e9fd42bb18c1c8ef36",
}
FEED = "https://api.nuget.org/v3/index.json"
AUDIT = "https://api.nuget.org/v3/vulnerabilities/index.json"
METADATA_BODY_LIMIT = {FEED: 512 * 1024, AUDIT: 65_536}
METADATA_HEADER_LIMIT = 16 * 1024
POLICY = "53b4eab0e82c831228dda7dbe430bdfdc6c68a85121393d942f4b6bcc71925b0"
RUNNER = "d1eb12d4b115c301201de27d667284e1a80f2ab5"
TREE = "075e4c79499caa829dbac393c33549dfacbc8277"
OVERLAY = "8a900c67e4fc1c8bf5f0f7bc24f3ef90c34782ea07721d6b010aeb700afe6f91"
SDK_HASH = ("85725692f465f5024b9b42a159a29d9f73e8c57ad9e8bfe1e7028a505d18031d689"
            "31e8aa3f9de44145b08170dde897c8a78e1aa18d4219698b6891af7095d39")
FLAGS = (
    "-p:RuntimeIdentifier=linux-x64", "-p:RuntimeIdentifiers=linux-x64",
    "-p:GarmWorkerPreStepReview=true", "-p:NuGetAudit=true", "-p:NuGetAuditMode=all",
    "-p:NuGetAuditLevel=moderate", "-p:TreatWarningsAsErrors=true", "-p:WarningsAsErrors=NU1900%3BNU1902%3BNU1903%3BNU1904%3BNU1905",
    "-p:RestorePackagesWithLockFile=true", "-p:NuGetInteractive=false",
    "-p:RestoreIgnoreFailedSources=false", "-p:RestoreFallbackFolders=",
)
PROPS = {
    "TargetFramework": "net8.0", "RuntimeIdentifier": "linux-x64",
    "RuntimeIdentifiers": "linux-x64", "GarmWorkerPreStepReview": "true",
    "NuGetAudit": "true", "NuGetAuditMode": "all", "NuGetAuditLevel": "moderate",
    "TreatWarningsAsErrors": "true", "RestorePackagesWithLockFile": "true",
    "RestoreIgnoreFailedSources": "false", "RestoreFallbackFolders": "",
}
PACKAGE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,99}\Z", re.ASCII)
VERSION_NUMBER = r"(?:0|[1-9][0-9]{0,9})"
VERSION_RELEASE = r"[a-z0-9-]+(?:\.[a-z0-9-]+)*"
VERSION = re.compile(
    rf"{VERSION_NUMBER}(?:\.{VERSION_NUMBER}){{2}}(?:\.[1-9][0-9]{{0,9}})?(?:-{VERSION_RELEASE})?\Z",
    re.ASCII,
)
RANGE_VERSION = re.compile(r"[0-9]{1,10}(?:\.[0-9]{1,10}){0,3}(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?\Z", re.ASCII)
XML_VERSION = re.compile(r"([0-9]{1,10}(?:\.[0-9]{1,10}){0,3})(-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?\Z", re.ASCII)
PROJECT_IDS = frozenset(name.lower() for name in PROJECTS)
VERIFY_SUCCESS = re.compile(rb"Successfully verified package '([A-Za-z0-9._-]{1,201})'\.")
VERIFY_NEGATIVE = re.compile(
    rb"(?im)^(?:[ \t]*(?:error[ \t]*:|warn[ \t]*:|package signature validation failed\.|finished with [0-9]+ errors and [0-9]+ warnings\.))|is not a valid package file\."
)
AUDIT_PAGE = re.compile(r"https://api\.nuget\.org/(?:v3-vulnerabilities|v3/vulnerabilities)/[a-zA-Z0-9._/-]{1,220}\.json\Z")
WARNING = re.compile(rb"\bNU(?:190[02345]|30[0-9]{2})\b")


class Refusal(ValueError):
    """Internal evidence refusal. The CLI never publishes exception text."""


class Stage(Enum):
    INVOCATION = "invocation"
    PRISTINE_SOURCE = "pristine-source"
    PATCHED_SOURCE = "patched-source"
    CAPTURE_INPUTS = "capture-inputs"
    SDK_VERSION = "sdk-version"
    SDK_PROJECT_PROPERTIES_COMMAND = "sdk-project-properties-command"
    SDK_PROJECT_PROPERTIES_JSON = "sdk-project-properties-json"
    SDK_PROJECT_PROPERTIES_VALIDATION = "sdk-project-properties-validation"
    SERVICE_INDEX_FETCH = "service-index-fetch"
    SERVICE_INDEX_HTTP_CONTENT = "service-index-http-content"
    SERVICE_INDEX_JSON = "service-index-json"
    SERVICE_INDEX_REQUIREMENTS = "service-index-requirements"
    AUDIT_INDEX_FETCH = "audit-index-fetch"
    AUDIT_INDEX_HTTP_CONTENT = "audit-index-http-content"
    AUDIT_INDEX_JSON_AND_SCHEMA = "audit-index-json-and-schema"
    RESTORE_COMMAND = "restore-command"
    RESTORE_AUDIT_OBSERVATION = "restore-audit-observation"
    PROJECT_LOCK_READ = "project-lock-read"
    PROJECT_LOCK_SCHEMA = "project-lock-schema"
    PROJECT_ASSETS_READ = "project-assets-read"
    PROJECT_ASSETS_SCHEMA = "project-assets-schema"
    PROJECT_PACKAGE_JOIN = "project-package-join"
    ALL_PROJECTS_PACKAGE_JOIN = "all-projects-package-join"
    PHYSICAL_ARCHIVE_INVENTORY = "physical-archive-inventory"
    ARCHIVE_METADATA = "archive-metadata"
    ARCHIVE_MEASUREMENT = "archive-measurement"
    ARCHIVE_SIGNATURE = "archive-signature"
    ARCHIVE_RECHECK = "archive-recheck"
    CANDIDATE_OUTPUT = "candidate-output"


class Diagnostic:
    def __init__(self):
        self.stage = Stage.INVOCATION

    def mark(self, stage):
        self.stage = stage

    def refusal(self, exc):
        # A programming bug or a future Refusal cause must not leak path, command,
        # input text, verifier output, package ID, traceback, or GitHub control text.
        stage = self.stage.value if type(self.stage) is Stage else Stage.INVOCATION.value
        return f"Candidate refused [stage={stage}, category={failure_category(exc)}]."


def failure_category(exc):
    if isinstance(exc, Refusal):
        cause = exc.__cause__
        if isinstance(cause, subprocess.TimeoutExpired):
            return "deadline"
        if isinstance(cause, OSError):
            # Child process setup can map an OS error into a Refusal.
            return failure_category(cause)
        return "check-refused"
    if isinstance(exc, json.JSONDecodeError):
        return "invalid-json"
    if isinstance(exc, UnicodeError):
        return "invalid-encoding"
    if isinstance(exc, ET.ParseError):
        return "invalid-package-xml"
    if isinstance(exc, zipfile.BadZipFile):
        return "invalid-package-archive"
    if isinstance(exc, subprocess.TimeoutExpired):
        return "deadline"
    if isinstance(exc, FileNotFoundError):
        return "unavailable-file"
    if isinstance(exc, PermissionError):
        return "unreadable-file"
    if isinstance(exc, OSError):
        return "io-failure"
    if isinstance(exc, (KeyError, TypeError, AttributeError)):
        return "unexpected-shape"
    if isinstance(exc, (ValueError, RecursionError)):
        return "invalid-value"
    return "unexpected-error"


def mark(diagnostic, stage):
    if diagnostic is not None:
        diagnostic.mark(stage)


def require(condition, reason):
    if not condition:
        raise Refusal(reason)


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "duplicate JSON member")
        result[name] = value
    return result


def invalid_constant(_):
    raise Refusal("nonfinite JSON number")


def json_bytes(data):
    return json.loads(data, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def regular(path, cap):
    """Read one bounded regular file; reject links/special leaves and ordinary replacement."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        before = os.fstat(src.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= cap, "invalid evidence file")
        data = src.read(cap + 1)
        after = os.fstat(src.fileno())
        named = path.lstat()
        fields = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        require(fields(before) == fields(after) == fields(named) and len(data) == before.st_size,
                "evidence file changed")
        return data


def check_tree(root, patched):
    require(root.is_dir() and not root.is_symlink(), "invalid source root")
    files = PRISTINE | (PATCHED if patched else {})
    for rel, expected in files.items():
        current = root
        for part in Path(rel).parts[:-1]:
            current = current / part
            require(current.is_dir() and not current.is_symlink(), "unexpected source input directory")
        data = regular(root / rel, 1024 * 1024)
        found = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        require(found == expected, "source input blob differs")
    if not patched:
        added = root / "src/Runner.Worker/GarmWorkerPreStepReview.cs"
        require(not added.exists() and not added.is_symlink(), "unexpected preexisting overlay file")
    for name in PROJECTS:
        root_project = root / "src" / name
        require(not (root_project / "obj").exists() and not (root_project / "obj").is_symlink(),
                "unexpected existing project assets")
        lock = root_project / "packages.lock.json"
        require(not lock.exists() and not lock.is_symlink(), "unexpected existing dependency lock")


def child(args, env, cwd, seconds, maximum, code):
    """Read both child streams with one fixed memory/time cap; diagnostics never leave the job."""
    with subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          start_new_session=True) as process:
        try:
            chunks = bytearray()
            deadline = time.monotonic() + seconds
            with selectors.DefaultSelector() as poll:
                poll.register(process.stdout, selectors.EVENT_READ)
                while True:
                    left = deadline - time.monotonic()
                    require(left > 0 and poll.select(left), code)
                    part = os.read(process.stdout.fileno(), min(65_536, maximum + 1 - len(chunks)))
                    if not part:
                        break
                    chunks.extend(part)
                    require(len(chunks) <= maximum, code)
            require(process.wait(timeout=max(0, deadline - time.monotonic())) == 0, code)
            require(not WARNING.search(chunks), code)
            return bytes(chunks)
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise Refusal(code) from exc


def canonical_hash(value):
    require(isinstance(value, str) and len(value) == 88, "missing canonical NuGet content hash")
    raw = base64.b64decode(value, validate=True)
    require(len(raw) == 64 and base64.b64encode(raw).decode() == value, "invalid NuGet content hash")
    return value


def key_pair(name, version):
    require(safe_package_name(name) and isinstance(version, str) and version.isascii() and len(version) <= 100,
            "invalid dependency identity")
    key = (name.lower(), version.lower())
    require(PACKAGE.fullmatch(key[0]) and VERSION.fullmatch(key[1]), "invalid dependency identity")
    return key


def join_hash(dest, key, content_hash):
    if key in dest:
        require(dest[key] == content_hash, "inconsistent package hash across project graphs")
    else:
        dest[key] = content_hash


def safe_package_name(name):
    return type(name) is str and name.isascii() and PACKAGE.fullmatch(name.lower()) is not None


def version_range(value):
    """Bound the NuGet v1 text subset emitted by this nonfloating pinned source."""
    if not isinstance(value, str) or not 1 <= len(value) <= 220:
        return False
    if RANGE_VERSION.fullmatch(value):
        return True
    if len(value) < 3 or value[0] not in "[(" or value[-1] not in ")]":
        return False
    bounds = value[1:-1]
    if "," not in bounds:
        return value[0] == "[" and value[-1] == "]" and RANGE_VERSION.fullmatch(bounds) is not None
    if bounds.count(",") != 1:
        return False
    left, right = (piece.strip(" ") for piece in bounds.split(","))
    return ((RANGE_VERSION.fullmatch(left) is not None if left else value[0] == "(") and
            (RANGE_VERSION.fullmatch(right) is not None if right else value[-1] == ")"))


def lock_inventory(body):
    require(type(body) is dict and set(body) == {"version", "dependencies"} and
            type(body["version"]) is int and body["version"] == 1, "unexpected lock format")
    deps = body["dependencies"]
    require(type(deps) is dict and "net8.0" in deps and set(deps) <= {"net8.0", "net8.0/linux-x64"},
            "unexpected lock target")
    found = {}
    for values in deps.values():
        require(type(values) is dict and len(values) <= 1000, "invalid lock entries")
        seen = set()
        for name, entry in values.items():
            require(safe_package_name(name) and name.lower() not in seen and type(entry) is dict,
                    "ambiguous or invalid lock entry")
            seen.add(name.lower())
            kind = entry.get("type")
            if kind == "Project":
                required = {"type"}
                require(name.lower() in PROJECT_IDS, "unreviewed project in lock")
            elif kind == "Direct":
                required = {"type", "resolved", "requested", "contentHash"}
                require(version_range(entry.get("requested")), "invalid requested lock range")
            elif kind == "Transitive":
                required = {"type", "resolved", "contentHash"}
            else:
                raise Refusal("unsupported lock-v1 dependency kind")
            require(required <= set(entry) <= required | {"dependencies"}, "unexpected lock entry fields")
            if "dependencies" in entry:
                edges = entry["dependencies"]
                require(type(edges) is dict and 0 < len(edges) <= 256, "invalid nested lock dependencies")
                edge_seen = set()
                for edge, version in edges.items():
                    require(safe_package_name(edge) and edge.lower() not in edge_seen and
                            (version is None or version_range(version)), "invalid nested lock dependency")
                    edge_seen.add(edge.lower())
            if kind != "Project":
                join_hash(found, key_pair(name, entry["resolved"]), canonical_hash(entry["contentHash"]))
    return found


def staged_lock(body):
    """Export only validated v1 data, never original whitespace, escapes, or extra fields."""
    inventory = lock_inventory(body)
    data = (json.dumps({"version": 1, "dependencies": body["dependencies"]}, indent=2,
                       ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
    require(len(data) <= 4 * 1024 * 1024, "validated lock exceeds export limit")
    return inventory, data


def require_project_package_join(locked, assets):
    require(locked == assets, "project lock and asset package identity/hash sets differ")


def asset_inventory(body):
    require(type(body) is dict and body.get("version") == 3, "unexpected asset format")
    targets = body.get("targets")
    require(type(targets) is dict and "net8.0/linux-x64" in targets and set(targets) <=
            {"net8.0", "net8.0/linux-x64"}, "missing evaluated linux-x64 asset target")
    package_folders = body.get("packageFolders")
    require(type(package_folders) is dict and len(package_folders) == 1, "unexpected package sources")
    libs = body.get("libraries")
    require(type(libs) is dict and 0 < len(libs) <= 1000, "unexpected asset libraries")
    asset = {}
    for name, item in libs.items():
        require(type(item) is dict and "/" in name, "invalid asset library")
        if item.get("type") == "project":
            continue
        require(item.get("type") == "package", "unexpected asset library type")
        key = key_pair(*name.split("/", 1))
        require(key not in asset and item.get("path") == "/".join(key), "ambiguous package path")
        asset[key] = canonical_hash(item.get("sha512"))
    frameworks = body.get("project", {}).get("frameworks")
    require(type(frameworks) is dict and set(frameworks) == {"net8.0"}, "unexpected asset framework")
    downloads = frameworks["net8.0"].get("downloadDependencies", [])
    require(type(downloads) is list and len(downloads) <= 128, "unexpected pack inventory")
    packs = set()
    for item in downloads:
        require(type(item) is dict and type(item.get("version")) is str, "unexpected pack version")
        match = re.fullmatch(r"\[([a-zA-Z0-9.-]+),\s*\1\]", item["version"])
        require(match is not None, "nonexact pack version")
        key = key_pair(item.get("name"), match.group(1))
        require(key not in packs, "ambiguous pack version")
        packs.add(key)
    return asset, packs, next(iter(package_folders))


def audit_index(data):
    body = json_bytes(data)
    require(type(body) is list and 1 <= len(body) <= 16, "unexpected audit resource index")
    names, urls = set(), set()
    for item in body:
        require(type(item) is dict, "invalid audit resource")
        name, url, at = item.get("@name"), item.get("@id"), item.get("@updated")
        require(type(name) is str and re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", name) and
                name.casefold() not in names and type(at) is str and 14 <= len(at) <= 45,
                "ambiguous audit resource")
        require(type(url) is str and AUDIT_PAGE.fullmatch(url) and not
                any(part in {"", ".", ".."} for part in url.split("/")[3:]) and url not in urls,
                "unreviewed audit resource origin")
        names.add(name.casefold())
        urls.add(url)
    return urls


def observed_audit(data, pages):
    urls = set(re.findall(rb"(?m)^[ \t]+OK[ \t]+(https://[^ \t\r\n]+)[ \t]+[0-9]+ms[ \t]*\r?$", data))
    require({x.encode() for x in {AUDIT} | pages} <= urls, "restore did not positively report every audit page")


def observed_package_verification(data, key):
    # The exact pinned CLI writes an unprefixed English information line. Never rely on
    # exit zero alone: VerifyCommandRunner catches InvalidDataException without incrementing errors.
    require(not WARNING.search(data) and not VERIFY_NEGATIVE.search(data),
            "package signature verification reported failure or warning")
    lines = [line for line in data.splitlines() if b"Successfully verified package" in line]
    require(len(lines) == 1, "package signature verification did not emit one exact positive")
    match = VERIFY_SUCCESS.fullmatch(lines[0])
    expected = ".".join(key).encode("ascii")
    require(match is not None and match.group(1).lower() == expected,
            "package signature verification identified a different package")


def manifest_identity(data):
    xml = data.decode("utf-8-sig", errors="strict")
    require("\0" not in xml and "<!DOCTYPE" not in xml and "<!ENTITY" not in xml,
            "unsupported package manifest XML")
    root = ET.fromstring(xml)
    namespace, close, leaf = root.tag.rpartition("}")
    prefix = namespace + close
    require(leaf == "package", "invalid package manifest root")

    def one(parent, name):
        children = parent.findall(prefix + name)
        require(len(children) == 1, "missing or ambiguous package manifest identity")
        return children[0]

    metadata = one(root, "metadata")
    name, version = one(metadata, "id"), one(metadata, "version")
    require(len(name) == 0 and len(version) == 0 and
            safe_package_name(name.text) and type(version.text) is str and len(version.text) <= 140,
            "invalid package manifest identity")
    match = XML_VERSION.fullmatch(version.text)
    require(match is not None, "unrecognized package manifest version")
    parts = [int(part) for part in match[1].split(".")]
    require(max(parts) <= 2_147_483_647, "out-of-range package manifest version")
    while len(parts) < 3:
        parts.append(0)
    if len(parts) == 4 and not parts[3]:
        parts.pop()
    normalized = ".".join(str(part) for part in parts) + (match[2] or "")
    return key_pair(name.text, normalized)


def archive_manifest(stream, length):
    # Bound the central directory before Python zipfile allocates it; disallow
    # multidisk/ZIP64 and parse one root .nuspec as UTF-8 XML without DTD/entities.
    tail_size = min(length, 65_557)
    stream.seek(length - tail_size)
    tail = stream.read(tail_size)
    offset = tail.rfind(b"PK\x05\x06")
    require(0 <= offset <= len(tail) - 22, "invalid package central directory")
    disk, central_disk, disk_items, total_items, central_len, central_pos, comment = struct.unpack_from(
        "<4H2IH", tail, offset + 4)
    end = length - tail_size + offset
    require(disk == central_disk == 0 and disk_items == total_items and 0 < total_items <= 8192 and
            0 < central_len <= 8 * 1024 * 1024 and central_pos + central_len == end and
            offset + 22 + comment == len(tail), "unbounded package central directory")
    with zipfile.ZipFile(stream) as archive:
        items = archive.infolist()
        require(len(items) == total_items, "package central directory count differs")
        leaves = [entry for entry in items if entry.filename.lower().endswith(".nuspec") and
                  "/" not in entry.filename and "\\" not in entry.filename]
        require(len(leaves) == 1 and 0 < leaves[0].file_size <= 128 * 1024 and
                leaves[0].compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED},
                "unbounded or ambiguous package manifest")
        with archive.open(leaves[0]) as member:
            data = member.read(128 * 1024 + 1)
        require(len(data) == leaves[0].file_size, "package manifest size differs")
        return manifest_identity(data)


class ArchiveHashes(NamedTuple):
    sha256_hex: str
    sha512_base64: str
    size: int


def package_digest(archive, key=None):
    with os.fdopen(os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        before = os.fstat(src.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 256 * 1024 * 1024,
                "package archive is not bounded")
        sha256 = hashlib.sha256()
        sha512 = hashlib.sha512()
        consumed = 0
        # Hash both raw domains from the same held stream. Bound growth while reading.
        while chunk := src.read(min(1024 * 1024, before.st_size + 1 - consumed)):
            consumed += len(chunk)
            require(consumed <= before.st_size, "package bytes changed")
            sha256.update(chunk)
            sha512.update(chunk)
        require(consumed == before.st_size, "package bytes changed")
        if key is not None:
            require(archive_manifest(src, before.st_size) == key, "package manifest identity differs")
        after = os.fstat(src.fileno())
        named = archive.lstat()
        fields = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        require(fields(before) == fields(after) == fields(named), "package bytes changed")
        return ArchiveHashes(sha256.hexdigest(), base64.b64encode(sha512.digest()).decode("ascii"),
                             before.st_size)


def verify_package(archive, key, expected_raw_sha512, sdk, policy, env, cwd, diagnostic=None):
    mark(diagnostic, Stage.ARCHIVE_MEASUREMENT)
    held = package_digest(archive, key)
    require(held.sha512_base64 == expected_raw_sha512, "raw package archive SHA512 differs from sidecar")
    mark(diagnostic, Stage.ARCHIVE_SIGNATURE)
    proof = child([sdk, "nuget", "verify", archive, "--all", "--configfile", policy,
                   "--verbosity", "normal"], env, cwd, 25, 32 * 1024, "package signature verification failed")
    observed_package_verification(proof, key)
    mark(diagnostic, Stage.ARCHIVE_RECHECK)
    require(package_digest(archive) == held, "verified package archive changed")
    return held


def capture_package(directory, key, project_content_hash, sdk_download, sdk, policy, env, cwd, diagnostic=None):
    mark(diagnostic, Stage.ARCHIVE_METADATA)
    # SDK pin c754078c: PackageExtractor writes raw ZIP SHA512 to the .sha512
    # sidecar, but SignedPackageReader.GetContentHash to .nupkg.metadata. The
    # latter is what NuGet's local reader sends to assets and then the lock.
    require(project_content_hash is not None or sdk_download, "package has no reviewed inventory source")
    name, version = key
    stem = f"{name}.{version}.nupkg"
    raw_sidecar = canonical_hash(regular(directory / f"{stem}.sha512", 512).decode("ascii"))
    metadata = json_bytes(regular(directory / ".nupkg.metadata", 64 * 1024))
    require(type(metadata) is dict and set(metadata) == {"version", "contentHash", "source"} and
            type(metadata["version"]) is int and metadata["version"] == 2 and metadata["source"] == FEED,
            "unexpected pinned NuGet package metadata")
    content_hash = canonical_hash(metadata["contentHash"])
    require(project_content_hash is None or content_hash == project_content_hash,
            "NuGet package metadata content hash differs from project lock/assets")
    held = verify_package(directory / stem, key, raw_sidecar, sdk, policy, env, cwd, diagnostic)
    return {"id": name, "version": version, "archive_bytes": held.size,
            "archive_sha256_hex": held.sha256_hex, "archive_sha512_base64": held.sha512_base64,
            "nuget_content_sha512_base64": content_hash,
            "nuget_content_hash_source": "restore-metadata-v2",
            "nuget_content_hash_matches_project_lock_assets": project_content_hash is not None,
            "sdk_download": sdk_download}


def metadata_http_content(response, encoded_limit, decoded_limit):
    """Read one direct curl HTTP response, then boundedly decode only declared coding."""
    crlf = b"\r\n"
    head, delimiter, encoded = response.partition(crlf * 2)
    require(delimiter and len(head) + len(delimiter) <= METADATA_HEADER_LIMIT and
            0 < len(encoded) <= encoded_limit and not encoded.startswith(b"HTTP/"),
            "metadata HTTP framing is missing, ambiguous, or oversized")
    lines = head.split(crlf)
    require(1 <= len(lines) <= 65 and
            re.fullmatch(rb"HTTP/(?:1\.[01]|2|3) 200(?: [\x20-\x7e]*)?", lines[0]),
            "metadata must have one final 200 response")
    selected = {}
    for line in lines[1:]:
        name, colon, value = line.partition(b":")
        require(colon and len(line) <= 4096 and
                re.fullmatch(rb"[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+", name) and
                re.fullmatch(rb"[\x09\x20-\x7e]*", value), "malformed metadata response header")
        name = name.lower()
        if name in {b"content-encoding", b"content-length", b"transfer-encoding"}:
            require(name not in selected, "ambiguous metadata response header")
            selected[name] = value.strip(b" \t").lower()
    length = selected.get(b"content-length")
    transfer = selected.get(b"transfer-encoding")
    # curl already removes ordinary, single chunk framing. It does not remove
    # Content-Encoding when --compressed is absent.
    require(transfer is None or (transfer == b"chunked" and length is None),
            "ambiguous metadata HTTP transfer framing")
    if length is not None:
        require(re.fullmatch(rb"[0-9]{1,10}", length) and int(length) == len(encoded),
                "metadata encoded content length differs")
    coding = selected.get(b"content-encoding", b"identity")
    if coding == b"identity":
        require(len(encoded) <= decoded_limit, "metadata identity content is oversized")
        return encoded
    require(coding == b"gzip", "metadata content coding is not supported")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        # No flush: reaching eof within the bounded read validates the gzip
        # trailer and limits output even for a highly compressed input.
        decoded = decoder.decompress(encoded, decoded_limit + 1)
    except zlib.error:
        raise Refusal("invalid metadata gzip content") from None
    require(0 < len(decoded) <= decoded_limit and decoder.eof and
            not decoder.unconsumed_tail and not decoder.unused_data,
            "metadata gzip content is oversized, incomplete, or trailing")
    return decoded


def get_metadata(url, env, src, failure, transport_stage, diagnostic):
    require(url in METADATA_BODY_LIMIT, "unreviewed metadata origin")
    limit = METADATA_BODY_LIMIT[url]
    response = child(
        ["/usr/bin/curl", "-q", "--proto", "=https", "--tlsv1.2", "--fail",
         "--silent", "--show-error", "--include", "--suppress-connect-headers",
         "--header", "Accept-Encoding: gzip, identity",
         "--max-filesize", str(limit), "--max-time", "30", url],
        env, src, 32, limit + METADATA_HEADER_LIMIT, failure,
    )
    mark(diagnostic, transport_stage)
    return metadata_http_content(response, limit, limit)


def capture(root, policy, work, output, inputs_commit, diagnostic=None):
    mark(diagnostic, Stage.CAPTURE_INPUTS)
    require(re.fullmatch(r"[0-9a-f]{40}", inputs_commit), "missing reviewed inputs pin")
    require(not output.exists() and not output.is_symlink(), "candidate output already exists")
    policy_data = regular(policy, 64 * 1024)
    require(hashlib.sha256(policy_data).hexdigest() == POLICY, "signer policy differs")
    sdk = work / "sdk/dotnet"
    packages = work / "packages"
    env = {
        "PATH": f"{work / 'sdk'}:/usr/bin:/bin", "HOME": str(work / "home"), "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8", "DOTNET_CLI_UI_LANGUAGE": "en-US",
        "TMPDIR": str(work / "scratch"), "CI": "true", "DOTNET_ROOT": str(work / "sdk"),
        "DOTNET_CLI_HOME": str(work / "home"), "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_NOLOGO": "1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1", "DOTNET_MULTILEVEL_LOOKUP": "0",
        "DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE": "true", "DOTNET_NUGET_SIGNATURE_VERIFICATION": "true",
        "NUGET_CERT_REVOCATION_MODE": "online", "NUGET_PACKAGES": str(packages),
        "NUGET_HTTP_CACHE_PATH": str(work / "http"), "NUGET_PLUGINS_CACHE_PATH": str(work / "plugins"),
        "NUGET_SCRATCH": str(work / "scratch"),
    }
    src = root / "src"
    mark(diagnostic, Stage.SDK_VERSION)
    require(child([sdk, "--version"], env, src, 15, 4096, "SDK version unavailable").strip() == b"8.0.427",
            "unexpected effective SDK")
    request_props = "-getProperty:" + ",".join(tuple(PROPS) + ("SelfContained",))
    evaluated = {}
    for project in PROJECTS:
        mark(diagnostic, Stage.SDK_PROJECT_PROPERTIES_COMMAND)
        raw = child([sdk, "msbuild", src / project / (project + ".csproj"),
                     "-nologo", request_props, *FLAGS], env, src, 30, 128 * 1024,
                    "effective project properties unavailable")
        mark(diagnostic, Stage.SDK_PROJECT_PROPERTIES_JSON)
        props = json_bytes(raw).get("Properties")
        mark(diagnostic, Stage.SDK_PROJECT_PROPERTIES_VALIDATION)
        require(type(props) is dict and all(type(props.get(k)) is str and
                props[k].casefold() == v.casefold() for k, v in PROPS.items()) and
                type(props.get("SelfContained")) is str and
                props["SelfContained"].casefold() in {"", "true", "false"}, "unsafe effective restore properties")
        evaluated[project] = hashlib.sha256(raw).hexdigest()

    mark(diagnostic, Stage.SERVICE_INDEX_FETCH)
    feed_data = get_metadata(FEED, env, src, "official package service index unavailable",
                             Stage.SERVICE_INDEX_HTTP_CONTENT, diagnostic)
    mark(diagnostic, Stage.SERVICE_INDEX_JSON)
    resources = json_bytes(feed_data).get("resources")
    mark(diagnostic, Stage.SERVICE_INDEX_REQUIREMENTS)
    require(type(resources) is list and 0 < len(resources) <= 256 and
            [item.get("@id") for item in resources if type(item) is dict and
             item.get("@type") == "VulnerabilityInfo/6.7.0"] == [AUDIT],
            "official feed did not advertise the pinned audit resource")
    mark(diagnostic, Stage.AUDIT_INDEX_FETCH)
    audit_data = get_metadata(AUDIT, env, src, "audit index unavailable",
                              Stage.AUDIT_INDEX_HTTP_CONTENT, diagnostic)
    mark(diagnostic, Stage.AUDIT_INDEX_JSON_AND_SCHEMA)
    pages = audit_index(audit_data)
    mark(diagnostic, Stage.RESTORE_COMMAND)
    log = child([sdk, "restore", src / "Test/Test.csproj", "--configfile", policy, "--packages", packages,
                 "--use-lock-file", "--no-cache", "--verbosity", "normal", *FLAGS],
                env, src, 420, 8 * 1024 * 1024, "restore or native vulnerability audit failed")
    mark(diagnostic, Stage.RESTORE_AUDIT_OBSERVATION)
    observed_audit(log, pages)
    lock_rows, locked, assets, packs = [], {}, {}, set()
    lock_data = {}
    for project in PROJECTS:
        base = src / project
        path = f"src/{project}/packages.lock.json"
        mark(diagnostic, Stage.PROJECT_LOCK_READ)
        data = regular(base / "packages.lock.json", 4 * 1024 * 1024)
        mark(diagnostic, Stage.PROJECT_LOCK_SCHEMA)
        entries, retained = staged_lock(json_bytes(data))
        lock_data[path] = retained
        lock_rows.append({"path": path, "sha256": hashlib.sha256(retained).hexdigest(),
                          "bytes": len(retained), "packages": len(entries)})
        for key, value in entries.items():
            join_hash(locked, key, value)
        mark(diagnostic, Stage.PROJECT_ASSETS_READ)
        data = regular(base / "obj/project.assets.json", 12 * 1024 * 1024)
        mark(diagnostic, Stage.PROJECT_ASSETS_SCHEMA)
        graphs, downloaded, folder = asset_inventory(json_bytes(data))
        mark(diagnostic, Stage.PROJECT_PACKAGE_JOIN)
        require_project_package_join(entries, graphs)
        require(Path(folder) == packages, "asset graph used a nonisolated package cache")
        for key, value in graphs.items():
            join_hash(assets, key, value)
        packs.update(downloaded)
    mark(diagnostic, Stage.ALL_PROJECTS_PACKAGE_JOIN)
    found_locks = {str(p.relative_to(root)) for p in src.rglob("packages.lock.json")}
    require(found_locks == set(lock_data) and locked and locked == assets,
            "unjoined or unexpected physical dependency graph")
    mark(diagnostic, Stage.PHYSICAL_ARCHIVE_INVENTORY)
    physical = {}
    for id_dir in packages.iterdir():
        require(id_dir.is_dir() and not id_dir.is_symlink() and PACKAGE.fullmatch(id_dir.name),
                "unexpected package cache shape")
        for dir_path in id_dir.iterdir():
            require(dir_path.is_dir() and not dir_path.is_symlink() and VERSION.fullmatch(dir_path.name),
                    "unexpected package version cache shape")
            key = (id_dir.name, dir_path.name)
            require(key not in physical and len(physical) < 700, "ambiguous or oversized package cache")
            physical[key] = dir_path
    require(set(physical) == set(assets) | packs, "untracked or absent package archive")
    package_rows = []
    for key, directory in sorted(physical.items()):
        package_rows.append(capture_package(directory, key, assets.get(key), key in packs,
                                            sdk, policy, env, src, diagnostic))
    require(len(package_rows) > 0, "empty package evidence")
    mark(diagnostic, Stage.CANDIDATE_OUTPUT)
    manifest = {
        "version": 4, "lock_export": "validated-nuget-v1-reserialized",
        "nuget_content_sha512_independently_recomputed": False,
        "candidate_only": True, "qualified": False, "locked_replay_verified": False,
        "runner_built": False, "installed_runner": False, "sdk_download_vulnerability_coverage_proven": False,
        "runner_commit": RUNNER, "runner_tree": TREE, "sdk_version": "8.0.427", "sdk_sha512": SDK_HASH,
        "reviewed_inputs_commit": inputs_commit, "policy_sha256": POLICY, "overlay_sha256": OVERLAY,
        "service_index_sha256": hashlib.sha256(feed_data).hexdigest(),
        "audit_index_sha256": hashlib.sha256(audit_data).hexdigest(),
        "advertised_audit_page_count": len(pages), "restore_reported_all_audit_pages": True,
        "effective_properties_sha256": evaluated, "locks": sorted(lock_rows, key=lambda x: x["path"]),
        "packages": package_rows,
    }
    out = output / "locks"
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for rel, data in lock_data.items():
        dst = out / rel
        dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with dst.open("xb") as stream:
            stream.write(data)
    with (out / "candidate-digests.json").open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, sort_keys=True, separators=(",", ":"), allow_nan=False)
        stream.write("\n")
    print("Seven candidate locks and digest manifest captured; no Runner built or qualified.")


def main(argv, diagnostic=None):
    if len(argv) == 3 and argv[1] in {"preflight", "patched"}:
        mark(diagnostic, Stage.PATCHED_SOURCE if argv[1] == "patched" else Stage.PRISTINE_SOURCE)
        check_tree(Path(argv[2]), argv[1] == "patched")
    elif len(argv) == 7 and argv[1] == "capture":
        capture(*(Path(x) for x in argv[2:6]), argv[6], diagnostic)
    else:
        raise Refusal("unsupported command or arguments")


def run_cli(argv):
    diagnostic = Diagnostic()
    try:
        main(argv, diagnostic)
    except Exception as exc:
        print(diagnostic.refusal(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run_cli(sys.argv))
