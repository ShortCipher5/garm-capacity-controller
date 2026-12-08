"""Stage sealed bytes for the outer, dynamically linked BWRAP candidate.

This is not the inner sqv archive or a launch plan. It checks the pinned
outer inventory and BWRAP's PT_INTERP against it. DT_NEEDED transitivity,
symbol versions, implicit dlopen and the exact loader resolution environment
remain unqualified. These descriptors cannot confer launch or signer authority.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import re
import struct

from sqv_isolated_plan import BWRAP, BWRAP_SHA256
from sqv_staging_fds import _sealed

_MANIFEST_LIMIT = 8192
_ARTIFACT_LIMIT = 8 << 20
_TOTAL_LIMIT = 32 << 20
_DSO_LIMIT = 24
_PIN = re.compile(r"[0-9a-f]{64}")
_PATH = re.compile(r"/(?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_.+-]+")
_ELF = struct.Struct("<16sHHIQQQIHHHHHH")
_PHDR = struct.Struct("<IIQQQQQQ")


@dataclass(frozen=True, slots=True)
class BorrowedDynamicBwrap:
    launcher_fd: int
    interpreter: tuple[str, int]
    dependencies: tuple[tuple[str, int], ...]


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _pin(value):
    return type(value) is str and _PIN.fullmatch(value) is not None and value != "0" * 64


def _logical_path(path):
    return (type(path) is str and 1 < len(path) <= 240 and _PATH.fullmatch(path) is not None
            and all(part not in (".", "..") for part in path[1:].split("/")))


def _digest_matches(raw, pin):
    return hmac.compare_digest(sha256(raw).hexdigest(), pin)


def _read_manifest(raw, expected):
    _require(type(raw) is bytes and 0 < len(raw) <= _MANIFEST_LIMIT and _pin(expected)
             and _digest_matches(raw, expected), "outer BWRAP manifest pin mismatch")
    try:
        value = json.loads(raw.decode("ascii"))
        canonical = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                               allow_nan=False).encode("ascii") + b"\n"
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid outer BWRAP manifest framing") from exc
    _require(canonical == raw and type(value) is dict
             and value.keys() == {"version", "launcher", "interpreter", "dependencies"}
             and type(value["version"]) is int and value["version"] == 1,
             "invalid outer BWRAP manifest shape")
    dependencies = value["dependencies"]
    _require(type(dependencies) is list and 0 < len(dependencies) <= _DSO_LIMIT,
             "invalid outer BWRAP dependency list")
    entries = (value["launcher"], value["interpreter"], *dependencies)
    for entry in entries:
        _require(type(entry) is dict and entry.keys() == {"path", "size", "sha256"}
                 and _logical_path(entry["path"]) and type(entry["size"]) is int
                 and 0 < entry["size"] <= _ARTIFACT_LIMIT and _pin(entry["sha256"]),
                 "invalid outer BWRAP artifact pin")
    paths = tuple(entry["path"] for entry in entries)
    _require(paths[0] == BWRAP and len(set(paths)) == len(paths)
             and list(paths[2:]) == sorted(paths[2:])
             and sum(entry["size"] for entry in entries) <= _TOTAL_LIMIT,
             "ambiguous or excessive outer BWRAP inventory")
    return entries


def _match_interpreter(raw, expected):
    _require(len(raw) >= _ELF.size, "truncated outer BWRAP ELF")
    ident, kind, machine, version, _, phoff, _, _, ehsize, phentsize, phnum, *_ = _ELF.unpack_from(raw)
    _require(ident[:7] == b"\x7fELF\x02\x01\x01" and kind in (2, 3) and machine == 62
             and version == 1 and ehsize == _ELF.size and phentsize == _PHDR.size
             and phoff >= ehsize and 0 < phnum <= 128 and phoff + phnum * phentsize <= len(raw),
             "unsupported outer BWRAP ELF header")
    seen = 0
    for index in range(phnum):
        segment, _, offset, _, _, size, _, _ = _PHDR.unpack_from(raw, phoff + index * phentsize)
        if segment != 3:  # PT_INTERP only; no DT_NEEDED/loader metadata acceptance.
            continue
        seen += 1
        expected_bytes = expected.encode("ascii") + b"\0"
        _require(seen == 1 and size == len(expected_bytes) and offset <= len(raw)
                 and size <= len(raw) - offset and raw[offset:offset + size] == expected_bytes,
                 "outer BWRAP interpreter does not match reviewed pin")
    _require(seen == 1, "outer BWRAP missing the reviewed interpreter")


@contextmanager
def _stage(manifest, files, *, manifest_sha256, launcher_sha256):
    entries = _read_manifest(manifest, manifest_sha256)
    _require(entries[0]["sha256"] == launcher_sha256, "outer BWRAP launcher pin differs from plan")
    _require(type(files) is dict and len(files) == len(entries)
             and all(type(path) is str for path in files), "invalid outer BWRAP byte inventory")
    owned = files.copy()
    _require(owned.keys() == {entry["path"] for entry in entries}, "outer BWRAP inventory mismatch")
    for entry in entries:
        raw = owned[entry["path"]]
        _require(type(raw) is bytes and len(raw) == entry["size"] and _digest_matches(raw, entry["sha256"]),
                 "outer BWRAP artifact bytes differ from pin")
    _match_interpreter(owned[BWRAP], entries[1]["path"])
    with ExitStack() as stack:
        descriptors = tuple((entry["path"], stack.enter_context(_sealed(owned[entry["path"]])))
                            for entry in entries)
        yield BorrowedDynamicBwrap(descriptors[0][1], descriptors[1], descriptors[2:])


def stage_candidate_dynamic_bwrap(manifest, files, *, manifest_sha256):
    """Borrow held immutable bytes for the exact candidate in the offline plan.

    Caller must supply the reviewed manifest pin independently of the bytes.
    Manifest v1 is sorted-key compact ASCII JSON + LF. Its launcher and
    interpreter are separate {path,size,sha256} entries; dependencies are a
    path-sorted list of such entries. Paths are logical inventory labels and
    never opened here. All descriptors are borrowed until context exit.
    """
    return _stage(manifest, files, manifest_sha256=manifest_sha256, launcher_sha256=BWRAP_SHA256)
