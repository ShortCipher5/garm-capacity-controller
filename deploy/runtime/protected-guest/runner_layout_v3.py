"""Pure v3 runner-layout projection; does not authorize or inspect an artifact.

The digest binds selected paths, caller-supplied file hash strings and exact
link text. It does not verify any file bytes, inode kind, size, mode, owner,
mount, publisher, version pairing or enclosing artifact approval. Callers must
independently enforce those properties. Offline assembly checks that context;
this helper itself grants no authority to boot or qualify an image.
"""
import hashlib
import json
import posixpath

from stage_runner import PIN, REQUIRED, SCOPE_INDEX, VENDOR_LINKS, need, path_parts

LAYOUT_VERSION = "protected-runner-layout/v3"
DOMAIN = b"garm-protected-runner-layout/v3\x00"
MAX_LEAVES = 12000
MAX_WIRE_BYTES = 1 << 20
ZERO_PIN = "0" * 64


def _canonical_runner_layout(layout, max_wire_bytes):
    """Validate an already decoded layout and return canonical wire bytes.

    Any future JSON caller must reject duplicate keys during decoding, before
    calling this mapping-only helper.
    """
    need(type(layout) is dict and set(layout) == {"files", "links"}, "invalid v3 runner layout")
    files, links = layout["files"], layout["links"]
    need(type(files) is dict and type(links) is dict and REQUIRED <= files.keys()
         and len(links) <= len(VENDOR_LINKS) and len(files) + len(links) <= MAX_LEAVES,
         "missing listener or invalid runner layout inventory")
    dirs = set()

    def record_ancestors(parts):
        dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))

    for name, digest in files.items():
        parts = path_parts(name, scoped=True)
        need(len(parts) > 1 and parts[0] in ("bin", "externals")
             and ("@" not in name or len(parts) > SCOPE_INDEX + 1), "invalid regular layout leaf")
        need(type(digest) is str and PIN.fullmatch(digest) and digest != ZERO_PIN,
             "invalid layout file hash")
        record_ancestors(parts)

    for name, literal in links.items():
        parts = path_parts(name)
        need(name in VENDOR_LINKS and type(literal) is str and literal == VENDOR_LINKS[name],
             "unapproved layout link")
        target = posixpath.normpath(posixpath.join(posixpath.dirname(name), literal))
        need(target in files, "layout link target lacks separate regular hash")
        record_ancestors(parts)

    leaves = files.keys() | links.keys()
    need(not (files.keys() & links.keys()) and not (dirs & leaves), "overlapping runner layout leaves")
    wire = json.dumps(layout, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    need(len(wire) <= max_wire_bytes, "oversized canonical v3 layout")
    return wire


def runner_layout_digest_v3(layout):
    """Return the v3 domain-separated SHA-256 of the validated projection."""
    return hashlib.sha256(DOMAIN + canonical_runner_layout_v3(layout)).hexdigest()

def canonical_runner_layout_v3(layout):
    return _canonical_runner_layout(layout, MAX_WIRE_BYTES)


def canonical_runner_layout_v4(layout):
    return _canonical_runner_layout(layout, 2 << 20)


def runner_layout_digest_v4(layout):
    wire = canonical_runner_layout_v4(layout)
    return hashlib.sha256(b"garm-protected-runner-layout/v4\x00" + wire).hexdigest()
