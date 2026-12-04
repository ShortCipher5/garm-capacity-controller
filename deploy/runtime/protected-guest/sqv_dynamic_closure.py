"""Check exact direct ELF-name closure of a reviewed outer helper inventory.

This is a deterministic namespace for supplied bytes, not a model of glibc
resolution. It opens no paths and grants no execution or signing authority.
Symbol versions, platform-dependent implicit loads, loader flags, filesystem
binding and outer containment must be qualified separately before any launch.
"""
from dataclasses import dataclass
import json

from sqv_dynamic_elf import _SONAME, read_pinned_dynamic_names
from sqv_dynamic_helper import BWRAP, BWRAP_SHA256, _digest_matches, _match_interpreter, _pin, _read_manifest


_ALIAS_LIMIT = 8192
_NAMES_PER_LIBRARY = 8


@dataclass(frozen=True, slots=True)
class ReviewedDynamicGraph:
    artifact_manifest_sha256: str
    alias_manifest_sha256: str
    interpreter_path: str
    # Ordered objects, each with ordered (needed name, resolved logical path).
    objects: tuple[tuple[str, tuple[tuple[str, str], ...]], ...]


def _need(ok, reason):
    if not ok:
        raise ValueError(reason)


def _simple_name(name):
    return (type(name) is str and name.isascii() and name not in (".", "..")
            and _SONAME.fullmatch(name.encode("ascii")) is not None)


def _alias_namespace(raw, expected, artifact_digest, expected_paths, metadata):
    _need(type(raw) is bytes and 0 < len(raw) <= _ALIAS_LIMIT and _pin(expected)
          and _digest_matches(raw, expected), "dynamic alias manifest pin mismatch")
    try:
        value = json.loads(raw.decode("ascii"))
        canonical = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                               allow_nan=False).encode("ascii") + b"\n"
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid dynamic alias manifest framing") from exc
    _need(raw == canonical and type(value) is dict
          and value.keys() == {"version", "artifact_manifest_sha256", "libraries"}
          and type(value["version"]) is int and value["version"] == 1
          and value["artifact_manifest_sha256"] == artifact_digest
          and type(value["libraries"]) is list and len(value["libraries"]) == len(expected_paths),
          "invalid or foreign dynamic alias manifest")
    namespace = {}
    for path, record in zip(sorted(expected_paths), value["libraries"], strict=True):
        _need(type(record) is dict and record.keys() == {"path", "soname", "names"}
              and record["path"] == path and record["soname"] == metadata[path].soname,
              "reviewed library path or SONAME differs")
        names = record["names"]
        _need(type(names) is list and 0 < len(names) <= _NAMES_PER_LIBRARY
              and all(_simple_name(name) for name in names)
              and names == sorted(set(names)),
              "invalid or duplicate reviewed library name")
        basename = path.rsplit("/", 1)[-1]
        _need(basename in names and (record["soname"] is None or record["soname"] in names),
              "reviewed library names omit filename or SONAME")
        for name in names:
            _need(name not in namespace, "ambiguous library alias in reviewed inventory")
            namespace[name] = path
    return namespace


def _check_graph(manifest, files, aliases, *, manifest_sha256, aliases_sha256, launcher_sha256):
    entries = _read_manifest(manifest, manifest_sha256)
    _need(entries[0]["sha256"] == launcher_sha256, "outer BWRAP launcher pin differs from plan")
    paths = tuple(entry["path"] for entry in entries)
    _need(type(files) is dict and len(files) == len(entries)
          and all(type(path) is str for path in files), "invalid dynamic object inventory")
    owned = files.copy()
    _need(owned.keys() == set(paths), "dynamic object inventory mismatch")
    metadata = {entry["path"]: read_pinned_dynamic_names(owned[entry["path"]],
                expected_size=entry["size"], expected_sha256=entry["sha256"])
                for entry in entries}
    interpreter = paths[1]
    _match_interpreter(owned[BWRAP], interpreter)
    namespace = _alias_namespace(aliases, aliases_sha256, manifest_sha256, paths[1:], metadata)

    graph = {}
    for path in paths:
        edges = []
        for name in metadata[path].needed:
            _need(name in namespace, "direct dependency has no reviewed alias")
            edges.append((name, namespace[name]))
        graph[path] = tuple(edges)
    # The interpreter is loaded by PT_INTERP even when named nowhere in
    # DT_NEEDED. Cycles within the closed graph require no recursive loading
    # here; visiting an object twice neither widens scope nor proves loader
    # behavior. Reject even an internally closed but unreachable extra object.
    reachable = set()
    queue = [BWRAP, interpreter]
    while queue:
        path = queue.pop()
        if path in reachable:
            continue
        reachable.add(path)
        queue.extend(target for _, target in graph[path])
    _need(reachable == set(paths), "unreachable library in reviewed dynamic inventory")
    return ReviewedDynamicGraph(manifest_sha256, aliases_sha256, interpreter,
                                tuple((path, graph[path]) for path in paths))


def check_candidate_dynamic_graph(manifest, files, aliases, *, manifest_sha256, aliases_sha256):
    """Return a static graph for independently pinned artifact/alias documents.

    Alias v1 is sorted-key compact ASCII JSON and LF, bound to the exact
    artifact manifest digest; its libraries are path-sorted and contain
    path, actual ELF soname (or null), and sorted unique reviewed names.
    No search path, host fallback, or mount/loader plan is constructed.
    """
    return _check_graph(manifest, files, aliases, manifest_sha256=manifest_sha256,
                        aliases_sha256=aliases_sha256, launcher_sha256=BWRAP_SHA256)
