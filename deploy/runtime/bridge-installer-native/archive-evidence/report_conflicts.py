"""Compare reviewed bridge archive names to pinned, retained dpkg evidence only."""
import argparse
import json
import lzma
import os
import re
import sys
import tarfile

import inspect_deb as archive

MAX_SNAPSHOT = 4 << 20
MAX_ROWS = 24000
MAX_FINDINGS = 1024
SECTIONS = ("status", "ownership", "diversions", "statoverride", "conffiles")
ACTIVE = {"installed", "triggers-awaited", "triggers-pending", "unpacked",
          "half-configured", "half-installed", "config-files", "not-installed"}
HASH = re.compile(r"[0-9a-f]{64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.\-]{1,127}")
ARCH = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
VERSION = re.compile(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~\-]{0,78}")


def require(ok):
    if not ok:
        raise ValueError("unsupported or ambiguous retained dpkg evidence")


def unique(pairs):
    out = {}
    for name, value in pairs:
        require(name not in out)
        out[name] = value
    return out


def reject_constant(_):
    raise ValueError("non-JSON constant")


def schema(obj, expected):
    require(type(obj) is dict and obj.keys() == set(expected))


def atom(value, pattern):
    require(type(value) is str and pattern.fullmatch(value))
    return value


def pin(value):
    atom(value, HASH)
    require(value != "0" * 64)
    return value


def path(value):
    require(type(value) is str and 1 < len(value) <= 256 and value.startswith("/"))
    require(archive.path(value[1:]) == value[1:])
    return value


def package(row):
    return (atom(row["package"], PACKAGE), atom(row["architecture"], ARCH))


def load_snapshot(fd, size, digest):
    require(type(size) is int and 0 < size <= MAX_SNAPSHOT)
    raw = archive.held_exact_bytes(fd, size, pin(digest))
    snap = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    schema(snap, ("schema", *SECTIONS))
    require(snap["schema"] == "garm-retained-dpkg-path-evidence/v1")
    total = 0
    for section in SECTIONS:
        rows = snap[section]
        if rows is not None:
            require(type(rows) is list)
            total += len(rows)
            require(total <= MAX_ROWS)
    return snap


def parents(name):
    return [name[:i] for i, ch in enumerate(name) if ch == "/" and i]


def overlap_factory(incoming):
    descendants = set()
    for name in incoming:
        descendants.update(parents(name))
    offered_files = {name for name, item in incoming.items() if item["type"] == "file"}

    def overlap(name, *, include_ancestor):
        if name in incoming:
            return "exact"
        if any(p in offered_files for p in parents(name)):
            return "under-incoming-file"
        if include_ancestor and name in descendants:
            return "incoming-descendant"
        return None
    return overlap


def compare(facts, snap, digest):
    incoming = {item["path"]: item for item in facts["payload"]}
    overlap = overlap_factory(incoming)
    candidate = (facts["package"], facts["architecture"])
    findings = []
    count = 0
    states = {}

    def hit(kind, name, relation, **detail):
        nonlocal count
        count += 1
        if len(findings) < MAX_FINDINGS:
            findings.append(dict(kind=kind, path=name, relation=relation, **detail))

    for row in snap["status"] or ():
        schema(row, ("package", "architecture", "state", "version"))
        ident = package(row)
        state = row["state"]
        require(type(state) is str and state in ACTIVE and ident not in states)
        if row["version"] is None:
            require(state == "not-installed")
        else:
            atom(row["version"], VERSION)
        states[ident] = (state, row["version"])

    uncertain_owners = False
    for section in SECTIONS[1:]:
        seen = set()
        for row in snap[section] or ():
            if section == "ownership":
                schema(row, ("path", "package", "architecture"))
                ident, name = package(row), path(row["path"])
                key = name, ident
                state, _ = states.get(ident, (None, None))
                if state not in {"installed", "triggers-awaited", "triggers-pending"}:
                    uncertain_owners = True
                relation = overlap(name, include_ancestor=False)
                if relation:
                    kind = ("recorded-directory-overlap" if relation == "exact" and
                            incoming[name]["type"] == "directory" else
                            "same-package-recorded-overlap" if ident == candidate else
                            "other-package-recorded-overlap")
                    hit(kind, name, relation, package=ident[0], architecture=ident[1], package_state=state)
            elif section == "diversions":
                schema(row, ("path", "destination", "package"))
                name, dest = path(row["path"]), path(row["destination"])
                require(name != dest)
                if row["package"] is not None:
                    atom(row["package"], PACKAGE)
                key = name
                for side, related in (("source", name), ("destination", dest)):
                    relation = overlap(related, include_ancestor=True)
                    if relation:
                        hit("recorded-diversion", related, relation, side=side, other_path=dest if side == "source" else name)
            elif section == "statoverride":
                schema(row, ("path",))
                name = key = path(row["path"])
                relation = overlap(name, include_ancestor=True)
                if relation:
                    hit("recorded-statoverride", name, relation)
            else:
                schema(row, ("path", "package", "architecture", "recorded_sha256", "observed_sha256"))
                ident, name = package(row), path(row["path"])
                key = name, ident
                old, captured = row["recorded_sha256"], row["observed_sha256"]
                for value in (old, captured):
                    if value is not None:
                        pin(value)
                relation = overlap(name, include_ancestor=True)
                if relation:
                    item = incoming.get(name, {})
                    compare_state = ("unknown" if old is None or captured is None else
                                     "matches-retained-baseline" if old == captured else "differs-from-retained-baseline")
                    incoming_state = ("unknown" if captured is None or item.get("type") != "file" else
                                      "matches" if item["sha256"] == captured else "differs")
                    hit("recorded-conffile", name, relation, package=ident[0], architecture=ident[1],
                        captured_vs_baseline=compare_state, captured_vs_incoming=incoming_state)
            require(key not in seen)
            seen.add(key)

    recorded = states.get(candidate)
    missing = [section for section in SECTIONS if snap[section] is None]
    return {
        "schema": "garm-bridge-deb-retained-conflict-evidence/v1",
        "archive_sha256": facts["archive_sha256"], "retained_snapshot_sha256": digest,
        "package": candidate[0], "architecture": candidate[1], "incoming_version": facts["version"],
        "target_package_status": (None if recorded is None else {"state": recorded[0], "version": recorded[1]}),
        "missing_sections": missing, "ownership_state_uncertain": uncertain_owners,
        "observed_lexical_hits": count, "findings_truncated": count > MAX_FINDINGS,
        "findings": sorted(findings, key=lambda row: (row["path"], row["kind"], row["relation"],
                                                     row.get("package", ""), row.get("architecture", ""),
                                                     row.get("side", ""), row.get("other_path", ""))),
        "target_freshness_verified": False, "snapshot_coverage_verified": False,
        "host_effects_resolved": False, "installation_authorized": False,
    }


def held(pathname):
    return os.fdopen(os.open(pathname, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK), "rb")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive")
    p.add_argument("--sha256", required=True)
    p.add_argument("--size", required=True, type=int)
    p.add_argument("--version", required=True)
    p.add_argument("--retained-snapshot", required=True)
    p.add_argument("--snapshot-sha256", required=True)
    p.add_argument("--snapshot-size", required=True, type=int)
    a = p.parse_args()
    try:
        with held(a.archive) as f:
            facts = archive.inspect(f.fileno(), expected_size=a.size, expected_sha256=a.sha256,
                                    expected_version=a.version)
        with held(a.retained_snapshot) as f:
            snap = load_snapshot(f.fileno(), a.snapshot_size, a.snapshot_sha256)
        report = compare(facts, snap, a.snapshot_sha256)
    except (OSError, ValueError, EOFError, RecursionError, lzma.LZMAError, tarfile.TarError):
        print("No conflict evidence: exact supported archive or retained snapshot unavailable.", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
