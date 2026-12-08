"""Compare supplied ELF observations to independent pins without reading executables."""
import re

APPHOST = "/opt/actions-runner/bin/Runner.Listener"
MACHINE = "ELF64 little-endian x86-64"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def shape(item, keys):
    return type(item) is dict and set(item) == set(keys.split())


def matches(regex, value):
    return type(value) is str and re.fullmatch(regex, value) is not None


def guest_path(value):
    return (matches(r"/[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*", value)
            and len(value) <= 240 and not {".", ".."}.intersection(value.split("/")))


def soname(value):
    return matches(r"[A-Za-z0-9_.+-]{1,128}", value) and value not in (".", "..")


def bounded(value, maximum):
    return type(value) is list and len(value) <= maximum


def inspect_report(report, approval):
    """Use trusted caller-parsed objects. Does not authenticate report content."""
    require(shape(approval, "interpreter libraries edges dynamic_seeds")
            and guest_path(approval["interpreter"]), "invalid approval")
    require(bounded(approval["libraries"], 256) and bounded(approval["edges"], 2048)
            and bounded(approval["dynamic_seeds"], 64), "invalid approval bounds")
    loader = approval["interpreter"]
    libraries, mapping = {}, {}
    for item in approval["libraries"]:
        require(shape(item, "path sha256") and guest_path(item["path"])
                and matches(r"[a-f0-9]{64}", item["sha256"])
                and item["path"] not in libraries, "invalid library pin")
        libraries[item["path"]] = item["sha256"]
    require(APPHOST in libraries and loader in libraries and loader != APPHOST, "missing apphost/loader pin")
    dynamic = approval["dynamic_seeds"]
    require(all(guest_path(p) and p in libraries for p in dynamic) and len(set(dynamic)) == len(dynamic),
            "invalid dynamic seed inventory")
    for item in approval["edges"]:
        require(shape(item, "source soname target") and guest_path(item["source"]) and guest_path(item["target"])
                and item["source"] in libraries and item["target"] in libraries
                and item["target"] != APPHOST and soname(item["soname"]), "invalid approved edge")
        per_source = mapping.setdefault(item["source"], {})
        require(item["soname"] not in per_source, "ambiguous approved edge")
        per_source[item["soname"]] = item["target"]
    require(shape(report, "nodes") and bounded(report["nodes"], 256), "invalid supplied report")
    observed = set()
    for node in report["nodes"]:
        require(shape(node, "path sha256 machine interp rpath runpath needed")
                and guest_path(node["path"]) and node["path"] not in observed
                and node["path"] in libraries and node["sha256"] == libraries[node["path"]]
                and node["machine"] == MACHINE, "unapproved or changed observation")
        path = node["path"]
        require(node["interp"] == (loader if path == APPHOST else None), "interpreter differs")
        require(node["rpath"] is None and node["runpath"] is None, "unmodeled loader rule")
        needed = node["needed"]
        require(bounded(needed, 128) and all(soname(s) for s in needed)
                and len(set(needed)) == len(needed)
                and set(needed) == set(mapping.get(path, {})), "DT_NEEDED differs from approval")
        observed.add(path)
    pending, reached = [APPHOST, loader], set()
    while pending:
        path = pending.pop()
        if path not in reached:
            require(path in observed, "missing static dependency observation")
            reached.add(path)
            pending.extend(mapping.get(path, {}).values())
    require(observed == reached and set(mapping) <= reached, "extra static observation or mapping")
    return {"status": "static_diagnostic_only_unqualified", "static_nodes": sorted(reached),
            "dynamic_seeds": sorted(dynamic), "dynamic_closure": False,
            "artifact_bytes_verified": False, "symbol_versions_verified": False, "boot_qualified": False}
