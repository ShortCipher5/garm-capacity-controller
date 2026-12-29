"""Offline inventory of an exported executable and its reviewed build inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build_inventory(binary, expected, revision, bases, version_info, embedded, web=None):
    if not re.fullmatch("[a-f0-9]{40}", revision) or digest(binary) != expected:
        raise ValueError("invalid source revision or executable digest")
    if not bases or not all(re.fullmatch(r"[a-z0-9./_-]+@sha256:[0-9a-f]{64}", v)
                            for v in bases.values()):
        raise ValueError("unresolved base image")
    components = {}
    for line in version_info.splitlines():
        fields = line.strip().split()
        if fields[:1] == ["=>"]:
            raise ValueError("unreviewed module replacement")
        if fields[:1] == ["dep"]:
            components["go/" + fields[1]] = " ".join(fields[2:])
        elif fields[:1] == ["path"] and (fields[1].endswith("/cmd/" + binary.name)
                or binary.name == "writercustodian" and fields[1].endswith("/qualification/writercustodian")
                or binary.name == "ancillary-proof" and fields[1].endswith("/ancillary-proof")):
            components["target"] = fields[1]
        elif fields[:1] == ["build"] and fields[1].startswith("CGO_ENABLED="):
            components["cgo"] = fields[1].split("=")[1]
    if "target" not in components or "cgo" not in components:
        raise ValueError("wrong executable or missing build information")
    components["toolchain"] = version_info.splitlines()[0].split()[-1]
    for path in embedded:
        components["embedded/" + path.as_posix()] = digest(path)
    for name, ref in bases.items():
        components["base/" + name] = ref
    if web:
        for name, pkg in web["packages"].items():
            if name:
                scope = "build" if pkg.get("dev") else "runtime-input"
                components[scope + "/" + name] = pkg["version"] + " " + pkg["integrity"]
    return dict(version=1, target=binary.name, sha256=expected,
                source=revision, components=components)


def compare(old, new):
    if old["version"] != new["version"] or old["target"] != new["target"]:
        raise ValueError("incompatible inventory")
    a, b = old["components"], new["components"]
    return {key: [a.get(key), b.get(key)] for key in sorted(a.keys() | b.keys())
            if a.get(key) != b.get(key)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("revision")
    parser.add_argument("bases", type=Path)
    parser.add_argument("--metadata", type=Path)
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    if not re.fullmatch("(?:capacity|garm)-[a-z0-9-]+|writercustodian|ancillary-proof", args.binary.name):
        parser.error("expected capacity executable")
    info = subprocess.check_output(["go", "version", "-m", str(args.binary)], text=True)
    # Use the package graph of the reviewed checkout with the same build flags.
    package = "./cmd/" + args.binary.name
    if args.binary.name == "writercustodian":
        package = "./qualification/writercustodian"
    listing = "" if args.binary.name == "ancillary-proof" else subprocess.check_output([
        "go", "list", "-deps", "-f",
        "{{if .Module}}{{if .Module.Main}}{{range .EmbedFiles}}{{$.Dir}}/{{.}}{{println}}{{end}}{{end}}{{end}}",
        package], text=True)
    files = [Path(line).relative_to(Path.cwd()) for line in listing.splitlines() if line]
    web = None
    if args.binary.name == "capacity-gateway" and (not args.metadata or (args.metadata / "assets").exists()):
        web = json.loads(Path("web/package-lock.json").read_text())
    report = build_inventory(args.binary, args.sha256, args.revision,
                             json.loads(args.bases.read_text()), info, files, web)
    if args.metadata:
        from package_components import enrich
        enrich(report, args.binary, args.metadata)
    if args.previous:
        report["changes"] = compare(json.loads(args.previous.read_text()), report)
    print(json.dumps(report, sort_keys=True, indent=2))
