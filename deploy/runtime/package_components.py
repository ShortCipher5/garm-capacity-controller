"""Static release metadata from exported files. Never load an artifact as code."""
import json
from pathlib import Path
import re
import subprocess

from release_inventory import digest


def add_web(components, assets, manifest, lock):
    files = {p.relative_to(assets).as_posix(): p for p in assets.rglob("*") if p.is_file()}
    if not manifest or set(manifest) != {key for key in files if key.endswith(".js")}:
        raise ValueError("incomplete chunk list")
    shipped = set()
    for name, path in files.items():
        sha = digest(path)
        components["asset/" + name] = sha
        if name in manifest:
            if sha != manifest[name]["sha256"]:
                raise ValueError("chunk digest mismatch")
            for package in manifest[name]["packages"]:
                item = lock["packages"][package]
                components["shipped/" + name + "/" + package] = item["version"] + " " + item["integrity"]
                shipped.add(package)
    if not {"node_modules/react", "node_modules/react-dom"} <= shipped:
        raise ValueError("missing framework attribution")


def add_os(components, status):
    for block in status.split("\n\n"):
        fields = dict(line.split(": ", 1) for line in block.splitlines()
                      if ": " in line and not line.startswith(" "))
        if fields.get("Status") == "install ok installed":
            components["os/" + fields["Package"] + "/" + fields["Architecture"]] = fields["Version"]
    if not any(key.startswith("os/libc6/") for key in components):
        raise ValueError("missing runtime package metadata")


def enrich(report, binary, directory):
    components = report["components"]
    dynamic = subprocess.check_output(["readelf", "-dW", str(binary)], text=True,
                                      env={"LC_ALL": "C"})
    for soname in re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic):
        components["needed/" + soname] = "ELF"
    if (directory / "status").exists():
        add_os(components, (directory / "status").read_text())
        report["image_id"] = (directory / "image").read_text().strip()
        if not re.fullmatch("sha256:[a-f0-9]{64}", report["image_id"]):
            raise ValueError("invalid image id")
    if (directory / "assets").exists():
        add_web(components, directory / "assets",
                json.loads((directory / "chunks.json").read_text()),
                json.loads(Path("web/package-lock.json").read_text()))
    return report
