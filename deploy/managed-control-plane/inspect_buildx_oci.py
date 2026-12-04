"""Inspect a local Buildx OCI tar for upload only; never extract members."""
import argparse
import hashlib
import json
import os
import re
import stat
import tarfile

MAX_ARCHIVE = 2 * 1024**3
MAX_JSON = 1024**2
MAX_MEMBERS = 256
PATH_ENV = ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
HEX = r"[0-9a-f]{64}"
ROLES = {
    "gateway": ("65532:65532", ["/usr/local/bin/capacity-gateway"],
                ["-config", "/run/capacity-private/gateway.local.json"]),
    "stock-ingress": ("65531:65531", [], []),
}


def require(ok):
    if not ok:
        raise ValueError("invalid managed OCI upload archive")


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def unsupported_constant(_):
    raise ValueError("nonstandard JSON constant")


def check_physical_records(stream, size):
    # Reject extension headers before tarfile can allocate their payloads.
    # Buildx paths fit USTAR; no extended names or sparse records are needed.
    offset = 0
    count = 0
    while offset < size:
        stream.seek(offset)
        header = stream.read(512)
        require(len(header) == 512)
        if not any(header):
            require(1024 <= size - offset <= 10240)
            require(not any(stream.read(size - offset - 512)))
            stream.seek(0)
            return
        count += 1
        require(count <= MAX_MEMBERS and header[156:157] in (b"0", b"\x00", b"5"))
        require(header[257:265] == b"ustar\x0000" and not any(header[345:500]))
        raw = header[124:136].strip(b"\x00 ")
        require(not raw or re.fullmatch(b"[0-7]+", raw))
        length = int(raw or b"0", 8)
        require(length <= MAX_ARCHIVE and (header[156:157] != b"5" or not length))
        offset += 512 + (length + 511) // 512 * 512
    require(False)


def inspect_archive(path, target):
    require(target in ROLES)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_ARCHIVE)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        check_physical_records(stream, before.st_size)
        with tarfile.open(fileobj=stream, mode="r:") as archive:
            records = {}
            dirs = set()
            for entry in archive:
                name = entry.name
                require(len(records) + len(dirs) < MAX_MEMBERS)
                require(not entry.pax_headers and not entry.issparse())
                require(name not in records and name not in dirs)
                if entry.isdir():
                    require(name in {"blobs", "blobs/sha256"} and entry.size == 0)
                    dirs.add(name)
                    continue
                require(entry.isfile() and 0 < entry.size <= MAX_ARCHIVE)
                require(name in {"oci-layout", "index.json"} or
                        re.fullmatch("blobs/sha256/" + HEX, name))
                records[name] = entry
            stream.seek(archive.offset)
            tail = stream.read(10241)
            require(1024 <= len(tail) <= 10240 and not any(tail))

            def metadata(name, expected=None):
                item = records.get(name)
                require(item is not None and item.size <= MAX_JSON)
                with archive.extractfile(item) as blob:
                    data = blob.read(MAX_JSON + 1)
                require(len(data) == item.size)
                if expected is not None:
                    require(hashlib.sha256(data).hexdigest() == expected)
                data = json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                                  parse_constant=unsupported_constant)
                require(type(data) is dict)
                return data

            def descriptor(value, media_type, allow_platform=False):
                fields = {"mediaType", "size", "digest"}
                require(type(value) is dict and fields <= value.keys() and
                        value.keys() <= fields | {"annotations"} | ({"platform"} if allow_platform else set()))
                notes = value.get("annotations", {})
                require(type(notes) is dict and
                        all(type(note) is str for note in notes.values()))
                require(value["mediaType"] == media_type and
                        type(value["digest"]) is str and
                        re.fullmatch("sha256:" + HEX, value["digest"]))
                name = "blobs/sha256/" + value["digest"][7:]
                require(type(value["size"]) is int and name in records and
                        records[name].size == value["size"])
                if "platform" in value:
                    p = value["platform"]
                    require(type(p) is dict and p.get("os") == "linux" and
                            p.get("architecture") == "amd64" and
                            p.get("variant", "") in ("", "v1") and
                            p.keys() <= {"os", "architecture", "variant"})
                return name

            require(metadata("oci-layout") == {"imageLayoutVersion": "1.0.0"})
            index = metadata("index.json")
            require(index.keys() <= {"schemaVersion", "mediaType", "manifests", "annotations"} and
                    type(index.get("schemaVersion")) is int and index["schemaVersion"] == 2 and
                    index.get("mediaType", INDEX) == INDEX)
            roots = index.get("manifests")
            require(type(roots) is list and len(roots) == 1)
            manifest_name = descriptor(roots[0], MANIFEST, allow_platform=True)
            manifest = metadata(manifest_name, roots[0]["digest"][7:])
            require(manifest.keys() <= {"schemaVersion", "mediaType", "config", "layers", "annotations"} and
                    type(manifest.get("schemaVersion")) is int and manifest["schemaVersion"] == 2 and
                    manifest.get("mediaType", MANIFEST) == MANIFEST)
            cfg_name = descriptor(manifest.get("config"), CONFIG)
            config = metadata(cfg_name, manifest["config"]["digest"][7:])
            require(config.get("os") == "linux" and config.get("architecture") == "amd64" and
                    config.get("variant", "") in ("", "v1"))
            runtime = config.get("config")
            user, entrypoint, command = ROLES[target]
            require(type(runtime) is dict and runtime.get("User") == user and
                    runtime.get("WorkingDir") == "/" and
                    runtime.get("Env") == PATH_ENV and
                    runtime.get("OnBuild") in (None, []) and
                    (runtime.get("Entrypoint") if entrypoint else (runtime.get("Entrypoint") if runtime.get("Entrypoint") is not None else [])) == entrypoint and
                    (runtime.get("Cmd") if command else (runtime.get("Cmd") if runtime.get("Cmd") is not None else [])) == command)
            layers = manifest.get("layers")
            require(type(layers) is list and 0 < len(layers) <= MAX_MEMBERS)
            rootfs = config.get("rootfs")
            require(type(rootfs) is dict and rootfs.keys() == {"type", "diff_ids"} and
                    rootfs["type"] == "layers")
            diffs = rootfs["diff_ids"]
            require(type(diffs) is list and len(diffs) == len(layers) and
                    all(type(diff) is str and re.fullmatch("sha256:" + HEX, diff) for diff in diffs))
            layer_names = set()
            for layer in layers:
                name = descriptor(layer, LAYER)
                require(name not in layer_names)
                layer_names.add(name)
                with archive.extractfile(records[name]) as blob:
                    prefix = blob.read(3)
                    require(prefix == b"\x1f\x8b\x08")
                    checksum = hashlib.sha256(prefix)
                    hashed = len(prefix)
                    while hashed < layer["size"]:
                        block = blob.read(min(1024**2, layer["size"] - hashed))
                        require(block)
                        checksum.update(block)
                        hashed += len(block)
                    require(checksum.hexdigest() == layer["digest"][7:])
            require(set(records) == {"oci-layout", "index.json", manifest_name, cfg_name} | layer_names)
        after = os.fstat(fd)
        require(all(getattr(before, field) == getattr(after, field) for field in
                    ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")))
    return {"target": target, "platform": "linux/amd64", "bytes": before.st_size,
            "archive_sha256": digest, "manifest_digest": roots[0]["digest"],
            "config_digest": manifest["config"]["digest"],
            "deployment_authorized": False, "compressed_layer_digests_verified": True,
            "layer_content_verified": False, "diffids_verified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--target", required=True, choices=sorted(ROLES))
    args = parser.parse_args()
    try:
        print(json.dumps(inspect_archive(args.archive, args.target), sort_keys=True))
    except (OSError, ValueError, tarfile.TarError, RecursionError):
        parser.exit(1, "Managed OCI upload preflight refused\n")


if __name__ == "__main__":
    main()
