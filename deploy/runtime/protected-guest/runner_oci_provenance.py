"""Dormant structural check of held, original Runner OCI bytes.

A trusted caller must already have an independently verified GitHub attestation
for the exact index. This module cannot authenticate a pin or issue provenance.
It selects only linux/amd64, measures encoded layers, and never imports, unpacks,
downloads, or qualifies a runnable artifact.
"""
from contextlib import ExitStack
from dataclasses import dataclass, field
import fcntl
import hashlib
import hmac
import json
import os
import re
import stat
import time

import preflight_artifacts as held


SUBJECT = "ghcr.io/actions/actions-runner"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER_TYPES = frozenset({
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
})
REF_TYPE = "vnd.docker.reference.type"
REF_DIGEST = "vnd.docker.reference.digest"
MAX_META = 256 << 10
MAX_INDEX_CHILDREN = 8
MAX_LAYERS = 64
MAX_LAYER_BYTES = 512 << 20
MAX_CLOSURE_BYTES = 2 << 30
WALL_SECONDS = 90
SHA256 = re.compile(r"sha256:[0-9a-f]{64}\Z", re.ASCII)
ERROR = "held Runner OCI closure refused"


@dataclass(frozen=True, slots=True)
class OCIIndexAttestationPin:
    """Facts transported by an already trusted caller, not an authenticated object."""

    subject: str
    index_digest: str
    index_size: int
    bundle_digest: str


@dataclass(frozen=True, slots=True)
class Descriptor:
    media_type: str
    digest: str
    size: int


@dataclass(frozen=True, slots=True)
class StructuralOCIClosure:
    """Measured selected encoded bytes only; neither vendor nor runtime authority."""

    index: Descriptor
    manifest: Descriptor
    config: Descriptor
    layers: tuple[Descriptor, ...]
    platform: str = field(default="linux/amd64", init=False)
    deployment_authority: str = field(default="none", init=False)


def _need(ok):
    if not ok:
        raise ValueError(ERROR)


def _digest(value):
    return type(value) is str and bool(SHA256.fullmatch(value)) and value[7:] != "0" * 64


def _size(value, cap):
    return type(value) is int and 0 < value <= cap


def _object(value, required, optional=frozenset()):
    _need(type(value) is dict and required <= set(value) <= required | optional)


def _no_constant(_):
    raise ValueError(ERROR)


def _json(raw):
    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=held.unique_pairs,
                      parse_constant=_no_constant)


def _annotations(record):
    values = record.get("annotations", {})
    _need(type(values) is dict and len(values) <= 64 and
          all(type(k) is str and 0 < len(k) <= 160 and type(v) is str and len(v) <= 2048
              for k, v in values.items()))
    return values


def _descriptor(raw, media_types, limit, *, platform=False):
    keys = {"mediaType", "digest", "size"}
    _object(raw, keys | ({"platform"} if platform else set()), {"annotations"})
    _need(type(raw["mediaType"]) is str and raw["mediaType"] in media_types and
          _digest(raw["digest"]) and _size(raw["size"], limit))
    _annotations(raw)
    return Descriptor(raw["mediaType"], raw["digest"], raw["size"])


def _index(raw):
    _object(raw, {"schemaVersion", "mediaType", "manifests"}, {"annotations"})
    _need(type(raw["schemaVersion"]) is int and raw["schemaVersion"] == 2 and
          raw["mediaType"] == OCI_INDEX)
    _annotations(raw)
    rows = raw["manifests"]
    _need(type(rows) is list and 1 <= len(rows) <= MAX_INDEX_CHILDREN)
    selected = None
    seen = set()
    runnable = {}
    attestations = set()
    for row in rows:
        desc = _descriptor(row, {OCI_MANIFEST}, MAX_META, platform=True)
        _need(desc.digest not in seen)
        seen.add(desc.digest)
        annotations = _annotations(row)
        platform = row["platform"]
        _object(platform, {"os", "architecture"}, {"variant"})
        os_name, arch = platform["os"], platform["architecture"]
        if (os_name, arch) == ("unknown", "unknown"):
            # BuildKit metadata is never a runnable platform or a substitute signature.
            _need(set(platform) == {"os", "architecture"} and
                  annotations.get(REF_TYPE) == "attestation-manifest" and
                  _digest(annotations.get(REF_DIGEST)) and
                  annotations[REF_DIGEST] not in attestations)
            attestations.add(annotations[REF_DIGEST])
            continue
        _need(os_name == "linux" and arch in ("amd64", "arm64") and
              (arch == "arm64" and platform.get("variant") == "v8" or "variant" not in platform) and
              REF_TYPE not in annotations and REF_DIGEST not in annotations and arch not in runnable)
        runnable[arch] = desc.digest
        if arch == "amd64":
            selected = desc
    _need(selected is not None and attestations <= set(runnable.values()))
    return selected


def _manifest(raw):
    _object(raw, {"schemaVersion", "mediaType", "config", "layers"}, {"annotations"})
    _need(type(raw["schemaVersion"]) is int and raw["schemaVersion"] == 2 and
          raw["mediaType"] == OCI_MANIFEST)
    _annotations(raw)
    config = _descriptor(raw["config"], {OCI_CONFIG}, MAX_META)
    layers = raw["layers"]
    _need(type(layers) is list and 1 <= len(layers) <= MAX_LAYERS)
    layers = tuple(_descriptor(layer, LAYER_TYPES, MAX_LAYER_BYTES) for layer in layers)
    # A repeated layer may legitimately use an identical descriptor, but not
    # a different media type or extent for the same content-addressed digest.
    bindings = {config.digest: config}
    for layer in layers:
        _need(bindings.setdefault(layer.digest, layer) == layer)
    return config, layers


def _config(raw, layers):
    _need(type(raw) is dict and raw.get("os") == "linux" and
          raw.get("architecture") == "amd64" and "variant" not in raw)
    rootfs = raw.get("rootfs")
    _object(rootfs, {"type", "diff_ids"})
    diff_ids = rootfs["diff_ids"]
    # DiffIDs identify the uncompressed sequence. This source slice never
    # decompresses to prove them or claims those bytes were used by a runtime.
    _need(rootfs["type"] == "layers" and type(diff_ids) is list and
          len(diff_ids) == len(layers) and all(_digest(digest) for digest in diff_ids))


def _immutable_identity(fd):
    before = os.fstat(fd)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    _need(stat.S_ISREG(before.st_mode) and not before.st_mode & 0o7000 and
          flags & os.O_ACCMODE == os.O_RDONLY and not flags & getattr(os, "O_PATH", 0))
    if not os.fstatvfs(fd).f_flag & os.ST_RDONLY:
        # An ordinary writable filesystem is not a qualified staging input.
        # A sealed copy is immutable even if another process holds a writable FD.
        required = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        _need(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required == required)
    return held._identity(fd)


def _measure(fd, desc, deadline, *, metadata=False):
    before = _immutable_identity(fd)
    _need(before[2] == desc.size)
    digest = hashlib.sha256()
    body = bytearray() if metadata else None

    def consume(data):
        digest.update(data)
        if body is not None:
            body.extend(data)

    held._read_extent(fd, consume, exact=desc.size, maximum=desc.size, deadline=deadline)
    _need(hmac.compare_digest("sha256:" + digest.hexdigest(), desc.digest) and
          _immutable_identity(fd) == before)
    return (None if body is None else _json(body)), before


def _check_held_oci_closure(pin, *, index_fd, manifest_fd, config_fd, layer_fds):
    """Use a trusted pin and immutable held input only; never read bundle or registry.

    All file descriptors remain caller-owned. A protected read-only mount must
    have independent immutable acquisition custody: a flag and fstat checks
    here are not a proof that the mount cannot be replaced. A caller requiring
    a real wall limit must also own teardown for blocked kernel reads.
    """
    try:
        _need(type(pin) is OCIIndexAttestationPin and type(pin.subject) is str and pin.subject == SUBJECT and
              _digest(pin.index_digest) and _size(pin.index_size, MAX_META) and
              _digest(pin.bundle_digest) and pin.bundle_digest != pin.index_digest)
        _need(type(layer_fds) is tuple and 1 <= len(layer_fds) <= MAX_LAYERS)
        inputs = (index_fd, manifest_fd, config_fd, *layer_fds)
        _need(all(type(fd) is int and 3 <= fd < 1 << 31 for fd in inputs))
        deadline = time.monotonic() + WALL_SECONDS
        with ExitStack() as custody:
            active = []
            for fd in inputs:
                held._check_clock(deadline)
                dup = os.dup(fd)
                custody.callback(os.close, dup)
                active.append(dup)
            original = Descriptor(OCI_INDEX, pin.index_digest, pin.index_size)
            index, index_id = _measure(active[0], original, deadline, metadata=True)
            manifest = _index(index)
            content, manifest_id = _measure(active[1], manifest, deadline, metadata=True)
            config, layers = _manifest(content)
            _need(len(layers) == len(layer_fds) and
                  original.size + manifest.size + config.size + sum(layer.size for layer in layers)
                  <= MAX_CLOSURE_BYTES)
            config_data, config_id = _measure(active[2], config, deadline, metadata=True)
            _config(config_data, layers)
            observed = [index_id, manifest_id, config_id]
            for fd, layer in zip(active[3:], layers):
                _, identity = _measure(fd, layer, deadline)
                observed.append(identity)
            _need([_immutable_identity(fd) for fd in active] == observed)
            held._check_clock(deadline)
            return StructuralOCIClosure(original, manifest, config, layers)
    except (AttributeError, IndexError, KeyError, OSError, OverflowError, RecursionError, TypeError,
            ValueError):
        raise ValueError(ERROR) from None
