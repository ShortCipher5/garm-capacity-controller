"""Opt-in offline DiffID verification of a previously measured OCI closure.

The caller must independently authenticate the OCI pin and obtain the closure
from the encoded-byte checker. This module rechecks the held config and layer
bytes against that closure; it cannot authenticate a fabricated closure, check
tar semantics, or authorize deployment. No callers are enabled here.
"""
from contextlib import ExitStack
import hashlib
import hmac
import os
import time
import zlib

import runner_oci_provenance as oci


MAX_LAYER_OUTPUT = 1 << 30
MAX_TOTAL_OUTPUT = 4 << 30
CHUNK_OUTPUT = 128 << 10
ERROR = "held Runner OCI DiffIDs refused"


def _measure_layer(fd, descriptor, expected, limit, deadline):
    before = oci._immutable_identity(fd)
    oci._need(before[2] == descriptor.size)
    encoded, decoded = hashlib.sha256(), hashlib.sha256()
    inflater = (zlib.decompressobj(16 + zlib.MAX_WBITS)
                if descriptor.media_type.endswith("+gzip") else None)
    total = 0

    def output(data):
        nonlocal total
        total += len(data)
        oci._need(total <= limit)
        decoded.update(data)

    def consume(data):
        encoded.update(data)
        if inflater is None:
            output(data)
            return
        while True:
            oci.held._check_clock(deadline)
            oci._need(not inflater.eof)
            extent = min(CHUNK_OUTPUT, limit - total + 1)
            chunk = inflater.decompress(data, extent)
            output(chunk)
            oci._need(not inflater.unused_data)
            data = inflater.unconsumed_tail
            if inflater.eof:
                oci._need(not data)
                return
            if not data and len(chunk) < extent:
                return

    oci.held._read_extent(fd, consume, exact=descriptor.size,
                          maximum=descriptor.size, deadline=deadline)
    oci._need((inflater is None or inflater.eof) and total > 0 and
              hmac.compare_digest("sha256:" + encoded.hexdigest(), descriptor.digest) and
              hmac.compare_digest("sha256:" + decoded.hexdigest(), expected) and
              oci._immutable_identity(fd) == before)
    return total, before


def check_held_diff_ids(closure, *, config_fd, layer_fds):
    """Return ordered verified DiffIDs or raise ValueError; FDs stay caller-owned.

    The monotonic budget is checked between bounded operations; blocked kernel
    I/O still requires externally supervised teardown.
    """
    try:
        oci._need(type(closure) is oci.StructuralOCIClosure and
                  type(closure.layers) is tuple and type(layer_fds) is tuple and
                  len(closure.layers) == len(layer_fds) and
                  1 <= len(layer_fds) <= oci.MAX_LAYERS)
        descriptors = (closure.config, *closure.layers)
        inputs = (config_fd, *layer_fds)
        for idx, (desc, fd) in enumerate(zip(descriptors, inputs)):
            oci._need(type(desc) is oci.Descriptor and type(desc.media_type) is str and
                      desc.media_type in (oci.LAYER_TYPES if idx else {oci.OCI_CONFIG}) and
                      oci._size(desc.size, oci.MAX_LAYER_BYTES if idx else oci.MAX_META) and
                      oci._digest(desc.digest) and type(fd) is int and 3 <= fd < 1 << 31)
        oci._need(sum(desc.size for desc in descriptors) <= oci.MAX_CLOSURE_BYTES)
        deadline = time.monotonic() + oci.WALL_SECONDS
        with ExitStack() as stack:
            live = []
            for fd in inputs:
                oci.held._check_clock(deadline)
                dup = os.dup(fd)
                stack.callback(os.close, dup)
                live.append(dup)
            cfg, cfg_identity = oci._measure(live[0], closure.config, deadline, metadata=True)
            oci._config(cfg, closure.layers)
            expected = tuple(cfg["rootfs"]["diff_ids"])
            identities = [cfg_identity]
            remaining = MAX_TOTAL_OUTPUT
            for fd, layer, digest in zip(live[1:], closure.layers, expected):
                size, identity = _measure_layer(fd, layer, digest,
                                                min(MAX_LAYER_OUTPUT, remaining), deadline)
                remaining -= size
                identities.append(identity)
            oci._need([oci._immutable_identity(fd) for fd in live] == identities)
            oci.held._check_clock(deadline)
            return expected
    except (AttributeError, IndexError, KeyError, OSError, OverflowError, RecursionError,
            TypeError, ValueError, zlib.error):
        raise ValueError(ERROR) from None
