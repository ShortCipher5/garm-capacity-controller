"""Render exact managed image build inputs, without building or deploying.

Use only the two reported targets. The four supplied digests must already be
reviewed for linux/amd64; this program checks their syntax, not their contents
or provenance. It neither trusts historical candidates nor verifies outputs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


PLATFORM = "linux/amd64"
TARGETS = ("gateway", "stock-ingress")
SOURCE_SHA256 = "02d1a4533f6381b93df70bcc7a646bd646e00def181171fa3634186d0c2a4d19"
ANCHORS = {
    "frontend": ("# syntax=docker/dockerfile:1", "# syntax=docker.io/docker/dockerfile@{}"),
    "node": (
        "FROM node:22.23.4-bookworm-slim AS web-build",
        "FROM --platform=linux/amd64 docker.io/library/node@{} AS web-build",
    ),
    "go": (
        "FROM golang:1.26.11-bookworm AS go-build",
        "FROM --platform=linux/amd64 docker.io/library/golang@{} AS go-build",
    ),
    "debian": (
        "FROM debian:bookworm-slim AS runtime-base",
        "FROM --platform=linux/amd64 docker.io/library/debian@{} AS runtime-base",
    ),
}
MAX_BYTES = 16384
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def render(source, pins, platform):
    if platform != PLATFORM:
        raise ValueError("unsupported platform")
    if (type(source) is not bytes or len(source) > MAX_BYTES
            or hashlib.sha256(source).hexdigest() != SOURCE_SHA256):
        raise ValueError("Dockerfile bytes differ from the reviewed source")
    if (type(pins) is not dict or set(pins) != set(ANCHORS)
            or any(type(value) is not str or DIGEST.fullmatch(value) is None
                   for value in pins.values())):
        raise ValueError("four explicit canonical SHA-256 pins required")
    lines = source.decode("utf-8").split("\n")
    for name, (anchor, replacement) in ANCHORS.items():
        if lines.count(anchor) != 1:
            raise ValueError("missing or duplicate reviewed anchor: " + name)
        lines[lines.index(anchor)] = replacement.format(pins[name])
    rendered = "\n".join(lines).encode("utf-8")
    return rendered, {
        "source_sha256": SOURCE_SHA256,
        "rendered_sha256": hashlib.sha256(rendered).hexdigest(),
        "platform": PLATFORM,
        "targets": TARGETS,
        "input_digests": dict(pins),
    }


class StoreOnce(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("duplicate option: " + option_string)
        setattr(namespace, self.dest, value)


def read_tracked_recipe(path):
    # Fail closed on FIFOs, symlinks and unexpected file changes; never
    # wait on a non-file reader while preparing a build input.
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_BYTES:
            raise ValueError("Dockerfile must be a bounded regular file")
        source = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        if (len(source) != before.st_size
                or (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError("Dockerfile changed during read")
        return source


def main():
    parser = argparse.ArgumentParser(
        description="Render a reviewed build-only recipe on stdout and checksums on stderr.",
    )
    parser.add_argument("dockerfile", type=Path)
    parser.add_argument("--platform", required=True, choices=[PLATFORM], action=StoreOnce)
    for name in ANCHORS:
        parser.add_argument("--" + name, required=True, action=StoreOnce)
    args = parser.parse_args()
    try:
        rendered, report = render(
            read_tracked_recipe(args.dockerfile),
            {name: getattr(args, name) for name in ANCHORS},
            args.platform,
        )
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Refused: {exc}\n")
    sys.stdout.buffer.write(rendered)
    print(json.dumps(report, sort_keys=True), file=sys.stderr)


if __name__ == "__main__":
    main()
