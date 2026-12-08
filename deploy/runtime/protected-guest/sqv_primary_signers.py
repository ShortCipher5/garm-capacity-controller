"""Decode the reviewed v4-fingerprint stdout subset of Sequoia sqv 1.5.0."""

import re


_MAX_SIGNERS = 16
_LINE_BYTES = 41  # 40 uppercase hexadecimal ASCII characters and one LF
_PRIMARY = re.compile(rb"[0-9A-F]{40}\n")
_ZERO = b"0" * 40 + b"\n"


def parse_primary_signers(stdout: bytes) -> tuple[str, ...]:
    """Return sorted primary-fingerprint text, never signer authority.

    The exact tagged sqv implementation writes the sorted, deduplicated
    primary certificate fingerprints. This narrow contract only accepts
    40-digit v4 fingerprints; other formats require separate review. It does not prove
    process success, key identity, signature validity, or authorization.
    """
    if (type(stdout) is not bytes or not 0 < len(stdout) <= _MAX_SIGNERS * _LINE_BYTES
            or len(stdout) % _LINE_BYTES):
        raise ValueError("invalid signature stdout size or type")
    previous = b""
    fingerprints = []
    for offset in range(0, len(stdout), _LINE_BYTES):
        line = stdout[offset:offset + _LINE_BYTES]
        if line <= previous or line == _ZERO or not _PRIMARY.fullmatch(line):
            raise ValueError("invalid, duplicate or unordered primary fingerprint")
        previous = line
        fingerprints.append(line[:-1].decode("ascii"))
    return tuple(fingerprints)
