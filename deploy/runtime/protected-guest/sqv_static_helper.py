"""No-launch staging for an independently pinned static BWRAP candidate.

This is a deliberately narrow ELF64/Linux x86-64 ET_EXEC subset. It does not
qualify the currently documented packaged helper, which may have an ELF
interpreter. For a dynamic helper, independently pin and hold its launcher,
loader and exact DSO closure instead; do not use the host's ambient loader.
Digest/shape checks do not establish independent approval, helper behavior,
effective execution permissions, containment, or signature authority.
"""
from contextlib import contextmanager
from hashlib import sha256
import hmac
import re
import struct

from sqv_staging_fds import _sealed


_MAX_BYTES = 8 << 20
_MAX_SEGMENTS = 64
_ELF = struct.Struct("<16sHHIQQQIHHHHHH")
_PHDR = struct.Struct("<IIQQQQQQ")
_PIN = re.compile(r"[0-9a-f]{64}")
_PT_LOAD = 1
_PT_GNU_STACK = 0x6474E551
# Ignore no dependence-bearing segment: PT_INTERP, PT_DYNAMIC, PT_SHLIB,
# static PIE, and unrecognized extensions are deliberately unsupported.
_NONLOADER_SEGMENTS = {0, 4, 6, 7, 0x6474E550, _PT_GNU_STACK, 0x6474E552, 0x6474E553}
_UINT64_MAX = (1 << 64) - 1


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _validate_static_elf(raw):
    _require(len(raw) >= _ELF.size, "truncated static helper ELF header")
    (ident, kind, machine, version, entry, phoff, shoff, flags, ehsize, phentsize,
     phnum, shentsize, shnum, shstrndx) = _ELF.unpack_from(raw)
    _require(ident[:7] == b"\x7fELF\x02\x01\x01" and ident[7] in (0, 3)
             and ident[8:] == bytes(8) and kind == 2 and machine == 62
             and version == 1 and flags == 0 and ehsize == _ELF.size and entry != 0,
             "unsupported static helper ELF identity")
    _require(phoff >= ehsize and phentsize == _PHDR.size and 0 < phnum <= _MAX_SEGMENTS
             and phoff + phnum * phentsize <= len(raw), "invalid static helper program table")
    # No extended table encodings. A fully stripped executable may omit sections.
    _require((shoff == 0 and shnum == 0 and shstrndx == 0 and shentsize in (0, 64))
             or (shoff >= ehsize and shentsize == 64 and 0 < shnum < 0xff00
                 and shstrndx < shnum and shoff + shnum * shentsize <= len(raw)),
             "invalid static helper section table")

    loads = []
    stack_count = 0
    has_entry = False
    for index in range(phnum):
        kind, pf, offset, vaddr, _, filesz, memsz, align = _PHDR.unpack_from(raw, phoff + index * phentsize)
        _require(kind == _PT_LOAD or kind in _NONLOADER_SEGMENTS, "unsupported static helper segment")
        if kind == 0:
            continue
        _require(pf & ~7 == 0 and offset <= len(raw) and filesz <= len(raw) - offset
                 and vaddr + memsz <= _UINT64_MAX, "static helper segment outside bounds")
        if kind == _PT_GNU_STACK:
            stack_count += 1
            _require(pf & 1 == 0 and filesz == 0, "unsupported static helper stack")
        if kind != _PT_LOAD:
            continue
        _require(filesz <= memsz and memsz > 0 and pf & 3 != 3
                 and align >= 4096 and align & (align - 1) == 0
                 and offset % align == vaddr % align, "invalid static helper load segment")
        loads.append((vaddr, vaddr + memsz))
        has_entry |= bool(pf & 1 and vaddr <= entry < vaddr + filesz)

    _require(stack_count == 1 and has_entry and bool(loads), "missing static helper executable entry or stack")
    ordered = sorted(loads)
    _require(all(end <= start for (_, end), (start, _) in zip(ordered, ordered[1:])),
             "overlapping static helper loads")


@contextmanager
def stage_reviewed_static_bwrap(raw, *, expected_size, expected_sha256):
    """Borrow an immutable read-only descriptor; caller cannot transfer it.

    Expected size/digest are independent reviewed inputs, not values copied
    from raw. Nothing is launched and no runtime or authority type is minted.
    """
    _require(type(raw) is bytes and type(expected_size) is int
             and _ELF.size <= expected_size <= _MAX_BYTES and len(raw) == expected_size,
             "invalid static helper size")
    _require(type(expected_sha256) is str and _PIN.fullmatch(expected_sha256)
             and expected_sha256 != "0" * 64 and hmac.compare_digest(sha256(raw).hexdigest(), expected_sha256),
             "static helper pin mismatch")
    _validate_static_elf(raw)
    with _sealed(raw) as fd:
        yield fd
