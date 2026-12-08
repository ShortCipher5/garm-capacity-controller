"""Read pinned AMD64 ELF64 dynamic name metadata without loading an image.

This reads only PT_DYNAMIC backed by a unique file-backed PT_LOAD; it does
not resolve a SONAME, prove the transitive or implicit runtime closure,
validate symbol versions, choose a loader, or establish launch authority.
Expected size/digest come from a separately reviewed inventory.
"""
from dataclasses import dataclass
from hashlib import sha256
import hmac
import re
import struct


_ELF = struct.Struct("<16sHHIQQQIHHHHHH")
_PHDR = struct.Struct("<IIQQQQQQ")
_DYN = struct.Struct("<qQ")
_PIN = re.compile(r"[0-9a-f]{64}")
_SONAME = re.compile(rb"[A-Za-z0-9_.+-]{1,255}")
_MAX_FILE = 8 << 20
_MAX_STRING_TABLE = 1 << 20
_MAX_PHDRS = 128
_MAX_DYNAMIC = 4096
_MAX_NEEDED = 64
_U64_MAX = (1 << 64) - 1
# Format-defined direct loader search or secondary object selection. No
# ambient, even empty, search metadata is permitted by this narrow reader.
_FORBIDDEN = {15, 29, 0x6FFFFEFA, 0x6FFFFEFB, 0x6FFFFEFC, 0x7FFFFFFD, 0x7FFFFFFE, 0x7FFFFFFF}
_SINGLE = {5, 10, 14}  # DT_STRTAB, DT_STRSZ, DT_SONAME


@dataclass(frozen=True, slots=True)
class DynamicNames:
    needed: tuple[str, ...]
    soname: str | None


def _need(ok, problem):
    if not ok:
        raise ValueError(problem)


def _mapping(loads, addr, length):
    _need(0 < length <= _U64_MAX and addr <= _U64_MAX - length,
          "invalid dynamic virtual extent")
    end = addr + length
    hits = [(off, base, fs) for off, base, fs, ms in loads
            if base < end and addr < base + ms]
    _need(len(hits) == 1, "ambiguous or absent file-backed load")
    off, base, fs = hits[0]
    _need(base <= addr and end <= base + fs, "dynamic bytes not fully file-backed")
    return off + (addr - base)


def _segments(raw):
    _need(len(raw) >= _ELF.size, "truncated ELF64 header")
    (ident, kind, machine, v, _, phoff, _, flags, ehsize,
     phentsize, phnum, *_) = _ELF.unpack_from(raw)
    _need(ident[:7] == b"\x7fELF\x02\x01\x01" and ident[7] in (0, 3)
          and ident[8:] == bytes(8) and kind in (2, 3) and machine == 62
          and v == 1 and flags == 0 and ehsize == _ELF.size
          and phentsize == _PHDR.size and phoff >= ehsize
          and 0 < phnum <= _MAX_PHDRS and phoff + phentsize * phnum <= len(raw),
          "unsupported ELF64 dynamic object")
    loads = []
    dynamic = None
    for i in range(phnum):
        typ, _, off, addr, _, fs, ms, align = _PHDR.unpack_from(raw, phoff + i * phentsize)
        if typ not in (1, 2):  # PT_LOAD, PT_DYNAMIC
            continue
        _need(off <= len(raw) and fs <= len(raw) - off and fs <= ms and ms <= _U64_MAX - addr,
              "invalid ELF load or dynamic extent")
        if typ == 1:
            _need(ms > 0 and (align in (0, 1) or
                  (align & (align - 1) == 0 and off % align == addr % align)),
                  "invalid ELF load alignment")
            loads.append((off, addr, fs, ms))
        else:
            _need(dynamic is None and fs == ms and 0 < fs <= _MAX_DYNAMIC * _DYN.size
                  and fs % _DYN.size == 0, "invalid or duplicate PT_DYNAMIC")
            dynamic = (off, addr, fs)
    _need(dynamic is not None, "missing PT_DYNAMIC")
    off, addr, size = dynamic
    _need(_mapping(loads, addr, size) == off, "PT_DYNAMIC file offset disagrees with its load")
    return loads, off, size


def _tags(raw, off, size):
    single = {}
    needed = []
    ended = False
    for cursor in range(off, off + size, _DYN.size):
        tag, value = _DYN.unpack_from(raw, cursor)
        if tag == 0:
            _need(value == 0, "unexpected DT_NULL payload")
            ended = True
            continue
        _need(not ended and tag >= 0, "invalid trailing dynamic entries")
        _need(tag not in _FORBIDDEN, "ambient or alternate loader resolution metadata")
        if tag in _SINGLE:
            _need(tag not in single, "duplicate dynamic singleton")
            single[tag] = value
        elif tag == 1:
            _need(len(needed) < _MAX_NEEDED, "too many direct dependencies")
            needed.append(value)
    _need(ended and 5 in single and 10 in single, "incomplete dynamic name table")
    return single, needed


def _name(strings, index):
    _need(0 < index < len(strings), "dynamic name outside string table")
    stop = strings.find(b"\0", index, min(len(strings), index + 256))
    _need(stop != -1, "unterminated or oversized dynamic name")
    name = strings[index:stop]
    _need(_SONAME.fullmatch(name) is not None and name not in (b".", b".."),
          "dynamic name not a simple SONAME")
    return name.decode("ascii")


def read_pinned_dynamic_names(raw, *, expected_size, expected_sha256):
    """Return direct DT_NEEDED names in recorded order and optional DT_SONAME.

    The exact independently reviewed artifact bytes must be passed in. No
    paths are opened and these metadata do not authorize a dynamic process.
    """
    _need(type(raw) is bytes and type(expected_size) is int
          and _ELF.size <= expected_size <= _MAX_FILE and len(raw) == expected_size,
          "invalid pinned dynamic object size")
    _need(type(expected_sha256) is str and _PIN.fullmatch(expected_sha256) is not None
          and expected_sha256 != "0" * 64
          and hmac.compare_digest(sha256(raw).hexdigest(), expected_sha256),
          "dynamic object digest differs from pin")
    loads, off, size = _segments(raw)
    single, indices = _tags(raw, off, size)
    length = single[10]
    _need(0 < length <= _MAX_STRING_TABLE, "invalid dynamic string table size")
    start = _mapping(loads, single[5], length)
    _need(start + length <= len(raw), "truncated dynamic string table")
    _need(start + length <= off or off + size <= start, "dynamic strings overlap their entries")
    strings = raw[start:start + length]
    _need(strings[0] == strings[-1] == 0, "invalid dynamic string table framing")
    needed = tuple(_name(strings, index) for index in indices)
    _need(len(set(needed)) == len(needed), "duplicate dynamic direct dependency")
    soname = _name(strings, single[14]) if 14 in single else None
    return DynamicNames(needed, soname)
