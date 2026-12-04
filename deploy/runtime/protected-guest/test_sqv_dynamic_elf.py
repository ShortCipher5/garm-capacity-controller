from hashlib import sha256
import struct
import unittest

from sqv_dynamic_elf import DynamicNames, read_pinned_dynamic_names


_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
_PHDR = struct.Struct("<IIQQQQQQ")
_TAG = struct.Struct("<qQ")
_VADDR = 0x400000
_DYN_OFF = 256
_STR_OFF = 512
_STRINGS = b"\0libb.so.2\0liba.so.1\0test-helper.so\0"


def data_fixture(*, needed=(1, 11), soname=21, extra=(), terminated=True,
                 strings=_STRINGS, string_at=None, string_size=None, dyn_at=None,
                 loads=None, duplicate_dynamic=False):
    string_at = _VADDR + _STR_OFF if string_at is None else string_at
    string_size = len(strings) if string_size is None else string_size
    dyn_at = _VADDR + _DYN_OFF if dyn_at is None else dyn_at
    tags = [(5, string_at), (10, string_size)] + [(1, n) for n in needed]
    if soname is not None:
        tags.append((14, soname))
    tags.extend(extra)
    if terminated:
        tags.extend(((0, 0), (0, 0)))
    payload = b"".join(_TAG.pack(*entry) for entry in tags)
    size = _STR_OFF + len(strings)
    if loads is None:
        loads = [(1, 4, 0, _VADDR, 0, size, size, 4096)]
    dynamic = (2, 4, _DYN_OFF, dyn_at, 0, len(payload), len(payload), 8)
    headers = [*loads, dynamic]
    if duplicate_dynamic:
        headers.append(dynamic)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = _HEADER.pack(ident, 3, 62, 1, 0, _HEADER.size, 0, 0, _HEADER.size,
                          _PHDR.size, len(headers), 0, 0, 0)
    raw = header + b"".join(_PHDR.pack(*segment) for segment in headers)
    assert len(raw) <= _DYN_OFF and _DYN_OFF + len(payload) <= _STR_OFF
    return (raw.ljust(_DYN_OFF, b"\0") + payload).ljust(_STR_OFF, b"\0") + strings


def read_fixture(raw):
    return read_pinned_dynamic_names(raw, expected_size=len(raw), expected_sha256=sha256(raw).hexdigest())


class DynamicELFTests(unittest.TestCase):
    def test_reads_ordered_direct_dependencies_and_optional_soname(self):
        self.assertEqual(read_fixture(data_fixture()), DynamicNames(("libb.so.2", "liba.so.1"), "test-helper.so"))
        self.assertEqual(read_fixture(data_fixture(needed=(), soname=None)), DynamicNames((), None))

    def test_refuses_search_and_secondary_object_selection_tags(self):
        for tag in (15, 29, 0x6FFFFEFA, 0x6FFFFEFB, 0x6FFFFEFC, 0x7FFFFFFD, 0x7FFFFFFE, 0x7FFFFFFF):
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "ambient"):
                read_fixture(data_fixture(extra=((tag, 0),)))

    def test_requires_unique_file_backed_mapping_and_exact_dynamic_offset(self):
        short = (1, 4, 0, _VADDR, 0, _STR_OFF - 1, _STR_OFF + 100, 4096)
        full = (1, 4, 0, _VADDR, 0, _STR_OFF + len(_STRINGS), _STR_OFF + len(_STRINGS), 4096)
        for name, raw in {
            "string table in BSS": data_fixture(loads=(short,)),
            "two mappings": data_fixture(loads=(full, full)),
            "PT_DYNAMIC offset differs": data_fixture(dyn_at=_VADDR + _DYN_OFF + 1),
            "table crosses actual extent": data_fixture(string_size=len(_STRINGS) + 1),
            "dynamic overlaps strings": data_fixture(string_at=_VADDR + _DYN_OFF, string_size=16),
            "duplicate PT_DYNAMIC": data_fixture(duplicate_dynamic=True),
            "truncated program table": data_fixture()[:78],
            "malformed PT_LOAD alignment": data_fixture(loads=((*full[:-1], 500),)),
        }.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                read_fixture(raw)

    def test_rejects_ambiguous_tags_and_unsafe_or_truncated_names(self):
        for name, raw in {
            "duplicate STRTAB": data_fixture(extra=((5, _VADDR + _STR_OFF),)),
            "duplicate SONAME": data_fixture(extra=((14, 21),)),
            "duplicate NEEDED": data_fixture(needed=(1, 1)),
            "missing null": data_fixture(terminated=False),
            "nonzero after null": data_fixture(extra=((0, 0), (1, 1))),
            "NEEDED outside table": data_fixture(needed=(len(_STRINGS),)),
            "no terminal NUL": data_fixture(strings=_STRINGS[:-1]),
            "absolute path name": data_fixture(strings=_STRINGS.replace(b"libb.so.2", b"/ibb.so.2")),
            "subdir name": data_fixture(strings=_STRINGS.replace(b"libb.so.2", b"lib/b.so.")),
            "loader token": data_fixture(strings=_STRINGS.replace(b"libb.so.2", b"$ORIGIN/a")),
        }.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                read_fixture(raw)

    def test_wrong_size_or_pin_never_supplies_metadata(self):
        raw = data_fixture()
        for size, digest in ((len(raw) - 1, sha256(raw).hexdigest()),
                             (len(raw), "0" * 64), (len(raw), "a" * 64)):
            with self.subTest(size=size, digest=digest), self.assertRaises(ValueError):
                read_pinned_dynamic_names(raw, expected_size=size, expected_sha256=digest)
