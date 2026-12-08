from hashlib import sha256
import os
import struct
import unittest

from sqv_static_helper import stage_reviewed_static_bwrap
from sqv_staging_fds import _SUPPORTED


_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
_SEGMENT = struct.Struct("<IIQQQQQQ")
_LOAD = (1, 5, 0, 0x400000, 0, 512, 512, 4096)
_STACK = (0x6474E551, 6, 0, 0, 0, 0, 0, 16)


def static_fixture(*, entry=0x400100, machine=62, kind=2, segments=(_LOAD, _STACK)):
    raw = _HEADER.pack(b"\x7fELF\x02\x01\x01" + bytes(9), kind, machine, 1,
                       entry, _HEADER.size, 0, 0, _HEADER.size, _SEGMENT.size,
                       len(segments), 0, 0, 0)
    raw += b"".join(_SEGMENT.pack(*item) for item in segments)
    return raw.ljust(512, b"\x90")


class StaticHelperTests(unittest.TestCase):
    @unittest.skipUnless(_SUPPORTED, "requires Linux sealed memfd support")
    def test_holds_exact_read_only_bytes_until_context_exit(self):
        raw = static_fixture()
        pin = sha256(raw).hexdigest()
        with stage_reviewed_static_bwrap(raw, expected_size=len(raw), expected_sha256=pin) as fd:
            self.assertEqual(os.read(fd, len(raw) + 1), raw)
            with self.assertRaises(OSError):
                os.write(fd, b"x")
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_wrong_pin_or_size_never_stages(self):
        raw = static_fixture()
        pin = sha256(raw).hexdigest()
        for size, digest in ((len(raw) - 1, pin), (len(raw), "0" * 64),
                             (len(raw), "a" * 64), (len(raw), pin.upper())):
            with self.subTest(size=size, digest=digest):
                with self.assertRaises(ValueError), stage_reviewed_static_bwrap(
                        raw, expected_size=size, expected_sha256=digest):
                    self.fail("invalid pin opened a descriptor")

    def test_dynamic_layouts_refused_even_with_correct_fixture_digest(self):
        # PT_DYNAMIC is unsupported wholesale, so neither a DT_NEEDED
        # table nor a dynamic layout which happens to omit it can qualify.
        for kind in (2, 3, 5):
            raw = static_fixture(segments=(_LOAD, _STACK, (kind, 4, 256, 0x400100, 0, 32, 32, 8)))
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(ValueError, "unsupported.*segment"), stage_reviewed_static_bwrap(
                        raw, expected_size=len(raw), expected_sha256=sha256(raw).hexdigest()):
                    self.fail("dynamic layout opened a descriptor")

    def test_incomplete_or_unsupported_static_layout_never_stages(self):
        cases = {
            "bad machine": static_fixture(machine=183),
            "static PIE": static_fixture(kind=3),
            "no stack": static_fixture(segments=(_LOAD,)),
            "executable stack": static_fixture(segments=(_LOAD, (_STACK[0], 7, *_STACK[2:]))),
            "entry not file-backed": static_fixture(segments=((1, 5, 0, 0x400000, 0, 256, 512, 4096), _STACK)),
            "write-execute load": static_fixture(segments=((1, 7, *_LOAD[2:]), _STACK)),
            "overlapping load": static_fixture(segments=(_LOAD, _LOAD, _STACK)),
            "bad load offset": static_fixture(segments=((1, 5, 1, *_LOAD[3:]), _STACK)),
            "file extent outside archive": static_fixture()[:-1],
            "truncated program table": static_fixture()[:80],
        }
        for name, raw in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(ValueError), stage_reviewed_static_bwrap(
                        raw, expected_size=len(raw), expected_sha256=sha256(raw).hexdigest()):
                    self.fail("malformed ELF opened a descriptor")
