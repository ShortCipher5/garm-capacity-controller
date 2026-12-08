from hashlib import sha256
import json
import os
import struct
import unittest

from sqv_dynamic_helper import _stage, stage_candidate_dynamic_bwrap
from sqv_isolated_plan import BWRAP
from sqv_staging_fds import _SUPPORTED

_LOADER = "/lib64/ld-linux-x86-64.so.2"
_DSO = "/lib/x86_64-linux-gnu/libc.so.6"
_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
_SEGMENT = struct.Struct("<IIQQQQQQ")


def elf_fixture(interpreter=_LOADER, segments=1):
    payload = interpreter.encode("ascii") + b"\0"
    offset = _HEADER.size + segments * _SEGMENT.size
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    return (_HEADER.pack(ident, 3, 62, 1, 1, _HEADER.size, 0, 0,
                         _HEADER.size, _SEGMENT.size, segments, 0, 0, 0)
            + _SEGMENT.pack(3, 4, offset, 0, 0, len(payload), len(payload), 1) * segments
            + payload)


def fixture(helper=None):
    files = {BWRAP: elf_fixture() if helper is None else helper, _LOADER: b"synthetic loader",
             _DSO: b"synthetic DSO"}
    def pin(path):
        raw = files[path]
        return {"path": path, "size": len(raw), "sha256": sha256(raw).hexdigest()}
    return files, {"version": 1, "launcher": pin(BWRAP), "interpreter": pin(_LOADER),
                   "dependencies": [pin(_DSO)]}


def canonical(manifest):
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def stage_fixture(files, manifest):
    raw = canonical(manifest)
    return _stage(raw, files, manifest_sha256=sha256(raw).hexdigest(),
                  launcher_sha256=manifest["launcher"]["sha256"])


class DynamicHelperTests(unittest.TestCase):
    @unittest.skipUnless(_SUPPORTED, "requires Linux sealed descriptors")
    def test_seals_exact_launcher_interpreter_and_dsos_until_context_exits(self):
        files, manifest = fixture()
        with stage_fixture(files, manifest) as staged:
            entries = ((BWRAP, staged.launcher_fd), staged.interpreter, *staged.dependencies)
            self.assertEqual(tuple(p for p, _ in entries), (BWRAP, _LOADER, _DSO))
            for path, fd in entries:
                self.assertEqual(os.read(fd, len(files[path]) + 1), files[path])
                with self.assertRaises(OSError):
                    os.write(fd, b"x")
        for _, fd in entries:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_wrong_launcher_is_not_the_measured_candidate(self):
        files, manifest = fixture()
        raw = canonical(manifest)
        with self.assertRaisesRegex(ValueError, "launcher pin differs"), stage_candidate_dynamic_bwrap(
                raw, files, manifest_sha256=sha256(raw).hexdigest()):
            self.fail("fixture bytes passed the fixed candidate pin")

    def test_rejects_missing_extra_or_changed_runtime_files(self):
        files, manifest = fixture()
        for invalid in ({BWRAP: files[BWRAP], _LOADER: files[_LOADER]},
                        {**files, "/lib/ambient.so": b"x"},
                        {**files, _DSO: b"synthetic XXX"},
                        {**files, _LOADER: b"synthetic badbad"}):
            with self.subTest(invalid=list(invalid)):
                with self.assertRaises(ValueError), stage_fixture(invalid, manifest):
                    self.fail("unproved inventory opened staged descriptors")

    def test_binds_actual_pt_interp_and_rejects_duplicates_or_truncation(self):
        for helper in (elf_fixture("/lib/alternate-loader.so"), elf_fixture(segments=2),
                       elf_fixture()[:-1], elf_fixture()[:70]):
            files, manifest = fixture(helper)
            with self.assertRaises(ValueError), stage_fixture(files, manifest):
                self.fail("unknown interpreter/layout opened staged descriptors")

    def test_refuses_noncanonical_or_ambiguous_manifest_even_with_own_digest(self):
        files, manifest = fixture()
        raw = canonical(manifest)
        mutated = (raw[:-1], b'{"version":1,' + raw[1:],
                   canonical({**manifest, "dependencies": [manifest["interpreter"]]}),
                   canonical({**manifest, "version": True}))
        for candidate in mutated:
            with self.assertRaises(ValueError), _stage(
                    candidate, files, manifest_sha256=sha256(candidate).hexdigest(),
                    launcher_sha256=manifest["launcher"]["sha256"]):
                self.fail("invalid manifest opened staged descriptors")
        with self.assertRaisesRegex(ValueError, "manifest pin mismatch"), _stage(
                raw, files, manifest_sha256="a" * 64, launcher_sha256=manifest["launcher"]["sha256"]):
            self.fail("unreviewed manifest opened staged descriptors")
