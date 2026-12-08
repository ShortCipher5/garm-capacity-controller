from contextlib import ExitStack
from dataclasses import replace
import hashlib
import io
import lzma
import json
import os
import tarfile
import unittest
from unittest.mock import patch

from debian_input_lock import BytePin
from debian_package_bytes import HeldDebianPackage, observe_debian_package_bytes
from test_debian_index_compare import authenticated_fixtures
from test_debian_input_lock import fixture


def pin(blob):
    return BytePin(hashlib.sha256(blob).hexdigest(), len(blob))


class PackageByteObservationTest(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        doc = fixture()
        evidence = authenticated_fixtures()
        blobs = tuple(b"!<arch>\n" + str(i).encode() * 4096 for i in range(len(doc["packages"])))
        self.evidence = []
        self.held = []
        self.writers = []
        for pkg, suite, blob in zip(doc["packages"], evidence, blobs, strict=True):
            measured = pin(blob)
            pkg.update(size=measured.size, sha256=measured.sha256)
            self.evidence.append(replace(suite, rows=(replace(suite.rows[0], payload=measured),)))
            writer, reader = self.open_data(blob)
            self.held.append(HeldDebianPackage(pkg["filename"], reader))
            self.writers.append(writer)
        self.raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
        self.digest = pin(self.raw).sha256
        self.evidence = tuple(self.evidence)
        self.held = tuple(self.held)
        self.blobs = blobs

    def use_control_archives(self, alter=None):
        doc = fixture()
        suites = authenticated_fixtures()
        evidence, held = [], []
        for i, (pkg, suite) in enumerate(zip(doc["packages"], suites, strict=True)):
            control = b"".join(key.capitalize().encode() + b": " + pkg[field].encode() + b"\n"
                               for key, field in (("package", "name"), ("version", "version"),
                                                  ("architecture", "architecture")))
            layout, files = b"2.0\n", [("./control", control)]
            if i == 0 and alter is not None:
                layout, files = alter(layout, files)
            clear = io.BytesIO()
            with tarfile.open(mode="w", fileobj=clear) as archive:
                for name, data in files:
                    entry = tarfile.TarInfo(name)
                    entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))
            blob = b"!<arch>\n"
            for name, data in ((b"debian-binary", layout), (b"control.tar.xz", lzma.compress(clear.getvalue())),
                               (b"data.tar", b"")):
                blob += (name.ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) +
                         b"100644".ljust(8) + str(len(data)).encode().ljust(10) + b"`\n" + data)
                if len(data) % 2:
                    blob += b"\n"
            measured = pin(blob)
            pkg.update(size=measured.size, sha256=measured.sha256)
            evidence.append(replace(suite, rows=(replace(suite.rows[0], payload=measured),)))
            _, reader = self.open_data(blob)
            held.append(HeldDebianPackage(pkg["filename"], reader))
        self.raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
        self.digest, self.evidence, self.held = pin(self.raw).sha256, tuple(evidence), tuple(held)

    def test_optional_control_xz_checks_digest_verified_archives(self):
        self.use_control_archives()
        self.assertEqual(self.observe(verify_control_xz=True), self.observe())

    def test_optional_control_xz_rejects_inconsistent_authenticated_bytes(self):
        for alter in (
            lambda version, files: (b"1.0\n", files),
            lambda version, files: (version, [("control", files[0][1]), *files]),
            lambda version, files: (version, [("control", files[0][1] + b"pAcKaGe: duplicate\n")]),
            lambda version, files: (version, [("control", files[0][1] + b" continued\n")]),
            lambda version, files: (version, [("control", b"Package: wrong\n" +
                                             files[0][1].split(b"\n", 1)[1])]),
            lambda version, files: (version, [("control", b"x" * 65537)]),
            lambda version, files: (version, [("other", b"x" * (1024 * 1024)), *files]),
        ):
            with self.subTest(alter=alter):
                self.use_control_archives(alter)
                self.assertTrue(self.observe())
                with self.assertRaises(ValueError):
                    self.observe(verify_control_xz=True)

    def open_data(self, payload):
        writer = os.memfd_create("synthetic-deb-fixture", os.MFD_CLOEXEC)
        self.stack.callback(os.close, writer)
        self.assertEqual(os.write(writer, payload), len(payload))
        reader = os.open("/proc/self/fd/" + str(writer), os.O_RDONLY | os.O_CLOEXEC)
        self.stack.callback(os.close, reader)
        return writer, reader

    def observe(self, **kwargs):
        args = dict(expected_lock_sha256=self.digest, authenticated_indexes=self.evidence, held_packages=self.held,
                    max_package_bytes=8192, max_total_bytes=32768)
        args.update(kwargs)
        return observe_debian_package_bytes(self.raw, **args)

    def test_exact_reviewed_rows_and_held_bytes_preserve_order_and_original_offset(self):
        for held in self.held:
            os.lseek(held.fd, 11, os.SEEK_SET)
        original = os.pread
        with patch("debian_package_bytes._CHUNK_BYTES", 101), patch(
                "debian_package_bytes.os.pread", wraps=original) as pread:
            results = self.observe(held_packages=self.held[::-1], authenticated_indexes=self.evidence[::-1])
            self.assertTrue(all(0 < call.args[1] <= 101 for call in pread.call_args_list))
            self.assertGreater(pread.call_count, len(self.held) * 2)
        self.assertEqual(tuple(x.matched.package.filename for x in results), tuple(x.filename for x in self.held))
        self.assertEqual(tuple(x.measured for x in results), tuple(map(pin, self.blobs)))
        self.assertTrue(all(os.lseek(x.fd, 0, os.SEEK_CUR) == 11 for x in self.held))
        self.assertTrue(all(not hasattr(x, "production_eligible") for x in results))

    def test_requires_exact_reviewed_policy_before_payload_reads(self):
        suite = self.evidence[0]
        wrong_row = replace(suite.rows[0], payload=replace(suite.rows[0].payload, sha256="a" * 64))
        cases = (
            {"expected_lock_sha256": "0" * 64}, {"expected_lock_sha256": "1" * 64},
            {"authenticated_indexes": (replace(suite, rows=(wrong_row,)), *self.evidence[1:])},
            {"authenticated_indexes": (replace(suite, rows=()), *self.evidence[1:])},
            {"max_package_bytes": 4096}, {"max_total_bytes": 12000}, {"max_total_bytes": True},
        )
        for change in cases:
            with self.subTest(change=change), patch("debian_package_bytes.os.pread") as pread:
                with self.assertRaises(ValueError):
                    self.observe(**change)
                pread.assert_not_called()

    def test_rejects_incomplete_extra_duplicate_or_aliased_inputs_before_read(self):
        a, b, c = self.held
        pipe_r, pipe_w = os.pipe()
        self.stack.callback(os.close, pipe_r)
        self.stack.callback(os.close, pipe_w)
        alias = os.dup(a.fd)
        self.stack.callback(os.close, alias)
        for held in (
            (a, b), (a, b, c, a), (a, a, c), (a, replace(a, filename="unknown"), c),
            (a, replace(b, fd=a.fd), c), (a, replace(b, fd=alias), c),
            (a, replace(b, fd=self.writers[1]), c), (a, replace(b, fd=pipe_r), c),
            (a, replace(b, fd=True), c),
        ):
            with self.subTest(held=held), patch("debian_package_bytes.os.pread") as pread:
                with self.assertRaises(ValueError):
                    self.observe(held_packages=held)
                pread.assert_not_called()

    def test_rejects_same_size_tamper_before_returning_receipt(self):
        os.pwrite(self.writers[1], b"z", 2300)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.observe()
        self.assertEqual(os.pread(self.held[0].fd, 8, 0), b"!<arch>\n")

    def test_rejects_static_short_package_before_any_reads(self):
        os.ftruncate(self.writers[2], len(self.blobs[2]) - 1)
        with patch("debian_package_bytes.os.pread") as pread:
            with self.assertRaisesRegex(ValueError, "exact-size"):
                self.observe()
            pread.assert_not_called()

    def test_rejects_eof_and_growth_during_read_even_if_initial_metadata_matched(self):
        original = os.pread

        def shorter(fd, count, offset):
            return b""

        def longer(fd, count, offset):
            return b"x" if offset == len(self.blobs[0]) else original(fd, count, offset)

        for method, error in ((shorter, "ended early"), (longer, "exceeded")):
            with self.subTest(error=error), patch("debian_package_bytes.os.pread", side_effect=method):
                with self.assertRaisesRegex(ValueError, error):
                    self.observe()

    def test_rechecks_all_held_objects_after_later_reads(self):
        original = os.pread
        def mutate_prior(fd, count, offset):
            if os.fstat(fd).st_ino == os.fstat(self.writers[2]).st_ino:
                os.pwrite(self.writers[0], b"z", 2333)
            return original(fd, count, offset)

        with patch("debian_package_bytes.os.pread", side_effect=mutate_prior):
            with self.assertRaisesRegex(ValueError, "changed during"):
                self.observe()


if __name__ == "__main__":
    unittest.main()
