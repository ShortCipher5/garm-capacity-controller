import io
import lzma
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest

import inspect_deb as scanner


def tar_entries(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, body, kind in entries:
            i = tarfile.TarInfo(name)
            i.size, i.type, i.mode = len(body), kind, 0o755
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                i.linkname = "/unexpected"
            tar.addfile(i, io.BytesIO(body))
    return out.getvalue()


def deb(control=None, data=None, *, data_name=b"data.tar.xz", padding=b"\n", extra=False):
    def ar(name, raw):
        header = b"".join((name.ljust(16), b"0".ljust(12), b"0".ljust(6), b"0".ljust(6),
                           b"100644".ljust(8), str(len(raw)).encode().ljust(10), b"`\n"))
        return header + raw + (padding if len(raw) % 2 else b"")
    result = scanner.AR + ar(b"debian-binary", b"2.0\n") + ar(b"control.tar.xz", lzma.compress(control or controls())) + ar(data_name, data if data is not None else lzma.compress(payload()))
    return result + (ar(b"other", b"x") if extra else b"")


def controls(add=(), metadata=b"Package: dnsmasq-base\nVersion: 2.91-1\nArchitecture: amd64\n"):
    return tar_entries([("./", b"", tarfile.DIRTYPE), ("./control", metadata, tarfile.REGTYPE),
                        ("./postinst", b"#!/bin/sh\necho must not run\n", tarfile.REGTYPE),
                        ("./triggers", b"# declaration\ninterest-noawait /usr/share/man\nactivate-noawait demo\n", tarfile.REGTYPE), *add])


def payload(add=()):
    return tar_entries([("./", b"", tarfile.DIRTYPE), ("./usr", b"", tarfile.DIRTYPE), ("./usr/bin/service", b"bytes", tarfile.REGTYPE), *add])


class TestArchiveEvidence(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.file = Path(temp.name) / "fixture.deb"

    def inspect(self, raw, version="2.91-1", pin=None):
        self.file.write_bytes(raw)
        fd = os.open(self.file, os.O_RDONLY)
        try:
            os.lseek(fd, 1, os.SEEK_SET)
            out = scanner.inspect(fd, expected_size=len(raw), expected_sha256=pin or scanner.sha(raw), expected_version=version)
            self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 1)
            return out
        finally:
            os.close(fd)

    def test_reports_exact_declared_facts_only(self):
        actual = self.inspect(deb())
        self.assertEqual(actual["trigger_declarations"], [{"action": "interest-noawait", "trigger": "/usr/share/man"},
                                                          {"action": "activate-noawait", "trigger": "demo"}])
        self.assertEqual([r["path"] for r in actual["maintainer_scripts"]], ["postinst"])
        self.assertEqual(actual["payload"][1]["sha256"], scanner.sha(b"bytes"))
        self.assertFalse(actual["installation_authorized"])
        self.assertFalse(actual["host_effects_resolved"])
        self.assertNotIn("must not run", str(actual))

    def test_rejects_unmatched_pins_and_foreign_control_identity(self):
        for raw, kwargs in ((deb(), {"version": "2.91-2"}), (deb(), {"pin": scanner.sha(b"foreign")}),
                            (deb(controls(metadata=b"Package: dnsmasq-base\nVersion: 2.91-1\nArchitecture: arm64\n")), {})):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.inspect(raw, **kwargs)

    def test_rejects_archive_shapes_aliases_and_paths(self):
        for name, body, kind in (("usr", b"", tarfile.DIRTYPE), ("usr//bin", b"", tarfile.DIRTYPE),
                                 ("../outside", b"x", tarfile.REGTYPE), ("/absolute", b"x", tarfile.REGTYPE),
                                 ("usr/bin/service/child", b"x", tarfile.REGTYPE), ("link", b"", tarfile.SYMTYPE),
                                 ("hlink", b"", tarfile.LNKTYPE), ("fifo", b"", tarfile.FIFOTYPE)):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.inspect(deb(data=lzma.compress(payload([(name, body, kind)]))))
        for item in (("./unexpected", b"x", tarfile.REGTYPE), ("postinst", b"x", tarfile.REGTYPE)):
            with self.subTest(item=item), self.assertRaises(ValueError):
                self.inspect(deb(controls([item])))

    def test_rejects_bad_compression_padding_truncation_and_append(self):
        raw = payload()
        x = lzma.compress(raw)
        altered = bytearray(raw)
        altered[3 * scanner.BLOCK + 5] = 1  # file payload padding byte
        samples = [deb(data_name=b"data.tar.gz"), deb(extra=True), deb()[:-1],
                   deb(data=x+x), deb(data=x[:-8]), deb(data=lzma.compress(raw + b"x"*512)),
                   deb(data=lzma.compress(raw[:4*512])), deb(data=lzma.compress(altered)),
                   deb(data=x+b"trailing"), deb(data=b"x", padding=b"X")]
        for i, bad in enumerate(samples):
            with self.subTest(i=i), self.assertRaises((ValueError, lzma.LZMAError, tarfile.TarError)):
                self.inspect(bad)
        with self.assertRaises(ValueError):
            scanner.xz(lzma.compress(bytes(512)), 511)

    def test_valid_checksums_cannot_hide_raw_tar_alias_or_unsupported_mode(self):
        def rewrite(raw, offset, fields):
            blob = bytearray(raw)
            h = bytearray(blob[offset:offset + 512])
            for at, value in fields:
                h[at:at + len(value)] = value
            h[148:156] = b" " * 8
            h[148:156] = f"{sum(h):06o}".encode() + bytes(1) + b" "
            # Existing reader accepts the envelope/checksum. The strict
            # policy must reject its raw spelling rather than trust normalization.
            tarfile.TarInfo.frombuf(bytes(h), "ascii", "strict")
            blob[offset:offset + 512] = h
            return bytes(blob)

        fixtures = (
            [(22, b"hidden-name-tail")],
            [(365, b"hidden-prefix-tail")],
            [(175, b"hidden-link-tail")],
            [(100, b"0010755" + bytes(1))],
            [(257, b"ustar  " + bytes(1)), (350, b"1")],
        )
        for fields in fixtures:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.inspect(deb(data=lzma.compress(rewrite(payload(), 1024, fields))))
        with self.assertRaises(ValueError):
            self.inspect(deb(data=lzma.compress(rewrite(payload(), 512, [(0, b"./usr//" + bytes(1))]))))

    def test_ar_metadata_uses_bounded_raw_decimal_and_octal(self):
        for at in (16, 28, 34, 40):
            raw = bytearray(deb())
            raw[len(scanner.AR) + at] = ord("x")
            with self.subTest(field=at), self.assertRaises(ValueError):
                self.inspect(raw)

    def test_cli_invalid_input_emits_no_partial_facts(self):
        raw = deb()
        self.file.write_bytes(raw)
        cmd = [sys.executable, "-B", scanner.__file__, str(self.file), "--size", str(len(raw)),
               "--sha256", scanner.sha(b"wrong"), "--version", "2.91-1"]
        result = subprocess.run(cmd, capture_output=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
