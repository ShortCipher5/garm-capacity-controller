"""Offline fixture tests: synthetic ELF headers, no executable launched."""
from io import BytesIO
import hashlib
import os
from pathlib import Path
import tarfile
import tempfile
import unittest

import assemble_sqv_verifier as sqv


def digest(data):
    return hashlib.sha256(data).hexdigest()


class VerifierAssemblyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.source = base / "stage"
        self.source.mkdir()
        self.destination = base / "output" / "rootfs.tar"
        self.destination.parent.mkdir()
        self.package = {}
        self.entries = {}
        self.payloads = {}
        for name, (suite, version, archive) in sqv.PACKAGES.items():
            self.package[name] = dict(suite=suite, version=version, archive=archive,
                                      size=len(name), sha256=digest(name.encode()))
        for name, mode in sqv.DIRS.items():
            (self.source / name).mkdir()
            self.entries[name] = dict(type="dir", mode=mode)
        for name, (package, mode) in sqv.FILES.items():
            elf = bytearray(64)
            elf[:7] = bytes((127, 69, 76, 70, 2, 1, 1))
            elf[16], elf[18] = 3, 62
            payload = bytes(elf) + name.encode()
            self.payloads[name] = payload
            path = self.source / name
            path.write_bytes(payload)
            path.chmod(mode)
            self.entries[name] = dict(type="file", mode=mode, package=package,
                                      size=len(payload), sha256=digest(payload))
        for name, target in sqv.LINKS.items():
            (self.source / name).symlink_to(target)
            self.entries[name] = dict(type="symlink", mode=0o777, target=target)
        for name, mode in sqv.DIRS.items():
            path = self.source / name
            path.chmod(mode)
            self.addCleanup(path.chmod, 0o755)
        self.manifest = dict(schema=sqv.SCHEMA, os="linux", arch="amd64",
                             packages=self.package, entries=self.entries)
        blob = BytesIO()
        with tarfile.open(fileobj=blob, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            # Construct the reference independently of the assembly writer.
            for names in (sorted(sqv.DIRS), sorted(sqv.FILES), sorted(sqv.LINKS)):
                for name in names:
                    entry = self.entries[name]
                    ti = tarfile.TarInfo(name)
                    ti.mode = entry["mode"]
                    ti.uname = ti.gname = "root"
                    if entry["type"] == "dir":
                        ti.type = tarfile.DIRTYPE
                        tar.addfile(ti)
                    elif entry["type"] == "symlink":
                        ti.type = tarfile.SYMTYPE
                        ti.linkname = entry["target"]
                        tar.addfile(ti)
                    else:
                        ti.size = entry["size"]
                        tar.addfile(ti, BytesIO(self.payloads[name]))
        self.reference = blob.getvalue()

    def build(self, *, raw=None, manifest_pin=None, archive_pin=None):
        raw = sqv.canonical(self.manifest) if raw is None else raw
        return sqv.build(self.source, self.destination, raw,
                         digest(raw) if manifest_pin is None else manifest_pin,
                         digest(self.reference) if archive_pin is None else archive_pin)

    def refused(self, message, **kwargs):
        with self.assertRaisesRegex(ValueError, message):
            self.build(**kwargs)
        self.assertEqual(list(self.destination.parent.iterdir()), [])

    def test_exact_archive_exclusive(self):
        self.assertEqual(self.build(), digest(self.reference))
        self.assertEqual(self.destination.read_bytes(), self.reference)
        with self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual(self.destination.read_bytes(), self.reference)

    def test_review_pins_and_canonical_decode(self):
        self.refused("manifest digest", manifest_pin="0" * 64)
        self.refused("archive digest", archive_pin="0" * 64)
        self.refused("canonical", raw=sqv.canonical(self.manifest) + b" ")
        self.refused("duplicate", raw=b'{"os":"linux","os":"linux"}')

    def test_manifest_inventory_and_identity(self):
        self.entries.pop("lib/libnettle.so.8")
        self.refused("path inventory")
        self.entries["lib/libnettle.so.8"] = dict(type="symlink", mode=0o777,
                                                   target="libhogweed.so.6")
        self.refused("alias entry")
        self.entries["lib/libnettle.so.8"]["target"] = sqv.LINKS["lib/libnettle.so.8"]
        self.package["sqv"]["version"] = "1.3.0"
        self.refused("package pin")

    def test_extras_and_missing(self):
        (self.source / "unreviewed").mkdir()
        self.refused("entries differ")
        (self.source / "unreviewed").rmdir()
        path = self.source / "bin"
        path.chmod(0o755)
        (path / "sqv").unlink()
        path.chmod(0o555)
        self.refused("entries differ")

    def test_same_size_byte_drift(self):
        path = self.source / "bin/sqv"
        path.chmod(0o755)
        path.write_bytes(path.read_bytes()[:-1] + b"X")
        path.chmod(0o555)
        self.refused("staged hash")

    def test_alias_drift_and_hardlink(self):
        lib = self.source / "lib"
        lib.chmod(0o755)
        symlink = lib / "libnettle.so.8"
        symlink.unlink()
        symlink.symlink_to("libhogweed.so.6.10")
        lib.chmod(0o555)
        self.refused("staged alias mismatch")
        lib.chmod(0o755)
        symlink.unlink()
        symlink.symlink_to(sqv.LINKS["lib/libnettle.so.8"])
        lib.chmod(0o555)
        os.link(lib / "libc.so.6", self.destination.parent.parent / "other-link")
        self.refused("staged regular file mismatch")

    def test_refuses_noninteger_modes_and_wrong_archive_digest(self):
        self.entries["bin"]["mode"] = float(sqv.DIRS["bin"])
        self.refused("directory entry")
        self.entries["bin"]["mode"] = sqv.DIRS["bin"]
        self.entries["lib/libnettle.so.8"]["mode"] = 511.0
        self.refused("alias entry")
        self.entries["lib/libnettle.so.8"]["mode"] = 0o777
        self.refused("archive digest does not match review", archive_pin="a" * 64)

    def test_preexisting_output_symlink_is_not_replaced_or_followed(self):
        target = self.destination.parent / "existing-file"
        target.write_bytes(b"do not modify")
        self.destination.symlink_to(target.name)
        with self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual(os.readlink(self.destination), target.name)
        self.assertEqual(target.read_bytes(), b"do not modify")


if __name__ == "__main__":
    unittest.main()
