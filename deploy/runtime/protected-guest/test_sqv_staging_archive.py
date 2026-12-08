"""Synthetic in-memory fixture checks for the fixed sqv USTAR admission."""
from hashlib import sha256
from io import BytesIO
import tarfile
import unittest
from unittest.mock import patch

import assemble_sqv_verifier as packager
import sqv_staging_archive as reader


def digest(data):
    return sha256(data).hexdigest()


class StagingArchiveTest(unittest.TestCase):
    def setUp(self):
        self.entries = {}
        self.files = {}
        self.paths = tuple(
            name for group in (packager.DIRS, packager.FILES, packager.LINKS) for name in sorted(group)
        )
        packages = {
            name: {"suite": suite, "version": version, "archive": path,
                   "size": len(name), "sha256": digest(name.encode("ascii"))}
            for name, (suite, version, path) in packager.PACKAGES.items()
        }
        for name, mode in packager.DIRS.items():
            self.entries[name] = dict(type="dir", mode=mode)
        for name, (package, mode) in packager.FILES.items():
            body = ("fixture: " + name).encode("ascii")
            self.entries[name] = dict(type="file", mode=mode, package=package,
                                      size=len(body), sha256=digest(body))
            self.files[name] = body
        for name, target in packager.LINKS.items():
            self.entries[name] = dict(type="symlink", mode=0o777, target=target)
        self.manifest = packager.canonical(dict(
            schema=packager.SCHEMA, os="linux", arch="amd64", packages=packages, entries=self.entries,
        ))
        self.archive = self.make_archive()

    def make_archive(self, *, paths=None, transform=None, format=tarfile.USTAR_FORMAT):
        stream = BytesIO()
        with tarfile.open(fileobj=stream, mode="w", format=format) as tar:
            for path in self.paths if paths is None else paths:
                entry = self.entries[path]
                info = tarfile.TarInfo(path)
                info.uname = info.gname = "root"
                info.mode = entry["mode"]
                body = None
                if entry["type"] == "dir":
                    info.type = tarfile.DIRTYPE
                elif entry["type"] == "symlink":
                    info.type = tarfile.SYMTYPE
                    info.linkname = entry["target"]
                else:
                    payload = self.files[path]
                    info.size = len(payload)
                    body = BytesIO(payload)
                if transform is not None:
                    transform(path, info)
                tar.addfile(info, body)
        return stream.getvalue()

    def read(self, *, archive=None, manifest=None, archive_pin=None, manifest_pin=None):
        archive = self.archive if archive is None else archive
        manifest = self.manifest if manifest is None else manifest
        return reader._read_pinned(
            archive, manifest,
            archive_size=len(archive),
            archive_sha256=digest(archive) if archive_pin is None else archive_pin,
            manifest_sha256=digest(manifest) if manifest_pin is None else manifest_pin,
        )

    def test_candidate_handoff_uses_independent_invariant_pins(self):
        with patch.object(reader, "_read_pinned", return_value=()) as checked:
            self.assertEqual(reader.read_candidate(b"candidate bytes", b"manifest bytes"), ())
        checked.assert_called_once_with(
            b"candidate bytes", b"manifest bytes",
            archive_size=5_570_560,
            archive_sha256="1e50307a8cb930d2a55c5802e467ff5f2ec2ed4ea22b6e487a2187925fafb2ca",
            manifest_sha256="bb48763e4b2235e75df3056a86be3d0640529c6f20da36969486ecf408b7f3e4",
        )
        with self.assertRaisesRegex(ValueError, "archive size"):
            reader.read_candidate(self.archive, self.manifest)

    def test_hashes_before_manifest_or_archive_metadata_is_parsed(self):
        with patch.object(reader, "_manifest", side_effect=AssertionError("must not parse")):
            with self.assertRaisesRegex(ValueError, "archive digest"):
                self.read(archive_pin="0" * 64)
        with patch.object(reader, "_header", side_effect=AssertionError("must not parse")):
            with self.assertRaisesRegex(ValueError, "manifest digest"):
                self.read(manifest_pin="0" * 64)
        with self.assertRaisesRegex(ValueError, "canonical"):
            self.read(manifest=self.manifest + b" ")

    def test_returns_only_fixed_order_regular_bytes(self):
        actual = self.read()
        self.assertEqual(actual, tuple(sorted(self.files.items())))
        self.assertTrue(all(type(content) is bytes for _path, content in actual))

    def test_refuses_duplicate_missing_reordered_and_gnu_members(self):
        for paths in (self.paths + (self.paths[-1],), self.paths[1:], tuple(reversed(self.paths))):
            with self.subTest(paths=paths), self.assertRaisesRegex(ValueError, "header|terminator"):
                self.read(archive=self.make_archive(paths=paths))
        with self.assertRaisesRegex(ValueError, "header"):
            self.read(archive=self.make_archive(format=tarfile.GNU_FORMAT))

    def test_refuses_any_owner_mode_alias_or_path_drift(self):
        defects = (
            ("bin", "uid", 1),
            ("bin", "gid", 1),
            ("bin", "uname", "other"),
            ("lib", "mode", 0o755),
            ("bin/sqv", "name", "../../bin/sqv"),
            ("lib/libnettle.so.8", "linkname", "../bin/sqv"),
            ("lib/libhogweed.so.6", "type", tarfile.LNKTYPE),
        )
        for name, field, value in defects:
            def transform(path, info):
                if path == name:
                    setattr(info, field, value)

            with self.subTest(name=name, field=field), self.assertRaisesRegex(ValueError, "header"):
                self.read(archive=self.make_archive(transform=transform))

    def test_rejects_byte_drift_even_when_archive_pin_matches(self):
        path = "bin/sqv"
        self.files[path] = b"!" + self.files[path][1:]
        with self.assertRaisesRegex(ValueError, "file differs"):
            self.read(archive=self.make_archive())

    def test_rejects_nonzero_padding_short_and_excessive_terminators(self):
        first_payload = (len(packager.DIRS) + 1) * tarfile.BLOCKSIZE
        mutated = bytearray(self.archive)
        mutated[first_payload + len(self.files["bin/sqv"])] = 1
        with self.assertRaisesRegex(ValueError, "file padding"):
            self.read(archive=bytes(mutated))
        for invalid in (self.archive[:-1], self.archive + bytes(tarfile.RECORDSIZE)):
            with self.assertRaisesRegex(ValueError, "terminator"):
                self.read(archive=invalid)
        mutated = bytearray(self.archive)
        mutated[-1] = 1
        with self.assertRaisesRegex(ValueError, "terminator"):
            self.read(archive=bytes(mutated))

    def test_rejects_mutable_and_oversized_archive_first(self):
        for payload in (bytearray(self.archive), memoryview(self.archive),
                        b"", bytes(reader._MAX_ARCHIVE_SIZE + 1)):
            with self.subTest(kind=type(payload)), self.assertRaisesRegex(ValueError, "archive size"):
                self.read(archive=payload)


if __name__ == "__main__":
    unittest.main()
