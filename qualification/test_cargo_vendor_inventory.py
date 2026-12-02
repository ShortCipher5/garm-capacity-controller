from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import cargo_vendor_inventory as inv


def sha(data):
    return hashlib.sha256(data).hexdigest()


CRATE = "sequoia-openpgp"
VERSION = "2.5.1"
ARCHIVE = "1" * 64  # synthetic; never a release digest
PAYLOAD = b"synthetic reviewed source\n"
TREE = sha(b'garm/cargo-vendor-tree/v1\0' + json.dumps(
    [["src/lib.rs", 0, len(PAYLOAD), sha(PAYLOAD)]], separators=(",", ":"),
).encode())
CHECKSUM = json.dumps({"package": ARCHIVE, "files": {"src/lib.rs": sha(PAYLOAD)}}).encode()


def lock(source=inv.ORIGIN, checksum=ARCHIVE):
    return f'''version = 4
[[package]]
name = "{inv.ROOT}"
version = "0.0.0"
dependencies = ["{CRATE}"]
[[package]]
name = "{CRATE}"
version = "{VERSION}"
source = "{source}"
checksum = "{checksum}"
'''.encode()


def index(*, version=VERSION, checksum=ARCHIVE, yanked=False, extra=b""):
    return json.dumps({"name": CRATE, "vers": version, "cksum": checksum, "yanked": yanked}).encode() + b"\n" + extra


def observe(*, descriptor=5, reference=TREE, raw_lock=None, lock_pin=None, index_doc=None, index_pin=None, **kwargs):
    raw_lock = lock() if raw_lock is None else raw_lock
    index_doc = index() if index_doc is None else index_doc
    args = {
        "reviewed_lock_sha256": lock_pin or sha(raw_lock),
        "indexes": (inv.ReviewedRegistryIndex(CRATE, index_doc, index_pin or sha(index_doc)),),
        "vendor_trees": (inv.HeldVendorTree(CRATE, VERSION, descriptor, reference),),
        "max_index_bytes": 1 << 20, "max_entries": 12, "max_file_bytes": 1024,
    }
    args.update(kwargs)
    return inv.observe_cargo_sources(raw_lock, **args)


class RegistryConsistencyTest(unittest.TestCase):
    def test_refuses_manifest_and_registry_substitution_before_tree_walk(self):
        for kwargs in (
            {"lock_pin": "a" * 64}, {"raw_lock": lock(source="git+https://example.invalid/source")},
            {"index_pin": "a" * 64}, {"index_doc": index(checksum="b" * 64)},
            {"index_doc": index(version="2.5.0")}, {"index_doc": index(yanked=True)},
            {"index_doc": index(extra=index())}, {"index_doc": index().replace(b'"yanked"', b'"k", "yanked"')},
            {"index_doc": index().replace(b'"yanked": false', b'"yanked": false, "yanked": false')},
            {"indexes": ()}, {"max_index_bytes": 16}, {"max_entries": True},
        ):
            with self.subTest(kwargs=kwargs), patch.object(inv, "_vendor") as vendor:
                with self.assertRaises(ValueError):
                    observe(**kwargs)
                vendor.assert_not_called()

    def test_accepts_multiple_historical_records_but_no_unmatched_lock_pin(self):
        raw = index(version="2.5.0", yanked=True) + index()
        with patch.object(inv.os, "fstat", return_value=SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFDIR)), (
            patch.object(inv, "_vendor", return_value=TREE)
        ) as vendor:
            self.assertEqual(observe(index_doc=raw), (inv.ObservedCargoSource(CRATE, VERSION, ARCHIVE, TREE),))
            vendor.assert_called_once_with(5, ARCHIVE, TREE, [12, 1024])


    def test_full_observation_also_cross_checks_measured_vendor_leaves(self):
        info = lambda mode, ino, size=0: SimpleNamespace(
            st_mode=mode, st_dev=100, st_ino=ino, st_size=size, st_mtime_ns=11, st_ctime_ns=12, st_nlink=1,
        )
        stats = {
            5: info(stat.S_IFDIR | 0o700, 1), 6: info(stat.S_IFDIR | 0o700, 1),
            7: info(stat.S_IFDIR | 0o700, 2), 8: info(stat.S_IFREG | 0o600, 3, len(PAYLOAD)),
            9: info(stat.S_IFREG | 0o600, 4, len(CHECKSUM)),
        }
        entries = {(5, "."): 6, (6, "src"): 7, (7, "lib.rs"): 8, (6, ".cargo-checksum.json"): 9}
        dirs = {6: ("src", ".cargo-checksum.json"), 7: ("lib.rs",)}
        files = {8: PAYLOAD, 9: CHECKSUM}
        with patch.multiple(
            inv.os, fstat=lambda fd: stats[fd], scandir=lambda fd: nullcontext(
                SimpleNamespace(name=name) for name in dirs[fd]
            ), stat=lambda name, *, dir_fd, follow_symlinks: stats[entries[dir_fd, name]],
            open=lambda name, flags, *, dir_fd: entries[dir_fd, name], close=lambda fd: None,
            pread=lambda fd, count, offset: files[fd][offset:offset + count],
        ):
            self.assertEqual(observe(), (inv.ObservedCargoSource(CRATE, VERSION, ARCHIVE, TREE),))
            with self.assertRaisesRegex(ValueError, "independent source pin"):
                observe(reference="a" * 64)
            files[8] = b"X" + PAYLOAD[1:]
            with self.assertRaisesRegex(ValueError, "measured files"):
                observe()


class VendorFilesystemTest(unittest.TestCase):
    def setUp(self):
        stage = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (stage / "src").mkdir()
        self.stage = stage
        self.payload = stage / "src" / "lib.rs"
        self.payload.write_bytes(PAYLOAD)
        self.sidecar = stage / ".cargo-checksum.json"
        self.sidecar.write_bytes(CHECKSUM)
        self.fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.fd)

    def test_real_directory_matches_independently_derived_synthetic_reference(self):
        self.assertEqual(observe(descriptor=self.fd), (inv.ObservedCargoSource(CRATE, VERSION, ARCHIVE, TREE),))

    def test_pinned_cargo_standard_comment_is_informational_only(self):
        comment = (
            "This file only protects against accidental modifications. "
            "It is not a security mechanism and does not protect against malicious changes."
        )
        document = json.loads(CHECKSUM)
        document["$comment"] = comment
        self.sidecar.write_text(json.dumps(document))
        self.assertEqual(observe(descriptor=self.fd), (inv.ObservedCargoSource(CRATE, VERSION, ARCHIVE, TREE),))

        for bad in (
            json.dumps({**document, "$comment": "different"}),
            json.dumps({**document, "$comment": None}),
            json.dumps({**document, "unreviewed": 1}),
            '{"$comment":"duplicate",' + json.dumps(document)[1:],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.sidecar.write_text(bad)
                observe(descriptor=self.fd)

        replacement = b"changed payload\n"
        self.payload.write_bytes(replacement)
        document["files"]["src/lib.rs"] = sha(replacement)
        self.sidecar.write_text(json.dumps(document))
        with self.assertRaisesRegex(ValueError, "independent source pin"):
            observe(descriptor=self.fd)

    def test_modified_file_and_matching_untrusted_sidecar_cannot_replace_review(self):
        replacement = b"changed payload\n"
        self.payload.write_bytes(replacement)
        self.sidecar.write_text(json.dumps({"package": ARCHIVE, "files": {"src/lib.rs": sha(replacement)}}))
        with self.assertRaisesRegex(ValueError, "independent source pin"):
            observe(descriptor=self.fd)

    def test_package_metadata_does_not_admit_modified_registry_pin_or_extra_leaf(self):
        self.sidecar.write_text(json.dumps({"package": "a" * 64, "files": {"src/lib.rs": sha(PAYLOAD)}}))
        with self.assertRaisesRegex(ValueError, "measured files"):
            observe(descriptor=self.fd)
        self.sidecar.write_bytes(CHECKSUM)
        (self.stage / "extra.rs").write_text("unexpected")
        with self.assertRaisesRegex(ValueError, "measured files"):
            observe(descriptor=self.fd)

    def test_refuses_links_and_changes_to_executable_bits(self):
        link = self.stage / "alias"
        for make_link in (os.link, os.symlink):
            with self.subTest(make_link=make_link):
                make_link(self.payload, link)
                with self.assertRaisesRegex(ValueError, "filesystem entry"):
                    observe(descriptor=self.fd)
                link.unlink()
        self.payload.chmod(0o700)
        with self.assertRaisesRegex(ValueError, "independent source pin"):
            observe(descriptor=self.fd)

    def test_refuses_exceeding_batch_byte_and_entry_budgets(self):
        for kwargs in ({"max_file_bytes": 3}, {"max_entries": 2}):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError, "vendor inventory budget"):
                observe(descriptor=self.fd, **kwargs)
