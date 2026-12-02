from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tarfile
import tracemalloc
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import assemble as builder

from assemble import INIT, LISTENER, LISTENER_DLL, RUNNER_ROOT, assemble, digest


class AssemblyTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.staged = self.root / "stage"
        self.stage = {
            "schema": "protected-guest-assembly-v1", "commit": "1" * 40, "architecture": "x86_64",
            "epoch": 1700000000, "runner_release": "9.9.9", "runner_uid": 1001, "runner_gid": 1001,
            "input_digests": {"base_rootfs": "2" * 64, "runner_archive": "3" * 64, "go_toolchain": "4" * 64},
            "files": {},
        }
        elf = bytearray(64)
        elf[:7] = b"\x7fELF\x02\x01\x01"
        elf[16], elf[18] = 2, 62
        self.stage_file(INIT, bytes(elf), "0555")
        self.stage_file(LISTENER, bytes(elf), "0555")
        self.stage_file("etc/local-fixture", b"test", "0444")
        self.stage_file(LISTENER_DLL, b"managed fixture", "0444")
        self.stage_file(RUNNER_ROOT + "/externals/node/bin/node", b"runtime fixture", "0555")
        asset = {n.removeprefix(RUNNER_ROOT + "/"): f["sha256"] for n, f in self.stage["files"].items() if n.startswith(RUNNER_ROOT + "/")}
        self.stage["runner_bundle_sha256"] = digest(json.dumps(asset, separators=(",", ":")).encode())

    def stage_file(self, name, body, mode):
        at = self.staged / name
        at.parent.mkdir(parents=True, exist_ok=True)
        at.write_bytes(body)
        at.chmod(int(mode, 8))
        self.stage["files"][name] = {"mode": mode, "sha256": digest(body)}
        return at

    def build(self, lock=None, name="out", trusted_sha=None):
        raw = json.dumps(lock or self.stage).encode()
        output = self.root / name
        assemble(self.staged, output, raw, trusted_sha or digest(raw), "1" * 40)
        return output

    def test_determinism_metadata_and_provenance(self):
        a = self.build()
        b = self.build(name="other")
        historical = {
            "assembly-receipt.json": "a3f03924011913f4cde0787d2843f8ad2f97adf92a152cbabd4f6a8ba2d281bf",
            "metadata.tar": "7580be8d2b22aa6a1b6e46e4e0fb0bc985a5e3bd5fa83a329fd761686578d8a1",
            "rootfs.tar": "e064fe5e642f095d17dc590e477638ac99d7ffda4b2e4f18916caca18ffb61cf",
        }
        self.assertEqual({f.name: digest(f.read_bytes()) for f in a.iterdir()}, historical)
        for f in a.iterdir():
            self.assertEqual(f.read_bytes(), (b / f.name).read_bytes(), f.name)
        with tarfile.open(a / "rootfs.tar") as f:
            self.assertEqual(f.getmember(INIT).mode, 0o555)
            self.assertEqual(f.getmember(INIT).uid, 0)
            self.assertEqual(f.getmember("tmp").mode, 0o1777)
        with tarfile.open(a / "metadata.tar") as f:
            self.assertEqual(f.getnames(), ["metadata.yaml"])
            self.assertEqual(json.load(f.extractfile("metadata.yaml"))["architecture"], "x86_64")
        receipt = json.loads((a / "assembly-receipt.json").read_text())
        self.assertEqual(receipt["init_sha256"], self.stage["files"][INIT]["sha256"])
        self.assertFalse(receipt["boot_qualified"])
        self.assertFalse(receipt["vendor_signature_verified_by_builder"])

    def test_unapproved_lock_commit_provenance_or_bundle(self):
        with self.assertRaises(ValueError):
            self.build(trusted_sha="0" * 64)
        for k, v in [("commit", "3" * 40), ("input_digests", {}), ("runner_bundle_sha256", "e" * 64), ("runner_uid", 0)]:
            with self.subTest(k=k):
                bad = deepcopy(self.stage)
                bad[k] = v
                with self.assertRaises(ValueError):
                    self.build(bad)
        self.assertFalse((self.root / "out").exists())

    def test_unsafe_paths_and_writable_binary(self):
        for name in ["../outside", "/outside", "etc//file", "run/owner-token"]:
            with self.subTest(name=name):
                bad = deepcopy(self.stage)
                bad["files"][name] = bad["files"].pop("etc/local-fixture")
                with self.assertRaises(ValueError):
                    self.build(bad)
        (self.staged / INIT).chmod(0o755)
        with self.assertRaises(ValueError):
            self.build()

    def test_changed_binary_arch_and_symlink_rejected(self):
        file = self.staged / INIT
        file.chmod(0o755)
        body = file.read_bytes()
        file.write_bytes(b"!"+body[1:])
        file.chmod(0o555)
        with self.assertRaises(ValueError):
            self.build()
        self.stage["files"][INIT]["sha256"] = digest(file.read_bytes())
        with self.assertRaises(ValueError):
            self.build()
        file.unlink()
        file.symlink_to(self.staged / LISTENER)
        with self.assertRaises(OSError):
            self.build()

    def test_existing_output_not_touched(self):
        (self.root / "out").mkdir()
        with self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual(list((self.root / "out").iterdir()), [])

    def test_pinned_relative_links_and_tar_metadata(self):
        for name, target in [("etc/alias", "local-fixture"), ("etc/alias2", "alias"), ("bin", "usr/bin"), ("usr/copy", "../etc/alias2")]:
            path = self.staged / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(target)
            self.stage["files"][name] = {"target": target}
        self.stage_file("usr/bin/base", b"bin", "0444")
        first, second = self.build(), self.build(name="other")
        self.assertEqual((first / "rootfs.tar").read_bytes(), (second / "rootfs.tar").read_bytes())
        with tarfile.open(first / "rootfs.tar") as tar:
            member = tar.getmember("usr/copy")
            self.assertTrue(member.issym())
            self.assertEqual((member.uid, member.mtime, member.linkname, member.size), (0, self.stage["epoch"], "../etc/alias2", 0))

    def test_links_fail_before_archive_on_bad_graph(self):
        for target in ["alias", "/etc/local-fixture", "../../outside", "other/../local-fixture", "absent", "../run"]:
            with self.subTest(target=target):
                bad = deepcopy(self.stage)
                bad["files"]["etc/alias"] = {"target": target}
                with self.assertRaises(ValueError):
                    self.build(bad)
        self.assertFalse((self.root / "out").exists())

    def test_link_ancestor_and_on_disk_target_mismatch(self):
        bad = deepcopy(self.stage)
        bad["files"]["etc/alias"] = {"target": "local-fixture"}
        bad["files"]["etc/alias/descendant"] = {"mode":"0444", "sha256":"a"*64}
        with self.assertRaises(ValueError):
            self.build(bad)
        del bad["files"]["etc/alias/descendant"]
        (self.staged / "etc/alias").symlink_to("elsewhere")
        with self.assertRaises(ValueError):
            self.build(bad)


    def test_reject_runner_root_script_link_and_missing_descriptor_dll(self):
        for member, entry in [("run.sh", {"sha256": "a" * 64, "mode": "0555"}),
                              ("bin/listener-alias", {"target": "Runner.Listener"}),
                              ("externals", {"target": "../somewhere"}),
                              (".credentials", {"sha256": "a" * 64, "mode": "0444"})]:
            with self.subTest(member=member):
                bad = deepcopy(self.stage)
                bad["files"][RUNNER_ROOT + "/" + member] = entry
                with self.assertRaises(ValueError):
                    self.build(bad)
        bad = deepcopy(self.stage)
        del bad["files"][LISTENER_DLL]
        with self.assertRaises(ValueError):
            self.build(bad)

    def test_reject_writable_runner_dll(self):
        (self.staged / LISTENER_DLL).chmod(0o644)
        with self.assertRaises(ValueError):
            self.build()


    def test_streams_large_member_without_retaining_payload(self):
        name = "etc/streamed-fixture"
        staged = self.staged / name
        chunk = b"x" * (1 << 20)
        with staged.open("xb") as f:
            for _ in range(16):
                f.write(chunk)
        staged.chmod(0o444)
        with staged.open("rb") as f:
            expected = hashlib.file_digest(f, "sha256").hexdigest()
        self.stage["files"][name] = {"mode": "0444", "sha256": expected}
        tracemalloc.start()
        try:
            result = self.build()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 8 << 20)
        with tarfile.open(result / "rootfs.tar") as tar, tar.extractfile(name) as emitted:
            self.assertEqual(tar.getmember(name).size, 16 << 20)
            self.assertEqual(hashlib.file_digest(emitted, "sha256").hexdigest(), expected)

    def test_aggregate_and_per_member_limits_leave_no_destination(self):
        # Exercise both independently at small sizes; the production v1
        # limit is unchanged and cannot be supplied by an input lock.
        self.assertEqual(builder.MAX_PAYLOAD, 512 << 20)
        self.assertEqual(builder.MAX_FILE, 512 << 20)
        with patch.object(builder, "MAX_PAYLOAD", 100):
            with self.assertRaisesRegex(ValueError, "aggregate limit"):
                self.build()
        with patch.object(builder, "MAX_FILE", 63):
            with self.assertRaisesRegex(ValueError, "unsafe staged file"):
                self.build()
        self.assertEqual(list(self.root.iterdir()), [self.staged])

    def test_growth_after_copy_cannot_publish_archive_or_receipt(self):
        path = self.staged / "etc/local-fixture"
        exact_read = builder.TarInput.read

        def append_during_copy(body, size):
            data = exact_read(body, size)
            # The four-byte file is read completely through the checked
            # stream first; digest of those bytes alone would still match.
            if data == b"test":
                path.chmod(0o644)
                with path.open("ab") as f:
                    f.write(b"!")
                path.chmod(0o444)
            return data

        with patch.object(builder.TarInput, "read", append_during_copy):
            with self.assertRaisesRegex(ValueError, "hash or size mismatch"):
                self.build()
        self.assertEqual(list(self.root.iterdir()), [self.staged])
