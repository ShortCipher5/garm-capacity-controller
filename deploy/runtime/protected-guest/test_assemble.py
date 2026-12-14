from copy import deepcopy
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tracemalloc
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import assemble as builder
import preflight_artifacts
import stage_runner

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

class AssemblyV3Test(unittest.TestCase):
    """Synthetic archive/stage/assembly/preflight only; no guest or vendor execution."""

    EPOCH = 1700000000
    COMMIT = "a" * 40
    SCOPE = "externals/node20/lib/node_modules/npm/node_modules/@pkgjs/example/index.js"
    TARGET = "externals/node20/lib/node_modules/npm/bin/npm-cli.js"
    LINK = "externals/node20/bin/npm"
    LITERAL = "../lib/node_modules/npm/bin/npm-cli.js"
    LAYOUT_SHA = "775b2dd36ace30ea3447d0ed735a486294456d0684eb9999f972fcb70996c59b"

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.staged = self.root / "stage"
        self.runner = self.staged / RUNNER_ROOT
        self.runner.parent.mkdir(parents=True)
        elf = bytearray(64)
        elf[:7] = b"\x7fELF\x02\x01\x01"
        elf[16], elf[18] = 2, 62
        init_stub = bytes(elf)
        elf[63] = 1
        runner_files = {
            "bin/Runner.Listener": (bytes(elf), 0o555),
            "bin/Runner.Listener.dll": (b"synthetic managed listener\n", 0o444),
            self.TARGET: (b"synthetic npm target\n", 0o555),
            self.SCOPE: (b"synthetic npm scope fixture\n", 0o444),
        }
        base = {INIT: (init_stub, 0o555), "usr/bin/probe": (b"synthetic base regular\n", 0o444)}
        for name, (body, mode) in base.items():
            path = self.staged / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
            path.chmod(mode)
        (self.staged / "bin").symlink_to("usr/bin")
        source_archive = self.tar_bytes({}, runner_files, {self.LINK: self.LITERAL})
        self.archive = self.root / "synthetic-runner.tar.gz"
        with self.archive.open("xb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=self.EPOCH) as packed:
            packed.write(source_archive)
        base_source = self.root / "synthetic-base.tar"
        base_source.write_bytes(self.tar_bytes({}, base, {"bin": "usr/bin"}))
        toolchain = self.root / "synthetic-toolchain"
        toolchain.write_bytes(b"fixture provenance bytes, not a toolchain\n")
        self.upstream = {"runner_archive": self.archive, "base_rootfs": base_source, "go_toolchain": toolchain}
        self.pins = {name: digest(file.read_bytes()) for name, file in self.upstream.items()}

        def rows(files):
            return {name: {"sha256": digest(body), "size": len(body), "mode": f"{mode:04o}"}
                    for name, (body, mode) in files.items()}

        self.stage_lock = {"schema": "protected-runner-stage-v3", "archive_sha256": self.pins["runner_archive"],
                           "files": rows(runner_files), "links": {self.LINK: self.LITERAL}}
        self.stage_raw = self.raw(self.stage_lock)
        self.stage_pin = digest(self.stage_raw)
        self.stage_path = self.root / "reviewed-stage.json"
        self.stage_path.write_bytes(self.stage_raw)
        stage_runner.stage(self.archive, self.runner, self.stage_raw, self.stage_pin)
        self.files = base | {RUNNER_ROOT + "/" + path: row for path, row in runner_files.items()}
        self.links = {"bin": "usr/bin", RUNNER_ROOT + "/" + self.LINK: self.LITERAL}
        self.lock = {
            "schema": builder.ASSEMBLY_V3, "commit": self.COMMIT, "architecture": "x86_64", "epoch": self.EPOCH,
            "runner_release": "0.0.0", "runner_uid": 1001, "runner_gid": 1001, "input_digests": self.pins,
            "runner_layout_version": "protected-runner-layout/v3", "runner_bundle_sha256": self.LAYOUT_SHA,
            "runner_stage_lock_sha256": self.stage_pin,
            "image_profile": {"id": "synthetic-scoped-npm-v3", "max_file_bytes": 128,
                              "max_payload_bytes": 1024, "max_rootfs_members": 64},
            "files": rows(self.files) | {name: {"target": target} for name, target in self.links.items()},
        }
        self.lock_path = self.root / "reviewed-assembly.json"
        self.lock_path.write_bytes(self.raw(self.lock))
        self.lock_pin = digest(self.raw(self.lock))
        dirs = {str(parent): 0o755 for name in self.files.keys() | self.links.keys()
                for parent in Path(name).parents if str(parent) != "."}
        dirs.update({"dev": 0o755, "proc": 0o755, "sys": 0o755, "run": 0o755, "tmp": 0o1777})
        metadata = (b'{"architecture":"x86_64","creation_date":1700000000,'
                    b'"properties":{"description":"Unqualified protected runner fixture"}}\n')
        # Independent synthetic archive pins derived before the builder runs,
        # from test bytes rather than staged paths or output receipts.
        self.image_pins = {"rootfs": digest(self.tar_bytes(dirs, self.files, self.links)),
                           "metadata": digest(self.tar_bytes({}, {"metadata.yaml": (metadata, 0o444)}, {}))}

    @staticmethod
    def raw(obj):
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

    def tar_bytes(self, dirs, files, links):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for group, entries in enumerate((dirs, files, links)):
                for name in sorted(entries):
                    member = tarfile.TarInfo(name)
                    member.uid = member.gid = 0
                    member.uname = member.gname = "root"
                    member.mtime = self.EPOCH
                    if group == 0:
                        member.type, member.mode = tarfile.DIRTYPE, dirs[name]
                        tar.addfile(member)
                    elif group == 1:
                        body, member.mode = files[name]
                        member.size = len(body)
                        tar.addfile(member, io.BytesIO(body))
                    else:
                        member.type, member.mode, member.linkname = tarfile.SYMTYPE, 0o777, links[name]
                        tar.addfile(member)
        return out.getvalue()

    def build(self, name="out", lock=None, *, source_lock=None, source_pin=None):
        raw = self.raw(self.lock if lock is None else lock)
        out = self.root / name
        assemble(self.staged, out, raw, digest(raw), self.COMMIT,
                 stage_lock_bytes=self.stage_raw if source_lock is None else source_lock,
                 expected_stage_lock_sha=self.stage_pin if source_pin is None else source_pin)
        return out

    def preflight(self, out, *, stage_pin=None, stage_path=None):
        preflight_artifacts.check(out, self.lock_path, self.lock_pin, self.COMMIT, self.upstream, self.image_pins,
                                  stage_lock_path=self.stage_path if stage_path is None else stage_path,
                                  stage_lock_pin=self.stage_pin if stage_pin is None else stage_pin)

    def test_v4_fixed_profile_pins_and_layout_document(self):
        lock = deepcopy(self.lock)
        stage = stage_runner.strict_json(self.stage_raw)
        layout = {"files": {name: facts["sha256"] for name, facts in stage["files"].items()},
                  "links": stage["links"]}
        wire = builder.runner_layout_v3.canonical_runner_layout_v4(layout)
        lock.update(schema=builder.ASSEMBLY_V4, runner_release="2.338.2",
                    image_profile=dict(builder.V4_PROFILE), runner_layout_version=builder.V4_LAYOUT,
                    runner_bundle_sha256=builder.runner_layout_v3.runner_layout_digest_v4(layout))
        lock["files"][builder.V4_LAYOUT_PATH] = {"sha256": digest(wire), "size": len(wire), "mode": "0444"}
        path = self.staged / builder.V4_LAYOUT_PATH
        path.write_bytes(wire)
        path.chmod(0o444)
        for name, target in builder.V4_PID1_LINKS.items():
            lock["files"][name] = {"target": target}
            link = self.staged / name
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target)
        for name in builder.V4_MARKERS:
            lock["files"][name] = {"sha256": digest(b""), "size": 0, "mode": "0600"}
            marker = self.staged / name
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.touch(mode=0o600)
        with self.assertRaisesRegex(ValueError, "wrong fixed v4"):
            self.build(lock=lock)
        with patch.object(builder, "V4_ARCHIVE", stage["archive_sha256"]):
            for name in builder.V4_MARKERS:
                mutated = deepcopy(lock)
                mutated["files"].pop(name)
                with self.assertRaisesRegex(ValueError, "empty v4 layout markers"):
                    self.build("missing-marker", lock=mutated)
                mutated = deepcopy(lock)
                mutated["files"][name].update(size=1, sha256=digest(b"x"))
                with self.assertRaisesRegex(ValueError, "empty v4 layout markers"):
                    self.build("nonempty-marker", lock=mutated)
            for name in ("run/other", "var/lib/garm-capacity/old", "etc/garm-capacity/jit", "usr/bin/other"):
                mutated = deepcopy(lock)
                mutated["files"][name] = {"sha256": digest(b""), "size": 0, "mode": "0600"}
                with self.assertRaisesRegex(ValueError, "runtime-only|invalid or oversized"):
                    self.build("wrong-marker", lock=mutated)
            out = self.build(lock=lock)
            receipt = json.loads((out / "assembly-receipt.json").read_bytes())
            self.assertEqual(receipt["schema"], "protected-guest-assembly-receipt-v4")
            self.assertFalse(receipt["boot_qualified"])
            for bad in (None, {"target": "../lib/systemd/systemd"}, deepcopy(lock["files"][INIT])):
                mutated = deepcopy(lock)
                if bad is None:
                    mutated["files"].pop("usr/sbin/init")
                else:
                    mutated["files"]["usr/sbin/init"] = bad
                with self.assertRaisesRegex(ValueError, "v4 PID1"):
                    self.build("bad-pid1", lock=mutated)
            link = self.staged / "usr/sbin/init"
            link.unlink()
            link.symlink_to("../lib/systemd/systemd")
            with self.assertRaisesRegex(ValueError, "staged link target mismatch"):
                self.build("changed-pid1", lock=lock)
            with tarfile.open(out / "rootfs.tar") as tar:
                for name in builder.V4_MARKERS:
                    marker = tar.getmember(name)
                    self.assertEqual((marker.uid, marker.gid, marker.mode, marker.size), (0, 0, 0o600, 0))
                for name, target in builder.V4_PID1_LINKS.items():
                    self.assertEqual(tar.getmember(name).linkname, target)
                self.assertEqual(tar.extractfile(builder.V4_LAYOUT_PATH).read(), wire)
            mutated = deepcopy(lock)
            mutated["image_profile"]["max_payload_bytes"] += 1
            with self.assertRaisesRegex(ValueError, "invalid reviewed"):
                self.build("bad-profile", lock=mutated)
            mutated = deepcopy(lock)
            mutated["files"][builder.V4_LAYOUT_PATH]["sha256"] = "9" * 64
            with self.assertRaisesRegex(ValueError, "layout document"):
                self.build("bad-document", lock=mutated)
            mutated = deepcopy(lock)
            mutated["schema"] = builder.ASSEMBLY_V3
            with self.assertRaisesRegex(ValueError, "invalid reviewed"):
                self.build("legacy-budget", lock=mutated)

    def test_actual_stage_v3_assembles_and_preflights_deterministically(self):
        a, b = self.build(), self.build("other")
        for f in a.iterdir():
            self.assertEqual(f.read_bytes(), (b / f.name).read_bytes(), f.name)
        with tarfile.open(a / "rootfs.tar") as tar:
            self.assertEqual(len(tar.getmembers()), 30)
            self.assertEqual({m.name for m in tar if m.isfile()}, self.files.keys())
            leaf = tar.getmember(RUNNER_ROOT + "/" + self.LINK)
            self.assertTrue(leaf.issym())
            self.assertEqual((leaf.linkname, leaf.size, leaf.uid, leaf.gid, leaf.mtime),
                             (self.LITERAL, 0, 0, 0, self.EPOCH))
            self.assertTrue(tar.getmember(str(Path(leaf.name).parent)).isdir())
            self.assertTrue(tar.getmember("bin").issym())    # separate OS alias graph
            for name in (self.SCOPE, self.TARGET):
                tar_name = RUNNER_ROOT + "/" + name
                body, mode = self.files[tar_name]
                self.assertEqual((tar.extractfile(tar_name).read(), tar.getmember(tar_name).mode), (body, mode))
        receipt = json.loads((a / "assembly-receipt.json").read_bytes())
        self.assertEqual((receipt["schema"], receipt["runner_stage_schema"], receipt["runner_stage_lock_sha256"]),
                         (builder.RECEIPT_V3, "protected-runner-stage-v3", self.stage_pin))
        self.assertEqual((receipt["runner_bundle_sha256"], receipt["payload_bytes"], receipt["rootfs_members"]),
                         (self.LAYOUT_SHA, 227, 30))
        self.assertIs(receipt["boot_qualified"], False)
        self.assertIs(receipt["vendor_signature_verified_by_builder"], False)
        self.preflight(a)
        self.preflight(b)

    def test_actual_v3_cli_keeps_external_pins_separate(self):
        out = self.root / "cli-output"
        stage = ["--runner-stage-lock", str(self.stage_path),
                 "--expected-runner-stage-lock-sha256", self.stage_pin]
        common = ["--lock", str(self.lock_path), "--expected-lock-sha256", self.lock_pin,
                  "--expected-commit", self.COMMIT]
        build_argv = [sys.executable, "-B", builder.__file__, "--staged", str(self.staged),
                      "--destination", str(out), *common]
        missing = subprocess.run(build_argv, capture_output=True, text=True, timeout=15)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("independently approved stage lock", missing.stderr)
        self.assertFalse(out.exists())
        alias = self.root / "assembly-lock-alias"
        alias.symlink_to(self.lock_path.name)
        linked = [str(alias) if arg == str(self.lock_path) else arg for arg in build_argv]
        refused = subprocess.run([*linked, *stage], capture_output=True, text=True, timeout=15)
        self.assertNotEqual(refused.returncode, 0)
        self.assertFalse(out.exists())
        built = subprocess.run([*build_argv, *stage], capture_output=True, text=True, timeout=15)
        self.assertEqual(built.returncode, 0, built.stderr)
        check_argv = [sys.executable, "-B", preflight_artifacts.__file__, "--assembly", str(out), *common, *stage,
                      "--base-rootfs", str(self.upstream["base_rootfs"]),
                      "--runner-archive", str(self.upstream["runner_archive"]),
                      "--go-toolchain", str(self.upstream["go_toolchain"]),
                      "--expected-rootfs-sha256", self.image_pins["rootfs"],
                      "--expected-metadata-sha256", self.image_pins["metadata"]]
        checked = subprocess.run(check_argv, capture_output=True, text=True, timeout=15)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertIn("remain unqualified", checked.stdout)

    def test_refuses_downgraded_or_unpinned_stage(self):
        args = (self.staged, self.root / "out", self.raw(self.lock), self.lock_pin, self.COMMIT)
        with self.assertRaisesRegex(ValueError, "independently approved stage lock"):
            assemble(*args)
        with self.assertRaisesRegex(ValueError, "independently approved stage lock"):
            self.build(source_pin="9" * 64)
        for version in (1, 2):
            with self.subTest(version=version):
                stage = deepcopy(self.stage_lock)
                stage["schema"] = f"protected-runner-stage-v{version}"
                stage["files"].pop(self.SCOPE)
                if version == 1:
                    stage.pop("links")
                raw = self.raw(stage)
                stage_runner.parse_lock(raw, digest(raw))
                lock = deepcopy(self.lock)
                lock["runner_stage_lock_sha256"] = digest(raw)
                with self.assertRaisesRegex(ValueError, "wrong stage schema or runner archive pin"):
                    self.build(lock=lock, source_lock=raw, source_pin=digest(raw))
        bad = deepcopy(self.lock)
        bad["input_digests"]["runner_archive"] = "9" * 64
        with self.assertRaisesRegex(ValueError, "wrong stage schema or runner archive pin"):
            self.build(lock=bad)
        self.assertFalse((self.root / "out").exists())

    def test_layout_hash_does_not_admit_wrong_mode_size_or_member(self):
        for key, value in (("mode", "0444"), ("size", 22)):
            with self.subTest(key=key):
                bad = deepcopy(self.lock)
                bad["files"][RUNNER_ROOT + "/" + self.TARGET][key] = value
                self.assertEqual(bad["runner_bundle_sha256"], self.LAYOUT_SHA)
                with self.assertRaisesRegex(ValueError, "do not match pinned stage lock"):
                    self.build(lock=bad)
        for old, new in ((self.SCOPE, self.SCOPE.replace("node20", "node24")),
                         (self.SCOPE, self.SCOPE.replace("/npm/node_modules", "/npm"))):
            bad = deepcopy(self.lock)
            prefix = RUNNER_ROOT + "/"
            bad["files"][prefix + new] = bad["files"].pop(prefix + old)
            with self.assertRaises(ValueError):
                self.build(lock=bad)
        bad = deepcopy(self.lock)
        bad["files"]["etc/borrow-runner"] = {"target": "../opt"}
        with self.assertRaisesRegex(ValueError, "OS link crosses runner tree"):
            self.build(lock=bad)
        self.assertFalse((self.root / "out").exists())

    def test_profile_bounded_before_publication(self):
        for key, value in (("max_file_bytes", 63), ("max_payload_bytes", 226), ("max_rootfs_members", 29),
                           ("max_payload_bytes", (512 << 20) + 1),
                           ("max_file_bytes", (512 << 20) + 1), ("max_file_bytes", True)):
            with self.subTest(key=key, value=value):
                bad = deepcopy(self.lock)
                bad["image_profile"][key] = value
                with self.assertRaises(ValueError):
                    self.build(lock=bad)
        self.assertEqual((builder.MAX_FILE, builder.MAX_PAYLOAD), (512 << 20, 512 << 20))
        self.assertFalse((self.root / "out").exists())

    def test_stage_valid_wire_over_one_mib_refuses_before_publication(self):
        # Exactly one byte over the neutral projection ceiling, but well
        # below the leaf, row, staged payload and output member budgets.
        count = 4000
        stage = deepcopy(self.stage_lock)
        prefix = RUNNER_ROOT + "/"
        staged_regular = {name.removeprefix(prefix): entry for name, entry in self.files.items()
                          if name.startswith(prefix)}
        layout = {"files": {name: row["sha256"] for name, row in stage["files"].items()},
                  "links": stage["links"]}
        limit = 1 << 20
        base_size = len(self.raw(layout))
        leaf_len, remainder = divmod(limit + 1 - base_size - count * 70, count)
        source_dir = "bin/" + "a" * 70 + "/" + "b" * 65 + "/"
        body = b"x"
        pin = digest(body)
        lock = deepcopy(self.lock)
        for i in range(count):
            name = (source_dir + f"entry-{i:04d}-").ljust(leaf_len + (i < remainder), "c")
            row = {"sha256": pin, "size": 1, "mode": "0444"}
            stage["files"][name] = row
            layout["files"][name] = pin
            staged_regular[name] = (body, 0o444)
            lock["files"][prefix + name] = row
        body = self.raw(layout)
        self.assertEqual(len(body), limit + 1)
        self.assertLess(len(stage["files"]) + len(stage["links"]), 12000)
        # This is the digest the old manual hashing path would have accepted.
        lock["runner_bundle_sha256"] = digest(b"garm-protected-runner-layout/v3\x00" + body)
        lock["image_profile"]["max_payload_bytes"] = 8192
        lock["image_profile"]["max_rootfs_members"] = 4200

        custom_archive = self.root / "synthetic-long-inventory.tar.gz"
        with custom_archive.open("xb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=self.EPOCH) as packed:
            packed.write(self.tar_bytes({}, staged_regular, stage["links"]))
        stage["archive_sha256"] = digest(custom_archive.read_bytes())
        raw = self.raw(stage)
        stage_pin = digest(raw)
        lock["runner_stage_lock_sha256"] = stage_pin
        lock["input_digests"]["runner_archive"] = stage["archive_sha256"]
        self.runner.rename(self.root / "prior-small-runner-stage")
        stage_runner.stage(custom_archive, self.runner, raw, stage_pin)
        self.assertTrue((self.runner / name).is_file())  # successful actual synthetic staging
        with patch.object(builder, "publish_assembly", side_effect=AssertionError("oversized layout reached publisher")):
            with self.assertRaisesRegex(ValueError, "oversized canonical v3 layout"):
                self.build(lock=lock, source_lock=raw, source_pin=stage_pin)
        self.assertFalse((self.root / "out").exists())

    def test_exact_staged_bytes_size_mode_and_link_type(self):
        path = self.runner / self.SCOPE
        original = path.read_bytes()
        for data, mode in ((original[1:] + b"!", 0o444), (original[:-1], 0o444), (original, 0o555)):
            with self.subTest(size=len(data), mode=mode):
                path.unlink()
                path.write_bytes(data)
                path.chmod(mode)
                with self.assertRaises(ValueError):
                    self.build()
                self.assertFalse((self.root / "out").exists())
        path.unlink()
        path.write_bytes(original)
        path.chmod(0o444)
        link = self.runner / self.LINK
        link.unlink()
        link.symlink_to("../lib/./node_modules/npm/bin/npm-cli.js")
        with self.assertRaisesRegex(ValueError, "runner link mismatch"):
            self.build()
        link.unlink()
        link.write_text(self.LITERAL)
        with self.assertRaisesRegex(ValueError, "runner link mismatch"):
            self.build()
        link.unlink()
        link.symlink_to(self.LITERAL)
        target_parent = (self.runner / self.TARGET).parent
        backup = target_parent.with_suffix(".other")
        target_parent.rename(backup)
        target_parent.symlink_to(backup.name)
        with self.assertRaises(OSError):
            self.build()
        self.assertFalse((self.root / "out").exists())

    def test_preflight_refuses_receipt_stage_and_hash_mismatch(self):
        out = self.build()
        self.preflight(out)
        path = out / "assembly-receipt.json"
        original = path.read_bytes()
        for key, value in (("runner_stage_lock_sha256", "9" * 64), ("runner_layout_version", "protected-runner-layout/v2"),
                           ("payload_bytes", 227.0), ("rootfs_members", 31), ("runner_uid", 1001.0),
                           ("boot_qualified", True), ("image_profile", {"id": "not-approved"})):
            with self.subTest(field=key):
                receipt = json.loads(original)
                receipt[key] = value
                path.write_bytes(self.raw(receipt))
                with self.assertRaises(ValueError):
                    self.preflight(out)
        path.write_bytes(original)
        stage_alias = self.root / "stage-alias"
        stage_alias.symlink_to(self.stage_path.name)
        with self.assertRaises(OSError):
            self.preflight(out, stage_path=stage_alias)
        with self.assertRaises(ValueError):
            self.preflight(out, stage_pin="9" * 64)
        with (out / "rootfs.tar").open("ab") as stream:
            stream.write(b"modified artifact")
        with self.assertRaisesRegex(ValueError, "assembly digest mismatch"):
            self.preflight(out)

    def test_interrupted_publish_leaves_no_accepted_receipt(self):
        rename = Path.rename

        def interrupt(path, destination):
            if path.name == "assembly-receipt.json":
                raise OSError("synthetic final publish interruption")
            return rename(path, destination)

        with patch.object(Path, "rename", interrupt):
            with self.assertRaisesRegex(OSError, "final publish interruption"):
                self.build()
        out = self.root / "out"
        self.assertEqual({p.name for p in out.iterdir()}, {"rootfs.tar", "metadata.tar"})
        with self.assertRaisesRegex(ValueError, "missing or inaccessible regular input"):
            self.preflight(out)
