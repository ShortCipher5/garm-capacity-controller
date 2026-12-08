from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import preflight_artifacts
import runner_archive_provenance as provenance


NAME = "actions-runner-linux-x64-2.338.2.tar.gz"
POLICY = provenance.ArchivePolicy(
    NAME, 800, "a" * 64, "b" * 64, "c" * 64, "d" * 64,
    "github.com/actions/runner/.github/workflows/reviewed-build.yml", "1" * 40,
    "refs/heads/releases/reviewed", "2" * 40, 65123,
)


def result():
    return [{"verificationResult": {
        "signature": {"certificate": {"sourceRepositoryIdentifier": provenance.REPOSITORY_ID}},
        "verifiedTimestamps": [{"type": "Tlog"}],
        "statement": {
            "_type": "https://in-toto.io/Statement/v1", "predicateType": provenance.PREDICATE,
            "subject": [{"name": NAME, "digest": {"sha256": POLICY.archive_sha256}}],
        },
    }}]


def raw(value):
    return json.dumps(value, separators=(",", ":")).encode()


def opts():
    return {
        "policy": POLICY, "archive_fd": 4, "bundle_fd": 5, "trusted_root_fd": 6, "verifier_fd": 7,
        "assembly": Path("assembly"), "lock": Path("lock"), "lock_pin": "f" * 64, "commit": "a" * 40,
        "upstream": {"base_rootfs": Path("debian-input"), "go_toolchain": Path("go-toolchain")},
        "image_pins": {"rootfs": "9" * 64, "metadata": "8" * 64},
        "stage_lock": Path("stage-lock"), "stage_lock_pin": "7" * 64,
    }


class ArchiveProvenanceTests(unittest.TestCase):
    def test_no_default_and_no_path_or_oci_subject_mode(self):
        for kwargs in (
            {"policy": None}, {"policy": replace(POLICY, archive_name="oci://ghcr.io/actions/actions-runner")},
            {"bundle_fd": None}, {"verifier_fd": 4}, {"trusted_root_fd": True},
        ):
            a = opts() | kwargs
            with self.subTest(kwargs=kwargs), patch.object(provenance, "_isolated") as start:
                with self.assertRaises(ValueError):
                    provenance.check_attested_runner_image(**a)
                start.assert_not_called()

    def test_offline_backend_pins_workflow_and_exact_source_and_uses_held_files(self):
        command = provenance._command(7, 4, 5, 6, POLICY)
        self.assertEqual(command[:6], ("/proc/self/fd/7", "attestation", "verify", "/proc/self/fd/4",
                                      "--repo", "actions/runner"))
        for key, expected in (
            ("--source-ref", POLICY.source_ref), ("--source-digest", POLICY.source_commit),
            ("--signer-digest", POLICY.signer_commit), ("--signer-workflow", POLICY.signer_workflow),
            ("--bundle", "/proc/self/fd/5"), ("--custom-trusted-root", "/proc/self/fd/6"),
            ("--cert-oidc-issuer", provenance.ISSUER), ("--predicate-type", provenance.PREDICATE),
        ):
            self.assertEqual(command[command.index(key) + 1], expected)
        self.assertNotIn("--bundle-from-oci", command)
        self.assertNotIn("--signer-repo", command)  # mutually exclusive with path-bearing signer-workflow
        self.assertIn("--deny-self-hosted-runners", command)

    def test_requires_exact_raw_archive_subject_and_verified_repo_id(self):
        original = result()
        provenance._result(raw(original), POLICY)
        for key, value in (
            ("name", "oci://ghcr.io/actions/actions-runner"), ("digest", {"sha256": "b" * 64}),
            ("digest", {"sha256": POLICY.archive_sha256, "sha512": "c" * 128}), ("name", "./" + NAME),
        ):
            bad = result()
            bad[0]["verificationResult"]["statement"]["subject"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                provenance._result(raw(bad), POLICY)
        for key, value in (("sourceRepositoryIdentifier", 184286875), ("sourceRepositoryIdentifier", "123"),
                           ("sourceRepositoryIdentifier", "0")):
            bad = result()
            bad[0]["verificationResult"]["signature"]["certificate"][key] = value
            with self.assertRaises(ValueError):
                provenance._result(raw(bad), POLICY)
        bad = result()
        bad[0]["verificationResult"]["statement"]["subject"].append({"name": "other"})
        for wrong in (bad, [], original + original):
            with self.assertRaises(ValueError):
                provenance._result(raw(wrong), POLICY)

    def test_verified_archive_fd_is_same_byte_source_passed_to_v3_assembly_preflight(self):
        files = {fd: (30, fd, 800, 0, 0, 0, 17, 18) for fd in (4, 5, 6, 7)}
        with patch.object(provenance, "_isolated"), (
            patch.object(provenance.time, "monotonic", return_value=100)
        ), patch.object(
            provenance, "_measure", side_effect=lambda fd, *a, **k: files[fd],
        ), patch.object(provenance, "_identity", side_effect=lambda fd: files[fd]), patch.object(
            provenance, "_verify_process", return_value=raw(result()),
        ) as verifier, patch.object(preflight_artifacts, "_check_held_stage") as assembly:
            answer = provenance.check_attested_runner_image(**opts())
            self.assertEqual(answer.deployment_authority, "none")
            self.assertEqual(answer.rootfs_sha256, opts()["image_pins"]["rootfs"])
            self.assertEqual(verifier.call_args.args[:4], (7, 4, 5, 6))
            self.assertEqual(assembly.call_args.kwargs["archive_fd"], 4)
            self.assertEqual(verifier.call_args.args[-1], 100 + provenance.WALL)
            self.assertEqual(assembly.call_args.kwargs["deadline"], 100 + provenance.WALL)
            self.assertEqual(assembly.call_args.args[-3:], (POLICY.archive_sha256, "2.338.2", 800))
            wrong = result()
            del wrong[0]["verificationResult"]["signature"]
            verifier.return_value = raw(wrong)
            assembly.reset_mock()
            with self.assertRaises(ValueError):
                provenance.check_attested_runner_image(**opts())
            assembly.assert_not_called()

    def test_real_fd_hash_keeps_borrowed_offset_and_refuses_wrapped_extent(self):
        data = b"mock unsigned archive data"
        fd = os.memfd_create("unsigned-synthetic-runner", os.MFD_CLOEXEC)
        self.addCleanup(os.close, fd)
        self.assertEqual(os.write(fd, data), len(data))
        os.lseek(fd, 3, os.SEEK_SET)
        self.assertEqual(preflight_artifacts._held_archive_digest(fd, len(data)), hashlib.sha256(data).hexdigest())
        self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 3)
        with self.assertRaises(ValueError):
            preflight_artifacts._held_archive_digest(fd, len(data) - 1)

    def test_existing_stage_lock_requires_correct_archive_release_and_uses_its_fd(self):
        content = b"held original archive"
        fd = os.memfd_create("held-archive-for-v3", os.MFD_CLOEXEC)
        self.addCleanup(os.close, fd)
        self.assertEqual(os.write(fd, content), len(content))
        pin = hashlib.sha256(content).hexdigest()
        digest = "f" * 64
        commit = "1" * 40
        lock = {
            "schema": preflight_artifacts.assemble.ASSEMBLY_V3,
            "commit": commit, "runner_release": "2.338.2", "runner_uid": 1001, "runner_gid": 1001,
            "runner_bundle_sha256": digest, "input_digests": {"base_rootfs": digest, "go_toolchain": digest,
                                                              "runner_archive": pin},
            "files": {"usr/lib/garm-capacity/protected-init": {"sha256": digest, "mode": "0555"}},
        }
        lock_wire = raw(lock)
        lock_pin = hashlib.sha256(lock_wire).hexdigest()
        scoped = {"runner_stage_lock_sha256": digest, "runner_layout_version": "test-only"}
        receipt = {key: lock[key] for key in ("runner_release", "runner_uid", "runner_gid",
                                             "runner_bundle_sha256", "input_digests")} | scoped
        receipt |= {"source_commit": commit, "reviewed_lock_sha256": lock_pin, "init_sha256": digest,
                    "rootfs_sha256": digest, "metadata_sha256": digest, "boot_qualified": False,
                    "vendor_signature_verified_by_builder": False}
        deadline = preflight_artifacts.time.monotonic() + 10
        calls = []
        def measure(path, *, deadline):
            calls.append((str(path), deadline))
            return digest

        def verify(version):
            return preflight_artifacts._check_held_stage(
                Path("assembly"), Path("lock"), lock_pin, commit,
                {"base_rootfs": Path("base"), "go_toolchain": Path("go")},
                {"rootfs": digest, "metadata": digest}, pin, version, len(content), archive_fd=fd,
                stage_lock_path=Path("stage"), stage_lock_pin=digest, deadline=deadline,
            )

        with patch.object(Path, "is_dir", return_value=True), patch.object(Path, "is_symlink", return_value=False), (
            patch.object(preflight_artifacts, "read_json", side_effect=lambda path, _, deadline: (
                (lock_wire, lock) if str(path) == "lock" else (raw(receipt), receipt)
            ))
        ) as read_json, (
            patch.object(preflight_artifacts, "read_bytes", return_value=b"synthetic-stage")
        ) as read_stage, (
            patch.object(preflight_artifacts, "digest", side_effect=measure)
        ), patch.multiple(
                preflight_artifacts.assemble, prepare_v3=lambda *a: None, v3_receipt_fields=lambda *a: scoped,
        ):
            with self.assertRaisesRegex(ValueError, "release or assembly"):
                verify("2.338.1")
            self.assertFalse(calls)
            verify("2.338.2")
            self.assertEqual(calls, [(path, deadline) for path in
                                     ("base", "go", "assembly/rootfs.tar", "assembly/metadata.tar")])
            read_stage.assert_called_once_with(
                Path("stage"), preflight_artifacts.assemble.MAX_LOCK_BYTES, deadline=deadline)
            self.assertTrue(all(call.kwargs == {"deadline": deadline} for call in read_json.call_args_list))
            os.pwrite(fd, b"X", 0)
            with self.assertRaisesRegex(ValueError, "not bound to"):
                verify("2.338.2")
