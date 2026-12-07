import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tier2-prepared-diagnostic-helper"))

import assemble as helper_assemble
import launch
import render
from debian_suite_evidence import SignatureWindow
import test_render


SIGNER = "A" * 40


def _window(ref_day=3):
    return SignatureWindow(
        reference_time=dt.datetime(2026, 1, ref_day, 12, 0, 0, tzinfo=dt.timezone.utc),
        not_before=dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
        not_after=dt.datetime(2026, 1, ref_day, 12, 0, 0, tzinfo=dt.timezone.utc),
    )


def _extract_cleartext(inrelease):
    _, sep, body = inrelease.partition(b"\n\n")
    assert sep
    return body.split(b"\n-----BEGIN PGP SIGNATURE-----\n", 1)[0] + b"\n"


class LaunchTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        os.chmod(self.base, 0o700)
        self.bundle = self.base / "bundle"
        self.bundle.mkdir(mode=0o700)
        self.out = self.base / "out"
        self.out.mkdir(mode=0o700)
        self.lock = test_render.make_lock()

    def stage_bundle(self):
        encoded = json.dumps(self.lock).encode()
        (self.bundle / "debian-input-lock.json").write_bytes(encoded)
        index = bytearray()
        with tarfile.open(self.bundle / "mirror.tar", "w", format=tarfile.USTAR_FORMAT) as t:
            def add(name, data):
                m = tarfile.TarInfo(name)
                m.type, m.size = tarfile.REGTYPE, len(data)
                t.addfile(m, io.BytesIO(data))
            for row in self.lock["packages"]:
                blob = row["name"].encode()
                add(row["filename"], blob)
                index.extend(
                    f"Package: {row['name']}\nVersion: {row['version']}\nArchitecture: {row['architecture']}\n"
                    f"Filename: {row['filename']}\nSize: {row['size']}\nSHA256: {row['sha256']}\n\n".encode()
                )
            add(render.INDEX, bytes(index))
            releases = (
                b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nCodename: trixie\n"
                b"Date: Fri, 02 Jan 2026 00:00:00 UTC\nValid-Until: Wed, 07 Jan 2026 00:00:00 UTC\nSHA256:\n "
                + test_render.sha(index).encode() + b" " + str(len(index)).encode() + b" main/binary-amd64/Packages\n"
                b"-----BEGIN PGP SIGNATURE-----\nsynthetic-sig\n-----END PGP SIGNATURE-----\n"
            )
            add(render.RELEASE, releases)
        (self.bundle / "builder.tar").write_bytes(b"synthetic builder")
        (self.bundle / "mirror-keyring.gpg").write_bytes(b"synthetic keyring")
        return tuple(
            test_render.sha((self.bundle / name).read_bytes())
            for name in ("debian-input-lock.json", "builder.tar", "mirror.tar", "mirror-keyring.gpg")
        )

    def _fake_verify(self, inrelease, keyring, *, window, policy_as_of, signers):
        return _extract_cleartext(inrelease), tuple(signers)

    def test_v1_clean_build_stages_exclusive_apt_and_emits_attestation(self):
        lock_pin, builder_pin, repo_pin, keyring_pin = self.stage_bundle()
        observed = {}

        def fake_builder(*, build_dir, mirror_root, output_dir, builder_tar, timeout_seconds):
            observed["conf"] = (build_dir / "mkosi.conf").read_text()
            observed["extra_exists"] = (build_dir / "mkosi.extra").exists()
            observed["keyring"] = (mirror_root / "mirror-keyring.gpg").read_bytes()
            observed["apt_conf"] = (build_dir / "mkosi.sandbox/etc/apt.conf").read_text()
            observed["sources"] = (build_dir / "mkosi.sandbox/etc/apt/sources.list.d/mkosi.sources").read_text()
            out = output_dir / "image.raw"
            out.write_bytes(b"synthetic-v1-raw-disk-image")
            return out

        res = launch.launch_build(
            str(self.bundle),
            str(self.out),
            lock_pin=lock_pin,
            builder_pin=builder_pin,
            repo_pin=repo_pin,
            keyring_pin=keyring_pin,
            signers=[SIGNER],
            window=_window(),
            policy_as_of=dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
            verify_signature=self._fake_verify,
            run_builder=fake_builder,
        )
        self.assertFalse(res["deployment_authorized"])
        self.assertEqual(res["attestation"]["profile"], launch.PROFILE_V1)
        self.assertNotIn("helper_sha256", res["attestation"])
        self.assertFalse(observed["extra_exists"])
        self.assertNotIn("ExtraTrees=", observed["conf"])
        self.assertIn("WithNetwork=no", observed["conf"])
        self.assertEqual(observed["keyring"], b"synthetic keyring")
        self.assertEqual((self.out / "image.raw").read_bytes(), b"synthetic-v1-raw-disk-image")
        self.assertEqual(res["image_sha256"], test_render.sha(b"synthetic-v1-raw-disk-image"))
        att_raw = (self.out / "build-attestation.json").read_bytes()
        self.assertEqual(res["build_attestation_sha256"], test_render.sha(att_raw))

    def test_v2_optional_fixed_helper_requires_explicit_profile_and_manifest_pins(self):
        lock_pin, builder_pin, repo_pin, keyring_pin = self.stage_bundle()
        released = helper_assemble.pinned_release(helper_assemble.DEFAULT_SOURCE)
        helper_bytes = released[helper_assemble.NAME]
        manifest_raw = launch.HELPER_MANIFEST_PATH.read_bytes()
        helper_path = self.base / "garm-prepared-configured-v1"
        helper_path.write_bytes(helper_bytes)
        os.chmod(helper_path, 0o500)
        helper_sha = test_render.sha(helper_bytes)
        manifest_sha = test_render.sha(manifest_raw)

        # Passing helper flags under pristine v1 must refuse.
        with self.assertRaises(launch.LaunchRefused):
            launch.launch_build(
                str(self.bundle), str(self.out),
                lock_pin=lock_pin, builder_pin=builder_pin, repo_pin=repo_pin, keyring_pin=keyring_pin,
                signers=[SIGNER], window=_window(),
                policy_as_of=dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
                profile=launch.PROFILE_V1,
                helper_file=str(helper_path), helper_sha256=helper_sha, helper_manifest_sha256=manifest_sha,
                verify_signature=self._fake_verify,
                run_builder=lambda **kw: kw["output_dir"] / "image.raw",
            )

        staged = {}

        def fake_builder(*, build_dir, mirror_root, output_dir, builder_tar, timeout_seconds):
            staged_helper = build_dir / "mkosi.extra" / launch.HELPER_DEST
            staged["exists"] = staged_helper.exists()
            staged["mode"] = staged_helper.stat().st_mode & 0o777
            staged["bytes"] = staged_helper.read_bytes()
            staged["conf"] = (build_dir / "mkosi.conf").read_text()
            out = output_dir / "image.raw"
            out.write_bytes(b"synthetic-v2-raw-disk-image")
            return out

        res = launch.launch_build(
            str(self.bundle), str(self.out),
            lock_pin=lock_pin, builder_pin=builder_pin, repo_pin=repo_pin, keyring_pin=keyring_pin,
            signers=[SIGNER], window=_window(),
            policy_as_of=dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
            profile=launch.PROFILE_V2,
            helper_file=str(helper_path), helper_sha256=helper_sha, helper_manifest_sha256=manifest_sha,
            verify_signature=self._fake_verify,
            run_builder=fake_builder,
        )
        self.assertTrue(staged["exists"])
        self.assertEqual(staged["mode"], 0o500)
        self.assertEqual(staged["bytes"], helper_bytes)
        self.assertIn("ExtraTrees=mkosi.extra\n", staged["conf"])
        self.assertEqual(res["attestation"]["profile"], launch.PROFILE_V2)
        self.assertEqual(res["attestation"]["helper_sha256"], helper_sha)
        self.assertEqual(res["attestation"]["helper_manifest_sha256"], manifest_sha)

    def test_refuses_wrong_signer_expired_release_and_existing_output(self):
        lock_pin, builder_pin, repo_pin, keyring_pin = self.stage_bundle()
        # Wrong signer returned by verifier.
        with self.assertRaises(launch.LaunchRefused):
            launch.launch_build(
                str(self.bundle), str(self.out),
                lock_pin=lock_pin, builder_pin=builder_pin, repo_pin=repo_pin, keyring_pin=keyring_pin,
                signers=[SIGNER], window=_window(),
                policy_as_of=dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
                verify_signature=lambda rel, key, **kw: (_extract_cleartext(rel), ("B" * 40,)),
                run_builder=lambda **kw: kw["output_dir"] / "image.raw",
            )
        # Expired InRelease (reference_time Jan 10 > Valid-Until Jan 7).
        with self.assertRaises(launch.LaunchRefused):
            launch.launch_build(
                str(self.bundle), str(self.out),
                lock_pin=lock_pin, builder_pin=builder_pin, repo_pin=repo_pin, keyring_pin=keyring_pin,
                signers=[SIGNER], window=_window(ref_day=10),
                policy_as_of=dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
                verify_signature=self._fake_verify,
                run_builder=lambda **kw: kw["output_dir"] / "image.raw",
            )
        # Existing image.raw refuses overwrite.
        (self.out / "image.raw").write_bytes(b"already-present")
        with self.assertRaises(launch.LaunchRefused):
            launch.launch_build(
                str(self.bundle), str(self.out),
                lock_pin=lock_pin, builder_pin=builder_pin, repo_pin=repo_pin, keyring_pin=keyring_pin,
                signers=[SIGNER], window=_window(),
                policy_as_of=dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
                verify_signature=self._fake_verify,
                run_builder=lambda **kw: kw["output_dir"] / "image.raw",
            )


if __name__ == "__main__":
    unittest.main()
