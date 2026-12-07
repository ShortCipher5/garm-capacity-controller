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

    def _write_real_builder_tar(self, marker_bytes):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            m = tarfile.TarInfo("usr/bin/mkosi-marker")
            m.type, m.mode, m.size = tarfile.REGTYPE, 0o644, len(marker_bytes)
            tf.addfile(m, io.BytesIO(marker_bytes))
        raw = buf.getvalue()
        (self.bundle / "builder.tar").write_bytes(raw)
        return test_render.sha(raw)

    def _make_fake_bwrap(self, marker_out):
        script = self.base / "fake-bwrap"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "ro_root = pathlib.Path(args[args.index('--ro-bind') + 1])\n"
            "out_dir = pathlib.Path(args[args.index('--bind') + 1])\n"
            f"pathlib.Path({str(marker_out)!r}).write_bytes((ro_root / 'usr/bin/mkosi-marker').read_bytes())\n"
            "(out_dir / 'image.raw').write_bytes(b'default-runner-verified-image')\n",
            encoding="ascii",
        )
        os.chmod(script, 0o700)
        return script

    def test_default_runner_stages_private_builder_and_refuses_replacement_after_render_validation(self):
        lock_pin, _, repo_pin, keyring_pin = self.stage_bundle()
        builder_pin = self._write_real_builder_tar(b"authentic-builder-payload")
        seen_marker = self.base / "seen-marker"
        fake_bwrap = self._make_fake_bwrap(seen_marker)

        # Positive default-runner path: consumes privately staged verified builder.tar.
        res = launch.launch_build(
            str(self.bundle), str(self.out),
            lock_pin=lock_pin, builder_pin=builder_pin, repo_pin=repo_pin, keyring_pin=keyring_pin,
            signers=[SIGNER], window=_window(),
            policy_as_of=dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
            verify_signature=self._fake_verify,
            run_builder=None,
            bwrap_binary=str(fake_bwrap),
        )
        self.assertEqual(seen_marker.read_bytes(), b"authentic-builder-payload")
        self.assertEqual((self.out / "image.raw").read_bytes(), b"default-runner-verified-image")
        self.assertEqual(res["attestation"]["builder_sha256"], builder_pin)

        # Default-path TOCTOU regression: replace bundle/builder.tar AFTER render.py
        # has validated and closed it (during verify_signature). The default launcher
        # must refuse before extracting or spawning bwrap.
        out2 = self.base / "out2"
        out2.mkdir(mode=0o700)
        seen_marker.unlink()

        def swap_builder_after_render(inrelease, keyring, *, window, policy_as_of, signers):
            self._write_real_builder_tar(b"tampered-builder-payload")
            return _extract_cleartext(inrelease), tuple(signers)

        with self.assertRaises((ValueError, launch.LaunchRefused)):
            launch.launch_build(
                str(self.bundle), str(out2),
                lock_pin=lock_pin, builder_pin=builder_pin, repo_pin=repo_pin, keyring_pin=keyring_pin,
                signers=[SIGNER], window=_window(),
                policy_as_of=dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
                verify_signature=swap_builder_after_render,
                run_builder=None,
                bwrap_binary=str(fake_bwrap),
            )
        self.assertFalse(seen_marker.exists(), "default runner must never execute replaced builder.tar")
        self.assertFalse((out2 / "image.raw").exists())

    def test_default_builder_runner_refuses_tampered_staged_archive_before_extract(self):
        stage = self.base / "direct-stage"
        build_dir = stage / "build"
        mirror_root = stage / "mirror"
        output_dir = stage / "output"
        for d in (build_dir, mirror_root, output_dir):
            d.mkdir(mode=0o700, parents=True)
        staged_tar = stage / "builder.tar"
        expected_pin = self._write_real_builder_tar(b"authentic-builder-payload")
        tampered_buf = io.BytesIO()
        with tarfile.open(fileobj=tampered_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            m = tarfile.TarInfo("usr/bin/mkosi-marker")
            m.type, m.mode, m.size = tarfile.REGTYPE, 0o644, 8
            tf.addfile(m, io.BytesIO(b"tampered"))
        staged_tar.write_bytes(tampered_buf.getvalue())
        os.chmod(staged_tar, 0o400)
        seen_marker = self.base / "direct-seen"
        fake_bwrap = self._make_fake_bwrap(seen_marker)

        with self.assertRaises(launch.LaunchRefused):
            launch._default_builder_runner(
                build_dir=build_dir,
                mirror_root=mirror_root,
                output_dir=output_dir,
                builder_tar=staged_tar,
                builder_pin=expected_pin,
                timeout_seconds=30,
                bwrap_binary=str(fake_bwrap),
            )
        self.assertFalse(seen_marker.exists())
        self.assertFalse((stage / "builder-root" / "usr/bin/mkosi-marker").exists())

    def test_custom_runner_receives_private_staged_copy_not_bundle_path(self):
        lock_pin, builder_pin, repo_pin, keyring_pin = self.stage_bundle()
        observed = {}

        def fake_builder(*, build_dir, mirror_root, output_dir, builder_tar, timeout_seconds):
            observed["path"] = Path(builder_tar)
            observed["mode"] = os.stat(builder_tar).st_mode & 0o777
            # Mutating original bundle/builder.tar cannot alter staged copy.
            (self.bundle / "builder.tar").write_bytes(b"post-stage-mutation")
            observed["staged_bytes"] = Path(builder_tar).read_bytes()
            out = output_dir / "image.raw"
            out.write_bytes(b"img")
            return out

        launch.launch_build(
            str(self.bundle), str(self.out),
            lock_pin=lock_pin, builder_pin=builder_pin, repo_pin=repo_pin, keyring_pin=keyring_pin,
            signers=[SIGNER], window=_window(),
            policy_as_of=dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
            verify_signature=self._fake_verify,
            run_builder=fake_builder,
        )
        self.assertNotEqual(observed["path"], self.bundle / "builder.tar")
        self.assertEqual(observed["mode"], 0o400)
        self.assertEqual(observed["staged_bytes"], b"synthetic builder")


if __name__ == "__main__":
    unittest.main()
