"""Synthetic held-byte checks; no launcher, SQV, key or result authority."""
from contextlib import ExitStack
from dataclasses import replace
from datetime import timedelta
import os
import unittest
from unittest.mock import patch

import debian_suite_evidence as evidence
from debian_input_lock import BytePin, decode_lock
import sqv_bridge_verification_input as bridge
import sqv_candidate_custody as custody
import sqv_dynamic_closure as graph
import sqv_dynamic_helper as outer
import sqv_isolated_plan as plan
import sqv_staging_fds as stage
from test_debian_bridge_dependency_input import CLOCK, EXTRA_ROW, ROOT_LOCK, setup
from test_debian_input_lock import package
from test_sqv_dynamic_closure import _canonical, _digest, _docs


_POLICY = b"synthetic reviewed policy bytes, not passed to a verifier"
_RUNTIME = tuple((path, path.encode("ascii")) for path in sorted(stage.FILES))


def _args():
    args, _ = setup()
    del args["verifier"]
    manifest, files, aliases = _docs()
    manifest_bytes, aliases_bytes = _canonical(manifest), _canonical(aliases)
    args.update(
        codename="trixie",
        crypto_policy=bridge.ReviewedSQVCryptoPolicy(
            BytePin(_digest(_POLICY), len(_POLICY)), CLOCK - timedelta(hours=1),
        ),
        policy_bytes=_POLICY,
        outer_manifest=manifest_bytes, outer_files=files, outer_aliases=aliases_bytes,
        outer_manifest_sha256=_digest(manifest_bytes), outer_aliases_sha256=_digest(aliases_bytes),
        inner_archive=b"synthetic inner archive", inner_manifest=b"synthetic inner manifest",
    )
    return args, manifest["launcher"]["sha256"]


class ReviewedBridgeSQVInputTests(unittest.TestCase):
    @unittest.skipUnless(stage._SUPPORTED, "requires Linux sealed anonymous descriptors")
    def test_exact_candidate_bytes_and_policy_window_reach_held_descriptors(self):
        args, outer_digest = _args()
        selected = args["inputs"][2]
        args["codename"] = selected.codename
        expected = decode_lock(args["lock_bytes"]).suites[2]
        # A separately allowed signer may appear; it must not raise the
        # minimum beyond the exact required set from the reviewed lock.
        args["reviewed"] = (*args["reviewed"][:2], replace(
            args["reviewed"][2],
            allowed_primary_signers=(*args["reviewed"][2].allowed_primary_signers, "C" * 40),
        ))
        with ExitStack() as permissions:
            for module in (graph, outer, custody, plan):
                permissions.enter_context(patch.object(module, "BWRAP_SHA256", outer_digest))
            # Substitute only the reviewed archive fixture bytes. The real
            # graph, memfd sealing, pairing, and plan checks remain enabled.
            read = permissions.enter_context(patch.object(stage, "read_candidate", return_value=_RUNTIME))
            with bridge.hold_reviewed_bridge_sqv_input(**args) as held:
                read.assert_called_once_with(args["inner_archive"], args["inner_manifest"])
                inner = held.candidate.inner
                fds = (inner.policy_fd, inner.keyring_fd, inner.envelope_fd)
                for fd, want in zip(fds, (_POLICY, selected.keyring, selected.inrelease), strict=True):
                    self.assertFalse(os.get_inheritable(fd))
                    self.assertEqual(os.pread(fd, len(want) + 1, 0), want)
                    with self.assertRaises(OSError):
                        os.write(fd, b"x")
                self.assertEqual(held.codename, "trixie-security")
                self.assertEqual(held.lock_sha256, args["expected_lock_sha256"])
                self.assertEqual((held.inrelease_pin, held.keyring_pin, held.index_pin),
                                 (expected.inrelease, expected.keyring, expected.packages_index))
                self.assertEqual(held.required_primary_fingerprints, expected.required_signer_fingerprints)
                self.assertEqual(held.allowed_primary_fingerprints, args["reviewed"][2].allowed_primary_signers)
                self.assertEqual(held.window, evidence.SignatureWindow(CLOCK, expected.release_date,
                                                                        args["reviewed"][2].snapshot))
                argv = held.candidate.plan.argv
                for flag, at in (
                    ("time", held.window.reference_time), ("not-before", held.window.not_before),
                    ("not-after", held.window.not_after), ("policy-as-of", held.crypto_policy.as_of),
                ):
                    self.assertIn(f"--{flag}={at.strftime('%Y-%m-%dT%H:%M:%SZ')}", argv)
                self.assertIn(f"--signatures={len(expected.required_signer_fingerprints)}", argv)
                self.assertFalse(hasattr(held, "verified_primary_fingerprints"))
                self.assertFalse(hasattr(held, "release_text"))
            for fd in fds:
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_unreviewed_policy_and_invalid_later_suite_never_stage(self):
        args, _ = _args()
        approved = args["crypto_policy"]
        other = args["inputs"][-1]
        for case, change in (
            ("changed policy", {"policy_bytes": _POLICY[:-1] + b"x"}),
            ("foreign digest", {"crypto_policy": replace(approved, pin=BytePin("a"*64, len(_POLICY)))}),
            ("noncanonical policy time", {"crypto_policy": replace(approved, as_of=CLOCK.replace(tzinfo=None))}),
            ("future policy time", {"crypto_policy": replace(approved, as_of=CLOCK+timedelta(seconds=1))}),
            ("wrong suite", {"codename": "bookworm"}),
            ("bad later index", {"inputs": (*args["inputs"][:-1], replace(other, packages_xz=b"wrong"))}),
            ("bad later keyring", {"inputs": (*args["inputs"][:-1], replace(other, keyring=b"foreign"))}),
        ):
            with self.subTest(name=case), patch.object(bridge, "hold_candidate_sqv") as stage_candidate:
                with self.assertRaises(ValueError), bridge.hold_reviewed_bridge_sqv_input(**(args | change)):
                    self.fail("unreviewed input acquired held descriptors")
                stage_candidate.assert_not_called()

    def test_only_the_native_bridge_leaf_may_use_this_held_input(self):
        extra = package("dummy-ca", "1.1", "all", "dummy-ca", "1.1", "trixie",
                        "pool/main/d/dummy-ca/dummy-ca_1.1_all.deb")
        for locked, root_row in (((ROOT_LOCK, extra), EXTRA_ROW), ((extra,), EXTRA_ROW)):
            args, _ = _args()
            altered, _ = setup(locked=locked, root_row=root_row)
            del altered["verifier"]
            with self.subTest(locks=locked), patch.object(bridge, "hold_candidate_sqv") as stage_candidate:
                with self.assertRaisesRegex(ValueError, "native dnsmasq-base"), bridge.hold_reviewed_bridge_sqv_input(
                    **(args | altered),
                ):
                    self.fail("foreign or wider install intent reached this prerequisite path")
                stage_candidate.assert_not_called()

    def test_shared_bundle_preflight_rejects_bad_last_member_before_verifier(self):
        args, _ = setup()
        other = args["inputs"][-1]
        with self.assertRaises(ValueError):
            evidence.build_suite_evidence(**(args | {
                "inputs": (*args["inputs"][:-1], replace(other, inrelease=b"other")),
            }))
        args["verifier"].assert_not_called()
