"""Fixture-only tests: no Debian key, real package or approved host is used."""
from contextlib import nullcontext
from dataclasses import replace
from datetime import timedelta
import os
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from debian_input_lock import BytePin
import sqv_bridge_verifier as verifier
from sqv_isolated_plan import HandoffPlan
from sqv_owned_reader_drain import Drained
import sqv_staging_fds as staging
from test_debian_bridge_dependency_input import CLOCK, FINGERPRINTS, setup
from test_sqv_dynamic_closure import _digest


POLICY = b"synthetic crypto policy"
SOURCE = b"synthetic independently reviewed source manifest"
HELPER = b"synthetic static helper fixture only"
FILES = tuple((path, path.encode("ascii")) for path in sorted(staging.FILES))


def fixture():
    args, _ = setup()
    trust_stub = args.pop("verifier")
    args.update(
        runtime=verifier.ReviewedStaticSQVRuntime(BytePin(_digest(HELPER), len(HELPER)),
                                                 _digest(SOURCE), CLOCK + timedelta(minutes=1)),
        source_manifest=SOURCE, static_helper=HELPER,
        crypto_policy=verifier.ReviewedSQVCryptoPolicy(BytePin(_digest(POLICY), len(POLICY)), CLOCK),
        policy_bytes=POLICY, inner_archive=b"fixture archive", inner_manifest=b"fixture manifest",
    )
    return args, trust_stub


class FakeHeld:
    def borrow_exec_fd(self):
        return 1 << 20


class SQVBridgeVerifierTests(unittest.TestCase):
    @unittest.skipUnless(staging._SUPPORTED, "requires Linux sealed anonymous descriptors")
    def test_scoped_signed_evidence_and_refused_extra_signer(self):
        args, stub = fixture()
        for signers in (FINGERPRINTS, (*FINGERPRINTS, "F" * 40)):
            calls = []

            def output(fd, plan, stage, deadline):
                self.assertEqual(fd, FakeHeld().borrow_exec_fd())
                self.assertNotIn(fd, plan.pass_fds)
                self.assertIn("--unshare-net", plan.argv)
                self.assertIn("--disable-userns", plan.argv)
                self.assertLess(time.monotonic(), deadline)
                original = args["inputs"][len(calls)]
                self.assertEqual(os.pread(stage.envelope_fd, len(original.inrelease) + 1, 0), original.inrelease)
                self.assertEqual(os.pread(stage.keyring_fd, len(original.keyring) + 1, 0), original.keyring)
                self.assertEqual(os.pread(stage.policy_fd, len(POLICY) + 1, 0), POLICY)
                calls.append(original)
                proof = stub(original.inrelease, original.keyring,
                             verifier._prepare_suite_signature_inputs(args["lock_bytes"],
                             expected_lock_sha256=args["expected_lock_sha256"], reviewed=args["reviewed"],
                             inputs=args["inputs"], reference_time=CLOCK,
                             max_snapshot_age=args["max_snapshot_age"])[1][len(calls)-1].window)
                return Drained(proof.release_text, "".join(item+"\n" for item in signers).encode(), b"")

            with patch.object(verifier, "_wall_time", return_value=CLOCK), \
                    patch.object(verifier, "hold_reviewed_static_bwrap_exec_fd", return_value=nullcontext(FakeHeld())), \
                    patch.object(staging, "read_candidate", return_value=FILES), \
                    patch.object(verifier, "_run_exact_helper", side_effect=output):
                if signers == FINGERPRINTS:
                    evidence = verifier.verify_bridge_dependency_with_static_sqv(**args)
                    self.assertEqual(evidence.package.name, "dnsmasq-base")
                    self.assertEqual(len(calls), len(args["inputs"]))
                else:
                    with self.assertRaisesRegex(ValueError, "fingerprint"):
                        verifier.verify_bridge_dependency_with_static_sqv(**args)
                    self.assertEqual(len(calls), 1)

    def test_missing_provenance_policy_pins_clock_and_reaping_withhold(self):
        args, _ = fixture()
        for change in (
            {"source_manifest": b"changed"}, {"policy_bytes": b"changed"},
            {"static_helper": b"wrong bytes"},
            {"runtime": replace(args["runtime"], expires=CLOCK)},
            {"runtime": replace(args["runtime"], source_manifest_sha256="0"*64)},
        ):
            with self.subTest(change=change), patch.object(verifier, "_wall_time", return_value=CLOCK), \
                    patch.object(verifier, "_run_exact_helper") as run:
                with self.assertRaises(ValueError):
                    verifier.verify_bridge_dependency_with_static_sqv(**(args | change))
                run.assert_not_called()
        with patch.object(verifier, "_wall_time", return_value=CLOCK+timedelta(seconds=1)), \
                patch.object(verifier, "hold_reviewed_static_bwrap_exec_fd", return_value=nullcontext(FakeHeld())), \
                patch.object(staging, "read_candidate", return_value=FILES), \
                patch.object(verifier, "_run_exact_helper", side_effect=RuntimeError("reaping unavailable")):
            with self.assertRaisesRegex(RuntimeError, "reaping"):
                verifier.verify_bridge_dependency_with_static_sqv(**args)
        with patch.object(verifier, "_wall_time", side_effect=(CLOCK+timedelta(seconds=1), CLOCK)):
            # This explicit backward jump may be equal to the review time,
            # but it is earlier than the verifier's own start.
            with patch.object(verifier, "hold_reviewed_static_bwrap_exec_fd", return_value=nullcontext(FakeHeld())):
                with self.assertRaisesRegex(ValueError, "window exhausted"):
                    verifier.verify_bridge_dependency_with_static_sqv(**args)

    @unittest.skipUnless(staging._SUPPORTED, "requires Linux sealed anonymous descriptors")
    def test_direct_child_is_reaped_before_fixture_streams_escape(self):
        real_popen = subprocess.Popen
        children = []

        def spawn(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            children.append(child)
            return child

        fd = os.open(sys.executable, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        with staging._owned(FILES, POLICY, b"fixture ring", b"fixture envelope") as stage:
            write_fd = stage.cleartext_writer_fd
            code = f"import os; os.write({write_fd}, b'plaintext'); os.write(1, b'fingerprints')"
            plan = HandoffPlan((sys.executable, "-c", code), (), write_fd)
            with patch.object(verifier.subprocess, "Popen", side_effect=spawn):
                result = verifier._run_exact_helper(fd, plan, stage, time.monotonic()+5)
            self.assertEqual((result.cleartext, result.stdout), (b"plaintext", b"fingerprints"))
        self.assertEqual(children[0].returncode, 0)
        with self.assertRaises(ChildProcessError):
            os.waitpid(children[0].pid, os.WNOHANG)
