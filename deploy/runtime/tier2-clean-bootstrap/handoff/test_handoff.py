import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "issuance"))

import handoff
import issue as clean_issue


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _ed25519_key(seed_byte):
    wire = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([seed_byte]) * 32
    return "ssh-ed25519 " + base64.b64encode(wire).decode("ascii")


def _canon(obj):
    return clean_issue.encode(obj, sorted_keys=True) + b"\n"


class HandoffTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        os.chmod(self.base, 0o700)
        self.bundle = self.base / "bundle"
        self.bundle.mkdir(mode=0o700)
        self.ctrl = self.base / "controller"
        self.ctrl.mkdir(mode=0o700)
        self.host = self.base / "host-delivery"
        self.host.mkdir(mode=0o700)
        self.now = dt.datetime(2026, 2, 1, 12, 30, 0, tzinfo=dt.timezone.utc)
        self.artifact = {
            "schema": clean_issue.ARTIFACT,
            "status": "prepared_artifacts_verified",
            "profile_sha256": "1" * 64,
            "image_sha256": "2" * 64,
            "inspection_sha256": "3" * 64,
            "recipe_sha256": "4" * 64,
            "incus_version": "6.0.4-1",
            "dnsmasq_base_version": "2.91-1",
            "deployment_authorized": False,
        }
        self.artifact_raw = _canon(self.artifact)
        self.artifact_pin = _sha(self.artifact_raw)
        (self.bundle / "artifact-receipt.json").write_bytes(self.artifact_raw)

    def _obs(self, **overrides):
        doc = {
            "schema": handoff.OBSERVATION_SCHEMA,
            "artifact_receipt_sha256": self.artifact_pin,
            "image_sha256": self.artifact["image_sha256"],
            "instance_id": "inst-01",
            "target_id": "edge-host-01",
            "ssh_host_key": _ed25519_key(7),
            "machine_id_sha256": "5" * 64,
            "boot_id": "11111111-2222-4333-8444-555555555555",
            "observation_channel": "provider_serial_console",
            "reviewer_role": "independent_launch_reviewer",
            "first_boot_unique": True,
            "observed_at": "2026-02-01T12:00:00Z",
            "issued_at": "2026-02-01T12:15:00Z",
            "expires_at": "2026-02-01T18:15:00Z",
        }
        doc.update(overrides)
        return _canon(doc)

    def test_end_to_end_handoff_delivery_and_safe_recovery(self):
        obs_raw = self._obs()
        obs_pin = _sha(obs_raw)
        (self.bundle / "launch-observation.json").write_bytes(obs_raw)

        review = handoff.prepare_launch_review(
            str(self.bundle),
            artifact_receipt_pin=self.artifact_pin,
            launch_observation_pin=obs_pin,
            clock=lambda: self.now,
        )
        self.assertFalse(review["deployment_authorized"])
        review_bytes = review["launch_review"].encode("ascii")
        self.assertEqual(_sha(review_bytes), review["launch_review_sha256"])
        (self.bundle / "launch-review.json").write_bytes(review_bytes)

        delivered = handoff.deliver_issuance(
            str(self.bundle),
            str(self.ctrl),
            str(self.host),
            artifact_receipt_pin=self.artifact_pin,
            launch_review_pin=review["launch_review_sha256"],
            clock=lambda: self.now,
        )
        self.assertEqual(delivered["status"], "delivered")
        self.assertFalse(delivered["deployment_authorized"])
        self.assertEqual(delivered["target_id"], "edge-host-01")
        self.assertEqual(delivered["instance_id"], "inst-01")
        self.assertEqual((self.ctrl / "clean-baseline.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.ctrl / "host-receipt.json").stat().st_mode & 0o777, 0o600)

        # Lost-result recovery: calling deliver again with exact same pins recovers safely.
        recovered = handoff.deliver_issuance(
            str(self.bundle),
            str(self.ctrl),
            str(self.host),
            artifact_receipt_pin=self.artifact_pin,
            launch_review_pin=review["launch_review_sha256"],
            prior_host_receipts=[(self.ctrl / "host-receipt.json").read_bytes()],
            clock=lambda: self.now,
        )
        self.assertEqual(recovered["status"], "recovered_existing_exact")
        self.assertEqual(recovered["host_provision_sha256"], delivered["host_provision_sha256"])

        # Partial loss recovery (e.g. controller dir written, host delivery lost).
        (self.host / "delivery-manifest.json").unlink()
        partial = handoff.deliver_issuance(
            str(self.bundle),
            str(self.ctrl),
            str(self.host),
            artifact_receipt_pin=self.artifact_pin,
            launch_review_pin=review["launch_review_sha256"],
            clock=lambda: self.now,
        )
        self.assertEqual(partial["status"], "recovered_partial_exact")

    def test_refuses_import_only_builder_role_stale_observation_and_reused_identities(self):
        # Image import channel is not host identity.
        for bad in (
            {"observation_channel": "image_import"},
            {"observation_channel": "guest_self_report"},
            {"reviewer_role": "image_builder"},
            {"reviewer_role": "candidate_host"},
            {"first_boot_unique": False},
            # Stale observation (>1h before issuance).
            {"observed_at": "2026-02-01T10:00:00Z"},
            # Expired review.
            {"expires_at": "2026-02-01T12:20:00Z"},
        ):
            raw = self._obs(**bad)
            (self.bundle / "launch-observation.json").write_bytes(raw)
            with self.assertRaises(handoff.HandoffRefused, msg=f"should refuse {bad}"):
                handoff.prepare_launch_review(
                    str(self.bundle),
                    artifact_receipt_pin=self.artifact_pin,
                    launch_observation_pin=_sha(raw),
                    clock=lambda: self.now,
                )

    def test_refuses_first_boot_identity_reuse_across_instances(self):
        # Deliver instance 1.
        obs1 = self._obs()
        (self.bundle / "launch-observation.json").write_bytes(obs1)
        rev1 = handoff.prepare_launch_review(
            str(self.bundle), artifact_receipt_pin=self.artifact_pin,
            launch_observation_pin=_sha(obs1), clock=lambda: self.now,
        )
        (self.bundle / "launch-review.json").write_bytes(rev1["launch_review"].encode("ascii"))
        handoff.deliver_issuance(
            str(self.bundle), str(self.ctrl), str(self.host),
            artifact_receipt_pin=self.artifact_pin, launch_review_pin=rev1["launch_review_sha256"],
            clock=lambda: self.now,
        )
        prior = (self.ctrl / "host-receipt.json").read_bytes()

        # Candidate instance 2 reusing boot_id, machine_id_sha256, ssh_host_key, or instance_id must fail.
        for collision in (
            {"instance_id": "inst-01", "boot_id": "22222222-2222-4333-8444-555555555555",
             "machine_id_sha256": "6" * 64, "ssh_host_key": _ed25519_key(9)},
            {"instance_id": "inst-02", "boot_id": "11111111-2222-4333-8444-555555555555",
             "machine_id_sha256": "6" * 64, "ssh_host_key": _ed25519_key(9)},
            {"instance_id": "inst-02", "boot_id": "22222222-2222-4333-8444-555555555555",
             "machine_id_sha256": "5" * 64, "ssh_host_key": _ed25519_key(9)},
            {"instance_id": "inst-02", "boot_id": "22222222-2222-4333-8444-555555555555",
             "machine_id_sha256": "6" * 64, "ssh_host_key": _ed25519_key(7)},
        ):
            obs2 = self._obs(**collision)
            (self.bundle / "launch-observation.json").write_bytes(obs2)
            rev2 = handoff.prepare_launch_review(
                str(self.bundle), artifact_receipt_pin=self.artifact_pin,
                launch_observation_pin=_sha(obs2), clock=lambda: self.now,
            )
            (self.bundle / "launch-review.json").write_bytes(rev2["launch_review"].encode("ascii"))
            ctrl2 = self.base / ("c-" + rev2["launch_review_sha256"][:8])
            host2 = self.base / ("h-" + rev2["launch_review_sha256"][:8])
            ctrl2.mkdir(mode=0o700)
            host2.mkdir(mode=0o700)
            with self.assertRaises(handoff.HandoffRefused):
                handoff.deliver_issuance(
                    str(self.bundle), str(ctrl2), str(host2),
                    artifact_receipt_pin=self.artifact_pin, launch_review_pin=rev2["launch_review_sha256"],
                    prior_host_receipts=[prior], clock=lambda: self.now,
                )

    def test_refuses_overwrite_of_differing_existing_controller_receipt(self):
        obs1 = self._obs()
        (self.bundle / "launch-observation.json").write_bytes(obs1)
        rev1 = handoff.prepare_launch_review(
            str(self.bundle), artifact_receipt_pin=self.artifact_pin,
            launch_observation_pin=_sha(obs1), clock=lambda: self.now,
        )
        (self.bundle / "launch-review.json").write_bytes(rev1["launch_review"].encode("ascii"))
        (self.ctrl / "clean-baseline.json").write_bytes(b"different-existing-baseline")
        os.chmod(self.ctrl / "clean-baseline.json", 0o600)
        with self.assertRaises(handoff.HandoffRefused):
            handoff.deliver_issuance(
                str(self.bundle), str(self.ctrl), str(self.host),
                artifact_receipt_pin=self.artifact_pin, launch_review_pin=rev1["launch_review_sha256"],
                clock=lambda: self.now,
            )


if __name__ == "__main__":
    unittest.main()
