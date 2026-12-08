import base64
import datetime as dt
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import issue

NOW = dt.datetime(2026, 1, 2, 12, tzinfo=dt.timezone.utc)


def raw(doc):
    return issue.encode(doc, sorted_keys=True) + b"\n"


def fixtures():
    a = {"schema": issue.ARTIFACT, "status": "prepared_artifacts_verified",
         "deployment_authorized": False, **dict(zip(issue.TIES, (c * 64 for c in "abcd"))),
         "incus_version": "1:6.0.4-2", "dnsmasq_base_version": "2.91-1+deb13u2"}
    wire = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    launch = {"schema": issue.LAUNCH, "artifact_receipt_sha256": issue.digest(raw(a)),
              **{k: a[k] for k in (*issue.TIES, *issue.PACKAGES)},
              "instance_id": "original-uefi-22", "target_id": "disposable-stock",
              "ssh_host_key": "ssh-ed25519 " + base64.b64encode(wire).decode(),
              "machine_id_sha256": "e" * 64, "boot_id": "b7db1f6a-77cd-4fa9-a601-fb783df97b01",
              "issued_at": "2026-01-02T11:59:00Z", "expires_at": "2026-01-02T12:30:00Z"}
    return a, launch


class TestIssuance(unittest.TestCase):
    def run_render(self, a, l, at=NOW):
        return issue.render(raw(a), raw(l), issue.digest(raw(a)), issue.digest(raw(l)), at)

    def test_exact_go_order_and_stable_byte_binding(self):
        a, l = fixtures()
        out = self.run_render(a, l)
        self.assertEqual(out, self.run_render(a, l))
        self.assertIs(out["deployment_authorized"], False)
        host = out["host_receipt"].encode()
        baseline = out["controller_baseline"].encode()
        self.assertEqual(issue.digest(host), out["host_provision_sha256"])
        self.assertEqual(issue.digest(baseline), out["controller_baseline_sha256"])
        self.assertTrue(host.endswith(b"\n"))
        self.assertFalse(baseline.endswith(b"\n"))
        h, b = json.loads(host), json.loads(baseline)
        self.assertEqual(h["schema"], issue.ISSUANCE)
        self.assertEqual(h["ssh_host_key"], l["ssh_host_key"])
        self.assertEqual(h["launch_review_sha256"], issue.digest(raw(l)))
        self.assertEqual(h["artifact_receipt_sha256"], issue.digest(raw(a)))
        self.assertEqual(b["host_provision_sha256"], issue.digest(host))
        self.assertEqual(list(b), [*issue.TIES, "host_provision_sha256", "machine_id_sha256",
                                  "boot_id", *issue.PACKAGES, *issue.TIMES])

    def test_pins_and_approved_inputs_are_strict(self):
        a, l = fixtures()
        for ap, lp in (("f"*64, issue.digest(raw(l))), (issue.digest(raw(a)), "f"*64)):
            with self.assertRaises(issue.Refused):
                issue.render(raw(a), raw(l), ap, lp, NOW)
        a["deployment_authorized"] = 0
        l["artifact_receipt_sha256"] = issue.digest(raw(a))
        with self.assertRaises(issue.Refused):
            self.run_render(a, l)

    def test_repinning_does_not_allow_identity_alias_or_artifact_mismatch(self):
        for key, wrong in (("image_sha256", "f"*64), ("recipe_sha256", "f"*64),
                           ("artifact_receipt_sha256", "f"*64), ("incus_version", "6.0.6-1"),
                           ("instance_id", "a/b"), ("target_id", "a.b"),
                           ("machine_id_sha256", "0"*64), ("boot_id", "0"*8+"-0000-0000-0000-"+"0"*12),
                           ("ssh_host_key", "ssh-ed25519 "+"A"*68), ("unknown", True)):
            with self.subTest(key=key), self.assertRaises(issue.Refused):
                a, l = fixtures()
                l[key] = wrong
                self.run_render(a, l)
        a, l = fixtures()
        l["ssh_host_key"] += " unrelated alias"
        with self.assertRaises(issue.Refused):
            self.run_render(a, l)

    def test_short_current_window_and_canonical_input(self):
        a, l = fixtures()
        for cut in (NOW - dt.timedelta(hours=1), NOW + dt.timedelta(minutes=30)):
            with self.assertRaises(issue.Refused):
                self.run_render(a, l, cut)
        for delta in ({"expires_at":"2026-01-04T12:30:00Z"}, {"issued_at":"2026-01-02T11:59:00+00:00"}):
            with self.assertRaises(issue.Refused):
                self.run_render(a, l | delta)
        duplicate = b'{"schema":"different",' + raw(l)[1:]
        for alternate in (duplicate, raw(l).strip(), b" " + raw(l)):
            with self.assertRaises(issue.Refused):
                issue.render(raw(a), alternate, issue.digest(raw(a)), issue.digest(alternate), NOW)

    def test_named_paths_refuse_unprotected_or_nonregular_artifact(self):
        a, l = fixtures()
        ap, lp = issue.digest(raw(a)), issue.digest(raw(l))
        with TemporaryDirectory() as tmp:
            p = Path(tmp)
            artifact, observation = p / "artifact-receipt.json", p / "launch-review.json"
            artifact.write_bytes(raw(a))
            observation.write_bytes(raw(l))
            self.assertEqual(issue.issue(p, ap, lp, lambda: NOW), self.run_render(a, l))
            observation.chmod(0o666)
            with self.assertRaises(issue.Refused):
                issue.issue(p, ap, lp, lambda: NOW)
            observation.rename(p / "foreign")
            observation.symlink_to("foreign")
            with self.assertRaises(OSError):
                issue.issue(p, ap, lp, lambda: NOW)
            observation.unlink()
            os.mkfifo(observation)
            with self.assertRaises(issue.Refused):
                issue.issue(p, ap, lp, lambda: NOW)


if __name__ == "__main__":
    unittest.main()
