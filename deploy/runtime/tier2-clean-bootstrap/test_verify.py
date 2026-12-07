import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest

import verify


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(document):
    return json.dumps(document, sort_keys=True).encode()


class PreparedBootstrapTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.bundle = Path(directory.name)
        self.image = b"synthetic bytes, not a bootable image"
        self.image_pin = sha(self.image)
        self.recipe_pin = sha(b"reviewed recipe")
        self.profile = {"schema": verify.PROFILE, "distribution": "debian", "codename": "trixie",
                        "architecture": "amd64", "recipe": {"id": verify.RECIPE, "sha256": self.recipe_pin},
                        "image": {"sha256": self.image_pin, "size": len(self.image)},
                        "incus_version": "6.0.4-1", "dnsmasq_base_version": "2.91-1+deb13u2"}
        self.inspection = {"schema": verify.INSPECTION, "image_sha256": self.image_pin,
                           "recipe_sha256": self.recipe_pin, "package_journal": {"updates": "empty", "triggers": "empty"},
                           "incus": {"configuration": "pristine", "storage": "none", "networks": "none", "instances": "none"},
                           "runner_plane": {"monitoring": "disabled", "enrollment": "none", "placement": "disabled"},
                           "packages": {name: {"version": self.profile[key], "state": "installed",
                                               "provenance": "debian-archive", "architecture": "amd64"}
                                        for name, key in (("incus", "incus_version"), ("dnsmasq-base", "dnsmasq_base_version"))}}
        (self.bundle / "image.raw").write_bytes(self.image)

    def stage(self, raw=None):
        artifact = encode(self.inspection)
        (self.bundle / "inspection.json").write_bytes(artifact)
        self.profile["inspection"] = {"sha256": sha(artifact), "size": len(artifact)}
        raw = raw(self.profile) if raw else encode(self.profile)
        (self.bundle / "profile.json").write_bytes(raw)
        return sha(raw)

    def verify(self, profile=None, image=None, recipe=None):
        return verify.verify(self.bundle, profile or self.stage(), image or self.image_pin, recipe or self.recipe_pin)

    def test_success_is_artifact_receipt_only(self):
        a = self.verify()
        self.assertEqual(a, self.verify())
        self.assertEqual(a["status"], "prepared_artifacts_verified")
        self.assertEqual(a["image_sha256"], self.image_pin)
        self.assertIs(a["deployment_authorized"], False)
        self.assertNotIn("target", a)
        self.assertNotIn("command", a)

    def test_cli_emits_no_handoff_for_invalid_artifact(self):
        p = self.stage()
        args = [sys.executable, "-B", str(Path(verify.__file__).resolve()), str(self.bundle),
                "--profile-sha256", p, "--image-sha256", self.image_pin,
                "--recipe-sha256", self.recipe_pin]
        result = subprocess.run(args, capture_output=True, check=True)
        self.assertIs(json.loads(result.stdout)["deployment_authorized"], False)
        (self.bundle / "image.raw").write_bytes(b"changed")
        result = subprocess.run(args, capture_output=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")

    def test_exact_independent_pins_and_raw_bytes(self):
        for kwargs in ({"image": sha(b"other")}, {"profile": sha(b"other")}, {"recipe": sha(b"other")}):
            with self.subTest(kwargs=kwargs), self.assertRaises(verify.Refused):
                self.verify(**kwargs)
        (self.bundle / "image.raw").write_bytes(b"X" * len(self.image))
        with self.assertRaises(verify.Refused):
            self.verify()

    def test_no_partial_or_active_claims_even_with_updated_local_pins(self):
        for outer, key, bad in (("package_journal", "triggers", "pending"), ("incus", "storage", "dir"),
                                ("incus", "instances", "running"), ("runner_plane", "placement", "enabled")):
            with self.subTest(key=key):
                old = self.inspection[outer][key]
                self.inspection[outer][key] = bad
                with self.assertRaises(verify.Refused):
                    self.verify()
                self.inspection[outer][key] = old
        self.inspection["packages"]["dnsmasq-base"]["state"] = "unpacked"
        with self.assertRaises(verify.Refused):
            self.verify()

    def test_rejects_duplicate_fields_and_arbitrary_input(self):
        p = self.stage(lambda d: b'{"schema":"duplicate",' + encode(d)[1:])
        with self.assertRaises(verify.Refused):
            self.verify(profile=p)
        self.profile["runcmd"] = []
        with self.assertRaises(verify.Refused):
            self.verify()

    def test_exact_debian_versions_reject_embedded_epochs_and_empty_revision(self):
        for bad in ("1:2:7.0-1", "6.0:7.0-1", ":6.0-1", "6.0-1:", "6.0-", "v6.0-1", "6.0-1_"):
            with self.subTest(bad=bad):
                self.profile["incus_version"] = bad
                self.inspection["packages"]["incus"]["version"] = bad
                with self.assertRaises(verify.Refused):
                    self.verify()
        incus = "1:7.0~rc2-alpha-1+deb13u1"
        self.profile["incus_version"] = incus
        self.inspection["packages"]["incus"]["version"] = incus
        self.assertEqual(self.verify()["incus_version"], incus)

    def test_named_artifact_only_no_links_special_files_or_owned_mode_drift(self):
        p = self.stage()
        image = self.bundle / "image.raw"
        image.rename(self.bundle / "foreign")
        image.symlink_to("foreign")
        with self.assertRaises(OSError):
            self.verify(profile=p)
        image.unlink()
        os.link(self.bundle / "foreign", image)
        with self.assertRaises(verify.Refused):
            self.verify(profile=p)
        image.unlink()
        os.mkfifo(image)
        with self.assertRaises(verify.Refused):
            self.verify(profile=p)
        image.unlink()
        image.write_bytes(self.image)
        image.chmod(0o666)
        with self.assertRaises(verify.Refused):
            self.verify(profile=p)


if __name__ == "__main__":
    unittest.main()
