from pathlib import Path
import json
import unittest

from release_review import compare


def clean():
    return json.loads(Path(__file__).with_name("release_archive.json").read_text())


class ReleaseReview(unittest.TestCase):
    def test_incomplete_manifests_never_establish_compatibility(self):
        f = clean()
        for bundle in ("previous", "candidate"):
            del f[bundle]["writer"]["schemas"]
            f[bundle]["gateway"]["reads"] = [True]
            del f[bundle]["observer"]["settings"]
        r = compare(f)
        self.assertIn("schemas", r["drift"]["writer"])
        self.assertIn("reads", r["drift"]["gateway"])
        self.assertIn("required setting interval", r["drift"]["observer"])
        self.assertTrue(all(r["calls"].values()))
        self.assertEqual(set(r["checks"]["installed"].values()), {"repeat"})

    def test_fallback_requires_identity_and_settings(self):
        f = clean()
        f["retained_schema"] = 32
        self.assertFalse(compare(f)["rollback_holds"])
        del f["fallback"]["package"]
        f["fallback"]["settings"] = None
        f["candidate"]["gateway"] = None
        r = compare(f)
        self.assertIsNone(r["artifacts"]["candidate"]["gateway"])
        self.assertIn("writer invalid or missing package", r["rollback_holds"])
        self.assertIn("fallback missing required setting role", r["rollback_holds"])

    def test_blank_rehearsal(self):
        a = compare(clean())
        self.assertEqual(a, compare(clean()))
        self.assertFalse(a["installed_acceptance"] or a["provisioning"])
        self.assertEqual(a["checks"]["installed"]["writer custody"], "unchanged")
        self.assertEqual(a["checks"]["installed"]["joint handoff"], "repeat")
        self.assertTrue(a["fallback_present"] and a["rollback_holds"])
        self.assertTrue(a["incident"][0]["clock_uncertain"])
        self.assertEqual(a["incident"][1]["outcome"], "unresolved")
        self.assertEqual(a["growth"]["audit"]["retained_bytes"], 15 * 2000 * 2 * 256 + 400)
        self.assertNotIn("fixture-a", json.dumps(a))

    def test_direction_and_missing_artifacts(self):
        f = clean()
        f["candidate"]["writer"]["sends"] = 2
        f["candidate"]["gateway"]["reads"].append(2)
        f["candidate"]["gateway"]["settings"].clear()
        del f["candidate"]["observer"]
        r = compare(f)
        self.assertIn("response revision", r["calls"]["previous/candidate"][0])
        self.assertFalse(r["calls"]["candidate/previous"])
        self.assertTrue(r["drift"]["observer"])
        self.assertIn("required setting origin", r["drift"]["gateway"])
        f["candidate"]["gateway"]["sends"] = 2
        self.assertIn("request revision", compare(f)["calls"]["candidate/previous"][0])
