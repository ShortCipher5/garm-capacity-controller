from pathlib import Path
import json
import unittest

from release_review import compare


def clean():
    return json.loads(Path(__file__).with_name("release_archive.json").read_text())


class ReleaseReview(unittest.TestCase):
    def test_operation_identity_survives_reordering_and_restart(self):
        f = clean()
        for row in f["events"][:3]:
            row["operation"] = 81
        expected = compare(f)["incident"]
        self.assertEqual([row["operation"] for row in expected], [2, 81])
        self.assertEqual(expected[1]["outcome"], "confirmed")
        f["events"].reverse()
        self.assertEqual(compare(f)["incident"], expected)
        recorded = next(row for row in f["events"] if row["phase"] == "recorded")
        recorded["role"] = "gateway"
        self.assertEqual(compare(f)["incident"][1]["outcome"], "unresolved")
        recorded["operation"] = True
        with self.assertRaises(ValueError):
            compare(f)

    def test_missing_process_and_clock_evidence(self):
        f = clean()
        del f["events"][1]["process"]
        del f["events"][1]["error"]
        incident = compare(f)["incident"][0]
        self.assertEqual(incident["outcome"], "unresolved")
        self.assertTrue(incident["clock_uncertain"])

    def test_database_and_message_compatibility_are_independent(self):
        f = clean()
        f["candidate"]["writer"]["schemas"].append(33)
        r = compare(f)
        self.assertFalse(any(r["calls"].values()))
        self.assertTrue(r["reader_holds"]["previous"])
        self.assertFalse(r["reader_holds"]["candidate"])
        self.assertTrue(r["rollback_holds"])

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

    def test_fallback_setting_drift(self):
        f = clean()
        f["retained_schema"] = 32
        f["fallback"]["settings"]["role"] = "other-fixture"
        result = compare(f)
        self.assertEqual(result["rollback_holds"], ["fallback differs from reviewed setting role"])
        self.assertNotIn("other-fixture", json.dumps(result))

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
