import json
from pathlib import Path
import unittest

from disruption_review import review


class Disruption(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(Path(__file__).with_name("disruption.json").read_text())

    def test_late_job_and_failed_return(self):
        d = self.data
        after = d["current"]
        d["current"] = d["review"]
        before = review(d)
        self.assertEqual(before["idle"], ["one"])
        self.assertFalse(before["proposal_blocked"])
        d["current"] = after
        result = review(d)
        self.assertTrue(result["stale"] and result["grants_paused"])
        self.assertEqual(result["groups"]["shared"], {"before": 2, "remaining": 0})
        self.assertEqual(set(result["replacements"].values()), {"c", "d"})
        self.assertEqual(result["unknown_duration"], ["one"])
        self.assertEqual(result["drain_lower_bound"], 8)
        self.assertIsNone(result["guaranteed_finish"])
        self.assertEqual([x["state"] for x in result["independent_return_replay"]],
                         ["verified", "held", "deferred"])
        self.assertEqual([w["covered"] for w in result["windows"]], [1, 0, 1])
        self.assertEqual(result["windows"][1]["heavy"], 1)

    def test_stale_idle_does_not_erase_running_work(self):
        d = self.data
        d["current"]["runners"] = [{"id": "two", "host": "b"}]
        for revision, complete in ((1, True), (2, False)):
            d["current"].update(revision=revision, complete=complete)
            r = review(d)
            self.assertTrue(r["proposal_blocked"])
            self.assertEqual(r["conflicting_assignments"], ["two"])
            self.assertEqual(r["running"], [2])
            self.assertEqual(r["drain_lower_bound"], 8)

    def test_missing_row_and_budget(self):
        d = self.data
        d["current"].update(runners=[], charges=[], complete=False)
        d["hosts"]["c"]["state"] = "repairing"
        r = review(d)
        self.assertEqual(r["retained_charges"], 2)
        self.assertEqual(r["registered"], ["one", "two"])
        self.assertIsNone(r["replacements"])
        self.assertEqual(r["groups"]["shared"]["remaining"], -1)
        d["hosts"]["c"]["state"] = "available"
        d["budget"]["ram"] = 11
        self.assertIsNone(review(d)["replacements"])

    def test_minimize_hosts_without_reusing_a_lane(self):
        d = self.data
        d["hosts"]["c"]["free"] = dict(cpu=6, ram=12)
        self.assertEqual(review(d)["minimum_hosts"], 2)
        d["hosts"]["c"]["lanes"] = 2
        self.assertEqual(review(d)["minimum_hosts"], 1)
        d["hosts"]["c"]["free"]["ram"] = 11
        self.assertEqual(review(d)["minimum_hosts"], 2)

    def test_turnover_never_nets_out_an_unseen_original(self):
        d = self.data
        d["current"].update(charges=["original-b", "replacement"], runners=[],
                            retired=["one"], revision=1)
        self.assertEqual(review(d)["retained_charges"], 3)
        self.assertEqual(review(d)["registered"], ["one", "two"])
        d["current"]["revision"] = 2
        self.assertEqual(review(d)["registered"], ["two"])
        self.assertEqual(review(d)["retained_charges"], 3)
        d["current"]["runners"] = [{"id": "two", "host": "a"}]
        with self.assertRaises(ValueError):
            review(d)
