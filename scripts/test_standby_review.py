import json
from pathlib import Path
import unittest

from standby_review import break_even, review


class Standby(unittest.TestCase):
    def setUp(self):
        self.f = json.loads(Path(__file__).with_name("standby.json").read_text())

    def test_hand_ledger_and_right_censoring(self):
        report = review(self.f)
        history = report["observed_history"]
        self.assertEqual(history["phases"], dict(startup=7, idle=5, busy=7, cleanup=3, unknown=8))
        self.assertEqual(history["charged"], 30)
        self.assertEqual(history["first_reuse"], 1)
        self.assertEqual(history["right_censored"], 1)
        self.assertEqual(history["age_comparisons"][1]["reused_at_or_after"], 1)
        self.assertEqual(history["age_comparisons"][2]["censored_before"], 1)
        self.assertEqual(report["available_synthetic_slots"], 3)
        self.f["ttl"] = 1
        self.f["obligations"][0]["events"].reverse()
        self.assertEqual(review(self.f)["observed_history"], history)

    def test_break_even(self):
        prices = self.f["costs"]
        self.assertEqual(break_even(0, 1, prices)["minimum_hits"], 0)
        self.assertEqual(break_even(0, 0, prices)["status"], "no plausible break-even")
        self.assertEqual(break_even(21, 1, prices)["status"], "no plausible break-even")
        self.assertEqual(break_even(10, 1, prices)["status"], "cost sensitive")
        self.assertEqual(break_even(10, 1, None)["status"], "unknown costs")
        self.assertEqual(break_even(10, 1, dict(idle=[0, 1], boot=[0, 0]))["status"],
                         "no plausible break-even")

    def test_weekday_spike_quiet_gap_and_clock_changes(self):
        result = review(self.f)
        self.assertEqual(result["workflow_stock_minimum"], 0)
        spike, quiet, autumn = result["projections"]
        self.assertEqual([x["scheduled_minutes"] for x in (spike, quiet, autumn)], [60, 60, 120])
        self.assertGreater(quiet["policies"]["global"]["unused_returns"], 0)
        self.assertEqual(quiet["policies"]["protected"]["economics"]["status"], "no plausible break-even")
        self.assertEqual(spike["policies"]["cold"]["hits"], 0)
        self.assertEqual(spike["policies"]["protected"]["hits"], 2)
        self.assertGreater(spike["policies"]["protected"]["rejected"], 0)
        for item in spike["policies"].values():
            self.assertEqual(sum(item["slot_minutes"].values()),
                             self.f["held_out"][0]["minutes"] * result["available_synthetic_slots"])
            self.assertEqual(item["slot_minutes"]["prepared"], item["idle_minutes"])
            self.assertEqual(item["registered_minutes"], item["slot_minutes"]["busy"])
            self.assertEqual(item["eligible_registered_idle_minutes"], 0)
            self.assertEqual(item["modeled_starts"], 5)
            self.assertEqual(set(item["p95_by_team"]), {"A", "B"})
            self.assertEqual(item["idle_resource_minutes"]["millicpu"], item["idle_minutes"] * 1000)

    def test_waiting_does_not_improve_ranking(self):
        self.f["slots"] = 1
        spike = review(self.f)["projections"][0]
        for row in spike["policies"].values():
            self.assertIsNone(row["net_queue_minutes_saved"])
            self.assertIsNone(row["p95_wait"])
            self.assertEqual(row["waiting"], 5)
