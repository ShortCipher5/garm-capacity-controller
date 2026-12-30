import copy
import json
from pathlib import Path
import unittest

from route_review import inspect, review, selectors


class Routing(unittest.TestCase):
    def setUp(self):
        self.f = json.loads(Path(__file__).with_name("route_catalog.json").read_text())

    def test_interrupted_transfer(self):
        original = copy.deepcopy(self.f)
        result = review(self.f)
        self.assertEqual(result["orphaned"], [["a", 1], ["b", 2]])
        self.assertEqual(result["newly_reachable"], [["c", 4, "backup"]])
        self.assertEqual(result["isolation_expanded"], [["a", 3, "small", "backup"]])
        delta = result["changes"][2]
        self.assertEqual(delta["effective"]["routes"]["backup"]["team"], "red")
        self.assertEqual(delta["proposed"]["routes"]["backup"]["team"], "blue")
        self.assertEqual(delta["effective"]["sources"]["arch"], "repository")
        self.assertEqual(delta["proposed"]["sources"]["arch"], "organization")
        self.assertEqual(result["lost_zone_count"], 2)
        self.assertIn(("permission", "administrator"), result["unresolved_owners"])
        self.assertFalse(result["dispatch"] or result["registration"])
        self.assertEqual(original, self.f)

    def test_selectors(self):
        w = self.f["workflows"][0]
        for os, expected in [([], ["missing os"]), (["windows", "linux"], ["conflicting os"]), (["linux"], [])]:
            w["selectors"] = {"os": os}
            self.assertEqual(selectors(self.f["effective"], w)[2], expected)

    def test_independent_receipts(self):
        f = self.f
        def row():
            return inspect(f["effective"], f["workflows"][0], f["inventory"], 5)["routes"]["standard"]
        self.assertEqual(row()["slots"], [1])
        for kind, key in (("permission", "a"), ("image", "small")):
            receipt = f["inventory"][0][kind][key]
            receipt["until"] = 5
            self.assertFalse(row()["slots"])
            self.assertEqual(row()["unresolved"], [kind])
            receipt["until"] = 9
        del f["effective"]["routes"]["standard"]["zone"]
        self.assertEqual(row()["observations"][0]["zone"]["status"], "unknown")
        self.assertFalse(row()["slots"])
        self.assertEqual(review(f)["standing_holds"], ["installed review"])
