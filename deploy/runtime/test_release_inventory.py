import unittest
from pathlib import Path
from release_inventory import build_inventory, compare, digest


class InventoryTest(unittest.TestCase):
    def test_changes_and_binding(self):
        path = Path(__file__)
        info = "build: go1.26\npath example/cmd/" + path.name + "\nbuild CGO_ENABLED=1\ndep sample v1"
        def inventory(sha, metadata):
            return build_inventory(path, sha, "a"*40, {"base": "runtime@sha256:"+"b"*64},
                                   metadata, [])
        old = inventory(digest(path), info + "\ndep removed v1")
        new = inventory(digest(path), info.replace("v1", "v2"))
        self.assertEqual(compare(old, new), {"go/sample": ["v1", "v2"], "go/removed": ["v1", None]})
        with self.assertRaises(ValueError):
            inventory("0"*64, info)
        with self.assertRaises(ValueError):
            inventory(digest(path), "missing")
