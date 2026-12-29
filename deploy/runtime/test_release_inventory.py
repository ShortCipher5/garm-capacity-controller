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

    def test_runtime_components(self):
        from package_components import add_os, add_web
        from tempfile import TemporaryDirectory
        components = {}
        add_os(components, "Package: libc6\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64")
        self.assertEqual(components["os/libc6/amd64"], "1")
        with TemporaryDirectory() as folder:
            path = Path(folder) / "app.js"
            path.write_text("fixture")
            lock = {"packages": {"node_modules/" + name: {"version": "1", "integrity": "fixture"}
                                 for name in ("react", "react-dom")}}
            manifest = {"app.js": {"sha256": digest(path), "packages": list(lock["packages"])}}
            add_web(components, path.parent, manifest, lock)
            self.assertIn("shipped/app.js/node_modules/react", components)
            path.write_text("changed")
            with self.assertRaises(ValueError):
                add_web(components, path.parent, manifest, lock)

    def test_release_review(self):
        from release_delta import decision, delta
        from datetime import date
        report = dict(version=1, target="fixture", source="a"*40, sha256="b"*64, components={})
        changes = delta({"old": report}, {"new": report})
        self.assertEqual(changes["old"]["state"], "removed")
        today = date(2026, 1, 1)
        review = decision(changes, {}, today)
        review.update(decision="exception", expires="2026-01-02")
        self.assertEqual(decision(changes, review, today)["state"], "exception")
        self.assertEqual(decision(changes, review, date(2026, 1, 2))["state"], "pending")
        self.assertEqual(decision({"other": {}}, review, today)["state"], "pending")
