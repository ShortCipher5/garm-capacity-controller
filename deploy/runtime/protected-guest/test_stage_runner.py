import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from stage_runner import parse_lock, stage

GOOD = [("bin/Runner.Listener", b"ELF fixture", 0o755),
        ("bin/Runner.Listener.dll", b"managed fixture", 0o644),
        ("externals/node/bin/node", b"runtime fixture", 0o755)]


class StageTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.archive = self.root / "inputs.tar.gz"
        self.dest = self.root / "output"

    def prepare(self, members, files=GOOD):
        with tarfile.open(self.archive, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
            for name, data, mode in members:
                h = tarfile.TarInfo(name)
                h.mode = mode
                if data is None:
                    h.type = tarfile.DIRTYPE
                    tar.addfile(h)
                elif isinstance(data, str):
                    h.type, h.linkname = tarfile.SYMTYPE, data
                    tar.addfile(h)
                else:
                    h.size = len(data)
                    tar.addfile(h, io.BytesIO(data))
        return {"schema": "protected-runner-stage-v1", "archive_sha256": hashlib.sha256(self.archive.read_bytes()).hexdigest(),
                "files": {n: {"sha256": hashlib.sha256(b).hexdigest(), "size": len(b),
                              "mode": "0555" if m & 0o100 else "0444"} for n,b,m in files}}

    def run_lock(self, lock, expected=None):
        raw = json.dumps(lock).encode()
        stage(self.archive, self.dest, raw, expected or hashlib.sha256(raw).hexdigest())

    def test_stages_only_pins_with_reviewed_modes(self):
        lock = self.prepare(GOOD + [("run.sh", b"never staged", 0o755), (".credentials", b"not staged", 0o600)])
        self.run_lock(lock)
        for name, data, mode in GOOD:
            path = self.dest / name
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(path.stat().st_mode & 0o777, 0o555 if mode & 0o100 else 0o444)
        self.assertFalse((self.dest / "run.sh").exists())
        self.assertFalse((self.dest / ".credentials").exists())
        with self.assertRaises(ValueError):
            self.run_lock(lock)

    def test_rejects_extra_links_unsafe_and_duplicate_paths(self):
        extras = [("bin/unexpected", b"?", 0o644), ("externals/link", "../outside", 0o777),
                  ("../escaped", b"x", 0o644), ("/absolute", b"x", 0o644), GOOD[0]]
        for member in extras:
            with self.subTest(member=member[0]):
                with self.assertRaises(ValueError):
                    self.run_lock(self.prepare(GOOD + [member]))
                self.assertFalse(self.dest.exists())

    def test_stages_producer_style_root_and_member_prefix(self):
        layout = [(".", None, 0o755), ("./bin", None, 0o755), ("./externals", None, 0o755),
                  ("./run.sh", b"ignored", 0o755)]
        lock = self.prepare(layout + [("./" + n, b, m) for n, b, m in GOOD])
        self.run_lock(lock)
        for name, data, _ in GOOD:
            self.assertEqual((self.dest / name).read_bytes(), data)
        self.assertFalse((self.dest / "run.sh").exists())

    def test_refuses_ambiguous_roots_and_paths(self):
        root = (".", None, 0o755)
        members = [("./" + n, b, m) for n, b, m in GOOD]
        invalid = [
            members, [root, root] + members, [(".", b"file", 0o644)] + members,
            [root] + GOOD, [root] + members + [GOOD[0]], GOOD + [root] + members,
            [root] + members + [members[0]], [root] + members + [("././bin/Runner.Listener", b"x", 0o644)],
            [root] + members + [("./../outside", b"x", 0o644)],
            [root] + members + [("./bin/../outside", b"x", 0o644)],
        ]
        for layout in invalid:
            with self.subTest(layout=layout), self.assertRaises(ValueError):
                self.run_lock(self.prepare(layout))
            self.assertFalse(self.dest.exists())

    def test_producer_prefix_keeps_archive_size_bounds(self):
        lock = self.prepare([(".", None, 0o755)] + [("./" + n, b, m) for n, b, m in GOOD])
        for setting, maximum in (("MAX_ARCHIVE", 1), ("MAX_EXPANDED", 512)):
            with self.subTest(setting=setting), patch("stage_runner." + setting, maximum):
                with self.assertRaises(ValueError):
                    self.run_lock(lock)
            self.assertFalse(self.dest.exists())

    def test_refuses_missing_listener_modes_sizes_and_digests(self):
        for row in [GOOD[1:], [("bin/Runner.Listener", b"XX", 0o755)] + GOOD[1:],
                    [("bin/Runner.Listener", b"FOO fixture", 0o755)] + GOOD[1:],
                    [("bin/Runner.Listener", GOOD[0][1], 0o777)] + GOOD[1:],
                    [("bin/Runner.Listener", "../original", 0o755)] + GOOD[1:]]:
            with self.assertRaises(ValueError):
                self.run_lock(self.prepare(row))
            self.assertFalse(self.dest.exists())

    def test_refuses_wrong_lock_and_archive_pin(self):
        lock = self.prepare(GOOD)
        with self.assertRaises(ValueError):
            self.run_lock(lock, "1" * 64)
        lock["archive_sha256"] = "2" * 64
        with self.assertRaises(ValueError):
            self.run_lock(lock)
        self.assertFalse(self.dest.exists())

    def vendor_fixture(self):
        pinned_files = list(GOOD)
        links = {}
        for node in ("node20", "node24"):
            for leaf, script in (("corepack", "corepack/dist/corepack.js"),
                                 ("npm", "npm/bin/npm-cli.js"), ("npx", "npm/bin/npx-cli.js")):
                links[f"externals/{node}/bin/{leaf}"] = f"../lib/node_modules/{script}"
                pinned_files.append((f"externals/{node}/lib/node_modules/{script}", b"fixture", 0o755))
        return pinned_files, links

    def test_v2_stages_pinned_vendor_links_without_rewriting_literal(self):
        files, links = self.vendor_fixture()
        rows = [(n, target, 0o777) for n, target in links.items()] + files
        lock = self.prepare([(".", None, 0o755)] + [("./" + n, b, mode) for n,b,mode in rows], files)
        lock.update(schema="protected-runner-stage-v2", links=links)
        self.run_lock(lock)
        for name, target in links.items():
            with self.subTest(name=name):
                self.assertTrue((self.dest / name).is_symlink())
                self.assertEqual(os.readlink(self.dest / name), target)

    def test_v2_requires_each_reviewed_link_and_regular_target(self):
        files, links = self.vendor_fixture()
        link, literal = next(iter(links.items()))
        rows = [(n, target, 0o777) for n, target in links.items()] + files
        target = "externals/node20/lib/node_modules/corepack/dist/corepack.js"
        changed_rows = {
            "missing link": [row for row in rows if row[0] != link],
            "link differs from pin": [(link, literal + ".bak", 0o777)] + rows[1:],
            "regular in place of link": [(link, b"not a link", 0o755)] + rows[1:],
            "missing regular target": [row for row in rows if row[0] != target],
            "undeclared link": rows + [("externals/node20/bin/unknown", literal, 0o777)],
            "nonselected link": rows + [("root-link", "run.sh", 0o777)],
        }
        for case, layout in changed_rows.items():
            with self.subTest(case=case):
                lock = self.prepare(layout, files)
                lock.update(schema="protected-runner-stage-v2", links=links)
                with self.assertRaises(ValueError):
                    self.run_lock(lock)
                self.assertFalse(os.path.lexists(self.dest))

    def test_v2_requires_separate_executable_file_pin_and_exclusive_leaf(self):
        files, links = self.vendor_fixture()
        link, literal = next(iter(links.items()))
        target = "externals/node20/lib/node_modules/corepack/dist/corepack.js"
        for case in ("missing target pin", "target is not executable", "unreviewed literal",
                     "ancestor collision", "file-link overlap", "links in v1"):
            with self.subTest(case=case):
                lock = self.prepare(files, files)
                lock.update(schema="protected-runner-stage-v2", links=dict(links))
                if case == "missing target pin":
                    del lock["files"][target]
                elif case == "target is not executable":
                    lock["files"][target]["mode"] = "0444"
                elif case == "unreviewed literal":
                    lock["links"][link] = literal + ".bak"
                elif case == "ancestor collision":
                    lock["files"][link + "/child"] = lock["files"][target]
                elif case == "file-link overlap":
                    lock["files"][link] = lock["files"][target]
                else:
                    lock["schema"] = "protected-runner-stage-v1"
                with self.assertRaises(ValueError):
                    self.run_lock(lock)
                self.assertFalse(os.path.lexists(self.dest))

    def test_v1_keeps_nonselected_members_ignored(self):
        lock = self.prepare(GOOD + [("root-link", "run.sh", 0o777)])
        self.run_lock(lock)
        self.assertFalse(os.path.lexists(self.dest / "root-link"))

    def test_v2_charges_links_to_total_leaf_bound(self):
        files, links = self.vendor_fixture()
        lock = self.prepare(GOOD, files)
        name, literal = next(iter(links.items()))
        lock.update(schema="protected-runner-stage-v2", links={name: literal})
        facts = lock["files"]["bin/Runner.Listener"]
        for i in range(11999 - len(lock["files"])):
            lock["files"][f"bin/fixture-{i}"] = facts

        def read_lock():
            raw = json.dumps(lock).encode()
            return parse_lock(raw, hashlib.sha256(raw).hexdigest())

        read_lock()
        lock["files"]["bin/one-too-many"] = facts
        with self.assertRaisesRegex(ValueError, "oversized inventory"):
            read_lock()

    def test_v3_stages_only_measured_scoped_paths_and_pinned_links(self):
        files, links = self.vendor_fixture()
        scopes = {
            "node20": ("@isaacs", "@npmcli", "@pkgjs", "@sigstore", "@tufjs"),
            "node24": ("@gar", "@isaacs", "@npmcli", "@sigstore", "@tufjs"),
        }
        dirs = []
        for node, tokens in scopes.items():
            for token in tokens:
                scope = f"externals/{node}/lib/node_modules/npm/node_modules/{token}"
                dirs.append((scope, None, 0o755))
                files.append((scope + "/package/index.js", b"fixture only", 0o644))
        rows = dirs + files + [(name, literal, 0o777) for name, literal in links.items()]
        lock = self.prepare([(".", None, 0o755)] + [("./" + n, b, m) for n, b, m in rows], files)
        lock.update(schema="protected-runner-stage-v3", links=links)
        self.run_lock(lock)
        for name, data, _ in files:
            self.assertEqual((self.dest / name).read_bytes(), data)
        for name, literal in links.items():
            self.assertEqual(os.readlink(self.dest / name), literal)

    def test_v3_supports_a_pinned_scope_with_no_links(self):
        files, ignored_links = self.vendor_fixture()
        scoped = "externals/node24/lib/node_modules/npm/node_modules/@gar/package/index.js"
        files.append((scoped, b"fixture only", 0o644))
        lock = self.prepare(files, files)
        lock.update(schema="protected-runner-stage-v3", links={})
        self.run_lock(lock)
        self.assertEqual((self.dest / scoped).read_bytes(), b"fixture only")
        for name in ignored_links:
            self.assertFalse(os.path.lexists(self.dest / name))

    def test_v3_rejects_unobserved_scope_positions_and_pairs_in_lock(self):
        p20 = "externals/node20/lib/node_modules/npm/node_modules/"
        p24 = "externals/node24/lib/node_modules/npm/node_modules/"
        invalid = [
            p20 + "@gar/pkg.js", p24 + "@pkgjs/pkg.js",
            p24 + "@unknown/pkg.js", p24 + "@isaacs",
            p24 + "@isaacs/node_modules/@npmcli/pkg.js", p24 + "package@isaacs/index.js",
            "externals/node22/lib/node_modules/npm/node_modules/@isaacs/pkg.js",
            "externals/node24/lib/node_modules/@isaacs/pkg.js",
            "bin/node_modules/@isaacs/pkg.js", "elsewhere/node_modules/@isaacs/pkg.js",
        ]
        for name in invalid:
            with self.subTest(name=name):
                files = GOOD + [(name, b"fixture only", 0o644)]
                lock = self.prepare(files, files)
                lock.update(schema="protected-runner-stage-v3", links={})
                with self.assertRaises(ValueError):
                    self.run_lock(lock)
                self.assertFalse(os.path.lexists(self.dest))

    def test_v3_refuses_unpinned_scoped_members_even_with_known_tokens(self):
        scope = "externals/node24/lib/node_modules/npm/node_modules/@gar"
        files = GOOD + [(scope + "/approved/index.js", b"fixture only", 0o644)]
        invalid = [
            files + [(scope + "/unapproved", None, 0o755)],
            files + [(scope + "/unapproved.js", b"fixture only", 0o644)],
            files + [(scope + "/unexpected-link", "index.js", 0o777)],
            files + [(scope.replace("@gar", "@isaacs"), None, 0o755)],
            files + [("ignored/@gar", b"fixture only", 0o644)],
            files[:-1] + [(files[-1][0], "index.js", 0o777)],
        ]
        for rows in invalid:
            with self.subTest(member=rows[-1][0]):
                lock = self.prepare(rows, files)
                lock.update(schema="protected-runner-stage-v3", links={})
                with self.assertRaises(ValueError):
                    self.run_lock(lock)
                self.assertFalse(os.path.lexists(self.dest))

    def test_v1_and_v2_keep_refusing_scoped_paths(self):
        path = "externals/node20/lib/node_modules/npm/node_modules/@isaacs/pkg.js"
        files, links = self.vendor_fixture()
        scoped_file = (path, b"fixture only", 0o644)
        for schema in ("protected-runner-stage-v1", "protected-runner-stage-v2"):
            for pinned in (False, True):
                with self.subTest(schema=schema, pinned=pinned):
                    rows = files + [scoped_file]
                    if schema.endswith("v2"):
                        rows += [(name, literal, 0o777) for name, literal in links.items()]
                    lock = self.prepare(rows, files + [scoped_file] if pinned else files)
                    if schema.endswith("v2"):
                        lock.update(schema=schema, links=links)
                    with self.assertRaisesRegex(ValueError, "unsafe archive path"):
                        self.run_lock(lock)
                    self.assertFalse(os.path.lexists(self.dest))
