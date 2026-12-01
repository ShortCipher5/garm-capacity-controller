import hashlib
import io
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from stage_runner import stage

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

    def prepare(self, members):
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
                              "mode": "0555" if m & 0o100 else "0444"} for n,b,m in GOOD}}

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
