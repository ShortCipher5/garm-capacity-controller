import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import prepare_build_recipe as recipe


class PrepareBuildRecipeTest(unittest.TestCase):
    def setUp(self):
        self.path = Path(__file__).resolve().parents[2] / "Dockerfile"
        self.source = self.path.read_bytes()
        self.pins = {
            name: "sha256:" + str(i) * 64
            for i, name in enumerate(recipe.ANCHORS, 1)
        }

    def test_rewrites_exactly_four_lines(self):
        rendered, report = recipe.render(self.source, self.pins, "linux/amd64")
        lines = rendered.decode().split("\n")
        for k, (old, new) in recipe.ANCHORS.items():
            exact = new.format(self.pins[k])
            self.assertEqual(lines.count(exact), 1)
            lines[lines.index(exact)] = old
        self.assertEqual("\n".join(lines).encode(), self.source)
        self.assertEqual(report["source_sha256"], hashlib.sha256(self.source).hexdigest())
        self.assertEqual(report["rendered_sha256"], hashlib.sha256(rendered).hexdigest())
        self.assertEqual(report["targets"], ("gateway", "stock-ingress"))
        self.assertEqual(report["input_digests"], self.pins)

    def test_refuses_source_drift(self):
        for source in (
            self.source + b"\nFROM alpine:edge AS extra\n",
            self.source + b"\nARG BASE=alpine:edge\nFROM ${BASE} AS extra\n",
            self.source.replace(b"AS runtime-base", b"AS renamed"),
            self.source.replace(b"FROM debian:", b"FROM debian@sha256:"),
            self.source + b"\nFROM debian:bookworm-slim AS runtime-base\n",
        ):
            with self.subTest(suffix=source[-60:]), self.assertRaisesRegex(ValueError, "reviewed source"):
                recipe.render(source, self.pins, "linux/amd64")

    def test_refuses_missing_extra_or_malformed_pins_and_other_platform(self):
        for pins in (
            {k: v for k, v in self.pins.items() if k != "frontend"},
            self.pins | {"extra": self.pins["frontend"]},
            self.pins | {"frontend": self.pins["frontend"].replace("1", "A")},
            self.pins | {"frontend": None},
        ):
            with self.assertRaisesRegex(ValueError, "four explicit"):
                recipe.render(self.source, pins, "linux/amd64")
        with self.assertRaisesRegex(ValueError, "platform"):
            recipe.render(self.source, self.pins, "linux/arm64")

    def test_cli_separates_report_and_refuses_duplicate_options(self):
        command = [sys.executable, "-B", recipe.__file__, str(self.path),
                   "--platform", recipe.PLATFORM]
        for name, pin in self.pins.items():
            command.extend(("--" + name, pin))
        result = subprocess.run(command, timeout=5, capture_output=True, check=True)
        self.assertTrue(result.stdout.startswith(b"# syntax=docker.io/"))
        report = json.loads(result.stderr)
        self.assertEqual(report["rendered_sha256"], hashlib.sha256(result.stdout).hexdigest())
        rejected = subprocess.run(command + ["--go", self.pins["go"]], timeout=5, capture_output=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(rejected.stdout, b"")
        self.assertIn(b"duplicate option", rejected.stderr)

    def test_file_admission_never_follows_symlink_or_waits_on_fifo(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "link"
            link.symlink_to(self.path)
            with self.assertRaises(OSError):
                recipe.read_tracked_recipe(link)
            fifo = Path(tmp) / "fifo"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(ValueError, "regular file"):
                recipe.read_tracked_recipe(fifo)


if __name__ == "__main__":
    unittest.main()
