import hashlib
import json
import unittest

from runner_layout_v3 import LAYOUT_VERSION, canonical_runner_layout_v3, runner_layout_digest_v3
from stage_runner import VENDOR_LINKS, VENDOR_SCOPES

# Exact projected synthetic cases from the shared #508/#510 conformance fixture,
# SHA-256 42a8b90312fcda9c9e761ffdf9342bf1c3a489b29f8f6ee411703b963211a383.
CASES = json.loads(r'''
[
  {
    "id": "known-one-hop-link",
    "extra_files": {
      "externals/node20/lib/node_modules/npm/bin/npm-cli.js": "3333333333333333333333333333333333333333333333333333333333333333"
    },
    "links": {
      "externals/node20/bin/npm": "../lib/node_modules/npm/bin/npm-cli.js"
    },
    "canonical": "{\"files\":{\"bin/Runner.Listener\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"bin/Runner.Listener.dll\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"externals/node20/lib/node_modules/npm/bin/npm-cli.js\":\"3333333333333333333333333333333333333333333333333333333333333333\"},\"links\":{\"externals/node20/bin/npm\":\"../lib/node_modules/npm/bin/npm-cli.js\"}}",
    "digest": "f639e35a572be9a75ebc1b0b04b622dcfd74990c1e82d8f3da4aebbcde41c9d2"
  },
  {
    "id": "regular-only-empty-links",
    "extra_files": {},
    "links": {},
    "canonical": "{\"files\":{\"bin/Runner.Listener\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"bin/Runner.Listener.dll\":\"2222222222222222222222222222222222222222222222222222222222222222\"},\"links\":{}}",
    "digest": "83c99c7b3165b856def540a825794c96739d03eefda509e33ea3f68d3300684c"
  },
  {
    "id": "node20-allowed-scope-empty-links",
    "extra_files": {
      "externals/node20/lib/node_modules/npm/node_modules/@pkgjs/example/index.js": "4444444444444444444444444444444444444444444444444444444444444444"
    },
    "links": {},
    "canonical": "{\"files\":{\"bin/Runner.Listener\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"bin/Runner.Listener.dll\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"externals/node20/lib/node_modules/npm/node_modules/@pkgjs/example/index.js\":\"4444444444444444444444444444444444444444444444444444444444444444\"},\"links\":{}}",
    "digest": "b664901014221d41c5ede6aec28f240baedf4491dcdffcc14ab7454f0005d446"
  },
  {
    "id": "node24-allowed-scope-and-link",
    "extra_files": {
      "externals/node24/lib/node_modules/npm/bin/npx-cli.js": "5555555555555555555555555555555555555555555555555555555555555555",
      "externals/node24/lib/node_modules/npm/node_modules/@gar/example/index.js": "6666666666666666666666666666666666666666666666666666666666666666"
    },
    "links": {
      "externals/node24/bin/npx": "../lib/node_modules/npm/bin/npx-cli.js"
    },
    "canonical": "{\"files\":{\"bin/Runner.Listener\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"bin/Runner.Listener.dll\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"externals/node24/lib/node_modules/npm/bin/npx-cli.js\":\"5555555555555555555555555555555555555555555555555555555555555555\",\"externals/node24/lib/node_modules/npm/node_modules/@gar/example/index.js\":\"6666666666666666666666666666666666666666666666666666666666666666\"},\"links\":{\"externals/node24/bin/npx\":\"../lib/node_modules/npm/bin/npx-cli.js\"}}",
    "digest": "cb83ff514d26b6315eec91f5e2c683d2cf7848e6a00cd9009a6433bf395c1633"
  },
  {
    "id": "wrong-node-scope",
    "extra_files": {
      "externals/node24/lib/node_modules/npm/bin/npx-cli.js": "5555555555555555555555555555555555555555555555555555555555555555",
      "externals/node24/lib/node_modules/npm/node_modules/@pkgjs/example/index.js": "6666666666666666666666666666666666666666666666666666666666666666"
    },
    "links": {
      "externals/node24/bin/npx": "../lib/node_modules/npm/bin/npx-cli.js"
    }
  },
  {
    "id": "right-scope-wrong-position",
    "extra_files": {
      "externals/node20/lib/node_modules/npm/bin/npm-cli.js": "3333333333333333333333333333333333333333333333333333333333333333",
      "externals/node20/lib/node_modules/npm/@pkgjs/example/index.js": "4444444444444444444444444444444444444444444444444444444444444444"
    },
    "links": {
      "externals/node20/bin/npm": "../lib/node_modules/npm/bin/npm-cli.js"
    }
  },
  {
    "id": "scope-dir-as-regular-leaf",
    "extra_files": {
      "externals/node20/lib/node_modules/npm/node_modules/@pkgjs": "4444444444444444444444444444444444444444444444444444444444444444"
    },
    "links": {}
  },
  {
    "id": "rewritten-equivalent-link",
    "extra_files": {
      "externals/node20/lib/node_modules/npm/bin/npm-cli.js": "3333333333333333333333333333333333333333333333333333333333333333"
    },
    "links": {
      "externals/node20/bin/npm": "../lib/./node_modules/npm/bin/npm-cli.js"
    }
  },
  {
    "id": "missing-target-pin",
    "extra_files": {},
    "links": {
      "externals/node20/bin/npm": "../lib/node_modules/npm/bin/npm-cli.js"
    }
  },
  {
    "id": "non-executable-pinned-target",
    "extra_files": {
      "externals/node20/lib/node_modules/npm/bin/npm-cli.js": "3333333333333333333333333333333333333333333333333333333333333333"
    },
    "links": {
      "externals/node20/bin/npm": "../lib/node_modules/npm/bin/npm-cli.js"
    },
    "canonical": "{\"files\":{\"bin/Runner.Listener\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"bin/Runner.Listener.dll\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"externals/node20/lib/node_modules/npm/bin/npm-cli.js\":\"3333333333333333333333333333333333333333333333333333333333333333\"},\"links\":{\"externals/node20/bin/npm\":\"../lib/node_modules/npm/bin/npm-cli.js\"}}",
    "digest": "f639e35a572be9a75ebc1b0b04b622dcfd74990c1e82d8f3da4aebbcde41c9d2"
  },
  {
    "id": "null-links",
    "extra_files": {},
    "links": null
  },
  {
    "id": "missing-links",
    "extra_files": {}
  }
]
''')


class RunnerLayoutV3Test(unittest.TestCase):
    def test_shared_conformance_vectors(self):
        self.assertEqual(LAYOUT_VERSION, "protected-runner-layout/v3")
        for vector in CASES:
            with self.subTest(case=vector["id"]):
                files = {
                    "bin/Runner.Listener": "1" * 64,
                    "bin/Runner.Listener.dll": "2" * 64,
                }
                files.update(vector["extra_files"])
                # Reverse insertion order to ensure it does not affect the wire.
                layout = {"files": dict(reversed(list(files.items())))}
                if "links" in vector:
                    layout = {"links": vector["links"], **layout}
                if "canonical" not in vector:
                    with self.assertRaises(ValueError):
                        canonical_runner_layout_v3(layout)
                    continue
                canonical = canonical_runner_layout_v3(layout)
                self.assertEqual(canonical, vector["canonical"].encode("ascii"))
                self.assertEqual(runner_layout_digest_v3(layout), vector["digest"])
                legacy = hashlib.sha256(b"garm-protected-runner-layout/v2\x00" + canonical).hexdigest()
                self.assertNotEqual(vector["digest"], legacy)

    def test_bad_hashes_types_and_overlapping_leaves(self):
        rows = {"bin/Runner.Listener": "1" * 64, "bin/Runner.Listener.dll": "2" * 64}
        link = "externals/node20/bin/npm"
        target = "externals/node20/lib/node_modules/npm/bin/npm-cli.js"
        links = {link: "../lib/node_modules/npm/bin/npm-cli.js"}
        invalid = [
            {"files": rows, "links": {}, "schema": LAYOUT_VERSION},
            {"files": {**rows, "bin/other": "A" * 64}, "links": {}},
            {"files": {**rows, "bin/other": {"sha256": "3" * 64, "mode": "0555"}}, "links": {}},
            {"files": {**rows, target: "3" * 64, link: "4" * 64}, "links": links},
            {"files": {**rows, target: "3" * 64, link + "/child": "4" * 64}, "links": links},
            {"files": {**rows, "bin/Runner.Listener/child": "4" * 64}, "links": {}},
        ]
        for layout in invalid:
            with self.subTest(layout=layout), self.assertRaises(ValueError):
                runner_layout_digest_v3(layout)

    def test_v3_freezes_exact_scope_and_vendor_link_matrix(self):
        rows = {"bin/Runner.Listener": "1" * 64, "bin/Runner.Listener.dll": "2" * 64}
        scope_matrix = {
            "node20": frozenset(("@isaacs", "@npmcli", "@pkgjs", "@sigstore", "@tufjs")),
            "node24": frozenset(("@gar", "@isaacs", "@npmcli", "@sigstore", "@tufjs")),
        }
        expected_links = {
            f"externals/{node}/bin/{name}": literal
            for node in ("node20", "node24")
            for name, literal in (
                ("corepack", "../lib/node_modules/corepack/dist/corepack.js"),
                ("npm", "../lib/node_modules/npm/bin/npm-cli.js"),
                ("npx", "../lib/node_modules/npm/bin/npx-cli.js"),
            )
        }
        self.assertEqual(VENDOR_SCOPES, scope_matrix)
        self.assertEqual(VENDOR_LINKS, expected_links)

        known_scopes = scope_matrix["node20"] | scope_matrix["node24"]
        for node, allowed in scope_matrix.items():
            for scope in known_scopes:
                with self.subTest(node=node, scope=scope):
                    path = f"externals/{node}/lib/node_modules/npm/node_modules/{scope}/example/index.js"
                    layout = {"files": {**rows, path: "3" * 64}, "links": {}}
                    if scope in allowed:
                        self.assertIn(path.encode("ascii"), canonical_runner_layout_v3(layout))
                    else:
                        with self.assertRaises(ValueError):
                            canonical_runner_layout_v3(layout)

        for name, literal in expected_links.items():
            with self.subTest(link=name):
                target = name.rsplit("/bin/", 1)[0] + "/" + literal.removeprefix("../")
                layout = {"files": {**rows, target: "3" * 64}, "links": {name: literal}}
                self.assertIn(literal.encode("ascii"), canonical_runner_layout_v3(layout))
                layout["links"][name] = literal.replace("../lib/", "../lib/./")
                with self.assertRaises(ValueError):
                    canonical_runner_layout_v3(layout)

    def test_v3_freezes_path_bounds_and_component_grammar(self):
        rows = {"bin/Runner.Listener": "1" * 64, "bin/Runner.Listener.dll": "2" * 64}

        def body(path):
            return canonical_runner_layout_v3({"files": {**rows, path: "3" * 64}, "links": {}})

        prefix = "externals/node24/lib/node_modules/npm/node_modules/@gar/"
        accepted = [
            "bin/" + "a" * 236,
            "bin/" + "/".join(["x"] * 31),
            prefix + "x" * (240 - len(prefix)),
            "bin/Aa0_.+-",
        ]
        refused = [
            "bin/" + "a" * 237,
            "bin/" + "/".join(["x"] * 32),
            prefix + "x" * (241 - len(prefix)),
            "bin/a b", "bin/a:b", "bin/café", "bin/a\\b", "bin/a@b",
            "./bin/a", "/bin/a", "bin/a//b", "bin/a/./b", "bin/a/../b", "elsewhere/a",
            prefix + "npm/node_modules/@isaacs/x",
        ]
        for path in accepted:
            with self.subTest(path=path):
                self.assertIn(path.encode("ascii"), body(path))
        for path in refused:
            with self.subTest(path=path), self.assertRaises(ValueError):
                body(path)

    def test_rejects_zero_content_pin_everywhere(self):
        rows = {"bin/Runner.Listener": "1" * 64, "bin/Runner.Listener.dll": "2" * 64}
        link = "externals/node20/bin/npm"
        target = "externals/node20/lib/node_modules/npm/bin/npm-cli.js"
        cases = [
            ({**rows, "bin/Runner.Listener": "0" * 64}, {}),
            ({**rows, "bin/Runner.Listener.dll": "0" * 64}, {}),
            ({**rows, "bin/additional": "0" * 64}, {}),
            ({**rows, target: "0" * 64}, {link: "../lib/node_modules/npm/bin/npm-cli.js"}),
        ]
        for files, links in cases:
            with self.subTest(files=files), self.assertRaisesRegex(ValueError, "invalid layout file hash"):
                canonical_runner_layout_v3({"files": files, "links": links})

    def test_exact_wire_byte_ceiling_without_exhausting_leaf_limit(self):
        rows = {"bin/Runner.Listener": "1" * 64, "bin/Runner.Listener.dll": "2" * 64}
        wire_limit = 1 << 20
        count = 4000
        base = b'{"files":{"bin/Runner.Listener":"' + b"1" * 64
        base += b'","bin/Runner.Listener.dll":"' + b"2" * 64 + b'"},"links":{}}'
        # Each additional row adds its name, 64 hash bytes and 6 punctuation bytes.
        name_len, extra = divmod(wire_limit - len(base) - count * 70, count)
        for i in range(count):
            name = f"bin/f{i:04d}".ljust(name_len + (i < extra), "x")
            rows[name] = "3" * 64
        layout = {"files": rows, "links": {}}
        self.assertEqual(len(canonical_runner_layout_v3(layout)), wire_limit)
        rows[name + "x"] = rows.pop(name)
        with self.assertRaisesRegex(ValueError, "oversized canonical v3 layout"):
            runner_layout_digest_v3(layout)
