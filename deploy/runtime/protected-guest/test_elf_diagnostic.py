from copy import deepcopy
import unittest
from elf_diagnostic import APPHOST, MACHINE, inspect_report

LOADER = "/usr/lib/ld.so"
LIBC = "/usr/lib/libc.so.6"
CORECLR = "/opt/actions-runner/bin/libcoreclr.so"


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.pins = {"interpreter": LOADER, "dynamic_seeds": [CORECLR], "libraries": [
            {"path": path, "sha256": str(i) * 64} for i, path in enumerate([APPHOST, LOADER, LIBC, CORECLR], 1)],
            "edges": [{"source": APPHOST, "soname": "libc.so.6", "target": LIBC}]}
        self.report = {"nodes": [{**row, "machine": MACHINE, "interp": LOADER if i == 0 else None,
                                  "rpath": None, "runpath": None, "needed": ["libc.so.6"] if i == 0 else []}
                                 for i, row in enumerate(self.pins["libraries"][:3])]}

    def test_static_only(self):
        out = inspect_report(self.report, self.pins)
        self.assertEqual(out["static_nodes"], sorted([APPHOST, LOADER, LIBC]))
        self.assertEqual(out["dynamic_seeds"], [CORECLR])
        for k in ("dynamic_closure", "artifact_bytes_verified", "symbol_versions_verified", "boot_qualified"):
            self.assertIs(out[k], False)

    def test_refusals(self):
        for edit in [
            lambda r,p: r["nodes"][0].update(interp="/host/loader"),
            lambda r,p: r["nodes"][0]["needed"].append("libextra.so"),
            lambda r,p: r["nodes"][0]["needed"].append("libc.so.6"),
            lambda r,p: r["nodes"].pop(),
            lambda r,p: r["nodes"][2].update(sha256="f"*64),
            lambda r,p: r["nodes"][2].update(runpath="$ORIGIN"),
            lambda r,p: p["edges"].append(p["edges"][0]),
            lambda r,p: p["dynamic_seeds"].append("/etc/missing"),
            lambda r,p: r["nodes"][2].update(machine="ELF64 little-endian ARM64"),
            lambda r,p: p["edges"][0].update(target="/usr/lib/../host"),
        ]:
            with self.subTest(edit=edit):
                report, pins = deepcopy(self.report), deepcopy(self.pins)
                edit(report, pins)
                with self.assertRaises(ValueError):
                    inspect_report(report, pins)
