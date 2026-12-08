from hashlib import sha256
import json
import struct
import unittest

from sqv_dynamic_closure import _check_graph, check_candidate_dynamic_graph
from sqv_dynamic_helper import BWRAP


_LOADER = "/lib64/ld-linux-x86-64.so.2"
_A = "/bundle/a-real"
_B = "/bundle/b-real"
_ELF = struct.Struct("<16sHHIQQQIHHHHHH")
_PHDR = struct.Struct("<IIQQQQQQ")
_TAG = struct.Struct("<qQ")


def _object(needed=(), soname=None, interpreter=None):
    base, dyn_off, str_off = 0x400000, 256, 512
    strings = bytearray(b"\0")
    tags = []
    def add(kind, value):
        tags.append((kind, len(strings)))
        strings.extend(value.encode("ascii") + b"\0")
    for name in needed:
        add(1, name)
    if soname is not None:
        add(14, soname)
    tags += [(5, base + str_off), (10, len(strings)), (0, 0)]
    dynamic = b"".join(_TAG.pack(*row) for row in tags)
    interp = interpreter.encode("ascii") + b"\0" if interpreter is not None else b""
    interp_off = str_off + len(strings)
    size = interp_off + len(interp)
    headers = [(1, 4, 0, base, 0, size, size, 4096),
               (2, 4, dyn_off, base + dyn_off, 0, len(dynamic), len(dynamic), 8)]
    if interp:
        headers.append((3, 4, interp_off, base + interp_off, 0, len(interp), len(interp), 1))
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    raw = _ELF.pack(ident, 3, 62, 1, 0, _ELF.size, 0, 0, _ELF.size, _PHDR.size,
                    len(headers), 0, 0, 0)
    raw += b"".join(_PHDR.pack(*row) for row in headers)
    return (raw.ljust(dyn_off, b"\0") + dynamic).ljust(str_off, b"\0") + bytes(strings) + interp


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def _digest(raw):
    return sha256(raw).hexdigest()


def _docs(*, helper_needs=("a-dev.so",), closed_cycle=False, no_loader_soname=False):
    loader_name = None if no_loader_soname else _LOADER.rsplit("/", 1)[-1]
    files = {BWRAP: _object(helper_needs, interpreter=_LOADER),
             _LOADER: _object(soname=loader_name),
             _A: _object(("libb.so.1",), "liba.so.1"),
             _B: _object(("liba.so.1",) if closed_cycle else (), "libb.so.1")}
    def entry(path):
        return {"path": path, "size": len(files[path]), "sha256": _digest(files[path])}
    manifest = {"version": 1, "launcher": entry(BWRAP), "interpreter": entry(_LOADER),
                "dependencies": [entry(path) for path in (_A, _B)]}
    aliases = {"version": 1, "artifact_manifest_sha256": _digest(_canonical(manifest)),
               "libraries": [{"path": _A, "soname": "liba.so.1", "names": ["a-dev.so", "a-real", "liba.so.1"]},
                             {"path": _B, "soname": "libb.so.1", "names": ["b-real", "libb.so.1"]},
                             {"path": _LOADER, "soname": loader_name, "names": [_LOADER.rsplit("/", 1)[-1]]}]}
    aliases["libraries"].sort(key=lambda item: item["path"])
    return manifest, files, aliases


def _fixture(manifest, files, aliases, *, alias_pin=None):
    m, a = _canonical(manifest), _canonical(aliases)
    return _check_graph(m, files, a, manifest_sha256=_digest(m), aliases_sha256=alias_pin or _digest(a),
                        launcher_sha256=manifest["launcher"]["sha256"])


class DynamicClosureTests(unittest.TestCase):
    def test_exact_order_alias_and_implicit_interpreter_root(self):
        manifest, files, aliases = _docs(no_loader_soname=True)
        got = _fixture(manifest, files, aliases)
        self.assertEqual(got.interpreter_path, _LOADER)
        self.assertEqual(got.objects, ((BWRAP, (("a-dev.so", _A),)), (_LOADER, ()),
                                       (_A, (("libb.so.1", _B),)), (_B, ())))
        self.assertEqual(got.artifact_manifest_sha256, aliases["artifact_manifest_sha256"])
        self.assertEqual(got.alias_manifest_sha256, _digest(_canonical(aliases)))

    def test_reachable_closed_cycle_is_finite_but_unreachable_cycle_refuses(self):
        got = _fixture(*_docs(closed_cycle=True))
        self.assertEqual(got.objects[-1], (_B, (("liba.so.1", _A),)))
        with self.assertRaisesRegex(ValueError, "unreachable"):
            _fixture(*_docs(helper_needs=(), closed_cycle=True))

    def test_missing_needed_alias_never_uses_an_ambient_library(self):
        with self.assertRaisesRegex(ValueError, "no reviewed alias"):
            _fixture(*_docs(helper_needs=("libsystem-ambient.so",)))

    def test_refuses_malformed_unbound_or_conflicting_reviewed_aliases(self):
        for case in ("wrong-soname", "missing-basename", "ambiguous", "foreign", "duplicate", "out-of-order"):
            m, files, a = _docs()
            first, second = a["libraries"][:2]
            if case == "wrong-soname":
                first["soname"] = "impostor.so"
            elif case == "missing-basename":
                first["names"].remove("a-real")
            elif case == "ambiguous":
                second["names"].insert(0, "a-dev.so")
            elif case == "foreign":
                a["artifact_manifest_sha256"] = "a" * 64
            elif case == "duplicate":
                first["names"].insert(0, "a-dev.so")
            else:
                a["libraries"].reverse()
            with self.subTest(case=case), self.assertRaises(ValueError):
                _fixture(m, files, a)
        with self.assertRaisesRegex(ValueError, "alias manifest pin"):
            _fixture(*_docs(), alias_pin="d" * 64)

    def test_exact_pinned_bytes_and_production_helper_pin(self):
        m, files, a = _docs()
        changed = dict(files)
        changed[_B] = changed[_B][:-1] + b"x"
        with self.assertRaisesRegex(ValueError, "digest differs"):
            _fixture(m, changed, a)
        with self.assertRaisesRegex(ValueError, "inventory mismatch"):
            _fixture(m, {path if path != _B else "/bundle/ambient": body for path, body in files.items()}, a)
        wire_m, wire_a = _canonical(m), _canonical(a)
        with self.assertRaisesRegex(ValueError, "launcher pin differs"):
            check_candidate_dynamic_graph(wire_m, files, wire_a, manifest_sha256=_digest(wire_m),
                                          aliases_sha256=_digest(wire_a))
