import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest

import verify_managed_oci_contents as helper
import inspect_buildx_oci as envelope


def elf(loader=None, defect=None):
    name = (loader.encode() + b"\0") if loader else b""
    count = 2 if loader else 1
    offset = 64 + 56 * count
    payload = b"\x90"
    size = offset + len(name) + len(payload)
    address = 0x400000
    if defect == "zero-entry":
        entry = 0
    elif defect == "bss-entry":
        entry = address + size
    elif defect == "outside-entry":
        entry = address + size + 80
    else:
        entry = address + offset + len(name)
    head = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 3, 62, 1, entry, 64, 0,
                       0, 64, 56, count, 0, 0, 0)
    segment = struct.pack("<IIQQQQQQ", 0 if defect == "no-load" else 1,
                          4 if defect == "no-execute" else 5,
                          0, address, address, size + int(defect == "out-of-file"),
                          size + 1, 4096)
    if loader:
        segment += struct.pack("<IIQQQQQQ", 3, 4, offset, address + offset,
                               address + offset, len(name), len(name), 1)
    return head + segment + name + payload

def directory(mode=0o755, uid=0, gid=0):
    return (tarfile.DIRTYPE, mode, uid, gid, None)


def file(data, mode, uid=0, gid=0):
    return (tarfile.REGTYPE, mode, uid, gid, data)


def hardlink(target, mode=0o755):
    return (tarfile.LNKTYPE, mode, 0, 0, target)


def tar_bytes(records):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, value in records:
            info = tarfile.TarInfo(name)
            if isinstance(value, tuple):
                info.type, info.mode, info.uid, info.gid, payload = value
                if info.type == tarfile.REGTYPE:
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
                else:
                    if info.type == tarfile.LNKTYPE:
                        info.linkname = payload
                    archive.addfile(info)
            elif isinstance(value, str):
                info.type = tarfile.SYMTYPE
                info.linkname = value
                archive.addfile(info)
            else:
                info.mode = 0o755
                info.size = len(value)
                archive.addfile(info, io.BytesIO(value))
    return stream.getvalue()


def make_oci(path, layers, diff_override=None, target="stock-ingress"):
    records = {}

    def blob(data, media):
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        hash_value = hashlib.sha256(data).hexdigest()
        records["blobs/sha256/" + hash_value] = data
        return {"mediaType": media, "size": len(data), "digest": "sha256:" + hash_value}

    zipped = [blob(gzip.compress(layer), envelope.LAYER) for layer in layers]
    diffs = ["sha256:" + hashlib.sha256(layer).hexdigest() for layer in layers]
    if diff_override:
        diffs[0] = diff_override
    user, entrypoint, command = envelope.ROLES[target]
    config = blob({
        "os": "linux", "architecture": "amd64",
        "config": {"User": user, "WorkingDir": "/", "Env": envelope.PATH_ENV,
                   "Entrypoint": entrypoint, "Cmd": command},
        "rootfs": {"type": "layers", "diff_ids": diffs},
    }, envelope.CONFIG)
    image = blob({"schemaVersion": 2, "config": config, "layers": zipped}, envelope.MANIFEST)
    records["index.json"] = json.dumps({"schemaVersion": 2, "manifests": [image]}).encode()
    records["oci-layout"] = b'{"imageLayoutVersion":"1.0.0"}'
    path.write_bytes(tar_bytes(records.items()))


class VerifyContents(unittest.TestCase):
    path = "usr/local/bin/capacity-stock-ingress"

    def verify(self, layers, diff_override=None, *, target="stock-ingress", explicit=True):
        if explicit:
            layers = [[("usr", directory()), ("usr/local", directory()),
                       ("usr/local/bin", directory()), *layers[0]], *layers[1:]]
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fixture.oci.tar"
            make_oci(archive, [tar_bytes(layer) for layer in layers], diff_override, target)
            return helper.verify_contents(os.fspath(archive), target)

    def test_dynamic_uses_effective_loader(self):
        original = elf()
        executable = elf("/lib64/ld-linux-x86-64.so.2")
        loader = elf()
        result = self.verify([
            [(self.path, original), ("lib64", "usr/lib64"),
             ("usr/lib64", directory()), ("usr/lib64/ld-linux-x86-64.so.2", loader)],
            [(self.path, executable)],
        ])
        self.assertTrue(result["diffids_verified"])
        self.assertFalse(result["deployment_authorized"])
        self.assertTrue(result["stored_elf_structure_verified"])
        self.assertTrue(result["stored_numeric_role_nonroot_dac_verified"])
        self.assertFalse(result["stored_root_directory_dac_checked"])
        self.assertFalse(result["effective_role_access_verified"])
        self.assertFalse(result["executable_runtime_verified"])
        self.assertFalse(result["dynamic_libraries_verified"])
        self.assertEqual(result["role_executable_sha256"], hashlib.sha256(executable).hexdigest())
        self.assertEqual(result["interpreter_sha256"], hashlib.sha256(loader).hexdigest())

    def test_same_layer_replacement_survives_opaque(self):
        result = self.verify([[(self.path, b"not ELF")],
                              [(self.path, elf()), ("usr/local/bin/.wh..wh..opq", b"")]])
        self.assertTrue(result["diffids_verified"])
        self.assertIsNone(result["elf_interpreter"])

    def test_refuses_bad_diff_or_whiteout_or_missing_loader(self):
        with self.assertRaises(ValueError):
            self.verify([[(self.path, elf())]], "sha256:" + "0" * 64)
        with self.assertRaises(ValueError):
            self.verify([[(self.path, elf())], [("usr/local/bin/.wh.capacity-stock-ingress", b"")]])
        with self.assertRaises(ValueError):
            self.verify([[(self.path, elf("/missing"))]])
        with self.assertRaises(ValueError):
            self.verify([[(self.path, "/another"), ("another", elf())]])
        with self.assertRaises(ValueError):
            self.verify([[("../outside", elf()), (self.path, elf())]])

    def test_diffids_are_ordered(self):
        layer = [(self.path, elf())]
        other = [("example", b"x")]
        wrong = "sha256:" + hashlib.sha256(tar_bytes(other)).hexdigest()
        with self.assertRaises(ValueError):
            self.verify([layer, other], wrong)

    def test_refuses_malformed_role_or_loader(self):
        for defect in ("no-load", "no-execute", "zero-entry", "bss-entry",
                       "outside-entry", "out-of-file"):
            with self.subTest(defect=defect), self.assertRaises(ValueError):
                self.verify([[(self.path, elf(defect=defect))]])
        with self.assertRaises(ValueError):
            self.verify([[(self.path, elf("/bad-loader")),
                          ("bad-loader", elf(defect="no-load"))]])

    def test_both_numeric_roles_use_only_their_owner_or_group_mode_class(self):
        for target, uid in (("gateway", 65532), ("stock-ingress", 65531)):
            with self.subTest(target=target):
                path = helper.ROLE_PATH[target]
                result = self.verify([[
                    (".", directory(0o750, 0, uid)),
                    ("usr", directory(0o710, 0, uid)),
                    ("usr/local", directory(0o100, uid, 0)),
                    ("usr/local/bin", directory()),
                    (path, file(elf(), 0o100, uid)),
                ]], target=target, explicit=False)
                self.assertTrue(result["stored_numeric_role_nonroot_dac_verified"])
                self.assertTrue(result["stored_root_directory_dac_checked"])
                self.assertFalse(result["effective_role_access_verified"])
                self.assertFalse(result["executable_runtime_verified"])

    def test_refuses_missing_or_ambiguous_parents_and_wrong_dac_class(self):
        for parent in ("usr", "usr/local", "usr/local/bin"):
            with self.subTest(parent=parent), self.assertRaises(ValueError):
                records = [(p, directory()) for p in ("usr", "usr/local", "usr/local/bin") if p != parent]
                self.verify([records + [(self.path, elf())]], explicit=False)
        for replacement, reason in (
            (("usr/local/bin", directory(0o700)), "root-only parent"),
            (("usr/local/bin", directory(0o601, 65531)), "owner search bit is absent"),
            (("usr/local/bin", directory(0o701, 0, 65531)), "group search bit is absent"),
            ((".", directory(0o700)), "explicit root denies"),
            ((self.path, file(elf(), 0o700)), "root-only program"),
            ((self.path, file(elf(), 0o001, 65531)), "owner execute bit is absent"),
            ((self.path, file(elf(), 0o001, 0, 65531)), "group execute bit is absent"),
            ((self.path, file(elf(), 0o4755)), "setuid program"),
            ((self.path, file(elf(), 0o2755)), "setgid program"),
        ):
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                self.verify([[(self.path, elf())], [replacement]])
        with self.assertRaises(ValueError):
            self.verify([[(self.path, elf()), ("./usr", directory())]])
        with self.assertRaises(ValueError):
            self.verify([[(self.path, elf()), (".", directory()), ("./", directory())]])

    def test_interpreter_search_and_hardlink_use_stored_target_permissions(self):
        path = "usr/lib64/ld-linux-x86-64.so.2"
        image = [(self.path, elf("/lib64/ld-linux-x86-64.so.2")),
                 ("lib64", "usr/lib64"), ("usr/lib64", directory()),
                 (path, elf())]
        for mode in (0o700, 0o4755):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.verify([image, [(path, file(elf(), mode))]])
        with self.assertRaises(ValueError):
            self.verify([image, [("usr/lib64", directory(0o700))]])
        with self.assertRaises(ValueError):
            self.verify([[
                (self.path, elf("/aliases/ld-linux-x86-64.so.2")),
                ("aliases", directory(0o700)),
                ("aliases/ld-linux-x86-64.so.2", "/usr/lib64/ld-linux-x86-64.so.2"),
                ("usr/lib64", directory()), (path, elf()),
            ]])
        source = "stored-role"
        with self.assertRaises(ValueError):
            self.verify([[(source, file(elf(), 0o700)), (self.path, hardlink(source))]])
        result = self.verify([[(source, file(elf(), 0o100, 65531)),
                               (self.path, hardlink(source, 0))]])
        self.assertTrue(result["stored_numeric_role_nonroot_dac_verified"])
