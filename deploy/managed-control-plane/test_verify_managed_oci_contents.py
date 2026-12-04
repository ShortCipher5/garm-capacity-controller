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

def tar_bytes(records):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, value in records:
            info = tarfile.TarInfo(name)
            if isinstance(value, str):
                info.type = tarfile.SYMTYPE
                info.linkname = value
                archive.addfile(info)
            else:
                info.mode = 0o755
                info.size = len(value)
                archive.addfile(info, io.BytesIO(value))
    return stream.getvalue()


def make_oci(path, layers, diff_override=None):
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
    config = blob({
        "os": "linux", "architecture": "amd64",
        "config": {"User": "65531:65531", "WorkingDir": "/", "Env": envelope.PATH_ENV},
        "rootfs": {"type": "layers", "diff_ids": diffs},
    }, envelope.CONFIG)
    image = blob({"schemaVersion": 2, "config": config, "layers": zipped}, envelope.MANIFEST)
    records["index.json"] = json.dumps({"schemaVersion": 2, "manifests": [image]}).encode()
    records["oci-layout"] = b'{"imageLayoutVersion":"1.0.0"}'
    path.write_bytes(tar_bytes(records.items()))


class VerifyContents(unittest.TestCase):
    path = "usr/local/bin/capacity-stock-ingress"

    def verify(self, layers, diff_override=None):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fixture.oci.tar"
            make_oci(archive, [tar_bytes(layer) for layer in layers], diff_override)
            return helper.verify_contents(os.fspath(archive), "stock-ingress")

    def test_dynamic_uses_effective_loader(self):
        original = elf()
        executable = elf("/lib64/ld-linux-x86-64.so.2")
        loader = elf()
        result = self.verify([
            [(self.path, original), ("lib64", "usr/lib64"),
             ("usr/lib64/ld-linux-x86-64.so.2", loader)],
            [(self.path, executable)],
        ])
        self.assertTrue(result["diffids_verified"])
        self.assertFalse(result["deployment_authorized"])
        self.assertTrue(result["stored_elf_structure_verified"])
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
