import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

import inspect_buildx_oci as preflight


def make_archive(path, defect=""):
    files = {"oci-layout": b'{"imageLayoutVersion":"1.0.0"}'}

    def blob(data, media):
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        sha = hashlib.sha256(data).hexdigest()
        files["blobs/sha256/" + sha] = data
        return {"mediaType": media, "digest": "sha256:" + sha, "size": len(data)}

    cfg = blob({"os": "linux", "architecture": "arm64" if defect == "platform" else "amd64",
                "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "a" * 64] * (2 if defect == "duplicate-layer" else 1) if defect != "diffids" else ["invalid"]},
                "config": {"User": "65531:65531", "WorkingDir": "/",
                           "Env": ["FOO=bar"] if defect == "env" else preflight.PATH_ENV,
                           "OnBuild": ["RUN true"] if defect == "onbuild" else [],
                           "Entrypoint": False if defect == "runtime" else [], "Cmd": []}},
               preflight.CONFIG)
    layer = blob(gzip.compress(b"placeholder, preflight does not decompress layers"), preflight.LAYER)
    if defect == "layer-hash":
        key = "blobs/sha256/" + layer["digest"][7:]
        raw = files[key]
        files[key] = raw[:-1] + bytes([raw[-1] ^ 1])
    if defect == "size":
        cfg["size"] += 1
    if defect == "hash":
        key = "blobs/sha256/" + cfg["digest"][7:]
        files[key] = files[key].replace(b"65531", b"65532")
    root = blob({"schemaVersion": 2, "mediaType": preflight.MANIFEST,
                 "config": cfg, "layers": [layer, layer] if defect == "duplicate-layer" else [layer]}, preflight.MANIFEST)
    files["index.json"] = json.dumps({"schemaVersion": 2,
                                      "manifests": [root, root] if defect == "proof" else [root]}).encode()
    if defect == "unreferenced":
        files["blobs/sha256/" + "f" * 64] = b"x"
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as archive:
        for key, data in files.items():
            member = tarfile.TarInfo(key)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        if defect == "link":
            member = tarfile.TarInfo("blobs/sha256/" + "e" * 64)
            member.type = tarfile.SYMTYPE
            member.linkname = "index.json"
            archive.addfile(member)


class InspectBuildxOCITest(unittest.TestCase):
    def test_accepts_upload_not_deployment(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "ingress.tar"
            make_archive(archive)
            result = preflight.inspect_archive(archive, "stock-ingress")
            self.assertEqual(result["archive_sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
            self.assertFalse(result["deployment_authorized"])
            self.assertFalse(result["layer_content_verified"])
            self.assertFalse(result["diffids_verified"])
            self.assertTrue(result["compressed_layer_digests_verified"])
            with self.assertRaises(ValueError):
                preflight.inspect_archive(archive, "gateway")
            symlink = Path(temp) / "link.tar"
            symlink.symlink_to(archive)
            with self.assertRaises(OSError):
                preflight.inspect_archive(symlink, "stock-ingress")

    def test_refuses_malformed_or_extra_records(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "ingress.tar"
            for defect in ("platform", "runtime", "size", "hash", "proof", "unreferenced", "link",
                           "diffids", "duplicate-layer", "layer-hash", "env", "onbuild"):
                with self.subTest(defect=defect), self.assertRaises(ValueError):
                    make_archive(archive, defect)
                    preflight.inspect_archive(archive, "stock-ingress")


if __name__ == "__main__":
    unittest.main()
