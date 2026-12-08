"""Offline Runner OCI structural fixtures; no real image, authority, or boot."""
from contextlib import ExitStack, contextmanager
from dataclasses import FrozenInstanceError, replace
import fcntl
import gzip
import hashlib
import json
import os
import unittest
from unittest.mock import patch

import runner_oci_provenance as mod


def encode(record):
    return json.dumps(record, separators=(",", ":"), sort_keys=True).encode()


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def descriptor(media, data, **extra):
    return {"mediaType": media, "digest": digest(data), "size": len(data), **extra}


def build(*, edit_index=None, edit_manifest=None, edit_config=None, extra_layer=b"stock-two"):
    plain = (b"stock-one", extra_layer)
    layers = (gzip.compress(plain[0], mtime=0), plain[1])
    config = {"os": "linux", "architecture": "amd64",
              "rootfs": {"type": "layers", "diff_ids": [digest(x) for x in plain]},
              "config": {"User": "runner"}}
    if edit_config:
        edit_config(config)
    config = encode(config)
    manifest = {"mediaType": mod.OCI_MANIFEST, "schemaVersion": 2,
                "config": descriptor(mod.OCI_CONFIG, config),
                "layers": [descriptor("application/vnd.oci.image.layer.v1.tar+gzip", layers[0]),
                           descriptor("application/vnd.oci.image.layer.v1.tar", layers[1])]}
    if edit_manifest:
        edit_manifest(manifest)
    manifest = encode(manifest)
    amd = descriptor(mod.OCI_MANIFEST, manifest, platform={"os": "linux", "architecture": "amd64"})
    arm = descriptor(mod.OCI_MANIFEST, b"unavailable unselected arm64",
                     platform={"os": "linux", "architecture": "arm64", "variant": "v8"})
    att = descriptor(mod.OCI_MANIFEST, b"unavailable unselected metadata",
                     platform={"os": "unknown", "architecture": "unknown"},
                     annotations={mod.REF_TYPE: "attestation-manifest", mod.REF_DIGEST: amd["digest"]})
    index = {"mediaType": mod.OCI_INDEX, "schemaVersion": 2, "manifests": [att, arm, amd],
             "annotations": {"org.opencontainers.image.description": "test"}}
    if edit_index:
        edit_index(index)
    index = encode(index)
    return index, manifest, config, *layers


@contextmanager
def sealed_files(blobs):
    with ExitStack() as close:
        fds = []
        for blob in blobs:
            fd = os.memfd_create("runner-oci-synthetic", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            close.callback(os.close, fd)
            if os.write(fd, blob) != len(blob):
                raise RuntimeError("short synthetic fixture write")
            seals = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_WRITE
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            read = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_CLOEXEC)
            close.callback(os.close, read)
            fds.append(read)
        yield tuple(fds)


class HeldRunnerOCIClosureTests(unittest.TestCase):
    def call(self, blobs, *, pin=None, fd_change=None):
        if pin is None:
            pin = mod.OCIIndexAttestationPin(mod.SUBJECT, digest(blobs[0]), len(blobs[0]),
                                            digest(b"synthetic independent pin, not a signature"))
        with sealed_files(blobs) as fds:
            actual = fd_change(fds) if fd_change else fds
            answer = mod._check_held_oci_closure(pin, index_fd=actual[0], manifest_fd=actual[1],
                                               config_fd=actual[2], layer_fds=actual[3:])
            self.assertEqual(tuple(os.fstat(fd).st_size for fd in fds), tuple(map(len, blobs)))
            return answer

    def refused(self, blobs, **kws):
        with self.assertRaisesRegex(ValueError, "^held Runner OCI closure refused$"):
            self.call(blobs, **kws)

    def test_exact_linux_amd64_selected_by_index_with_other_rows_not_consumed(self):
        blobs = build()
        result = self.call(blobs)
        self.assertEqual(result.index, mod.Descriptor(mod.OCI_INDEX, digest(blobs[0]), len(blobs[0])))
        self.assertEqual(result.manifest.digest, digest(blobs[1]))
        self.assertEqual(result.config.digest, digest(blobs[2]))
        self.assertEqual(tuple((x.digest, x.size) for x in result.layers),
                         tuple((digest(x), len(x)) for x in blobs[3:]))
        self.assertEqual((result.platform, result.deployment_authority), ("linux/amd64", "none"))
        self.assertFalse(hasattr(result, "signature_verified"))
        with self.assertRaises(FrozenInstanceError):
            result.deployment_authority = "now"

    def test_independent_exact_index_input_pin_required(self):
        blobs = build()
        pin = mod.OCIIndexAttestationPin(mod.SUBJECT, digest(blobs[0]), len(blobs[0]), digest(b"bundle hint"))
        for invalid in (
            {}, replace(pin, subject="ghcr.io/actions/actions-runner:latest"),
            replace(pin, subject="actions-runner-linux-x64-2.338.2.tar.gz"),
            replace(pin, index_size=True), replace(pin, index_size=pin.index_size + 1),
            replace(pin, index_digest=digest(b"not index")), replace(pin, bundle_digest=""),
            replace(pin, bundle_digest=pin.index_digest),
        ):
            with self.subTest(invalid=type(invalid)):
                self.refused(blobs, pin=invalid)

    def test_wrong_platform_config_or_ambiguous_selector_refused(self):
        def duplicate(value):
            value["manifests"].append(descriptor(mod.OCI_MANIFEST, b"another amd64",
                                                 platform={"os": "linux", "architecture": "amd64"}))
        def unknown_unclassified(value):
            value["manifests"][0].pop("annotations")
        def unknown_orphan(value):
            value["manifests"][0]["annotations"][mod.REF_DIGEST] = digest(b"orphan")
        def nested(value):
            value["manifests"][-1]["mediaType"] = mod.OCI_INDEX
        def variant(value):
            value["manifests"][-1]["platform"]["variant"] = "v2"
        def no_target(value):
            value["manifests"] = value["manifests"][1:2]
        for edit in (duplicate, unknown_unclassified, unknown_orphan, nested, variant, no_target):
            with self.subTest(edit=edit.__name__):
                self.refused(build(edit_index=edit))
        for arch in ("arm64", [], None):
            self.refused(build(edit_config=lambda x: x.update(architecture=arch)))

    def test_changed_extent_or_same_extent_byte_swap_each_role_is_refused(self):
        blobs = build()
        pin = mod.OCIIndexAttestationPin(mod.SUBJECT, digest(blobs[0]), len(blobs[0]), digest(b"bundle hint"))
        for i in range(len(blobs)):
            for other in (blobs[i][:-1], b"x" * len(blobs[i]), blobs[i] + b"x"):
                with self.subTest(part=i, changed=len(other) != len(blobs[i])):
                    self.refused((*blobs[:i], other, *blobs[i + 1:]), pin=pin)
        self.refused((*blobs[:3], blobs[4], blobs[3]))
        self.refused(blobs[:-1])
        self.refused((*blobs, b"extra"))

    def test_duplicate_json_nonfinite_and_external_content_refused(self):
        index, *rest = build()
        for raw in (index[:-1] + b',"schemaVersion":2}', index[:-1] + b',"other":NaN}',
                    b"\xff" + index[1:], b"x" * (mod.MAX_META + 1)):
            self.refused((raw, *rest))
        for field, value in (("urls", ["https://example.invalid"]), ("data", "AA=="),
                             ("size", True), ("digest", "sha512:ffff"),
                             ("mediaType", "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip")):
            with self.subTest(field=field):
                self.refused(build(edit_manifest=lambda x: x["layers"][0].update({field: value})))

    def test_layer_and_closure_caps_and_diffids_shape(self):
        def size_overbound(value):
            value["layers"][0]["size"] = mod.MAX_LAYER_BYTES + 1
        def too_many(value):
            value["layers"] *= mod.MAX_LAYERS
        self.refused(build(edit_manifest=size_overbound))
        self.refused(build(edit_manifest=too_many))
        blobs = build()
        with patch.object(mod, "MAX_CLOSURE_BYTES", sum(map(len, blobs)) - 1):
            self.refused(blobs)
        for diffids in ([], [digest(b"a")], ["not-a-hash", digest(b"b")]):
            self.refused(build(edit_config=lambda x: x["rootfs"].update(diff_ids=diffids)))

    def test_unsealed_writable_files_and_expired_custody_are_refused(self):
        blobs = build()
        with ExitStack() as close:
            unsealed = os.memfd_create("runner-oci-synthetic-unsealed",
                                       os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            close.callback(os.close, unsealed)
            self.assertEqual(os.write(unsealed, blobs[1]), len(blobs[1]))
            read = os.open(f"/proc/self/fd/{unsealed}", os.O_RDONLY | os.O_CLOEXEC)
            close.callback(os.close, read)
            self.refused(blobs, fd_change=lambda f: (f[0], read, *f[2:]))
            self.refused(blobs, fd_change=lambda f: (f[0], unsealed, *f[2:]))
        with patch.object(mod.time, "monotonic", side_effect=(10, 100)):
            self.refused(blobs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
