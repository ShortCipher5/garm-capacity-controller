import fcntl
import gzip
import hashlib
import json
import os
import unittest
from contextlib import ExitStack
from unittest.mock import patch

import runner_oci_provenance as oci
import runner_oci_diff_ids as diff


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def held(stack, raw, *, sealed=True):
    src = os.memfd_create("synthetic-layer", os.MFD_ALLOW_SEALING)
    stack.callback(os.close, src)
    assert os.write(src, raw) == len(raw)
    if sealed:
        fcntl.fcntl(src, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW |
                    fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
    fd = os.open(f"/proc/self/fd/{src}", os.O_RDONLY)
    stack.callback(os.close, fd)
    return fd


class TestHeldDiffIDs(unittest.TestCase):
    def verify(self, layers, expected, *, actual=None, sealed=True):
        cfg = json.dumps({"os": "linux", "architecture": "amd64",
                          "rootfs": {"type": "layers", "diff_ids": expected}}).encode()
        config = oci.Descriptor(oci.OCI_CONFIG, digest(cfg), len(cfg))
        descriptors = tuple(oci.Descriptor("application/vnd.oci.image.layer.v1.tar" +
                                           ("+gzip" if compressed else ""), digest(raw), len(raw))
                            for raw, compressed in layers)
        # This fixture tests the separate DiffID stage, not the OCI attestation.
        closure = oci.StructuralOCIClosure(config, config, config, descriptors)
        with ExitStack() as stack:
            config_fd = held(stack, cfg)
            layer_fds = tuple(held(stack, raw, sealed=sealed)
                              for raw in ([x[0] for x in layers] if actual is None else actual))
            return diff.check_held_diff_ids(closure, config_fd=config_fd, layer_fds=layer_fds)

    def test_mixed_layers_and_chunk_boundaries(self):
        raw, plain = b"identity", b"x" * (4 * diff.CHUNK_OUTPUT)
        encoded = gzip.compress(plain, mtime=0)
        expected = [digest(raw), digest(plain)]
        self.assertNotEqual(digest(encoded), expected[1])
        self.assertEqual(self.verify([(raw, False), (encoded, True)], expected), tuple(expected))

    def test_rejects_wrong_diffid_and_wrong_held_bytes(self):
        cases = [([(b"a", False), (b"b", False)], [digest(b"b"), digest(b"a")], None),
                 ([(b"a", False)], [digest(b"a")], [b"b"])]
        for layers, expected, actual in cases:
            with self.subTest(layers=layers), self.assertRaisesRegex(ValueError, diff.ERROR):
                self.verify(layers, expected, actual=actual)

    def test_rejects_truncated_bad_checksum_and_trailing_members(self):
        raw = b"small synthetic content"
        valid = gzip.compress(raw, mtime=0)
        bad_crc = valid[:-8] + bytes([valid[-8] ^ 1]) + valid[-7:]
        for candidate in (valid[:-1], bad_crc, valid + b"\x00", valid + valid):
            with self.subTest(candidate=candidate), self.assertRaisesRegex(ValueError, diff.ERROR):
                self.verify([(candidate, True)], [digest(raw)])

    def test_refuses_writable_backing_and_expired_budget(self):
        with self.assertRaisesRegex(ValueError, diff.ERROR):
            self.verify([(b"a", False)], [digest(b"a")], sealed=False)
        with patch.object(oci, "WALL_SECONDS", 0), self.assertRaisesRegex(ValueError, diff.ERROR):
            self.verify([(b"a", False)], [digest(b"a")])

    def test_checks_layer_and_aggregate_output_caps(self):
        raw = b"x" * 8
        entry = (gzip.compress(raw, mtime=0), True)
        expected = digest(raw)
        with patch.object(diff, "MAX_LAYER_OUTPUT", 8), patch.object(diff, "MAX_TOTAL_OUTPUT", 16):
            self.assertEqual(self.verify([entry, entry], [expected, expected]), (expected, expected))
        with patch.object(diff, "MAX_LAYER_OUTPUT", 7), self.assertRaisesRegex(ValueError, diff.ERROR):
            self.verify([entry], [expected])
        with patch.object(diff, "MAX_TOTAL_OUTPUT", 15), self.assertRaisesRegex(ValueError, diff.ERROR):
            self.verify([entry, entry], [expected, expected])
