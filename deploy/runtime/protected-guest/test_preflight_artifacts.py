import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import preflight_artifacts as preflight
from preflight_artifacts import INPUTS, check


class ArtifactPreflightTest(unittest.TestCase):
    def test_deadline_expiry_before_open_or_during_extent_stops_further_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "artifact"
            source.write_bytes(b"x" * ((256 << 10) + 1))
            with (
                patch.object(preflight.time, "monotonic", return_value=10),
                patch.object(preflight, "open_regular") as opener,
            ):
                with self.assertRaisesRegex(ValueError, "deadline expired"):
                    preflight.digest(source, deadline=10)
                opener.assert_not_called()

            read = os.pread
            def after_first_chunk(fd, length, offset):
                chunk = read(fd, length, offset)
                clock.return_value = 10
                return chunk

            with (
                patch.object(preflight.time, "monotonic", return_value=9) as clock,
                patch.object(preflight.os, "pread", side_effect=after_first_chunk) as reads,
            ):
                with self.assertRaisesRegex(ValueError, "deadline expired"):
                    preflight.digest(source, deadline=10)
                self.assertEqual(reads.call_count, 1)
                self.assertEqual(reads.call_args.args[1:], (256 << 10, 0))

    def test_exact_initial_extent_bound_and_no_growing_file_chase(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "artifact"
            source.write_bytes(b"exact-original")
            with patch.object(preflight.os, "pread") as reads:
                with self.assertRaisesRegex(ValueError, "oversize"):
                    preflight.read_bytes(source, len(b"exact-original") - 1)
                reads.assert_not_called()
            read = os.pread
            def append_once(fd, length, offset):
                chunk = read(fd, length, offset)
                if offset == 0:
                    with source.open("ab") as writable:
                        writable.write(b"not added to the held extent")
                return chunk

            with patch.object(preflight.os, "pread", side_effect=append_once) as reads:
                with self.assertRaisesRegex(ValueError, "changed while read"):
                    preflight.digest(source)
                self.assertEqual([c.args[1:] for c in reads.call_args_list],
                                 [(len(b"exact-original"), 0), (1, len(b"exact-original"))])

    def test_regular_input_handle_refuses_link_and_fifo(self):
        import os
        import tempfile
        from pathlib import Path
        from preflight_artifacts import open_regular

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.write_bytes(b"test")
            link = root / "symlink"
            link.symlink_to(target.name)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            for candidate in (link, fifo):
                with self.assertRaises((OSError, ValueError)):
                    open_regular(candidate)
            with open_regular(target) as handle:
                self.assertEqual(handle.read(), b"test")

    def test_hermetic_byte_check_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            assembly = d / "assembly"
            assembly.mkdir()
            def write(name, content):
                path = d / name
                path.write_bytes(content)
                return path, hashlib.sha256(content).hexdigest()
            upstream, input_pins = {}, {}
            for k in INPUTS:
                upstream[k], input_pins[k] = write(k, k.encode())
            pins = {f: write(f"assembly/{f}.tar", f.encode())[1] for f in ("rootfs", "metadata")}
            commit, init = "1" * 40, "2" * 64
            lock = {"schema": "protected-guest-assembly-v1", "commit": commit, "runner_release": "1.2.3",
                    "runner_uid": 1001, "runner_gid": 1001, "runner_bundle_sha256": "3" * 64,
                    "files": {"usr/lib/garm-capacity/protected-init": {"sha256": init, "mode": "0555"}},
                    "input_digests": input_pins}
            lock_path, lock_pin = write("lock.json", json.dumps(lock).encode())
            receipt = {k: lock[k] for k in ("runner_release", "runner_uid", "runner_gid", "runner_bundle_sha256", "input_digests")}
            receipt.update(source_commit=commit, reviewed_lock_sha256=lock_pin, init_sha256=init,
                           rootfs_sha256=pins["rootfs"], metadata_sha256=pins["metadata"],
                           boot_qualified=False, vendor_signature_verified_by_builder=False)
            write("assembly/assembly-receipt.json", json.dumps(receipt).encode())
            call = lambda: check(assembly, lock_path, lock_pin, commit, upstream, pins)
            call()
            with self.assertRaisesRegex(ValueError, "assembly digest mismatch"):
                check(assembly, lock_path, lock_pin, commit, upstream, {**pins, "rootfs": "4" * 64})
            upstream["runner_archive"].write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "runner_archive"):
                call()
            upstream["runner_archive"].unlink()
            with self.assertRaisesRegex(ValueError, "missing"):
                call()
            write("runner_archive", b"runner_archive")
            receipt["boot_qualified"] = True
            write("assembly/assembly-receipt.json", json.dumps(receipt).encode())
            with self.assertRaisesRegex(ValueError, "misleading"):
                call()
