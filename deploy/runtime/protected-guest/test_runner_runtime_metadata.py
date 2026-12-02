import hashlib
import json
import unittest
from runner_runtime_metadata import inspect, RID, PACK, FILES, CONFIG

PIN = "a" * 64
VER = "8.0.33"
KEY = PACK + VER


def blob(value):
    return json.dumps(value).encode()


class RuntimeMetadataTest(unittest.TestCase):
    def setUp(self):
        self.deps = {"runtimeTarget": {"name": RID}, "targets": {RID: {KEY: {
            "native": {"runtimes/linux-x64/native/libcoreclr.so": {}, "native/libhostpolicy.so": {}},
            "runtime": {"System.Private.CoreLib.dll": {}},
        }}}, "libraries": {KEY: {"type": "runtimepack"}}}
        self.cfg = {"runtimeOptions": {"includedFrameworks": [{"name": "Microsoft.NETCore.App", "version": VER}]}}
        self.files = {name: b"fixture" for name in FILES[1:]}
        self.files.update({FILES[0]: blob(self.deps), CONFIG: blob(self.cfg)})

    def inputs(self):
        files = {**self.files, "bin/Runner.Listener": b"x", "bin/Runner.Listener.dll": b"y"}
        rows = {n: {"sha256": hashlib.sha256(x).hexdigest(), "size": len(x),
                    "mode": "0555" if n == "bin/Runner.Listener" else "0444"} for n,x in files.items()}
        lock = blob({"schema": "protected-runner-stage-v1", "archive_sha256": PIN, "files": rows})
        return self.files, lock, hashlib.sha256(lock).hexdigest(), PIN, VER

    def test_exact_shape_and_pins(self):
        result = inspect(*self.inputs())
        self.assertEqual(result["runtime_pack"], KEY)
        self.assertEqual(result["runtimeconfig_version"], VER)
        self.assertEqual(set(result["member_sha256"]), {*FILES, CONFIG})

    def test_wrong_metadata_with_matching_pins_does_not_qualify(self):
        from copy import deepcopy
        for change in ("rid", "version", "runtime type", "missing asset", "duplicate key"):
            with self.subTest(change=change):
                d = deepcopy(self.deps)
                if change == "rid":
                    d["runtimeTarget"]["name"] = RID.replace("x64", "arm64")
                elif change == "version":
                    d["libraries"][PACK+"8.0.34"] = {"type": "runtimepack"}
                elif change == "runtime type":
                    d["libraries"][KEY]["type"] = "package"
                elif change == "missing asset":
                    d["targets"][RID][KEY]["native"].pop("native/libhostpolicy.so")
                self.files[FILES[0]] = blob(d) if change != "duplicate key" else b'{"targets":{},"targets":{}}'
                with self.assertRaises(ValueError):
                    inspect(*self.inputs())

    def test_rejects_unapproved_archive_or_replaced_member(self):
        args = list(self.inputs())
        args[3] = "f" * 64
        with self.assertRaises(ValueError):
            inspect(*args)
        args = self.inputs()
        self.files[FILES[1]] = b"changed"
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            inspect(*args)

    def test_config_may_be_absent_but_cannot_conflict(self):
        self.cfg["runtimeOptions"]["includedFrameworks"][0]["version"] = "8.0.34"
        self.files[CONFIG] = blob(self.cfg)
        with self.assertRaisesRegex(ValueError, "inconsistent runtime configuration"):
            inspect(*self.inputs())
        del self.files[CONFIG]
        self.assertIsNone(inspect(*self.inputs())["runtimeconfig_version"])

    def test_cli_offline_reader_plumbing_and_archive_recheck(self):
        from contextlib import redirect_stdout
        from io import BytesIO, StringIO
        import sys
        from types import SimpleNamespace
        from unittest.mock import patch
        from runner_runtime_metadata import main
        self.files, lock, old_pin, _, _ = self.inputs()
        archive = b"offline archive byte fixture"
        digest = hashlib.sha256(archive).hexdigest()
        lock = lock.replace(PIN.encode(), digest.encode())
        argv = ["validator", "--staging", "staged", "--lock", "lock", "--archive", "runner",
                "--expected-lock-sha256", hashlib.sha256(lock).hexdigest(),
                "--expected-archive-sha256", digest, "--expected-runtime-version", VER]

        def read(path, cap, *, dir_fd=None):
            if str(path) == "lock":
                self.assertIsNone(dir_fd)
                return lock
            self.assertEqual(dir_fd, 12)
            return self.files["bin/" + path]

        stream = BytesIO(archive)
        stream.fileno = lambda: 99
        with (patch.object(sys, "argv", argv),
              patch("runner_runtime_metadata.read_bounded", side_effect=read),
              patch("runner_runtime_metadata.open_input", return_value=stream),
              patch("runner_runtime_metadata.os.fstat", return_value=SimpleNamespace(st_size=len(archive))),
              patch("runner_runtime_metadata.os.open", side_effect=[11, 12]) as opened,
              patch("runner_runtime_metadata.os.close") as closed, redirect_stdout(StringIO()) as out):
            main()
        self.assertEqual(json.loads(out.getvalue())["archive_sha256"], digest)
        self.assertEqual(opened.call_args.kwargs, {"dir_fd": 11})
        self.assertEqual([row.args[0] for row in closed.call_args_list], [12, 11])

    def test_read_bounded_refuses_symlink_and_nonregular(self):
        from runner_runtime_metadata import read_bounded
        from pathlib import Path
        with self.assertRaises(OSError):
            read_bounded(Path("/proc/self/exe"), 4096)
        with self.assertRaisesRegex(ValueError, "nonregular"):
            read_bounded(Path("/dev/null"), 4096)

    def test_runtimeconfig_tfm_must_match_when_present(self):
        options = self.cfg["runtimeOptions"]
        for tfm in ("net9.0", "", None, ["net8.0"]):
            with self.subTest(tfm=tfm):
                options["tfm"] = tfm
                self.files[CONFIG] = blob(self.cfg)
                with self.assertRaisesRegex(ValueError, "wrong runtime configuration target framework"):
                    inspect(*self.inputs())
        options["tfm"] = "net8.0"
        self.files[CONFIG] = blob(self.cfg)
        self.assertEqual(inspect(*self.inputs())["runtimeconfig_version"], VER)

    def test_disk_backed_stage_runtime_comparison_and_equal_size_tamper(self):
        from io import BytesIO
        from pathlib import Path
        import tarfile
        from tempfile import TemporaryDirectory
        from runner_runtime_metadata import read_staging
        from stage_runner import stage

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive, lock_path, staging = root / "runner.tar.gz", root / "lock.json", root / "staged"
            members = {**self.files, "bin/Runner.Listener": b"listener fixture",
                       "bin/Runner.Listener.dll": b"listener managed fixture"}
            with tarfile.open(archive, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
                folder = tarfile.TarInfo(".")
                folder.type, folder.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(folder)
                for name, data in members.items():
                    row = tarfile.TarInfo("./" + name)
                    row.mode, row.size = (0o755 if name == "bin/Runner.Listener" else 0o644), len(data)
                    tar.addfile(row, BytesIO(data))
            archive_pin = hashlib.sha256(archive.read_bytes()).hexdigest()
            pins = {n: {"size": len(d), "sha256": hashlib.sha256(d).hexdigest(),
                        "mode": "0555" if n == "bin/Runner.Listener" else "0444"} for n,d in members.items()}
            lock = blob({"schema": "protected-runner-stage-v1", "archive_sha256": archive_pin, "files": pins})
            lock_path.write_bytes(lock)
            lock_pin = hashlib.sha256(lock).hexdigest()
            stage(archive, staging, lock, lock_pin)

            args = staging, lock_path, lock_pin, archive, archive_pin, VER
            self.assertEqual(read_staging(*args)["runtime_pack"], KEY)
            exact = staging / FILES[1]
            raw = exact.read_bytes()
            exact.chmod(0o644)
            exact.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            exact.chmod(0o444)
            with self.assertRaisesRegex(ValueError, "runtime member digest mismatch"):
                read_staging(*args)
