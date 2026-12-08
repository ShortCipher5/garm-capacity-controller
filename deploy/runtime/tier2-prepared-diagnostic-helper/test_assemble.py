import ast
import datetime
import json
import os
import ssl
from pathlib import Path
import shutil
import stat
import tempfile
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

import assemble


class ReleaseTests(TestCase):
    def test_determinism_exact_manifest_and_no_writer(self):
        generated = assemble.pinned_release(assemble.DEFAULT_SOURCE)
        self.assertEqual(generated, assemble.pinned_release(assemble.DEFAULT_SOURCE))
        self.assertEqual(generated[assemble.MANIFEST_NAME], (assemble.HERE / assemble.MANIFEST_NAME).read_bytes())
        manifest = json.loads(generated[assemble.MANIFEST_NAME])
        self.assertEqual(manifest["version"], assemble.VERSION)
        self.assertEqual(manifest["artifact"], {
            "argv": [], "file": assemble.NAME, "gid": 0,
            "interpreter": ["/usr/bin/python3", "-IS"], "mode": "0500",
            "path": assemble.INSTALL_PATH, "setuid": False,
            "sha256": assemble.HELPER_SHA256, "size": len(generated[assemble.NAME]), "uid": 0,
        })
        payload = generated[assemble.NAME].decode()
        self.assertTrue(payload.startswith("#!/usr/bin/python3 -IS\n"))
        self.assertLess(payload.index("os.environ.clear()"), payload.index("import ssl"))
        program = ast.parse(payload)
        functions = {item.name for item in ast.walk(program) if isinstance(item, ast.FunctionDef)}
        self.assertTrue({"_fixed_read_request", "clean_packages", "observe", "bounded_observation"} <= functions)
        self.assertFalse({"install", "initialize", "apply", "write_record", "set_private_listener",
                          "bootstrap_connector", "main"} & functions)
        self.assertNotIn("review_receipt", payload)
        self.assertNotIn("review_nonce", payload)
        self.assertFalse({item.func.id for item in ast.walk(program)
                          if isinstance(item, ast.Call) and isinstance(item.func, ast.Name)}
                         & {"exec", "eval", "compile", "__import__"})
        self.assertIn(b"REMOTE_BUDGET_SECONDS = 22.0", generated[assemble.NAME])

    def test_pins_refuse_changed_source_and_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for pin in (assemble.RECIPE, assemble.COMPANION):
                source, output = assemble.DEFAULT_SOURCE / pin[0], root / pin[0]
                output.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(source, output)
            assemble.pinned_release(root)
            for pin in (assemble.RECIPE, assemble.COMPANION):
                output = root / pin[0]
                original = output.read_bytes()
                output.write_bytes(original + b"\n# harmless textual change\n")
                with self.assertRaisesRegex(assemble.Refused, "pinned source mismatch"):
                    assemble.pinned_release(root)
                output.unlink()
                output.symlink_to(assemble.DEFAULT_SOURCE / pin[0])
                with self.assertRaises(OSError):
                    assemble.pinned_release(root)
                output.unlink()
                output.write_bytes(original)

    def test_output_bundle_not_executable_either_file_tamper_rejected(self):
        expected = assemble.pinned_release(assemble.DEFAULT_SOURCE)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = root / "out"
            assemble.stage(bundle, expected)
            assemble.verify(bundle, expected)
            with self.assertRaises(FileExistsError):
                assemble.stage(bundle, expected)
            for name in expected:
                file = bundle / name
                self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
                file.write_bytes(expected[name][:-1] + b"?")
                with self.assertRaisesRegex(assemble.Refused, "mismatch"):
                    assemble.verify(bundle, expected)
                file.write_bytes(expected[name])
                file.chmod(0o700)
                with self.assertRaisesRegex(assemble.Refused, "non-executable"):
                    assemble.verify(bundle, expected)
                file.chmod(0o600)
            extra = bundle / "extra"
            extra.write_text("untracked")
            with self.assertRaisesRegex(assemble.Refused, "extra"):
                assemble.verify(bundle, expected)
            extra.unlink()
            link = root / "redirect"
            link.symlink_to(bundle)
            with self.assertRaisesRegex(assemble.Refused, "owner-only"):
                assemble.verify(link, expected)

    def test_changed_artifact_requires_a_new_release_version(self):
        with patch.object(assemble, "FINISH", assemble.FINISH + "\n# changed staging text\n"):
            with self.assertRaisesRegex(assemble.Refused, "bump the version"):
                assemble.pinned_release(assemble.DEFAULT_SOURCE)


class SyntheticHelperTests(TestCase):
    def setUp(self):
        # Loading definitions only: the __main__ gate is not invoked, and
        # tests below never call package tools or the real daemon.
        source = assemble.pinned_release(assemble.DEFAULT_SOURCE)[assemble.NAME]
        self.runtime = {"__name__": "_synthetic_fixed_helper_fixture"}
        exec(compile(source, "<offline synthetic definitions>", "exec"), self.runtime)

    def test_exact_entry_flags_and_no_argv(self):
        qualified = self.runtime["_qualified_invocation"]
        path = assemble.INSTALL_PATH
        self.assertTrue(qualified(path, [path], 0, 1, 1))
        for args in (("/tmp/" + assemble.NAME, [path], 0, 1, 1),
                     (path, [path, "--help"], 0, 1, 1),
                     (path, [path, "--module", "x"], 0, 1, 1),
                     (path, [path], 1000, 1, 1),
                     (path, [path], 0, 0, 1),
                     (path, [path], 0, 1, 0)):
            self.assertFalse(qualified(*args))

    def test_bounded_typed_stdin_not_a_control_channel(self):
        decode = self.runtime["_decode_request"]
        baseline = {key: "x" for key in assemble.BASELINE_KEYS}
        baseline["recipe_sha256"] = assemble.RECIPE[2]
        raw = {"baseline": baseline, "listen": "10.1.0.2:8443", "server_version": "6.0.4",
               "nonce": "a" * 64, "leaf_sha256": "b" * 64}
        encode = lambda obj: json.dumps(obj).encode("ascii")
        self.assertEqual(decode(encode(raw)), raw)
        invalid = [dict(raw, module="os"), dict(raw, action="apply"), dict(raw, listen=["10.1.0.2"]),
                   dict(raw, baseline=dict(baseline, path="/etc/shadow")),
                   dict(raw, baseline=dict(baseline, recipe_sha256="f" * 64)),
                   dict(raw, baseline=dict(baseline, expires_at=1000)), dict(raw, nonce="x" * 81)]
        for item in invalid:
            with self.subTest(item=item), self.assertRaises(ValueError):
                decode(encode(item))
        for wire in (b"", b" " * (assemble.CAP + 1), b'{"nonce":"a","nonce":"b"}',
                     b'{"nonce":NaN}', b'"\xff"', encode(raw) + b"{}"):
            with self.subTest(wire=wire[:70]), self.assertRaises(ValueError):
                decode(wire)

    def test_forbidden_package_and_filesystem_operations_never_delegate(self):
        sub = self.runtime["subprocess"]
        system = self.runtime["_system_subprocess"]
        env = self.runtime["ENV"]
        kwargs = dict(env=env, stdin=sub.DEVNULL, stdout=sub.PIPE, stderr=sub.PIPE,
                      timeout=2, check=False)
        with patch.object(system, "run") as call:
            for argv in (("/usr/bin/dpkg", "--configure", "-a"), ("/bin/sh", "-c", "false"),
                         ("/usr/bin/dpkg-query", "-S", "/etc/shadow"),
                         ("/usr/bin/dpkg", "--audit", "--pre-invoke=test")):
                with self.assertRaises(ValueError):
                    sub.run(argv, **kwargs)
            for options in (dict(kwargs, env=dict(env)), dict(kwargs, timeout=30), dict(kwargs, check=True),
                            dict(kwargs, stdin=sub.PIPE)):
                with self.assertRaises(ValueError):
                    sub.run(assemble.COMMANDS[0], **options)
            call.assert_not_called()
            def filesystem(name):
                is_binary = name == "/usr/bin/dpkg"
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o755 if is_binary else stat.S_IFDIR | 0o755,
                                       st_uid=0, st_gid=0)
            with patch.object(os, "lstat", side_effect=filesystem):
                sub.run(assemble.COMMANDS[0], **kwargs)
            call.assert_called_once_with(assemble.COMMANDS[0], **kwargs)
        underlying = Mock()
        with patch.dict(self.runtime, {"_read_protected_bytes": underlying}):
            for path, bound in (("/etc/shadow", 16), ("/etc/machine-id", 129), ("/tmp/test", 17)):
                with self.assertRaises(ValueError):
                    self.runtime["clean_fixed_bytes"](path, bound)
            underlying.assert_not_called()
            self.runtime["clean_fixed_bytes"]("/etc/machine-id", 128)
        underlying.assert_called_once_with("/etc/machine-id", 128)

    def test_unrecognized_http_path_and_apply_scope_never_delegate(self):
        collection = Mock()
        with patch.dict(self.runtime, {"_recipe": {"UNIX": collection, "UnixHTTP": collection}}):
            for path in ("/1.0/operations", "/1.0?config=other", "https://example.invalid/1.0"):
                with self.assertRaises(ValueError):
                    self.runtime["unix_api"](path)
        collection.assert_not_called()
        baseline = Mock()
        with patch.dict(self.runtime, {"clean_expected": baseline}):
            with self.assertRaises(ValueError):
                self.runtime["_readonly_baseline"](None, {}, True)
            baseline.assert_not_called()

    def test_complete_synthetic_observation_uses_only_the_pinned_read_surface(self):
        rt = self.runtime
        now = datetime.datetime.now(datetime.timezone.utc)
        boot = "704c99fe-b941-4ab5-8255-8563e6eac2d6"
        provision, machine, db = b"synthetic provision", b"fake-machine\n", b"synthetic package state"
        records = {
            "/etc/garm/tier2-clean-host.json": provision, "/etc/machine-id": machine,
            "/proc/sys/kernel/random/boot_id": (boot + "\n").encode("ascii"), "/var/lib/dpkg/status": db,
        }
        baseline = {
            "profile_sha256": "1" * 64, "image_sha256": "2" * 64, "inspection_sha256": "3" * 64,
            "recipe_sha256": assemble.RECIPE[2], "host_provision_sha256": assemble.sha256(provision),
            "machine_id_sha256": assemble.sha256(machine), "boot_id": boot,
            "incus_version": "6.0.4-2+deb13u1", "dnsmasq_base_version": "2.91-1",
            "issued_at": (now - datetime.timedelta(minutes=1)).isoformat(),
            "expires_at": (now + datetime.timedelta(minutes=1)).isoformat(),
        }
        der = b"synthetic only TLS bytes"
        fingerprint = assemble.sha256(der)
        request = {"baseline": baseline, "nonce": "a" * 64, "listen": "10.1.0.2:8443",
                   "leaf_sha256": fingerprint, "server_version": "6.0.4"}
        info = {
            "/1.0": {"auth": "trusted", "environment": {
                "server": "incus", "server_clustered": False, "server_version": request["server_version"],
                "certificate_fingerprint": fingerprint, "certificate": ssl.DER_cert_to_PEM_cert(der),
            }, "config": {"core.https_address": request["listen"]}},
            "/1.0/profiles/default": {"name": "default", "devices": {
                "root": {"pool": "garm-dir", "type": "disk", "path": "/"}}},
            "/1.0/storage-pools?recursion=1": [{"name": "garm-dir", "status": "Created", "driver": "dir"}],
        }
        dispatcher = Mock(side_effect=lambda path: info[path])
        listener = Mock(return_value=der)
        package_commands = {
            assemble.COMMANDS[0]: b"amd64\n", assemble.COMMANDS[1]: b"",
            assemble.COMMANDS[2]: b"incus\tamd64\t6.0.4-2+deb13u1\tinstall ok installed\n",
            assemble.COMMANDS[3]: b"dnsmasq-base\tamd64\t2.91-1\tinstall ok installed\n",
            assemble.COMMANDS[4]: b"dnsmasq-base: /usr/sbin/dnsmasq\n",
        }

        def fake_lstat(path):
            base = stat.S_IFDIR
            if path == "/var/lib/incus/unix.socket":
                base = stat.S_IFSOCK
            elif path in ("/usr/bin/dpkg", "/usr/bin/dpkg-query", "/usr/sbin/dnsmasq"):
                base = stat.S_IFREG
            return SimpleNamespace(st_mode=base | 0o755, st_uid=0, st_gid=0, st_dev=1, st_ino=2, st_nlink=1,
                                   st_size=5000, st_ctime_ns=10, st_mtime_ns=20)

        commands = Mock(side_effect=lambda argv, **_: SimpleNamespace(
            returncode=0, stderr=b"", stdout=package_commands[argv]))
        with patch.dict(rt, {"_read_protected_bytes": lambda path, _: records[path]}), \
                patch.dict(rt["_recipe"], {"os_supported": lambda: True}), \
                patch.object(rt["_system_subprocess"], "run", commands), \
                patch.object(os, "lstat", side_effect=fake_lstat), \
                patch.object(rt["shutil"], "which", return_value="/usr/sbin/dnsmasq"):
            got = rt["bounded_observation"](
                lambda: rt["observe"](rt["_decode_request"](json.dumps(request).encode("ascii")), dispatcher, listener))
        self.assertEqual(got, {"nonce": request["nonce"], "server_version": request["server_version"],
                               "leaf_sha256": fingerprint, "root_pool": "garm-dir",
                               "package_state_sha256": assemble.sha256(db)})
        self.assertEqual(set(c.args[0] for c in commands.call_args_list), set(assemble.COMMANDS))
        self.assertEqual([c.args[0] for c in dispatcher.call_args_list], list(assemble.UNIX_GETS) * 2)
        self.assertEqual(listener.call_count, 2)
        listener.assert_called_with("10.1.0.2", 8443)
