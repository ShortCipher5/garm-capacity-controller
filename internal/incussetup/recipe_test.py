import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import shutil
import stat
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch
import recipe


def pristine_host_api():
    server = {"auth": "trusted", "config": {}, "environment": {
        "server": "incus", "server_version": "6.0.4", "server_clustered": False}}
    profile = {"name": "default", "config": {}, "devices": {}}
    paths = {"": server, "/storage-pools?recursion=1": [], "/profiles/default": profile,
             "/projects": ["/1.0/projects/default"], "/profiles": ["/1.0/profiles/default"],
             "/images": [], "/certificates": [], "/instances?all-projects=true": [],
             "/networks?recursion=1": [], "/projects/default": {"name": "default", "config": {}}}
    return paths, profile


class RecipeTests(unittest.TestCase):
    def test_preconfigured_backports_requires_exact_trusted_distribution_pair(self):
        from types import SimpleNamespace as O
        def accepted(source, codename, trusted=True):
            return recipe.distro_origin(O(origin=source, codename=codename, trusted=trusted))
        self.assertTrue(accepted("Debian Backports", "trixie-backports"))
        self.assertTrue(accepted("Debian", "trixie-security"))
        self.assertFalse(accepted("Debian Backports", "trixie-backports", False))
        self.assertFalse(accepted("third-party", "trixie-backports"))
        self.assertFalse(accepted("Debian Backports", "bookworm-backports"))
        self.assertFalse(accepted("Debian", "sid"))

    def test_dependency_set_disallows_changes_to_installed_or_third_party_packages(self):
        from types import SimpleNamespace as O
        signed = O(origin="Debian", codename="trixie", trusted=True)
        other = O(origin="Vendor", codename="trixie", trusted=True)
        def dep(installed=False, installing=True, sources=(signed,)):
            return O(is_installed=installed, marked_install=installing, candidate=O(origins=sources))
        self.assertTrue(recipe.new_distro_dependencies([dep(), dep()]))
        for item in (dep(installed=True), dep(installing=False), dep(sources=()), dep(sources=(signed, other))):
            self.assertFalse(recipe.new_distro_dependencies([dep(), item]))

    def test_bridge_helper_and_daemon_marked_but_existing_helper_is_not_upgraded(self):
        pending, helper = Mock(is_installed=False), Mock(is_installed=False)
        cache = {"incus": pending, "dnsmasq-base": helper}
        recipe.mark_missing_packages(cache)
        for p in cache.values():
            p.mark_install.assert_called_once_with(auto_fix=False, auto_inst=True)
        helper.mark_install.reset_mock()
        helper.is_installed = True
        recipe.mark_missing_packages(cache)
        helper.mark_install.assert_not_called()

    def test_fresh_install_and_verify(self):
        calls = []
        obs = Mock(side_effect=[("missing","6.0.4+deb13u1"),("pristine","6.0.4"),("configured","6.0.4")])
        r = recipe.transition(("missing","6.0.4+deb13u1"),obs,lambda v:calls.append("apt:"+v),lambda:calls.append("init"),lambda:calls.append("intent"))
        self.assertEqual(r, ("verified","configured","6.0.4"))
        self.assertEqual(calls, ["intent","apt:6.0.4+deb13u1","init"])

    def test_existing_pristine_only_initializes(self):
        init, install = Mock(), Mock()
        r = recipe.transition(("pristine","7.0.2"),Mock(side_effect=[("pristine","7.0.2"),("configured","7.0.2")]),install,init,Mock())
        self.assertEqual(r[0],"verified"); init.assert_called_once();install.assert_not_called()

    def test_preserve_and_no_replay_changed_or_partial(self):
        for expected,actual,status in [(("configured","7.0.2"),("configured","7.0.2"),"preserved"),(("pristine","7.0.2"),("configured","7.0.2"),"changed"),(("pristine","6.0.4"),("pristine","7.0.2"),"changed"),(("manual_review",""),("manual_review",""),"refused"),(("unsupported",""),("unsupported",""),"refused")]:
            mutate=Mock(side_effect=AssertionError)
            self.assertEqual(recipe.transition(expected,lambda:actual,mutate,mutate,mutate)[0],status)
            mutate.assert_not_called()

    def test_apt_or_daemon_failure_is_unknown_not_success(self):
        fail=Mock(side_effect=recipe.Unknown)
        with self.assertRaises(recipe.Unknown):
            recipe.transition(("missing","6.0.4+deb13u1"),lambda:("missing","6.0.4+deb13u1"),fail,fail,Mock())
        with self.assertRaises(recipe.Unknown):
            recipe.transition(("missing","6.0.4+deb13u1"),Mock(side_effect=[("missing","6.0.4+deb13u1"),("manual_review","")]),Mock(),fail,Mock())

    def test_missing_bridge_helper_blocks_pristine_setup_and_rechecks_approval(self):
        paths, profile = pristine_host_api()
        install, initialize, journal = Mock(), Mock(), Mock()
        with (patch.object(recipe, "os_supported", return_value=True),
              patch.object(recipe, "inspect_resource_monitor_hint", return_value=None),
              patch.object(recipe, "incus_socket_identity", return_value=(1, 3, 4)),
              patch.object(recipe, "api", side_effect=paths.__getitem__),
              patch.object(recipe, "prepared_bridge_helper_state", return_value="installed") as helper):
            approved = recipe.inspect()
            self.assertEqual(approved, ("pristine", "6.0.4"))
            helper.return_value = "absent"
            self.assertEqual(recipe.inspect(), ("pristine_missing_dnsmasq", "6.0.4"))
            self.assertEqual(recipe.transition(approved, recipe.inspect, install, initialize, journal),
                             ("changed", "pristine_missing_dnsmasq", "6.0.4"))
            helper.assert_called_with()
            helper.return_value = "unknown"
            missing = Mock()
            self.assertEqual(recipe.inspect(missing), ("manual_review", "6.0.4"))
            missing.assert_not_called()
            self.assertEqual(recipe.transition(approved, recipe.inspect, install, initialize, journal),
                             ("changed", "manual_review", "6.0.4"))
            profile["devices"] = {"root": {"type": "disk", "pool": "existing", "path": "/"}}
            paths["/storage-pools?recursion=1"] = [{"name": "existing", "status": "Created", "driver": "dir"}]
            helper.reset_mock()
            self.assertEqual(recipe.inspect(), ("configured", "6.0.4"))
            helper.assert_not_called()
        for call in (install, initialize, journal):
            call.assert_not_called()

    def test_prepared_helper_requires_exact_native_package_and_unmodified_metadata(self):
        def reply(out=b"", err=b"", code=0):
            return SimpleNamespace(returncode=code, stdout=out, stderr=err)
        installed = reply(b"dnsmasq-base:amd64\tamd64\t2.91-1+deb13u2\tinstall ok installed\n")
        owned = reply(b"dnsmasq-base:amd64: /usr/sbin/dnsmasq\n")
        present = (1, 4)
        with (patch.object(shutil, "which", return_value=recipe.BRIDGE_HELPER) as which,
              patch.object(recipe, "native_package_architecture", return_value="amd64"),
              patch.object(recipe, "bridge_helper_identity", return_value=present) as stat_path,
              patch.object(recipe.subprocess, "run") as run):
            run.side_effect = [installed, owned, installed]
            self.assertEqual(recipe.prepared_bridge_helper_state(), "installed")
            status = ["/usr/bin/dpkg-query", "-W",
                      "-f=${binary:Package}\t${Architecture}\t${Version}\t${Status}\n", "dnsmasq-base"]
            self.assertEqual([entry.args[0] for entry in run.call_args_list],
                             [status, ["/usr/bin/dpkg-query", "-S", recipe.BRIDGE_HELPER], status])
            self.assertTrue(all(entry.kwargs["env"] is recipe.ENV and entry.kwargs["timeout"] == 2
                                for entry in run.call_args_list))
            for bad in (reply(installed.stdout.replace(b"amd64", b"arm64")),
                        reply(installed.stdout.replace(b"ok installed", b"ok unpacked")),
                        reply(installed.stdout * 2), reply(installed.stdout, b"warning"),
                        reply(installed.stdout.replace(b"2.91", b"\xff"))):
                run.side_effect = [bad]
                self.assertEqual(recipe.prepared_bridge_helper_state(), "unknown")
            for wrong in (reply(b"dnsmasq-base, dnsmasq-alt: /usr/sbin/dnsmasq\n"),
                          reply(b"diversion by local: /usr/sbin/dnsmasq\n"),
                          reply(b"dnsmasq-base:arm64: /usr/sbin/dnsmasq\n"),
                          reply(b"dnsmasq-base: /usr/bin/dnsmasq\n")):
                run.side_effect = [installed, wrong]
                self.assertEqual(recipe.prepared_bridge_helper_state(), "unknown")
            run.side_effect = [installed, owned, reply(installed.stdout.replace(b"2.91", b"2.90"))]
            self.assertEqual(recipe.prepared_bridge_helper_state(), "unknown")
            stat_path.side_effect = [present, (1, 7)]
            run.side_effect = [installed, owned, installed]
            self.assertEqual(recipe.prepared_bridge_helper_state(), "unknown")
            stat_path.side_effect = None
            which.return_value = "/usr/bin/dnsmasq"
            run.side_effect = [installed]
            self.assertEqual(recipe.prepared_bridge_helper_state(), "unknown")

    def test_prepared_helper_requires_root_protected_regular_executable(self):
        good = dict(st_dev=1, st_ino=2, st_mode=stat.S_IFREG | 0o755, st_uid=0, st_gid=0,
                    st_nlink=1, st_size=1600, st_mtime_ns=4, st_ctime_ns=5)
        directory = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        with patch.object(recipe.os, "lstat") as lstat:
            lstat.side_effect = [directory] * 3 + [SimpleNamespace(**good)]
            self.assertIsNotNone(recipe.bridge_helper_identity())
            self.assertEqual([entry.args[0] for entry in lstat.call_args_list],
                             ["/", "/usr", "/usr/sbin", recipe.BRIDGE_HELPER])
            for bad in ({"st_mode": stat.S_IFLNK | 0o777}, {"st_mode": stat.S_IFREG | 0o775},
                        {"st_mode": stat.S_IFREG | 0o644}, {"st_mode": stat.S_IFREG | 0o4755},
                        {"st_uid": 1000}, {"st_gid": 1000}, {"st_nlink": 2}, {"st_size": 0}):
                lstat.side_effect = [directory] * 3 + [SimpleNamespace(**(good | bad))]
                with self.assertRaises(recipe.Unknown):
                    recipe.bridge_helper_identity()
            lstat.side_effect = [directory, SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o777)]
            with self.assertRaises(recipe.Unknown):
                recipe.bridge_helper_identity()
            lstat.side_effect = [directory] * 3 + [FileNotFoundError()]
            self.assertIsNone(recipe.bridge_helper_identity())

    def test_absence_is_not_corrupt_or_incomplete_installed_state(self):
        missing = SimpleNamespace(returncode=1, stdout=b"",
                                  stderr=b"dpkg-query: no packages found matching dnsmasq-base\n")
        with (patch.object(shutil, "which", return_value=None),
              patch.object(recipe, "native_package_architecture", return_value="amd64"),
              patch.object(recipe, "bridge_helper_identity", return_value=None) as stat_path,
              patch.object(recipe, "bridge_package_query", return_value=missing) as query):
            self.assertEqual(recipe.prepared_bridge_helper_state(), "absent")
            stat_path.return_value = (1, 4)
            self.assertEqual(recipe.prepared_bridge_helper_state(), "unknown")
            stat_path.return_value = None
            query.return_value = SimpleNamespace(returncode=1, stdout=b"", stderr=b"database unavailable")
            self.assertEqual(recipe.prepared_bridge_helper_state(), "unknown")
            query.return_value = SimpleNamespace(returncode=0, stderr=b"",
                                                 stdout=b"dnsmasq-base\tamd64\t2.91-1\tinstall ok installed\n")
            self.assertEqual(recipe.prepared_bridge_helper_state(), "unknown")
            query.side_effect = recipe.subprocess.TimeoutExpired("dpkg-query", 2)
            self.assertEqual(recipe.prepared_bridge_helper_state(), "unknown")

    def test_missing_daemon_installs_before_rechecking_bridge_helper(self):
        paths, profile = pristine_host_api()
        calls = []
        def available(*args, **kwargs):
            calls.append("check helper")
            return "installed" if "start socket" in calls else "absent"
        def run(argv, env=None):
            if argv[0] == "/usr/bin/apt-get":
                self.assertEqual(argv[-2:], ["incus=6.0.4-2+deb13u12", "dnsmasq-base"])
                calls.append("install packages")
            elif argv == ["/usr/bin/systemctl", "start", "incus.socket"]:
                calls.append("start socket")
            elif argv[:3] == ["/usr/bin/incus", "admin", "waitready"]:
                calls.append("wait daemon")
            else:
                self.fail(argv)
        def init():
            calls.append("initialize")
            profile["devices"] = {"root": {"type": "disk", "pool": "local", "path": "/"}}
            paths["/storage-pools?recursion=1"] = [{"name": "local", "status": "Created", "driver": "dir"}]
        with (patch.object(recipe, "os_supported", return_value=True),
              patch.object(recipe, "incus_socket_identity", side_effect=lambda: (1, 3, 4) if "start socket" in calls else None),
              patch.object(recipe, "inactive_incus_state", return_value="absent"),
              patch.object(recipe, "candidate", return_value="6.0.4-2+deb13u12"),
              patch.object(recipe, "api", side_effect=paths.__getitem__),
              patch.object(recipe, "prepared_bridge_helper_state", side_effect=available),
              patch.object(recipe.tempfile, "TemporaryDirectory") as temp,
              patch.object(recipe, "run", side_effect=run)):
            temp.return_value.__enter__.return_value = "/fixture"
            approved = recipe.inspect()
            self.assertEqual(approved, ("missing", "6.0.4-2+deb13u12"))
            self.assertEqual(calls, [])
            result = recipe.transition(approved, recipe.inspect, recipe.install, init,
                                       lambda: calls.append("journal intent"))
        self.assertEqual(result, ("verified", "configured", "6.0.4"))
        self.assertEqual(calls, ["journal intent", "install packages", "start socket",
                                 "wait daemon", "check helper", "initialize"])

    def bridge_apt_fixture(self):
        c = SimpleNamespace(
            version="2.91-1+deb13u2", architecture="amd64", downloadable=True,
            origins=[SimpleNamespace(trusted=True, origin="Debian", codename="trixie")],
            record={"SHA256": "a" * 64},
        )
        pkg = Mock(name="package", candidate=c, is_installed=False, has_config_files=False,
                   marked_install=True, marked_delete=False, marked_reinstall=False,
                   marked_downgrade=False, marked_upgrade=False)
        pkg.name = "dnsmasq-base"
        cache = MagicMock(dpkg_journal_dirty=False, req_reinstall_pkgs=[], broken_count=0)
        cache.__getitem__.return_value = pkg
        cache.get_changes.return_value = [pkg]
        return cache, pkg

    def test_readonly_bridge_apt_hint_only_marks_fixed_native_package_in_memory(self):
        cache, pkg = self.bridge_apt_fixture()
        apt = SimpleNamespace(Cache=Mock(return_value=cache))
        cfg = Mock()
        cfg.find.return_value = "amd64"
        with patch.dict(sys.modules, {"apt": apt, "apt_pkg": SimpleNamespace(config=cfg)}):
            self.assertEqual(recipe.read_bridge_apt_hint(),
                             {"status": "unverified_local_candidate", "version": "2.91-1+deb13u2",
                              "architecture": "amd64"})
        apt.Cache.assert_called_once_with(memonly=True)
        cfg.find.assert_called_once_with("APT::Architecture")
        cache.__getitem__.assert_called_once_with("dnsmasq-base")
        pkg.mark_install.assert_called_once_with(auto_fix=False, auto_inst=True)
        cache.update.assert_not_called()
        cache.fetch_archives.assert_not_called()
        cache.commit.assert_not_called()

    def test_bridge_apt_refuses_unreachable_or_additional_changes(self):
        cache, pkg = self.bridge_apt_fixture()
        cache.get_changes.return_value = [pkg, Mock(name="additional")]
        self.assertEqual(recipe.inspect_bridge_apt_cache(cache, "amd64"),
                         {"status": "additional_changes_require_review"})
        cache.get_changes.return_value = [pkg]
        pkg.marked_reinstall = True
        self.assertEqual(recipe.inspect_bridge_apt_cache(cache, "amd64"),
                         {"status": "additional_changes_require_review"})
        pkg.marked_reinstall = False
        pkg.candidate.origins[0].trusted = False
        self.assertEqual(recipe.inspect_bridge_apt_cache(cache, "amd64"), {"status": "local_metadata_unavailable"})
        pkg.candidate.origins[0].trusted = True
        pkg.candidate.record["SHA256"] = "invalid"
        self.assertEqual(recipe.inspect_bridge_apt_cache(cache, "amd64"), {"status": "local_metadata_unavailable"})
        with patch.dict(sys.modules, {"apt": None}):
            self.assertEqual(recipe.read_bridge_apt_hint(), {"status": "local_metadata_unavailable"})

    def test_bridge_apt_hint_is_withheld_on_identity_state_or_timing_drift(self):
        paths, _ = pristine_host_api()
        root = paths[""]
        root["environment"]["certificate_fingerprint"] = "a" * 64
        source = Mock(return_value={"status": "local_metadata_unavailable"})
        known = lambda: ("pristine_missing_dnsmasq", "6.0.4")
        self.assertEqual(recipe.scoped_bridge_apt_hint(root, "6.0.4", source, known,
                                                     paths.__getitem__, lambda: 0), source.return_value)
        source.reset_mock()
        untrusted = dict(root, auth="untrusted")
        self.assertIsNone(recipe.scoped_bridge_apt_hint(untrusted, "6.0.4", source, known,
                                                       paths.__getitem__, lambda: 0))
        source.assert_not_called()
        changed = dict(root, environment=dict(root["environment"], certificate_fingerprint="b" * 64))
        for observe, fetch, clock in (
                (known, lambda _: changed, lambda: 0),
                (lambda: ("configured", "6.0.4"), paths.__getitem__, lambda: 0),
                (known, paths.__getitem__, Mock(side_effect=[0, 2])),
                (known, paths.__getitem__, Mock(side_effect=[0, 1, 1, 2]))):
            self.assertIsNone(recipe.scoped_bridge_apt_hint(root, "6.0.4", source, observe, fetch, clock))

    def test_bridge_review_identity_binds_exact_pre_post_roots_and_window(self):
        paths, _ = pristine_host_api()
        root = paths[""]
        root["environment"]["certificate_fingerprint"] = "a" * 64
        changed = dict(root, environment=dict(root["environment"], certificate_fingerprint="b" * 64))
        arch = Mock(return_value="amd64")
        identity = recipe.scoped_bridge_review_identity

        def observer(*roots):
            sequence = iter(roots)

            def observe(capture):
                server, version = next(sequence)
                if server is None:
                    return ("configured", version)
                capture(server, "6.0.4")
                return ("pristine_missing_dnsmasq", version)

            return observe

        same = (root, "6.0.4")
        self.assertEqual(identity(arch, observer(same, same), paths.__getitem__, lambda: 0),
                         ("6.0.4", {"server_certificate_sha256": "a" * 64, "native_architecture": "amd64"}))
        arch.reset_mock()
        self.assertIsNone(identity(arch, observer(same, same), paths.__getitem__, Mock(side_effect=[0, 2])))
        arch.assert_not_called()
        for reader, observe, fetch, clock in (
                (arch, observer(same, (changed, "6.0.4")), paths.__getitem__, lambda: 0),
                (arch, observer(same, same), lambda _: changed, lambda: 0),
                (arch, observer(same, (None, "6.0.4")), paths.__getitem__, lambda: 0),
                (arch, observer(same, (root, "6.0.5")), paths.__getitem__, lambda: 0),
                (arch, observer(same, same), paths.__getitem__, Mock(side_effect=[0, 1, 1, 1, 2])),
                (Mock(side_effect=recipe.Unknown()), observer(same), paths.__getitem__, lambda: 0)):
            self.assertIsNone(identity(reader, observe, fetch, clock))

    def test_inspect_wire_hint_is_not_an_apply_result(self):
        paths, _ = pristine_host_api()
        paths[""]["environment"]["certificate_fingerprint"] = "a" * 64
        hint = {"status": "unverified_local_candidate", "version": "2.91-1+deb13u2", "architecture": "amd64"}
        nonce = "1" * 64
        with (patch.object(recipe.os, "geteuid", return_value=0),
              patch.object(recipe, "os_supported", return_value=True),
              patch.object(recipe, "inspect_resource_monitor_hint", return_value=None),
              patch.object(recipe, "incus_socket_identity", return_value=(1, 3, 4)),
              patch.object(recipe, "api", side_effect=paths.__getitem__),
              patch.object(recipe, "prepared_bridge_helper_state", return_value="absent"),
              patch.object(recipe, "native_package_architecture", return_value="amd64") as arch,
              patch.object(recipe, "read_bridge_apt_hint", return_value=hint) as read):
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                recipe.main(["inspect", "", "", nonce])
            report = json.loads(stdout.getvalue())
            self.assertEqual(report["bridge_apt_hint"], hint)
            self.assertEqual(report["state"], "pristine_missing_dnsmasq")
            self.assertEqual(report["incus_preflight_reason"], "bridge_prerequisite_missing")
            self.assertEqual(report["nonce"], nonce)
            self.assertIs(report["placement_eligible"], False)
            self.assertNotIn("review_digest", report)
            self.assertEqual(report["server_certificate_sha256"], "a" * 64)
            self.assertEqual(report["native_architecture"], "amd64")
            arch.assert_called_once_with()
            arch.reset_mock()
            read.assert_called_once_with()
            read.reset_mock()
            with (patch.object(recipe, "apply", return_value=("changed", "pristine_missing_dnsmasq", "6.0.4")),
                  contextlib.redirect_stdout(io.StringIO()) as stdout):
                recipe.main(["apply", "pristine", "6.0.4", nonce])
            report = json.loads(stdout.getvalue())
            self.assertNotIn("incus_preflight_reason", report)
            self.assertNotIn("bridge_apt_hint", report)
            self.assertNotIn("server_certificate_sha256", report)
            self.assertNotIn("native_architecture", report)
            read.assert_not_called()
            arch.assert_not_called()

    def test_fixed_monitor_hint_checks_metadata_only_and_refuses_unsafe_slots(self):
        fixture_owner = os.getuid()
        expected = {"state": "present_unverified",
                    "collector": "capacity-host-inventory/garm-host-pressure-v1"}
        for variant in ("ordinary", "missing", "only other binary", "symlink", "fifo",
                        "hardlink", "not executable", "setuid", "writable parent",
                        "swapped artifact", "wrong owner"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as root:
                path = Path(root).joinpath(*recipe.RESOURCE_MONITOR_PARTS)
                path.parent.mkdir(parents=True)
                original = path.parent / "other"
                if variant not in ("missing", "only other binary"):
                    path.write_text("synthetic file, never execute or read")
                    path.chmod(0o755)
                if variant == "only other binary":
                    original.write_text("another product")
                    original.chmod(0o755)
                if variant == "symlink":
                    path.rename(original)
                    path.symlink_to(original)
                if variant == "fifo":
                    path.unlink()
                    os.mkfifo(path, 0o755)
                if variant == "hardlink":
                    os.link(path, original)
                if variant == "not executable":
                    path.chmod(0o644)
                if variant == "setuid":
                    path.chmod(0o4755)
                if variant == "writable parent":
                    path.parent.chmod(0o777)
                owner = (fixture_owner + 1 if variant == "wrong owner" else fixture_owner)
                if variant == "swapped artifact":
                    # Replace the leaf after the fd was opened, before path recheck.
                    real_stat = os.stat
                    def check(name, *args, **kwargs):
                        if name == recipe.RESOURCE_MONITOR_PARTS[-1] and "dir_fd" in kwargs:
                            path.rename(original)
                            path.write_text("replacement")
                            path.chmod(0o755)
                        return real_stat(name, *args, **kwargs)
                    with patch.object(recipe.os, "stat", side_effect=check):
                        actual = recipe.inspect_resource_monitor_hint(root, owner)
                else:
                    with patch.object(recipe.os, "read", side_effect=AssertionError("leaf read")):
                        actual = recipe.inspect_resource_monitor_hint(root, owner)
                self.assertEqual(actual, expected if variant == "ordinary" else None)

    def test_inspect_entrypoint_wire_only_marks_unverified_monitor_hint(self):
        nonce = "1" * 64
        expected = {"state": "present_unverified",
                    "collector": "capacity-host-inventory/garm-host-pressure-v1"}
        for mode, state, wanted in (("inspect", "missing", True), ("inspect", "manual_review", True),
                                    ("inspect", "unsupported", False), ("apply", "pristine", False)):
            with (self.subTest(mode=mode, state=state),
                  patch.object(recipe.os, "geteuid", return_value=0),
                  patch.object(recipe, "inspect", return_value=(state, "")),
                  patch.object(recipe, "apply", return_value=("changed", state, "")),
                  patch.object(recipe, "inspect_resource_monitor_hint", return_value=expected) as observe,
                  contextlib.redirect_stdout(io.StringIO()) as stdout):
                recipe.main([mode, "pristine", "", nonce])
                report = json.loads(stdout.getvalue())
                self.assertEqual(report.get("resource_monitor_hint"), expected if wanted else None)
                self.assertEqual(observe.call_count, 1 if wanted else 0)
                self.assertEqual(report["nonce"], nonce)
                self.assertIs(report["placement_eligible"], False)

    def test_inspect_socket_does_not_follow_alias_or_accept_file(self):
        safe_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o711, st_uid=0)
        socket = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=0, st_dev=1, st_ino=2, st_ctime_ns=3)
        with patch.object(recipe.os, "lstat") as lstat:
            lstat.side_effect = [safe_dir] * 4 + [socket]
            self.assertEqual(recipe.incus_socket_identity(), (1, 2, 3))
            for invalid in (SimpleNamespace(st_mode=stat.S_IFLNK, st_uid=0),
                            SimpleNamespace(st_mode=stat.S_IFREG, st_uid=0),
                            SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=600)):
                lstat.side_effect = [safe_dir] * 4 + [invalid]
                with self.assertRaises(recipe.Unknown):
                    recipe.incus_socket_identity()
            lstat.side_effect = [safe_dir] * 4 + [FileNotFoundError()]
            self.assertIsNone(recipe.incus_socket_identity())
            lstat.side_effect = [safe_dir] * 3 + [PermissionError()]
            with self.assertRaises(PermissionError):
                recipe.incus_socket_identity()

    def test_inactive_package_scan_refuses_uncertain_and_partial_installations(self):
        def scan(answers, retained=False):
            def run(args, **kwargs):
                self.assertEqual(args[:3], ["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\n"])
                self.assertIs(kwargs["env"], recipe.ENV)
                self.assertEqual(kwargs["timeout"], 2)
                name = args[-1]
                if name in answers:
                    return answers[name]
                return SimpleNamespace(returncode=1, stdout=b"", stderr=f"dpkg-query: no packages found matching {name}\n".encode("ascii"))
            with (patch.object(recipe, "retained_incus_path", return_value=retained),
                  patch.object(recipe.subprocess, "run", side_effect=run)):
                return recipe.inactive_incus_state()
        def info(data=b"", err=b"", code=0):
            return SimpleNamespace(returncode=code, stdout=data, stderr=err)
        self.assertEqual(scan({}), "absent")
        self.assertEqual(scan({}, retained=True), "retained_or_partial")
        self.assertEqual(scan({"incus": info(b"ii \n")}), "daemon_inactive")
        self.assertEqual(scan({"incus": info(b"iU \n"), "incus-base": info(b"ii \n")}), "retained_or_partial")
        self.assertEqual(scan({"lxd": info(b"ii \n")}), "retained_or_partial")
        self.assertEqual(scan({"incus-client": info(b"rc \n")}), "retained_or_partial")
        self.assertEqual(scan({"incus": info(err=b"database unreadable", code=1)}), "local_inventory_unknown")
        self.assertEqual(scan({"incus": info(b"ii \nii \n")}), "local_inventory_unknown")

    def test_retained_unit_and_dangling_marker_never_count_as_clean(self):
        for retained in ("/etc/default/incus", "/run/systemd/transient/incus.service",
                         "/etc/systemd/system/incus.socket", "/var/lib/lxd"):
            def marker(name):
                if name == retained:
                    return SimpleNamespace(st_mode=stat.S_IFLNK)
                raise FileNotFoundError()
            with patch.object(recipe.os, "lstat", side_effect=marker):
                self.assertTrue(recipe.retained_incus_path())
        with patch.object(recipe.os, "lstat", side_effect=PermissionError()):
            with self.assertRaises(PermissionError):
                recipe.retained_incus_path()

    def test_inspect_wire_distinguishes_clean_existing_partial_and_failed_daemon(self):
        nonce = "3" * 64
        def inspect_result(socket, foot, fetch, availability=True):
            with (patch.object(recipe.os, "geteuid", return_value=0),
                  patch.object(recipe, "os_supported", return_value=availability),
                  patch.object(recipe, "inspect_resource_monitor_hint", return_value=None),
                  patch.object(recipe, "incus_socket_identity", side_effect=socket),
                  patch.object(recipe, "inactive_incus_state", return_value=foot),
                  patch.object(recipe, "candidate", return_value="6.0.4-2+deb13u12") as candidate,
                  patch.object(recipe, "prepared_bridge_helper_state", return_value="installed"),
                  patch.object(recipe, "api", side_effect=fetch),
                  contextlib.redirect_stdout(io.StringIO()) as stdout):
                recipe.main(["inspect", "", "", nonce])
            info = json.loads(stdout.getvalue())
            self.assertEqual(info["nonce"], nonce)
            self.assertIs(info["placement_eligible"], False)
            return info["state"], info["incus_preflight_reason"], candidate.call_count

        paths, profile = pristine_host_api()
        stable = (1, 3, 4)
        self.assertEqual(inspect_result([None, None], "absent", AssertionError()),
                         ("missing", "clean_candidate", 1))
        self.assertEqual(inspect_result([None, stable], "absent", AssertionError()),
                         ("manual_review", "daemon_unavailable", 1))
        self.assertEqual(inspect_result([None], "daemon_inactive", AssertionError()),
                         ("manual_review", "daemon_inactive", 0))
        self.assertEqual(inspect_result([None], "local_inventory_unknown", AssertionError()),
                         ("manual_review", "local_inventory_unknown", 0))
        self.assertEqual(inspect_result([], "absent", AssertionError(), False),
                         ("unsupported", "unsupported_platform", 0))
        self.assertEqual(inspect_result([stable], "absent", ConnectionRefusedError()),
                         ("manual_review", "daemon_unavailable", 0))
        self.assertEqual(inspect_result([stable, stable], "absent", paths.__getitem__),
                         ("pristine", "ready_for_initialization", 0))
        self.assertEqual(inspect_result([stable, (1, 7, 4)], "absent", paths.__getitem__),
                         ("manual_review", "daemon_unavailable", 0))

        paths["/storage-pools?recursion=1"] = [{"name": "retained", "status": "Created", "driver": "dir"}]
        self.assertEqual(inspect_result([stable, stable], "absent", paths.__getitem__),
                         ("manual_review", "retained_or_partial", 0))
        profile["devices"] = {"root": {"type": "disk", "pool": "retained", "path": "/"}}
        paths[""]["environment"]["certificate_fingerprint"] = "a" * 64
        self.assertEqual(inspect_result([stable, stable], "absent", paths.__getitem__),
                         ("configured", "configured_preserve", 0))

    def test_configured_nondefault_pool_preserved(self):
        server={"auth":"trusted","environment":{"server":"incus","server_version":"7.0.2","server_clustered":False},"config":{}}
        root={"name":"default","devices":{"disk":{"type":"disk","pool":"pool1","path":"/"}},"config":{}}
        self.assertEqual(recipe.classify(server,[{"name":"pool1","driver":"btrfs","status":"Created"}],root,Mock(side_effect=AssertionError)),("configured","7.0.2"))
        self.assertEqual(recipe.classify(server,[{"name":"pool1","driver":"btrfs","status":"Unavailable"}],root,Mock(side_effect=AssertionError))[0],"manual_review")

    def test_root_storage_requires_exact_pool_and_daemon(self):
        fingerprint = "a" * 64
        server = {"environment": {"server_version": "6.0.4", "certificate_fingerprint": fingerprint}}
        profile = {"devices": {"root": {"type": "disk", "path": "/", "pool": "root-pool"}}}

        def observe(rows, last=server):
            fetch = Mock(side_effect=[server, profile, rows, last])
            return recipe.configured_storage_driver(fetch, "6.0.4", fingerprint)

        for driver in ("dir", "zfs"):
            with self.subTest(driver=driver):
                found = {"name": "root-pool", "status": "Created", "driver": driver}
                self.assertEqual(observe([found]), driver)
                self.assertIsNone(observe([found, found]))
                self.assertIsNone(observe([found | {"status": "Unavailable"}]))
                self.assertIsNone(observe([found | {"name": "another-pool"}]))
                self.assertIsNone(observe([found], {"environment": server["environment"] |
                                                   {"certificate_fingerprint": "b" * 64}}))
        fetch = Mock(side_effect=[server, recipe.http.client.RemoteDisconnected()])
        self.assertIsNone(recipe.configured_storage_driver(fetch, "6.0.4", fingerprint))

    def test_existing_network_only_is_not_pristine(self):
        server={"auth":"trusted","environment":{"server":"incus","server_version":"7.0.2","server_clustered":False},"config":{}}
        root={"name":"default","devices":{},"config":{}}
        inventory={"/projects/default":{"name":"default","config":{"features.images":"true"}},"/projects":["/1.0/projects/default"],"/profiles":["/1.0/profiles/default"],"/instances?all-projects=true":[],"/images":[],"/certificates":[],"/networks?recursion=1":[{"managed":True}]}
        self.assertEqual(recipe.classify(server,[],root,inventory.__getitem__)[0],"manual_review")
        inventory["/networks?recursion=1"]=[{"managed":False}]
        self.assertEqual(recipe.classify(server,[],root,inventory.__getitem__)[0],"pristine")

    def test_nil_pool_list_requires_agreeing_url_inventory_and_unrestricted_project(self):
        server = {"auth": "trusted", "config": {}, "environment": {
            "server": "incus", "server_version": "6.0.4", "server_clustered": False}}
        profile = {"name": "default", "config": {}, "devices": {}}
        paths = {"/storage-pools": None, "/projects": ["/1.0/projects/default"],
                 "/profiles": ["/1.0/profiles/default"], "/images": [], "/certificates": [],
                 "/instances?all-projects=true": [], "/networks?recursion=1": [],
                 "/projects/default": {"name": "default", "config": {"features.images": "true"}}}
        classify = lambda pools: recipe.classify(server, pools, profile, paths.__getitem__)[0]
        self.assertEqual(classify(None), "pristine")
        for invalid in ({}, "", ["/1.0/storage-pools/retained"]):
            paths["/storage-pools"] = invalid
            with self.assertRaises(recipe.Unknown):
                classify(None)
        paths["/storage-pools"] = []
        for invalid in ({}, ""):
            with self.assertRaises(recipe.Unknown):
                classify(invalid)
        paths["/projects/default"]["config"]["limits.disk.pool.retained"] = "0"
        self.assertEqual(classify(None), "manual_review")
        self.assertEqual(classify([]), "manual_review")

if __name__=="__main__":
    unittest.main()
