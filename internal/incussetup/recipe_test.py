import shutil
import unittest
from unittest.mock import Mock, patch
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
              patch.object(recipe.os.path, "exists", return_value=True),
              patch.object(recipe, "api", side_effect=paths.__getitem__),
              patch.object(shutil, "which", return_value="/usr/sbin/dnsmasq") as which):
            approved = recipe.inspect()
            self.assertEqual(approved, ("pristine", "6.0.4"))
            which.return_value = None
            self.assertEqual(recipe.inspect(), ("pristine_missing_dnsmasq", "6.0.4"))
            self.assertEqual(recipe.transition(approved, recipe.inspect, install, initialize, journal),
                             ("changed", "pristine_missing_dnsmasq", "6.0.4"))
            which.assert_called_with("dnsmasq", path=recipe.ENV["PATH"])
            profile["devices"] = {"root": {"type": "disk", "pool": "existing", "path": "/"}}
            paths["/storage-pools?recursion=1"] = [{"name": "existing", "status": "Created", "driver": "dir"}]
            which.reset_mock()
            self.assertEqual(recipe.inspect(), ("configured", "6.0.4"))
            which.assert_not_called()
        for call in (install, initialize, journal):
            call.assert_not_called()

    def test_missing_daemon_installs_before_rechecking_bridge_helper(self):
        paths, profile = pristine_host_api()
        calls = []
        def available(*args, **kwargs):
            calls.append("check helper")
            return "/usr/sbin/dnsmasq" if "start socket" in calls else None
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
              patch.object(recipe.os.path, "exists", side_effect=lambda path: "start socket" in calls),
              patch.object(recipe.os.path, "lexists", return_value=False),
              patch.object(recipe.subprocess, "run", return_value=Mock(returncode=1)),
              patch.object(recipe, "candidate", return_value="6.0.4-2+deb13u12"),
              patch.object(recipe, "api", side_effect=paths.__getitem__),
              patch.object(shutil, "which", side_effect=available),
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

    def test_configured_nondefault_pool_preserved(self):
        server={"auth":"trusted","environment":{"server":"incus","server_version":"7.0.2","server_clustered":False},"config":{}}
        root={"name":"default","devices":{"disk":{"type":"disk","pool":"pool1","path":"/"}},"config":{}}
        self.assertEqual(recipe.classify(server,[{"name":"pool1","driver":"btrfs","status":"Created"}],root,Mock(side_effect=AssertionError)),("configured","7.0.2"))
        self.assertEqual(recipe.classify(server,[{"name":"pool1","driver":"btrfs","status":"Unavailable"}],root,Mock(side_effect=AssertionError))[0],"manual_review")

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
