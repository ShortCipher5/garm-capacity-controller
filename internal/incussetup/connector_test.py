import base64
import hashlib
import json
import unittest
from unittest.mock import Mock, patch
import recipe


class ConnectorTests(unittest.TestCase):
    def setUp(self):
        leaf = b"fixture-leaf-dummy-for-command-shape"
        fp = hashlib.sha256(leaf).hexdigest()
        self.spec = {"project": "runners-a", "listen": "10.40.0.7:8443", "fingerprint": fp,
                     "public_der": base64.b64encode(leaf).decode("ascii")}
        self.meta = {
            "": {"auth": "trusted", "config": {}, "environment": {"server_clustered": False}},
            "/projects": ["/1.0/projects/default"], "/certificates": [], "/instances?all-projects=true": [],
            "/profiles/default":{"devices":{"root":{"type":"disk","path":"/","pool":"default"},
                "eth0":{"type":"nic","name":"eth0","network":"incusbr0"}}},
            "/storage-pools/default":{"name":"default","status":"Created","driver":"dir"},
            "/networks/incusbr0":{"name":"incusbr0","status":"Created","type":"bridge","managed":True},
            "/profiles/default?project=runners-a":{"name":"default","config":{},"devices":{}},
            "/projects/runners-a": {"name": "runners-a", "config": {"restricted": "true","features.networks":"false",
                    "features.profiles":"true","restricted.networks.access":"incusbr0"}},
            "/certificates/" + fp: {"type": "client", "fingerprint": fp, "projects": ["runners-a"], "restricted": True},
        }

    def configure(self):
        calls = []
        def execute(args, env):
            calls.append(tuple(args))
            if args[1:4] == ["profile", "device", "add"]:
                device = {"type":args[6], **dict(s.split("=", 1) for s in args[7:-2])}
                self.meta["/profiles/default?project=runners-a"]["devices"][args[5]] = device
        def bind(address):
            calls.append(("listen", address))
            self.meta[""]["config"]["core.https_address"] = address
        with patch.object(recipe, "api", side_effect=self.meta.__getitem__), patch.object(
            recipe.subprocess, "check_output", return_value=b'[{"addr_info":[{"local":"10.40.0.7"}]}]'), patch.object(
                recipe, "set_private_listener", side_effect=bind), patch.object(
                recipe, "run", side_effect=execute):
            recipe.bootstrap_connector(self.spec)
        return calls

    def test_create_restricted_project_then_trust_then_listener(self):
        calls = self.configure()
        self.assertIn("restricted.networks.access=incusbr0", calls[0])
        self.assertIn("restricted=true",calls[0])
        self.assertIn("pool=default",calls[1])
        self.assertIn("network=incusbr0",calls[2])
        self.assertEqual(calls[3][:4], ("/usr/bin/incus","config","trust","add-certificate"))
        self.assertEqual(calls[3][-3:], ("--restricted", "--projects", "runners-a"))
        self.assertEqual(calls[4], ("listen", "10.40.0.7:8443"))
        self.assertEqual(len(calls), 5)

    def test_refuse_dirty_or_public_endpoint_before_writing(self):
        for path in ("/certificates", "/projects", "/instances?all-projects=true"):
            prev = self.meta[path]
            self.meta[path] = ["/foreign"]
            with self.assertRaises(recipe.Unknown):
                self.configure()
            self.meta[path] = prev
        self.meta[""]["config"]["core.https_address"] = "10.40.0.7:9443"
        with self.assertRaises(recipe.Unknown):
            self.configure()
        for invalid in ("0.0.0.0:8443", "8.8.8.8:443", "127.0.0.1:8443", "10.40.0.7:0001", "[::]:8443"):
            with self.assertRaises(recipe.Unknown):
                recipe.checked_connector(dict(self.spec, listen=invalid))

    def test_foreign_device_and_unmanaged_network_not_copied(self):
        self.meta["/profiles/default"]["devices"]["root"]["source"] = "/unreviewed"
        with self.assertRaises(recipe.Unknown):
            self.configure()
        del self.meta["/profiles/default"]["devices"]["root"]["source"]
        self.meta["/networks/incusbr0"]["managed"] = False
        with self.assertRaises(recipe.Unknown):
            self.configure()

    def test_broad_trust_readback_never_opens_listener(self):
        self.meta["/profiles/default?project=runners-a"]["devices"]=self.meta["/profiles/default"]["devices"]

        self.meta["/certificates/" + self.spec["fingerprint"]]["projects"].append("default")
        with patch.object(recipe, "api", side_effect=self.meta.__getitem__), patch.object(
            recipe.subprocess, "check_output", return_value=b'[{"addr_info":[{"local":"10.40.0.7"}]}]'), patch.object(
                recipe, "run"), patch.object(recipe, "set_private_listener") as listener, self.assertRaises(recipe.Unknown):
            try:
                recipe.bootstrap_connector(self.spec)
            finally:
                listener.assert_not_called()

    def test_unknown_or_existing_setup_never_bootstraps(self):
        configure = Mock(side_effect=AssertionError)
        obs = Mock(return_value=("configured","6.0.4"))
        self.assertEqual(recipe.transition(("configured","6.0.4"),obs,Mock(),Mock(),Mock(),configure)[0],"preserved")
        with self.assertRaises(recipe.Unknown):
            recipe.transition(("missing","6.0.4"),Mock(side_effect=[("missing","6.0.4"),("configured","6.0.4")]),Mock(),Mock(),Mock(),configure)
        configure.assert_not_called()

    def test_listener_refuses_stale_etag(self):
        conn = Mock()
        def result(status, doc):
            res=Mock(status=status)
            res.getheader.return_value='"before"'
            res.read.return_value=json.dumps(doc).encode()
            return res
        conn.getresponse.side_effect=[result(200, {"type":"sync","status_code":200,"metadata":self.meta[""]}),result(412, {})]
        with patch.object(recipe,"UnixHTTP",return_value=conn), self.assertRaises(recipe.Unknown):
            recipe.set_private_listener(self.spec["listen"])
        patch_req=conn.request.call_args_list[-1].args
        self.assertEqual(patch_req[0],"PATCH")
        self.assertEqual(patch_req[3]["If-Match"],'"before"')
        self.assertEqual(json.loads(patch_req[2]),{"config":{"core.https_address":self.spec["listen"]}})
        self.assertEqual(conn.request.call_count,2)
