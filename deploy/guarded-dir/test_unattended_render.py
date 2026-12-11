"""Check all default-off unattended daemons using one rendered fixture."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]


class UnattendedConfiguration(unittest.TestCase):
    def test_zero_allocation_writer_and_host_pools(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bins = root / "bin"
            bins.mkdir()
            rendered = root / "config"

            def invoke(*args):
                result = subprocess.run(args, cwd=REPO, capture_output=True, text=True,
                                        timeout=300, check=False)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            invoke("go", "build", "-o", str(bins) + "/", "./cmd/capacity-dir-lane-provisioner",
                   "./cmd/capacity-dir-lane-birth", "./cmd/capacity-tier1-writer", "./cmd/capacity-gateway",
                   "./deploy/guarded-dir/renderdisposable")
            invoke(bins / "renderdisposable", "--out", rendered, "--templates",
                   REPO / "deploy" / "guarded-dir" / "config", "--expected-revision", "a" * 40)
            writer = rendered / "tier1-writer-lanes.json"
            gateway = rendered / "gateway-lanes.json"
            invoke(bins / "capacity-tier1-writer", "serve", "--allow-experimental-tier1-writer",
                   "--allow-experimental-guarded-dir-writer", "--check-config", "--config", writer)
            invoke(bins / "capacity-gateway", "--config", gateway, "--check-config",
                   "--allow-experimental-active-tier1-writer")
            w = json.loads(writer.read_text())
            g = json.loads(gateway.read_text())
            scopes = {p["pool_id"]: p for p in g["stock_provider_scopes"]}
            allowed = g["active_tier1_writer"]["guarded_dir_lane_pools"]
            self.assertEqual(set(allowed), set(scopes))
            self.assertEqual(len(allowed), 2)
            self.assertEqual(len(w["dir_lane_provisioners"]), 2)
            self.assertEqual(len(w["guarded_dir"]), 2)
            for template in w["guarded_dir"]:
                a = template["route"]["allocation"]
                self.assertTrue(template["lane_template_only"])
                self.assertNotIn("request_key", a)
                self.assertNotIn("id", a)
                path = rendered / "hosts" / a["host"] / "lane-provisioner.json"
                invoke(bins / "capacity-dir-lane-provisioner", "check", path)
                c = json.loads(path.read_text())
                self.assertFalse(c["enable_lane_provisioner"])
                self.assertFalse(Path(c["lane_root"]).exists())
                self.assertFalse(Path(c["commissioned_marker"]).exists())
                self.assertEqual(c["writer"]["server_leaf_fingerprint"],
                                 g["active_tier1_writer"]["server_leaf_fingerprint"])
                self.assertEqual(c["lane"]["controller"], g["controller"])
                self.assertEqual(c["demand_garm"]["repository_ids"], g["allocator_loop"]["repository_ids"])
                self.assertEqual(c["demand_garm"]["proxy_server_key_pin"], g["garm"]["proxy_server_key_pin"])
                self.assertEqual(c["demand_garm"]["providers"], [scopes[a["garm_pool_id"]]["provider_name"]])
                host, = c["lane"]["hosts"]
                birth = path.parent / "platform" / "birth.json"
                invoke(bins / "capacity-dir-lane-birth", "check", birth)
                b = json.loads(birth.read_text())
                self.assertFalse(b["enable_host_generation"])
                self.assertFalse(Path(b["state_directory"]).exists())
                self.assertFalse(Path(c["host_birth_socket"]).exists())
                self.assertEqual(b["storage"], host["allocation"])
                self.assertEqual(b["writer"]["server_leaf_fingerprint"], c["writer"]["server_leaf_fingerprint"])
                self.assertEqual(b["repository_numeric_id"], template["repository_numeric_id"])
                self.assertEqual(b["onboarding_sha256"], host["onboarding_sha256"])
                self.assertNotIn(b["fence"]["tls"]["key"], json.dumps(c))
                self.assertEqual(a, {k: host["allocation"][k] for k in a})
                self.assertEqual(host["owner_endpoint"], template["owner_endpoint"])
                self.assertEqual(host["lease_endpoint"], template["custodian_endpoint"])
                self.assertEqual(host["lease_server_key_sha256"], template["custodian_spki_sha256"])
                self.assertEqual(host["allowed_workflow_ids"], template["provider"]["allowed_workflow_ids"])
                self.assertEqual(c["lane"]["repository_ids"][str(template["repository_numeric_id"])],
                                 a["repository_id"])
                self.assertEqual(a["host"], g["pools"][a["garm_pool_id"]]["host"])
            self.assertFalse(Path(w["database"]).exists())


if __name__ == "__main__":
    unittest.main()
