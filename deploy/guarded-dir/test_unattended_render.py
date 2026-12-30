"""Check all default-off unattended daemons using one rendered fixture."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]


class UnattendedConfiguration(unittest.TestCase):
    def test_zero_allocation_writer_and_host_pools(self):
        self.check_layout(2)

    def test_two_repositories_on_each_physical_host(self):
        self.check_layout(4)

    def check_layout(self, count):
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
                   "./cmd/capacity-dir-lane-birth", "./cmd/capacity-ledger", "./cmd/capacity-retirement-custodian", "./cmd/capacity-tier1-writer", "./cmd/capacity-gateway",
                   "./deploy/guarded-dir/renderdisposable")
            invoke(bins / "renderdisposable", "--out", rendered, "--templates",
                   REPO / "deploy" / "guarded-dir" / "config", "--expected-revision", "a" * 40,
                   *(["--four-routes"] if count == 4 else []))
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
            self.assertEqual(len(allowed), count)
            self.assertEqual(len(set(w["dir_lane_provisioners"])), count)
            self.assertEqual(len(w["guarded_dir"]), count)
            jobs = w["guarded_dir_jobs"]
            writer_reader = json.loads(Path(jobs["github_config"]).read_text())
            expected_repositories = {
                (s["repository_id"], s["repository_numeric_id"])
                for s in (entry["initial_commissioning"]["scope"] for entry in w["guarded_dir"])
            }
            self.assertEqual(len(expected_repositories), 2)
            self.assertEqual({(p["garm_id"], p["github_id"]) for p in jobs["repositories"]}, expected_repositories)
            self.assertEqual(len(jobs["repositories"]), 2)
            self.assertEqual(Path(writer_reader["github_token_file"]).stat().st_mode & 0o777, 0o600)
            altered = json.loads(writer.read_text())
            altered["guarded_dir_jobs"]["repositories"][0]["github_id"] += 1
            wrong_pin = rendered / "wrong-repository-pin.json"
            wrong_pin.write_text(json.dumps(altered))
            wrong_pin.chmod(0o600)
            result = subprocess.run([bins / "capacity-tier1-writer", "serve", "--allow-experimental-tier1-writer",
                                     "--allow-experimental-guarded-dir-writer", "--check-config", "--config", wrong_pin],
                                    cwd=REPO, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            for field in ("commission", "workflows", "inventory", "provisioner", "reuse"):
                altered = json.loads(writer.read_text())
                entry = altered["guarded_dir"][0]
                if field == "commission":
                    entry["initial_commissioning"]["endpoint"] = "invalid"
                elif field == "workflows":
                    entry["provider"]["allowed_workflow_ids"] *= 2
                elif field == "inventory":
                    host = entry["route"]["allocation"]["host"]
                    altered["guarded_dir_inventory"][host]["host_identity_sha256"] = "0" * 64
                elif field == "provisioner":
                    altered["dir_lane_provisioners"] = ["a" * 64]
                else:
                    entry["reader_tls"] = entry["lease_tls"]
                wrong_pin.write_text(json.dumps(altered))
                result = subprocess.run([bins / "capacity-tier1-writer", "serve", "--allow-experimental-tier1-writer",
                                         "--allow-experimental-guarded-dir-writer", "--check-config", "--config", wrong_pin],
                                        cwd=REPO, capture_output=True, timeout=30)
                self.assertNotEqual(result.returncode, 0, field)
                self.assertNotIn(str(rendered).encode(), result.stderr)
            route_paths = {}
            if count == 4:
                routes = json.loads((rendered / "four-pool-routes.json").read_text())
                route_paths = {r["pool_id"]: Path(r["lane_config"]) for r in routes}
                self.assertEqual(set(route_paths), set(allowed))
                self.assertEqual(len({(r["physical_host"], r["repository_id"]) for r in routes}), 4)
                self.assertEqual(len({r["physical_host"] for r in routes}), 2)
                self.assertEqual(len({r["repository_id"] for r in routes}), 2)
            self.assertEqual(len(w["guarded_dir_inventory"]), 2)
            for name, reader in w["guarded_dir_inventory"].items():
                material = rendered / "hosts" / name / "roles" / "inventory" / "inventory-lanes.json"
                invoke(bins / "capacity-dir-lane-birth", "inventory-check", material)
                physical = json.loads(material.read_text())
                self.assertFalse(physical["enable_inventory"])
                self.assertEqual(physical["host_identity_sha256"], reader["host_identity_sha256"])
                self.assertEqual(physical["host"], reader["host"])
                self.assertEqual(len(physical["routes"]), count // 2)
                self.assertNotEqual(reader["tls"]["key"], physical["server_tls"]["key"])
            fingerprints, devices, states = {}, {}, {}
            for template in w["guarded_dir"]:
                a = template["route"]["allocation"]
                self.assertTrue(template["lane_template_only"])
                self.assertNotIn("request_key", a)
                self.assertNotIn("id", a)
                self.assertGreater(template["route"]["policy_generation"], 0)
                self.assertNotIn("exclusion_policy_sha256", template["route"])
                prospective_pin = template["intake_authority"]["continuity_authority"]["pin"]
                self.assertNotIn("lease_id", prospective_pin)
                self.assertNotIn("enforcement_sha256", prospective_pin)
                path = route_paths.get(a["garm_pool_id"], rendered / "hosts" / a["host"] / "lane-provisioner.json")
                invoke(bins / "capacity-dir-lane-provisioner", "check", path)
                c = json.loads(path.read_text())
                for host in c["lane"]["hosts"]:
                    self.assertTrue(host["require_generation_policy"])
                    self.assertNotIn("exclusion_policy_sha256", host)
                lane_reader = c["demand_garm"]["github"]
                self.assertEqual(writer_reader["github_endpoint"], lane_reader["endpoint"])
                self.assertEqual(writer_reader["github_authority"], lane_reader["authority"])
                self.assertEqual(Path(writer_reader["github_ca_file"]).read_bytes(), Path(lane_reader["tls"]["ca"]).read_bytes())
                self.assertEqual({(r["GarmID"], r["Owner"], r["Name"]) for r in writer_reader["repositories"]},
                                 {(r["garm_id"], r["owner"], r["name"]) for r in lane_reader["repositories"]})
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
                for role, actor, cfg_name, field in (
                    ("native", "owner", "owner-lanes.json", "keeper"),
                    ("storage", "storage", "custody-lanes.json", "anchor"),
                ):
                    keeper_file = path.parent / "roles" / (role + "-keeper") / "keeper-lanes.json"
                    invoke(bins / "capacity-retirement-custodian", "check", keeper_file)
                    keeper = json.loads(keeper_file.read_text())
                    caller = json.loads((path.parent / "roles" / actor / cfg_name).read_text())
                    self.assertEqual(keeper["binding"], caller[field]["binding"])
                    self.assertEqual(keeper["generations"]["source"]["writer_public_key"], b["writer"]["public_key"])
                    self.assertEqual(keeper["generations"]["role"], role)
                    self.assertEqual("https://" + keeper["listen"], caller[field]["endpoint"])
                    self.assertNotEqual(keeper["owner_spki_sha256"], keeper["reader_spki_sha256"])
                    self.assertEqual(keeper["owner_generation"], host["allocation"]["owner_incarnation"])
                    if role == "native":
                        self.assertEqual(keeper["binding"]["scope"], host["allocation"]["owner_scope_sha256"])
                self.assertEqual(b["onboarding_sha256"], host["onboarding_sha256"])
                roles = path.parent / "roles"

                def role(name, filename):
                    return json.loads((roles / name / filename).read_text())

                def spki(credentials, root=None):
                    def installed(name):
                        p = Path(credentials[name])
                        if root is not None:
                            return root / p.relative_to("/")
                        return p
                    cert = installed("certificate")
                    invoke("openssl", "verify", "-CAfile", installed("ca"), cert)
                    pub = subprocess.check_output(["openssl", "x509", "-in", cert, "-pubkey", "-noout"])
                    cert_key = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub)
                    private_key = subprocess.check_output(["openssl", "pkey", "-in", installed("key"),
                                                           "-pubout", "-outform", "DER"])
                    self.assertEqual(cert_key, private_key)
                    return hashlib.sha256(cert_key).hexdigest()

                fence = role("fence", "fence-lanes.json")
                owner = role("owner", "owner-lanes.json")
                storage = role("storage", "custody-lanes.json")
                intake = role("intake", "intake-lanes.json")
                exclusion = role("exclusion", "exclusion-lanes.json")
                egress = role("egress", "egress-lanes.json")
                egress_root = roles / "egress" / "rootfs"
                prospective = template["initial_commissioning"]
                recipe_path = path.parent / "prepare-dir-birth.json"
                invoke(bins / "capacity-ledger", "prepare-dir-birth-scope", "--check-config", "--config", recipe_path)
                recipe = json.loads(recipe_path.read_text())
                self.assertEqual(recipe["host"], prospective)
                self.assertEqual(recipe["request"]["Authority"], scopes[a["garm_pool_id"]])
                actual = recipe["request"]["Execution"]
                gw_pool = g["pools"][a["garm_pool_id"]]
                for field in ["image", "flavor", "profiles", "arch", "type"]:
                    self.assertEqual(actual[field], gw_pool[field])
                self.assertEqual(actual["fingerprint"], gw_pool["image_fingerprint"])
                self.assertEqual(recipe["policy"]["domain_id"], prospective["scope"]["domain_id"])
                host_comm = b["initial_commissioning"]
                self.assertEqual(prospective["endpoint"], "https://" + host_comm["listen"])
                self.assertEqual(prospective["server_spki_sha256"], spki(host_comm["server_tls"]))
                scope = prospective["scope"]
                if count == 4:
                    self.assertTrue(host["pool_scoped"] and b["pool_scoped"])
                    for k in ("domain_id", "policy_digest", "native_server_key", "owner_incarnation",
                              "owner_scope_sha256", "owner_client_leaf", "owner_server_leaf",
                              "birth_client_leaf", "first_request_key"):
                        fingerprints.setdefault(k, set()).add(scope[k])
                    host_identity = (scope["host_identity_sha256"], scope["onboarding_sha256"],
                                     b["device_registry"], host["allocation"]["loop_reservation_dir"])
                    prior = devices.setdefault(a["host"], host_identity)
                    self.assertEqual(prior, host_identity)
                    for k, value in (("fence_journal", fence["journal"]), ("fence_head", fence["head_store"]),
                                     ("intake", intake["anchor_journal"]), ("owner", owner["domain_dir"]),
                                     ("lane", c["lane_root"]), ("birth", b["state_directory"])):
                        states.setdefault(k, set()).add(value)
                self.assertNotEqual(scope["owner_client_leaf"], scope["birth_client_leaf"])
                self.assertIn(scope["birth_client_leaf"], w["dir_lane_provisioners"])
                def leaf_hash(tls_config):
                    der = subprocess.check_output(["openssl", "x509", "-in", tls_config["certificate"], "-outform", "DER"])
                    return hashlib.sha256(der).hexdigest()
                self.assertEqual(leaf_hash(c["writer"]["tls"]), scope["birth_client_leaf"])
                self.assertEqual(leaf_hash(b["writer"]["tls"]), scope["birth_client_leaf"])
                self.assertEqual(host_comm["observer_leaf"], leaf_hash(prospective["tls"]))
                self.assertEqual(scope["host"], a["host"])
                self.assertEqual(scope["pool_id"], a["garm_pool_id"])
                self.assertEqual(scope["repository_numeric_id"], template["repository_numeric_id"])
                self.assertEqual(scope["host_identity_sha256"], host_comm["host_identity_sha256"])
                self.assertEqual(scope["native_server_key"], b["storage"]["native_server_key"])
                self.assertEqual(scope["first_request_key"], fence["generation_import"]["scope"]["request_key"])
                self.assertNotIn(host_comm["server_tls"]["key"], json.dumps(c))
                self.assertNotIn(b["base_key_file"], json.dumps(prospective))
                self.assertEqual(b["fence"]["server_spki_sha256"], spki(fence["server_tls"]))
                self.assertEqual(spki(b["fence"]["tls"]), fence["promoter_spki_sha256"])
                for role_doc, role_root in [(owner, None), (storage, None), (intake, None),
                                             (exclusion, None), (egress, egress_root)]:
                    source = role_doc["generation_source"]
                    self.assertEqual(source["handoff_directory"], b["handoff_directory"])
                    self.assertEqual(source["host"], a["host"])
                    self.assertEqual(source["pool"], a["garm_pool_id"])
                    self.assertEqual(source["repository_id"], a["repository_id"])
                    self.assertEqual(source["group_id"], a["group_id"])
                    self.assertEqual(source["writer_public_key"], b["writer"]["public_key"])
                    self.assertEqual(source["fence_endpoint"], "https://" + fence["listen"])
                    self.assertEqual(source["fence_server_spki_sha256"], b["fence"]["server_spki_sha256"])
                    pin = spki(source["fence_tls"], role_root)
                    permitted = [fence["owner_spki_sha256"]] if role_doc is owner else fence["additional_reader_spki_sha256"]
                    self.assertIn(pin, permitted)
                    self.assertNotEqual(pin, fence["promoter_spki_sha256"])
                shared = template["generation_continuity"]
                self.assertEqual(shared, owner["generation_continuity"])
                self.assertEqual(shared, intake["generation_continuity"])
                self.assertEqual(shared["capsule_enrollment"], egress["enrollment"])
                self.assertNotIn("allocation", egress["enrollment"])
                self.assertNotIn("allocation", owner)
                self.assertNotIn("allocation", storage["enrollment"])
                self.assertEqual(spki(owner["capsule_attachment"]["tls"]), egress["native_owner"]["owner_spki_sha256"])
                self.assertEqual(spki(owner["custodian_tls"]), storage["owner_client_spki_sha256"])
                self.assertEqual(spki(owner["exclusion_tls"]), exclusion["owner_client_spki_sha256"])
                self.assertEqual(spki(intake["capsule_relay"]["settlement"]["tls"]),
                                 egress["native_owner"]["settlement_reader_spki_sha256"])
                self.assertEqual(spki(egress["relay_client_tls"], egress_root), intake["capsule_relay"]["guardian_spki_sha256"])
                self.assertEqual(spki(egress["proof_tls"], egress_root), intake["continuity_authority"]["server_spki_sha256"])
                self.assertEqual(egress["stock_spki_sha256"], c["demand_garm"]["proxy_server_key_pin"])
                spki(egress["stock_tls"], egress_root)
                spki(c["demand_garm"]["tls"])
                manifest = egress_root / Path(egress["enrollment"]["runtime_manifest"]).relative_to("/")
                self.assertEqual(hashlib.sha256(manifest.read_bytes()).hexdigest(),
                                 egress["enrollment"]["runtime_manifest_sha256"])
                self.assertNotIn(b["fence"]["tls"]["key"], json.dumps(c))
                self.assertEqual(a, {k: host["allocation"][k] for k in a})
                self.assertEqual(host["owner_endpoint"], template["owner_endpoint"])
                self.assertEqual(host["lease_endpoint"], template["custodian_endpoint"])
                self.assertEqual(host["lease_server_key_sha256"], template["custodian_spki_sha256"])
                self.assertEqual(host["allowed_workflow_ids"], template["provider"]["allowed_workflow_ids"])
                self.assertEqual(c["lane"]["repository_ids"][str(template["repository_numeric_id"])],
                                 a["repository_id"])
                self.assertEqual(a["host"], g["pools"][a["garm_pool_id"]]["host"])
            for values in [*fingerprints.values(), *states.values()]:
                self.assertEqual(len(values), count)
            self.assertFalse(Path(w["database"]).exists())


if __name__ == "__main__":
    unittest.main()
