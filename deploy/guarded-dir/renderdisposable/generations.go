package main

import (
	"encoding/json"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirphysicalinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"os"
	"path/filepath"
)

func readGenerationDoc(path string) map[string]any {
	var v map[string]any
	strictDecodeJSON(path, &v)
	return v
}
func writeGenerationDoc(path string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fatal(err)
	}
	writePrivateFile(path, append(raw, '\n'))
}

// These default-off service configurations reference exact fixture identities
// and contain zero physical enrollments. Qualification separately installs
// site paths, protected accounts, independent devices and measured binaries.
func (r *renderer) renderLaneGenerationServices() {
	writerPath := filepath.Join(r.out, "tier1-writer-lanes.json")
	writer := readGenerationDoc(writerPath)
	entries := writer["guarded_dir"].([]any)
	var birthLeaves []string
	inventoryServers := map[string]map[string]any{}
	inventoryClients := map[string]dirinventory.ClientConfig{}
	gateway := readGenerationDoc(filepath.Join(r.out, "gateway-lanes.json"))
	stockRead := gateway["garm"].(map[string]any)
	authorities := map[string]admission.StockProviderAuthority{}
	for _, v := range gateway["stock_provider_scopes"].([]any) {
		var authority admission.StockProviderAuthority
		raw, err := json.Marshal(v)
		if err != nil || json.Unmarshal(raw, &authority) != nil {
			fatal(fmt.Errorf("decode gateway stock scope"))
		}
		authorities[authority.PoolID] = authority
	}
	for i, name := range r.order {
		h := r.hosts[name]
		a := h.allocation
		dir := filepath.Join(r.out, "hosts", name)
		peers := h.peers
		roleDir := func(role string) string { return filepath.Join(dir, "roles", role) }
		files := func(role, id string, ca, leaf *certMaterial) securefiles.TLSFiles {
			base := filepath.Join(roleDir(role), id)
			out := securefiles.TLSFiles{CA: base + "-ca.pem", Certificate: base + ".pem", Key: base + ".key"}
			ca.writeCA(out.CA)
			leaf.writeCert(out.Certificate)
			leaf.writeKey(out.Key)
			if role == "egress" {
				root := "/etc/garm-dir-egress-authority/"
				installed := securefiles.TLSFiles{CA: root + id + "-ca.pem", Certificate: root + id + ".pem", Key: root + id + ".key"}
				// The egress binary permits only this installed prefix.
				base := filepath.Join(roleDir(role), "rootfs")
				ca.writeCA(filepath.Join(base, installed.CA))
				leaf.writeCert(filepath.Join(base, installed.Certificate))
				leaf.writeKey(filepath.Join(base, installed.Key))
				return installed
			}
			return out
		}
		ip := fmt.Sprintf("127.0.0.%d", i+1)
		addr := func(port int) string { return fmt.Sprintf("%s:%d", ip, port) }
		url := func(port int) string { return "https://" + addr(port) }
		writerEntry := entries[i].(map[string]any)
		writerIntake := writerEntry["intake_authority"].(map[string]any)
		writerContinuity := writerIntake["continuity_authority"].(map[string]any)
		writerIntake["endpoint"] = url(9447)
		writerContinuity["endpoint"] = url(9449)
		writerContinuityPin := writerContinuity["pin"].(map[string]any)
		delete(writerContinuityPin, "lease_id")
		delete(writerContinuityPin, "enforcement_sha256")
		delete(writerEntry["route"].(map[string]any), "exclusion_policy_sha256")
		writerEntry["generation_fence"].(map[string]any)["endpoint"] = url(9445)
		makeLeaf := func(ca, role string, server bool) *certMaterial { return issueLeaf(peers[ca], role+"-"+name, server) }
		fenceOwner := makeLeaf("fence-ca", "native-owner", false)
		handoff := filepath.Join(dir, "generation-handoff")
		readers := []string{}
		sources := map[string]dircustody.GenerationSource{}
		writerKey := h.values["<64-HEX-WRITER-ED25519-PUB>"]
		for _, role := range []string{"owner", "storage", "exclusion", "intake", "egress", "native-keeper", "storage-keeper", "inventory"} {
			leaf := fenceOwner
			if role != "owner" {
				leaf = makeLeaf("fence-ca", role, false)
				readers = append(readers, spkiPin(leaf))
			}
			sources[role] = dircustody.GenerationSource{WriterPublicKey: writerKey, HandoffDirectory: handoff, Controller: a.Controller, GroupID: a.GroupID, RepositoryID: a.RepositoryID, Pool: a.GARMPoolID, Host: a.Host, FenceEndpoint: url(9445), FenceServerSPKI: spkiPin(peers["fence-server"]), FenceTLS: files(role, "fence", peers["fence-ca"], leaf)}
		}
		original := laneprovision.LaneKey{Controller: a.Controller, GroupID: a.GroupID, Host: a.Host, Epoch: 1}
		if r.fourRoutes {
			original.Pool = a.GARMPoolID
		}
		fence := readGenerationDoc(h.files["fence"])
		r.scopeStatePaths(h, fence, "journal", "head_store", "state_directory")
		delete(fence, "initial_allocation")
		delete(fence, "pinned_head")
		fence["generation_import"] = map[string]any{"handoff_directory": handoff, "service_uid": 65510 + i, "scope": dirfence.ScopeEnrollment{Controller: a.Controller, Host: a.Host, Repository: a.RepositoryID, Group: a.GroupID, Pool: a.GARMPoolID, RequestKey: original.AllocationID(), Domain: a.DomainID, NativeServerKey: a.NativeServerKey, OwnerIncarnation: a.OwnerIncarnation, OwnerScope: a.OwnerScopeSHA256, PolicyDigest: a.PolicyDigest}}
		fence["writer_enrollment_holds"] = true
		fence["listen"] = addr(9445)
		fence["server_tls"] = files("fence", "server", peers["fence-ca"], peers["fence-server"])
		fence["additional_reader_spki_sha256"] = readers
		fence["owner_spki_sha256"] = spkiPin(fenceOwner)
		writeGenerationDoc(filepath.Join(roleDir("fence"), "fence-lanes.json"), fence)
		// Dedicated stock, relay and guardian identities cannot be exchanged.
		proofBroker := makeLeaf("proof-ca", "intake-proof", false)
		attachCA := issueCA("capsule-attachment-" + name)
		attachSrv := issueLeaf(attachCA, "capsule-"+name, true)
		attachOwner := issueLeaf(attachCA, "owner-"+name, false)
		settlement := issueLeaf(attachCA, "settlement-"+name, false)
		relayCA := issueCA("capsule-relay-" + name)
		relaySrv := issueLeaf(relayCA, "relay-"+name, true)
		relayGuardian := issueLeaf(relayCA, "guardian-"+name, false)
		intakeOwner := makeLeaf("intake-ca", "owner-intake", false)
		exclusionOwner := makeLeaf("exclusion-ca", "owner-exclusion", false)
		exclusionReader := makeLeaf("exclusion-ca", "observer-exclusion", false)
		stock := makeLeaf("stock-ca", "capsule-stock", false)
		guardian := readGenerationDoc(h.files["egress"])
		capsule := guardian["enrollment"].(map[string]any)
		delete(capsule, "allocation")
		delete(capsule, "paths")
		delete(capsule, "lease_id")
		delete(capsule, "storage_platform")
		capsule["relay_address"] = addr(9451)
		capsule["relay_spki_sha256"] = spkiPin(relaySrv)
		capsule["generation_fence_endpoint"] = url(9445)
		capsule["generation_fence_spki_sha256"] = spkiPin(peers["fence-server"])
		slice := "garmcapsule" + h.suffix + ".slice"
		capsuleHost := capsule["capsule"].(map[string]any)
		capsuleHost["daemon_slice"] = slice
		capsuleHost["native_hostname"] = name
		capsuleHost["apparmor_profile"] = h.platform.DaemonAppArmorProfile
		guardian["generation_source"] = sources["egress"]
		guardian["proof_listen"] = addr(9449)
		guardian["proof_tls"] = files("egress", "proof-server", peers["proof-ca"], peers["proof-server"])
		guardian["broker_reader_spki_sha256"] = spkiPin(proofBroker)
		guardian["writer_reader_spki_sha256"] = spkiPin(peers["proof-writer"])
		guardian["native_owner"] = map[string]any{"listen": addr(9450), "tls": files("egress", "attachment-server", attachCA, attachSrv), "owner_spki_sha256": spkiPin(attachOwner), "settlement_reader_spki_sha256": spkiPin(settlement)}
		guardian["relay_client_tls"] = files("egress", "relay", relayCA, relayGuardian)
		guardian["generation_fence_tls"] = sources["egress"].FenceTLS
		guardian["stock_tls"] = files("egress", "stock", peers["stock-ca"], stock)
		guardian["stock_endpoint"] = "https://127.0.0.1:9430"
		guardian["stock_spki_sha256"] = spkiPin(peers["stock-server"])
		guardian["stock_provider"] = "disposable-guarded-dir"
		egressSeed := "/etc/garm-dir-egress-authority/continuity.seed"
		seed, err := os.ReadFile(filepath.Join(roleDir("continuity"), "signer.seed"))
		if err != nil {
			fatal(err)
		}
		writePrivateFile(filepath.Join(roleDir("egress"), "rootfs", egressSeed), seed)
		guardian["signer_seed_file"] = egressSeed
		continuity := map[string]any{"capsule_enrollment": capsule, "guardian_public_key_hex": h.values["<64-HEX-EGRESS-AUTHORITY-ED25519-PUB>"]}
		writerEntry["generation_continuity"] = continuity
		writeGenerationDoc(filepath.Join(roleDir("egress"), "egress-lanes.json"), guardian)
		intake := readGenerationDoc(h.files["intake"])
		r.scopeStatePaths(h, intake, "state_directory", "anchor_journal")
		intake["generation_source"] = sources["intake"]
		intake["generation_continuity"] = continuity
		intake["authority_listen"] = addr(9447)
		intake["authority_tls"] = files("intake", "server", peers["intake-ca"], peers["intake-server"])
		intake["owner_spki_sha256"] = spkiPin(intakeOwner)
		intake["capsule_relay"] = map[string]any{"listen": addr(9451), "tls": files("intake", "relay-server", relayCA, relaySrv), "guardian_spki_sha256": spkiPin(relayGuardian), "settlement": map[string]any{"endpoint": url(9450), "server_spki_sha256": spkiPin(attachSrv), "tls": files("intake", "settlement", attachCA, settlement)}}
		ic := intake["continuity_authority"].(map[string]any)
		ic["endpoint"] = url(9449)
		ic["server_spki_sha256"] = spkiPin(peers["proof-server"])
		ic["tls"] = files("intake", "proof", peers["proof-ca"], proofBroker)
		intake["intake_signing_seed_file"] = filepath.Join(roleDir("intake"), "signer.seed")
		enroll := intake["enrollment"].(map[string]any)
		delete(enroll, "allocation")
		delete(enroll, "paths")
		delete(enroll, "mediation_ca_sha256")
		delete(intake, "mediation_ca_cert_file")
		delete(intake, "mediation_ca_key_file")
		writeGenerationDoc(filepath.Join(roleDir("intake"), "intake-lanes.json"), intake)
		owner := readGenerationDoc(h.files["owner"])
		r.scopeStatePaths(h, owner, "domain_dir")
		owner["generation_source"] = sources["owner"]
		owner["generation_continuity"] = continuity
		owner["listen"] = addr(9443)
		owner["server_tls"] = files("owner", "server", peers["owner-ca"], peers["owner-server"])
		owner["capsule_attachment"] = map[string]any{"endpoint": url(9450), "server_spki_sha256": spkiPin(attachSrv), "tls": files("owner", "capsule", attachCA, attachOwner)}
		owner["fence_endpoint"] = url(9445)
		owner["fence_tls"] = sources["owner"].FenceTLS
		owner["custodian_endpoint"] = url(9444)
		owner["custodian_tls"] = files("owner", "custody", peers["custody-ca"], peers["custody-owner"])
		owner["exclusion_endpoint"] = url(9446)
		owner["exclusion_tls"] = files("owner", "exclusion", peers["exclusion-ca"], exclusionOwner)
		owner["writer_tls"] = files("owner", "writer", r.writerCA, peers["writer-client"])
		oi := owner["intake_authority"].(map[string]any)
		oi["endpoint"] = url(9447)
		oi["tls"] = files("owner", "intake", peers["intake-ca"], intakeOwner)
		owner["owner_receipt_seed_file"] = filepath.Join(roleDir("owner-receipt"), "signer.seed")
		delete(owner, "allocation")
		delete(owner, "paths")
		delete(owner, "platform_enforcement")
		custody := readGenerationDoc(h.files["custodian"])
		r.scopeStatePaths(h, custody, "journal_directory")
		custody["generation_source"] = sources["storage"]
		custody["listen"] = addr(9444)
		custody["server_tls"] = files("storage", "server", peers["custody-ca"], peers["custody-server"])
		custody["owner_client_spki_sha256"] = spkiPin(peers["custody-owner"])
		inventoryCustody := makeLeaf("custody-ca", "inventory-custody-status", false)
		custody["inventory_reader_spki_sha256"] = spkiPin(inventoryCustody)
		custody["reader_client_spki_sha256"] = spkiPin(peers["custody-reader"])
		custody["lease_client_spki_sha256"] = spkiPin(peers["custody-lease"])
		custody["storage_receipt_seed_file"] = filepath.Join(roleDir("storage-receipt"), "signer.seed")
		ce := custody["enrollment"].(map[string]any)
		delete(ce, "allocation")
		delete(ce, "paths")
		delete(custody, "platform_enforcement")
		ex := readGenerationDoc(h.files["exclusion"])
		r.scopeStatePaths(h, ex, "journal_directory")
		ex["generation_source"] = sources["exclusion"]
		ex["listen"] = addr(9446)
		ex["server_tls"] = files("exclusion", "server", peers["exclusion-ca"], peers["exclusion-server"])
		ex["owner_client_spki_sha256"] = spkiPin(exclusionOwner)
		ex["reader_client_spki_sha256"] = spkiPin(exclusionReader)
		ex["fence_endpoint"] = url(9445)
		ex["fence_tls"] = sources["exclusion"].FenceTLS
		ex["enforcer_signing_seed_file"] = filepath.Join(roleDir("enforcer"), "signer.seed")
		ee := ex["enrollment"].(map[string]any)
		delete(ee, "allocation")
		delete(ee, "paths")
		delete(ex, "platform_enforcement")
		writeGenerationDoc(filepath.Join(roleDir("exclusion"), "exclusion-lanes.json"), ex)
		birthPath := filepath.Join(dir, "platform", "birth.json")
		birth := readGenerationDoc(birthPath)
		birth["writer"].(map[string]any)["public_key"] = writerKey
		birthClient := issueLeaf(r.writerCA, "first-birth-"+name, false)
		birthLeaf := sha256Hex(birthClient.cert.Raw)
		birthLeaves = append(birthLeaves, birthLeaf)
		birth["writer"].(map[string]any)["tls"] = files("platform", "birth-writer", r.writerCA, birthClient)
		lanePath := filepath.Join(dir, "lane-provisioner.json")
		lane := readGenerationDoc(lanePath)
		lane["writer"].(map[string]any)["tls"] = files("provisioner", "birth-writer", r.writerCA, birthClient)
		for _, raw := range lane["lane"].(map[string]any)["hosts"].([]any) {
			host := raw.(map[string]any)
			host["require_generation_policy"] = true
			delete(host, "exclusion_policy_sha256")
		}
		writeGenerationDoc(lanePath, lane)
		if i == 0 {
			writeGenerationDoc(filepath.Join(r.out, "lane-provisioner.json"), lane)
		}

		originalRollout := writer["guarded_dir_rollout"].(map[string]any)["admitted_hosts"].(map[string]any)[a.Host].(map[string]any)
		originalRollout["host_mode"] = dircustody.HostModeDedicated
		originalRollout["onboarding_config_sha256"] = birth["onboarding_sha256"]

		commissionCA := issueCA("birth-commission-" + name)
		commissionServer := issueLeaf(commissionCA, "commission-"+name, true)
		observer := issueLeaf(commissionCA, "commission-observer-"+name, false)
		machine := deterministicHex32("disposable-machine-id", a.Host)
		scope := dircommission.Scope{Controller: a.Controller, Host: a.Host, GroupID: a.GroupID, RepositoryID: a.RepositoryID, RepositoryNumericID: h.repoNumericID, PoolID: a.GARMPoolID, DomainID: a.DomainID, PolicyDigest: a.PolicyDigest, OwnerIncarnation: a.OwnerIncarnation, OwnerScopeSHA256: a.OwnerScopeSHA256, NativeServerKey: a.NativeServerKey, OwnerClientLeaf: sha256Hex(peers["writer-client"].cert.Raw), OwnerServerLeaf: sha256Hex(peers["owner-server"].cert.Raw), BirthClientLeaf: birthLeaf, RequestKey: original.AllocationID(), HostIdentitySHA256: machine, OnboardingSHA256: birth["onboarding_sha256"].(string)}
		birth["initial_commissioning"] = map[string]any{"listen": addr(9455), "server_tls": files("platform", "commission-server", commissionCA, commissionServer), "observer_leaf": sha256Hex(observer.cert.Raw), "host_identity_sha256": machine, "future_owner_client_leaf": scope.OwnerClientLeaf, "future_owner_server_leaf": scope.OwnerServerLeaf, "birth_client_leaf": birthLeaf}
		reader := dircommission.ReaderConfig{Endpoint: url(9455), ServerSPKI: spkiPin(commissionServer), TLS: files("commission-observer", "read-only", commissionCA, observer), Scope: scope}
		writerEntry["initial_commissioning"] = reader
		writeGenerationDoc(filepath.Join(dir, "prospective-enrollment.json"), reader)
		approved := h.policy.Pools[a.GARMPoolID]
		request := admission.BrokerPoolProfileRequest{SizeProfile: "small", Authority: authorities[a.GARMPoolID], Execution: admission.ExecutionImage{Controller: a.Controller, Flavor: approved.Flavor, Image: approved.Image, Fingerprint: approved.Fingerprint, Profiles: approved.ExpectedProfiles, Type: approved.Type, Arch: approved.Arch}}
		prepare := map[string]any{"host": reader, "policy": h.policy, "request": request, "stock": map[string]any{"endpoint": stockRead["endpoint"], "server_spki_sha256": stockRead["proxy_server_key_pin"], "tls": stockRead["tls"]}}
		writeGenerationDoc(filepath.Join(dir, "prepare-dir-birth.json"), prepare)

		inventory := inventoryServers[a.Host]
		if inventory == nil {
			ca := issueCA("physical-inventory-" + a.Host)
			server := issueLeaf(ca, "inventory-server-"+a.Host, true)
			client := issueLeaf(ca, "writer-inventory-"+a.Host, false)
			inventory = map[string]any{"enable_inventory": false, "listen": addr(9457), "host": a.Host, "host_identity_sha256": machine,
				"reader_leaf": sha256Hex(client.cert.Raw), "server_tls": files("inventory", "server", ca, server),
				"system_services": []dirphysicalinventory.ProcessPolicy{{Cgroup: "/init.scope", Executable: "/usr/lib/systemd/systemd", SHA256: deterministicHex32("disposable-systemd", a.Host)}},
				"routes":          []any{}}
			inventoryServers[a.Host] = inventory
			inventoryClients[a.Host] = dirinventory.ClientConfig{Endpoint: url(9457), ServerSPKI: spkiPin(server), Host: a.Host, HostIdentitySHA256: machine, TLS: files("writer-inventory", "reader", ca, client)}
		}
		inventory["routes"] = append(inventory["routes"].([]any), map[string]any{"owner_journal": owner["domain_dir"], "owner_public_key": custody["owner_receipt_public_key_hex"], "custody_status": map[string]any{"endpoint": url(9444), "server_spki_sha256": spkiPin(peers["custody-server"]), "tls": files("inventory", "custody-status", peers["custody-ca"], inventoryCustody)}, "birth_config": birthPath, "generation_source": sources["inventory"], "lxc_version": capsule["lxc_version"]})

		platform := birth["storage_platform"].(map[string]any)
		platform["daemon_device_pin"] = map[string]any{"cgroup_path": "/sys/fs/cgroup/" + slice}
		writeGenerationDoc(birthPath, birth)
		// The native owner and physical storage custodian each retain a separate
		// keeper authority, with a distinct TLS CA, mutation client and reader.
		for _, k := range []struct {
			role, actor, clientConfig, clientTLS, clientPin string
			port                                            int
			doc                                             map[string]any
			initial                                         any
		}{
			{"native", "owner", "keeper", "keeper_tls", "keeper_owner_spki_sha256", 9453, owner, owner["initial_keeper_head"]},
			{"storage", "storage", "anchor", "anchor_tls", "anchor_client_spki_sha256", 9454, custody, ce["initial_head"]},
		} {
			name := k.role + "-keeper"
			ca := issueCA(name + "-" + a.Host)
			server := issueLeaf(ca, "server-"+name, true)
			client := issueLeaf(ca, k.actor+"-"+name, false)
			reader := issueLeaf(ca, "reader-"+name, false)
			endpoint := k.doc[k.clientConfig].(map[string]any)
			if k.role == "native" {
				endpoint["binding"].(map[string]any)["scope"] = a.OwnerScopeSHA256
			}
			endpoint["endpoint"] = url(k.port)
			endpoint["custodian_spki_sha256"] = spkiPin(server)
			k.doc[k.clientTLS] = files(k.actor, "keeper-client", ca, client)
			k.doc[k.clientPin] = spkiPin(client)
			files(name+"-reader", "receipts", ca, reader)
			keeper := map[string]any{"generations": map[string]any{"source": sources[name], "role": k.role}, "listen": addr(k.port),
				"journal":           filepath.Join("/var/lib/garm-"+name, "journal", "retirement.db"),
				"head_store":        filepath.Join("/var/lib/garm-"+name+"-head", "retirement-head.db"),
				"receipt_directory": filepath.Join("/var/lib/garm-"+name, "receipts"),
				"binding":           endpoint["binding"], "pinned_head": k.initial, "owner_generation": a.OwnerIncarnation,
				"owner_spki_sha256": spkiPin(client), "reader_spki_sha256": spkiPin(reader),
				"head_authority": deterministicHex32(a.Host, name, "head-authority"), "head_lineage": deterministicHex32(a.Host, name, "head-lineage"), "tls": files(name, "server", ca, server)}
			if r.fourRoutes {
				r.scopeStatePaths(h, keeper, "journal", "head_store", "receipt_directory")
				keeper["head_authority"] = deterministicHex32(h.poolUUID, name, "head-authority")
				keeper["head_lineage"] = deterministicHex32(h.poolUUID, name, "head-lineage")
			}
			writeGenerationDoc(filepath.Join(roleDir(name), "keeper-lanes.json"), keeper)
		}
		writeGenerationDoc(filepath.Join(roleDir("owner"), "owner-lanes.json"), owner)
		writeGenerationDoc(filepath.Join(roleDir("storage"), "custody-lanes.json"), custody)
	}
	for physical, config := range inventoryServers {
		writeGenerationDoc(filepath.Join(r.out, "hosts", physical, "roles", "inventory", "inventory-lanes.json"), config)
	}
	writer["guarded_dir_inventory"] = inventoryClients
	writer["dir_lane_provisioners"] = birthLeaves
	writeGenerationDoc(writerPath, writer)
}
