//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// renderForTest renders the disposable example into a non-world-writable
// temp root so root-controlled path validation can succeed when the suite
// runs as root.
func renderForTest(t *testing.T) (string, *renderer) {
	t.Helper()
	base := os.Getenv("RENDER_DISPOSABLE_TEST_ROOT")
	if base == "" {
		base = t.TempDir()
	} else {
		base = filepath.Join(base, strings.ReplaceAll(t.Name(), "/", "_"))
		if err := os.RemoveAll(base); err != nil {
			t.Fatal(err)
		}
	}
	templates := filepath.Join("..", "config")
	r := &renderer{
		out:        base,
		templates:  templates,
		hostA:      "disposable-host-a",
		hostB:      "disposable-host-b",
		controller: uuidFrom("disposable-controller"),
		groupUUID:  uuidFrom("shared-group"),
	}
	r.render()
	return base, r
}

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc
}

func strictDecode(t *testing.T, path string, dst any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var extra any
	if err := dec.Decode(dst); err != nil || dec.Decode(&extra) != io.EOF {
		t.Fatalf("%s does not strictly decode through the real struct: %v", path, err)
	}
}

func TestRenderedTwoHostExampleDecodesThroughRealPackages(t *testing.T) {
	base, r := renderForTest(t)

	var writerDoc struct {
		Controller string `json:"controller"`
		GuardedDir []struct {
			Route struct {
				OwnerPublicKeyHex     string                       `json:"owner_public_key_hex"`
				StoragePublicKeyHex   string                       `json:"storage_public_key_hex"`
				PolicyGeneration      uint64                       `json:"policy_generation"`
				ExclusionPolicySHA256 string                       `json:"exclusion_policy_sha256"`
				Allocation            nativeidentity.DirAllocation `json:"allocation"`
			} `json:"route"`
		} `json:"guarded_dir"`
		Rollout struct {
			Mode          string `json:"mode"`
			AdmittedHosts map[string]struct {
				OnboardingConfigSHA256 string `json:"onboarding_config_sha256"`
			} `json:"admitted_hosts"`
		} `json:"guarded_dir_rollout"`
	}
	writerRaw, err := os.ReadFile(filepath.Join(base, "tier1-writer-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(writerRaw, &writerDoc); err != nil {
		t.Fatalf("writer config does not decode: %v", err)
	}
	if len(writerDoc.GuardedDir) != 2 {
		t.Fatalf("writer config must carry two guarded_dir routes, got %d", len(writerDoc.GuardedDir))
	}
	if writerDoc.Rollout.Mode != "observation_only" {
		t.Fatalf("rollout mode must stay observation_only, got %q", writerDoc.Rollout.Mode)
	}
	if len(writerDoc.Rollout.AdmittedHosts) != 2 {
		t.Fatalf("both hosts must be admitted_hosts entries, got %d", len(writerDoc.Rollout.AdmittedHosts))
	}
	seenHosts := map[string]bool{}
	for _, entry := range writerDoc.GuardedDir {
		route := entry.Route
		if route.OwnerPublicKeyHex == "" || route.StoragePublicKeyHex == "" {
			t.Fatal("writer route must pin owner_public_key_hex and storage_public_key_hex (template/decoder mismatch)")
		}
		if route.OwnerPublicKeyHex == route.StoragePublicKeyHex {
			t.Fatal("owner and storage route pins must differ")
		}
		if route.PolicyGeneration == 0 || route.ExclusionPolicySHA256 == "" {
			t.Fatal("writer route must pin policy_generation and exclusion_policy_sha256")
		}
		a := route.Allocation
		if !a.Valid() || !a.Staged() {
			t.Fatal("writer route allocation must be a valid staged allocation")
		}
		if seenHosts[a.Host] {
			t.Fatalf("duplicate guarded_dir route for host %q", a.Host)
		}
		seenHosts[a.Host] = true
		if _, ok := writerDoc.Rollout.AdmittedHosts[a.Host]; !ok {
			t.Fatalf("route host %q missing from admitted_hosts", a.Host)
		}
	}
	for host, adm := range writerDoc.Rollout.AdmittedHosts {
		if adm.OnboardingConfigSHA256 == "" {
			t.Fatalf("admitted host %q missing onboarding config digest", host)
		}
		if !seenHosts[host] {
			t.Fatalf("admitted host %q has no guarded_dir route", host)
		}
	}

	for _, name := range []string{r.hostA, r.hostB} {
		dir := filepath.Join(base, "hosts", name)

		// Owner: policy compiles and the staged allocation binds to it exactly
		// the way validateDirOwnerConfig requires.
		ownerDoc := readJSON(t, filepath.Join(dir, "dir-owner.json"))
		policyRaw, _ := json.Marshal(ownerDoc["policy"])
		var policySpec nativeapi.PolicySpec
		if err := json.Unmarshal(policyRaw, &policySpec); err != nil {
			t.Fatalf("%s owner policy: %v", name, err)
		}
		pol, err := nativeapi.NewGuardedDirPolicy(policySpec)
		if err != nil {
			t.Fatalf("%s owner policy rejected: %v", name, err)
		}
		allocRaw, _ := json.Marshal(ownerDoc["allocation"])
		var alloc nativeidentity.DirAllocation
		if err := json.Unmarshal(allocRaw, &alloc); err != nil {
			t.Fatalf("%s owner allocation: %v", name, err)
		}
		if !alloc.Valid() || !alloc.Staged() || alloc.NativeProject != "default" {
			t.Fatalf("%s owner allocation invalid", name)
		}
		pool, found := policySpec.Pools[alloc.GARMPoolID]
		if !found || pool.StoragePool != alloc.NativePool || pol.DomainID() != alloc.DomainID ||
			pol.Digest() != alloc.PolicyDigest || pol.Host() != alloc.Host || pol.Controller() != alloc.Controller {
			t.Fatalf("%s owner allocation does not bind to the guarded policy", name)
		}

		// Custodian enrollment must satisfy the real custodian admission checks.
		custodianDoc := readJSON(t, filepath.Join(dir, "dir-custodian.json"))
		enrollmentRaw, _ := json.Marshal(custodianDoc["enrollment"])
		var enrollment dircustody.Enrollment
		strictDecode(t, writeTemp(t, enrollmentRaw), &enrollment)
		if !enrollment.Allocation.Valid() || enrollment.Allocation.Digest() == "" {
			t.Fatalf("%s custodian enrollment allocation invalid", name)
		}
		if enrollment.PolicyGeneration == 0 || enrollment.PolicySHA256 == "" {
			t.Fatalf("%s custodian enrollment missing policy pins", name)
		}

		// Exclusion enrollment.
		exclusionDoc := readJSON(t, filepath.Join(dir, "dir-exclusion-authority.json"))
		exEnrollRaw, _ := json.Marshal(exclusionDoc["enrollment"])
		var exEnrollment dircustody.ExclusionEnrollment
		strictDecode(t, writeTemp(t, exEnrollRaw), &exEnrollment)
		if !exEnrollment.Valid() {
			t.Fatalf("%s exclusion enrollment rejected by ExclusionEnrollment.Valid", name)
		}

		// Intake broker enrollment.
		intakeDoc := readJSON(t, filepath.Join(dir, "dir-intake-broker.json"))
		inEnrollRaw, _ := json.Marshal(intakeDoc["enrollment"])
		var inEnrollment dirintake.BrokerEnrollment
		strictDecode(t, writeTemp(t, inEnrollRaw), &inEnrollment)
		if err := inEnrollment.Validate(); err != nil {
			t.Fatalf("%s intake enrollment rejected: %v", name, err)
		}

		// Onboarding config digest must match what the writer admits.
		var onb dircustody.OnboardingConfig
		strictDecode(t, filepath.Join(dir, "dir-onboard.json"), &onb)
		if onb.Host != name {
			t.Fatalf("onboarding host %q != %q", onb.Host, name)
		}
		if writerDoc.Rollout.AdmittedHosts[name].OnboardingConfigSHA256 != onb.Digest() {
			t.Fatalf("%s writer admitted onboarding digest does not match rendered onboarding config", name)
		}

		// Acceptance record must be canonical for readDirPublicRecord.
		acceptRaw, err := os.ReadFile(filepath.Join(dir, "dir-acceptance.json"))
		if err != nil {
			t.Fatal(err)
		}
		trimmed := bytes.TrimSuffix(acceptRaw, []byte("\n"))
		var rec acceptanceRecord
		if err := json.Unmarshal(trimmed, &rec); err != nil {
			t.Fatalf("%s acceptance record does not decode: %v", name, err)
		}
		canonical, err := json.Marshal(rec)
		if err != nil || !bytes.Equal(trimmed, canonical) {
			t.Fatalf("%s acceptance record is not canonical for readDirPublicRecord", name)
		}
		if rec.Allocation.Digest() == "" {
			t.Fatalf("%s acceptance record allocation invalid", name)
		}
		pol2, err := nativeapi.NewGuardedDirPolicy(rec.Policy)
		if err != nil {
			t.Fatalf("%s acceptance policy rejected: %v", name, err)
		}
		if _, found := rec.Policy.Pools[rec.Allocation.GARMPoolID]; !found {
			t.Fatalf("%s acceptance policy must contain the allocation pool", name)
		}
		if pol2.Digest() != rec.Allocation.PolicyDigest {
			t.Fatalf("%s acceptance policy digest mismatch", name)
		}
		var paths remotedisktelemetry.GuardedDirPaths
		pathsRaw, _ := json.Marshal(ownerDoc["paths"])
		if err := json.Unmarshal(pathsRaw, &paths); err != nil || paths.Digest() == "" {
			t.Fatalf("%s acceptance paths invalid: %v", name, err)
		}

		// Fence initial allocation must be the same staged allocation.
		fenceDoc := readJSON(t, filepath.Join(dir, "dir-fence.json"))
		fenceAllocRaw, _ := json.Marshal(fenceDoc["initial_allocation"])
		var fenceAlloc nativeidentity.DirAllocation
		if err := json.Unmarshal(fenceAllocRaw, &fenceAlloc); err != nil || !fenceAlloc.Valid() {
			t.Fatalf("%s fence initial allocation invalid: %v", name, err)
		}
		if fenceAlloc.Digest() != alloc.Digest() {
			t.Fatalf("%s fence initial allocation differs from owner allocation", name)
		}

		// Seed pins referenced by configs must be real ed25519 seeds.
		for _, seedPath := range []string{
			filepath.Join(base, "etc", "garm-dir-owner", "owner-receipt.seed"),
			filepath.Join(base, "etc", "garm-dir-custody", "storage-receipt.seed"),
			filepath.Join(base, "etc", "garm-dir-exclusion-authority", "enforcer.seed"),
		} {
			raw, err := os.ReadFile(seedPath)
			if err != nil {
				t.Fatalf("%s: %v", seedPath, err)
			}
			seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
			if err != nil || len(seed) != ed25519.SeedSize {
				t.Fatalf("%s is not an ed25519 seed", seedPath)
			}
		}
	}

	// The two hosts share the group, cap, and controller but never the repo,
	// pool, allocation, or route pins.
	aDoc := readJSON(t, filepath.Join(base, "hosts", r.hostA, "dir-owner.json"))
	bDoc := readJSON(t, filepath.Join(base, "hosts", r.hostB, "dir-owner.json"))
	aAlloc, _ := json.Marshal(aDoc["allocation"])
	bAlloc, _ := json.Marshal(bDoc["allocation"])
	if bytes.Equal(aAlloc, bAlloc) {
		t.Fatal("host A and host B must not share an allocation")
	}

	// Manifest must load through the acceptance harness parser.
	manifestRaw, err := os.ReadFile(filepath.Join(base, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		GroupID         string `json:"group_id"`
		SharedRunnerCap int    `json:"shared_runner_cap"`
		WarmIdle        int    `json:"warm_idle"`
		HostA           struct {
			Name          string `json:"name"`
			RepositoryID  string `json:"repository_id"`
			PoolID        string `json:"pool_id"`
			OwnerConfig   string `json:"owner_config"`
			AcceptanceRec string `json:"acceptance_record"`
		} `json:"host_a"`
		HostB struct {
			Name         string `json:"name"`
			RepositoryID string `json:"repository_id"`
			PoolID       string `json:"pool_id"`
		} `json:"host_b"`
	}
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.SharedRunnerCap != 1 || manifest.WarmIdle != 0 {
		t.Fatal("manifest must pin shared cap 1 and warm idle 0")
	}
	if manifest.HostA.Name == manifest.HostB.Name || manifest.HostA.RepositoryID == manifest.HostB.RepositoryID ||
		manifest.HostA.PoolID == manifest.HostB.PoolID {
		t.Fatal("manifest hosts must have distinct names, repos, and pools")
	}
	for _, p := range []string{manifest.HostA.OwnerConfig, manifest.HostA.AcceptanceRec} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("manifest references missing file %s", p)
		}
	}
}

func writeTemp(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "value.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestWriterServeConfigRoutePins proves the exact regression that shipped in
// the writer template: the route decoder expects owner_public_key_hex and
// storage_public_key_hex; any rendered route must carry both.
func TestWriterRoutePinsMatchGuardedDirRouteDecoder(t *testing.T) {
	base, _ := renderForTest(t)
	raw, err := os.ReadFile(filepath.Join(base, "tier1-writer-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"owner_key", "storage_key"} {
		if strings.Contains(string(raw), "\""+banned+"\"") {
			t.Fatalf("writer config still contains the invalid route key %q", banned)
		}
	}
}

var _ = securefiles.TLSFiles{}
var _ = writeranchor.Head{}
var _ = errors.Is

func TestRenderedLaneProvisionerConfigCarriesGarmDemandAndGitHubLookup(t *testing.T) {
	base, _ := renderForTest(t)
	raw, err := os.ReadFile(filepath.Join(base, "lane-provisioner.json"))
	if err != nil {
		t.Fatal(err)
	}
	var writer struct {
		Pins  []string `json:"dir_lane_provisioners"`
		Hosts []struct {
			TemplateOnly bool `json:"lane_template_only"`
			Route        struct {
				Allocation nativeidentity.DirAllocation `json:"allocation"`
			} `json:"route"`
		} `json:"guarded_dir"`
	}
	writerRaw, err := os.ReadFile(filepath.Join(base, "tier1-writer-lanes.json"))
	if err != nil || json.Unmarshal(writerRaw, &writer) != nil || len(writer.Pins) != 2 || len(writer.Hosts) != 2 {
		t.Fatal("invalid unattended writer configuration")
	}
	for i, h := range writer.Hosts {
		if !h.TemplateOnly || h.Route.Allocation.ID != "" || h.Route.Allocation.RequestKey != "" {
			t.Fatal("replacement already staged")
		}
		raw, err := os.ReadFile(filepath.Join(base, "hosts", h.Route.Allocation.Host, "lane-provisioner.json"))
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Lane   laneprovision.ProductionConfig `json:"lane"`
			Writer struct {
				TLS securefiles.TLSFiles `json:"tls"`
			} `json:"writer"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil || cfg.Lane.Validate() != nil || len(cfg.Lane.Hosts) != 1 {
			t.Fatalf("invalid host-local provisioning config: %s", h.Route.Allocation.Host)
		}
		trust, err := securefiles.LoadTLS(cfg.Writer.TLS)
		if err != nil || tier1writer.LeafFingerprint(trust.Certificates[0].Leaf) != writer.Pins[i] {
			t.Fatalf("writer does not pin host %s", h.Route.Allocation.Host)
		}
	}
	var doc struct {
		Enable bool `json:"enable_lane_provisioner"`
		Demand *struct {
			GroupID string `json:"group_id"`
			GitHub  *struct {
				Endpoint     string `json:"endpoint"`
				TokenFile    string `json:"token_file"`
				Repositories []struct {
					GarmID string `json:"garm_id"`
					Owner  string `json:"owner"`
					Name   string `json:"name"`
				} `json:"repositories"`
			} `json:"github"`
		} `json:"demand_garm"`
		Lane struct {
			Controller          string             `json:"controller"`
			AllowedRepositories map[string][]int64 `json:"allowed_repositories"`
			RepositoryIDs       map[string]string  `json:"repository_ids"`
			Hosts               []struct {
				Host             string `json:"host"`
				OnboardingConfig string `json:"onboarding_config"`
				Allocation       struct {
					GroupID string `json:"group_id"`
					Host    string `json:"host"`
				} `json:"allocation"`
			} `json:"hosts"`
		} `json:"lane"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("lane provisioner config does not decode: %v", err)
	}
	if doc.Enable {
		t.Fatal("rendered config must stay default-off")
	}
	if doc.Demand == nil || doc.Demand.GroupID == "" || doc.Demand.GitHub == nil ||
		doc.Demand.GitHub.TokenFile == "" || len(doc.Demand.GitHub.Repositories) != 2 {
		t.Fatalf("demand_garm.github lookup not wired: %+v", doc.Demand)
	}
	for group, repos := range doc.Lane.AllowedRepositories {
		if group != doc.Demand.GroupID || len(repos) != 2 {
			t.Fatalf("allowed_repositories mismatch for group %s: %v", group, repos)
		}
		for _, numeric := range repos {
			if doc.Lane.RepositoryIDs[itoa(numeric)] == "" {
				t.Fatalf("repository %d missing from repository_ids", numeric)
			}
		}
	}
	for _, h := range doc.Lane.Hosts {
		if h.Allocation.GroupID != doc.Demand.GroupID || h.Allocation.Host != h.Host || h.OnboardingConfig == "" {
			t.Fatalf("host wiring mismatch: %+v", h)
		}
	}
}

func itoa(v int64) string { return fmt.Sprintf("%d", v) }
