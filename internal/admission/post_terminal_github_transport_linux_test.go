//go:build linux

package admission

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
)

func TestPostTerminalGitHubTransportPair(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	through := now.Add(48 * time.Hour)
	_, fence, _ := ed25519.GenerateKey(rand.Reader)
	_, reviewer, _ := ed25519.GenerateKey(rand.Reader)
	p := DIRRenewalPlan{PostTerminal: &ProspectivePilotProof{GatewaySuccessorExclusion: &GatewaySuccessorExclusion{GatewaySuccessorExclusionRequest: GatewaySuccessorExclusionRequest{ReviewKeySHA256: GatewaySuccessorReviewKeySHA256(reviewer.Public().(ed25519.PublicKey))}}}, PostTerminalFencePublicKey: hex.EncodeToString(fence.Public().(ed25519.PublicKey)), PostTerminalValidThrough: &through}
	p.Original.Spec.ControllerID = "fixture-controller"
	cert := func(cn string, key ed25519.PrivateKey, end time.Time, serial int64, usage []x509.ExtKeyUsage) []byte {
		t.Helper()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-48 * time.Hour), NotAfter: end, IsCA: true, BasicConstraintsValid: true, ExtKeyUsage: usage}
		v, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if e != nil {
			t.Fatal(e)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: v})
	}
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	bank := cert("public root fixture", root, now.Add(96*time.Hour), 1, nil)
	_, legacy, _ := ed25519.GenerateKey(rand.Reader)
	bank = append(bank, cert("legacy root fixture", legacy, now.Add(-time.Hour), 2, nil)...)
	roleKeys := map[string]ed25519.PrivateKey{}
	for i, host := range []string{"host-a", "host-b"} {
		suffix := strings.TrimPrefix(host, "host-")
		pool := "pool-" + suffix
		b := Tier1BirthScope{Scope: dircommission.Scope{Host: host, PoolID: pool, RepositoryID: "repo-" + suffix, RepositoryNumericID: int64(i + 1), GroupID: "group"}, Authority: StockProviderAuthority{ProviderName: host}}
		p.Original.Spec.BirthScopes = append(p.Original.Spec.BirthScopes, b)
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		roleKeys[host] = key
		raw, e := json.Marshal(map[string]any{"lane": map[string]any{"controller": "fixture-controller", "allowed_repositories": map[string][]int{"group": {1, 2}}, "allowed_workflows": map[string][]int{"group": {10, 20}}, "repository_ids": map[string]string{"1": "repo-a", "2": "repo-b"}, "hosts": []any{map[string]any{"host": host, "allocation": map[string]string{"garm_pool_id": pool, "host": host, "controller": "fixture-controller", "group_id": "group", "repository_id": "repo-" + suffix}}}}, "demand_garm": map[string]any{"group_id": "group", "providers": []string{"host-a", "host-b"}, "repository_ids": []string{"repo-a", "repo-b"}, "github": map[string]any{"endpoint": "https://api.github.com", "authority": "github.com", "reference": "garm-mumbai-pilot-read-only", "token_file": "/etc/garm-dir-lane/github-reader.token", "tls": map[string]string{"certificate": "/etc/garm-dir-lane/github-client.pem", "ca": "/etc/garm-dir-lane/github-api-ca.pem", "key": "/etc/garm-dir-lane/github-client.key"}, "repositories": []any{map[string]string{"garm_id": "repo-a", "owner": "ShortCipher5", "name": "garm-mumbai-qualification"}, map[string]string{"garm_id": "repo-b", "owner": "ShortCipher5", "name": "garm-mumbai-turnover-b"}}}}})
		if e != nil {
			t.Fatal(e)
		}
		pt := PostTerminalGitHubTransport{Pool: pool, Host: host, SnapshotAlias: "lane-" + suffix, ConfigPath: gitHubLaneConfigPath, PreviousConfig: raw, InstalledConfig: raw, PreviousLeaf: cert("garm-pilot-provisioner-github-"+suffix, key, now.Add(-time.Hour), int64(i+3), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}), InstalledLeaf: cert("garm-pilot-provisioner-github-"+suffix, key, now.Add(96*time.Hour), int64(i+5), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}), TrustBundle: bank}
		p.PostTerminalGitHubTransport = append(p.PostTerminalGitHubTransport, pt)
		leaf, _ := githubTransportCert(pt.PreviousLeaf)
		p.PostTerminalRoleSources = append(p.PostTerminalRoleSources, PostTerminalRoleSource{Role: "github-transport/" + pool, Kind: "leaf", Source: host, SnapshotAlias: pt.SnapshotAlias, ConfigField: "/demand_garm/github/tls/certificate", CertificatePath: "/etc/garm-dir-lane/github-client.pem", ConfigSHA256: evidenceDigest(raw), PreviousDER: evidenceDigest(leaf.Raw)}, PostTerminalRoleSource{Role: "github-transport/" + pool, Kind: "public-trust", Source: host, SnapshotAlias: pt.SnapshotAlias, ConfigField: "/demand_garm/github/tls/ca", CertificatePath: "/etc/garm-dir-lane/github-api-ca.pem", ConfigSHA256: evidenceDigest(raw), PreviousBundleSHA256: evidenceDigest(bank)})
	}
	slices.SortFunc(p.PostTerminalRoleSources, func(a, b PostTerminalRoleSource) int { return strings.Compare(a.key(), b.key()) })
	if !p.validGitHubTransport(now) || !p.validPostTerminalRoleSources() {
		t.Fatal("actual-shape paired fixture rejected")
	}
	reject := func(name string, mutate func(*DIRRenewalPlan)) {
		t.Run(name, func(t *testing.T) {
			q := p
			q.PostTerminalGitHubTransport = slices.Clone(p.PostTerminalGitHubTransport)
			mutate(&q)
			if q.validGitHubTransport(now) && q.validPostTerminalRoleSources() {
				t.Fatal("unsafe transport accepted")
			}
		})
	}
	reject("single lane", func(q *DIRRenewalPlan) { q.PostTerminalGitHubTransport = q.PostTerminalGitHubTransport[:1] })
	t.Run("changed historical native allocation scope", func(t *testing.T) {
		q := p
		q.PostTerminalGitHubTransport = slices.Clone(p.PostTerminalGitHubTransport)
		v := &q.PostTerminalGitHubTransport[0]
		v.PreviousConfig = []byte(strings.Replace(string(v.PreviousConfig), `"repository_id":"repo-a"`, `"repository_id":"repo-b"`, 1))
		v.InstalledConfig = v.PreviousConfig
		if q.validGitHubTransport(now) {
			t.Fatal("unrelated pool repository allocation accepted")
		}
	})
	reject("other host", func(q *DIRRenewalPlan) { q.PostTerminalGitHubTransport[0].Host = "host-c" })
	reject("changed API", func(q *DIRRenewalPlan) {
		q.PostTerminalGitHubTransport[0].InstalledConfig = []byte(strings.Replace(string(q.PostTerminalGitHubTransport[0].InstalledConfig), "api.github.com", "api.invalid", 1))
	})
	reject("unrelated native configuration change", func(q *DIRRenewalPlan) {
		q.PostTerminalGitHubTransport[0].InstalledConfig = append([]byte(`{"enable_lane_provisioner":true,`), q.PostTerminalGitHubTransport[0].InstalledConfig[1:]...)
	})
	reject("changed token reference", func(q *DIRRenewalPlan) {
		q.PostTerminalGitHubTransport[0].InstalledConfig = []byte(strings.Replace(string(q.PostTerminalGitHubTransport[0].InstalledConfig), "github-reader.token", "other.token", 1))
	})
	reject("changed trust bank", func(q *DIRRenewalPlan) {
		q.PostTerminalGitHubTransport[0].TrustBundle = append(slices.Clone(bank), cert("extra", root, now.Add(96*time.Hour), 99, nil)...)
	})
	reject("new key", func(q *DIRRenewalPlan) {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		q.PostTerminalGitHubTransport[0].InstalledLeaf = cert("garm-pilot-provisioner-github-a", k, now.Add(96*time.Hour), 99, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	})
	reject("malformed leading PEM leaf", func(q *DIRRenewalPlan) {
		q.PostTerminalGitHubTransport[0].InstalledLeaf = append([]byte("-----BEGIN CERTIFICATE-----\nmalformed\n-----END CERTIFICATE-----\n"), q.PostTerminalGitHubTransport[0].InstalledLeaf...)
	})
	t.Run("malformed leading trust PEM", func(t *testing.T) {
		bad := append([]byte("-----BEGIN CERTIFICATE-----\nmalformed\n-----END CERTIFICATE-----\n"), bank...)
		if _, ok := githubTransportBundle(bad); ok {
			t.Fatal("malformed leading bank block accepted")
		}
	})
	reject("expired successor", func(q *DIRRenewalPlan) {
		q.PostTerminalGitHubTransport[0].InstalledLeaf = cert("garm-pilot-provisioner-github-a", roleKeys["host-a"], now.Add(-time.Hour), 99, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	})
	reject("issuer impersonation", func(q *DIRRenewalPlan) {
		q.PostTerminalGitHubTransport[0].InstalledLeaf = cert("garm-pilot-provisioner-github-a", roleKeys["host-a"], now.Add(96*time.Hour), 99, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	})
	t.Run("public trust bank cannot hold a private service key", func(t *testing.T) {
		q := p
		q.Pins = []RenewalPin{{Role: "writer", LeafKey: renewalKeyDigest(root.Public())}}
		if q.validGitHubTransport(now) {
			t.Fatal("private service key accepted as public trust anchor")
		}
	})
	reject("ordinary role key reuse", func(q *DIRRenewalPlan) {
		q.Pins = []RenewalPin{{Role: "writer", LeafKey: renewalKeyDigest(roleKeys["host-a"].Public())}}
	})
	reject("invented issuer census", func(q *DIRRenewalPlan) {
		q.PostTerminalRoleSources = slices.Clone(q.PostTerminalRoleSources)
		q.PostTerminalRoleSources[1].Kind = "issuer"
	})
}
