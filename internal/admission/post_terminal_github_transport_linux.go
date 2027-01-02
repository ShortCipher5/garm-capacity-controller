//go:build linux

package admission

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// These are local TLS client objects, not GitHub-issued identities or CA
// authorities. The independent bearer credential remains the only GitHub
// request credential relied upon by the provisioner.
type PostTerminalGitHubTransportInput struct {
	Pool                 string `json:"pool"`
	Host                 string `json:"host"`
	SnapshotAlias        string `json:"snapshot_alias"`
	PreviousConfig       string `json:"previous_config"`
	InstalledConfig      string `json:"installed_config"`
	PreviousLeaf         string `json:"previous_leaf"`
	InstalledLeaf        string `json:"installed_leaf"`
	PreviousTrustBundle  string `json:"previous_trust_bundle"`
	InstalledTrustBundle string `json:"installed_trust_bundle"`
}

type PostTerminalGitHubTransport struct {
	Pool            string `json:"pool"`
	Host            string `json:"host"`
	SnapshotAlias   string `json:"snapshot_alias"`
	ConfigPath      string `json:"config_path"`
	PreviousConfig  []byte `json:"previous_config"`
	InstalledConfig []byte `json:"installed_config"`
	PreviousLeaf    []byte `json:"previous_leaf"`
	InstalledLeaf   []byte `json:"installed_leaf"`
	TrustBundle     []byte `json:"trust_bundle"`
}

const gitHubLaneConfigPath = "/etc/garm-dir-lane/config.json"

type githubTransportConfig struct {
	Lane struct {
		Controller          string             `json:"controller"`
		AllowedRepositories map[string][]int64 `json:"allowed_repositories"`
		AllowedWorkflows    map[string][]int64 `json:"allowed_workflows"`
		RepositoryIDs       map[int64]string   `json:"repository_ids"`
		Hosts               []struct {
			Host       string `json:"host"`
			Allocation struct {
				Pool       string `json:"garm_pool_id"`
				Host       string `json:"host"`
				Controller string `json:"controller"`
				Group      string `json:"group_id"`
				Repository string `json:"repository_id"`
			} `json:"allocation"`
		} `json:"hosts"`
	} `json:"lane"`
	Demand struct {
		Group         string   `json:"group_id"`
		RepositoryIDs []string `json:"repository_ids"`
		Providers     []string `json:"providers"`
		GitHub        struct {
			Endpoint     string               `json:"endpoint"`
			Authority    string               `json:"authority"`
			Reference    string               `json:"reference"`
			TokenFile    string               `json:"token_file"`
			TLS          securefiles.TLSFiles `json:"tls"`
			Repositories []struct {
				GarmID string `json:"garm_id"`
				Owner  string `json:"owner"`
				Name   string `json:"name"`
			} `json:"repositories"`
		} `json:"github"`
	} `json:"demand_garm"`
}

func githubTransportCert(raw []byte) (*x509.Certificate, bool) {
	if len(raw) == 0 || len(raw) > 64<<10 || bytes.Count(raw, []byte("-----BEGIN ")) != 1 || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, false
	}
	b, tail := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || len(bytes.TrimSpace(tail)) != 0 {
		return nil, false
	}
	c, e := x509.ParseCertificate(b.Bytes)
	return c, e == nil
}
func githubTransportBundle(raw []byte) ([]string, bool) {
	if len(raw) == 0 || len(raw) > 512<<10 {
		return nil, false
	}
	original := raw
	var keys []string
	seen := map[string]bool{}
	for len(bytes.TrimSpace(raw)) > 0 {
		raw = bytes.TrimSpace(raw)
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, false
		}
		b, tail := pem.Decode(raw)
		if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || bytes.Count(raw[:len(raw)-len(tail)], []byte("-----BEGIN ")) != 1 {
			return nil, false
		}
		raw = tail
		c, e := x509.ParseCertificate(b.Bytes)
		if e != nil || seen[evidenceDigest(c.Raw)] {
			return nil, false
		}
		seen[evidenceDigest(c.Raw)] = true
		keys = append(keys, renewalKeyDigest(c.PublicKey))
	}
	return keys, len(keys) > 0 && x509.NewCertPool().AppendCertsFromPEM(original)
}

// Reject duplicate keys (including case collision), before selectively
// decoding the exact native lane and GitHub consumer fields. The native CLI
// separately verifies the entire source configuration's ordinary rewrite.
func githubTransportDocument(raw []byte) (githubTransportConfig, bool) {
	var out githubTransportConfig
	if len(raw) == 0 || len(raw) > 1<<20 {
		return out, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func(int) bool
	walk = func(depth int) bool {
		if depth > 64 {
			return false
		}
		t, e := d.Token()
		if e != nil {
			return false
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				key, ok := k.(string)
				l := strings.ToLower(key)
				if e != nil || !ok || seen[l] {
					return false
				}
				seen[l] = true
				if !walk(depth + 1) {
					return false
				}
			}
			end, e := d.Token()
			return e == nil && end == json.Delim('}')
		case json.Delim('['):
			for d.More() {
				if !walk(depth + 1) {
					return false
				}
			}
			end, e := d.Token()
			return e == nil && end == json.Delim(']')
		default:
			return true
		}
	}
	if !walk(0) {
		return out, false
	}
	if _, e := d.Token(); e != io.EOF {
		return out, false
	}
	if json.Unmarshal(raw, &out) != nil {
		return out, false
	}
	return out, true
}

// Offline signers can verify the whole actual lane recipe, not merely
// the selected GitHub projection. This is the same narrow pin/generation
// substitution contract used by the native role-file check.
func githubTransportRecipeEqual(previous, installed []byte, p DIRRenewalPlan) bool {
	var a, b any
	d := json.NewDecoder(bytes.NewReader(previous))
	d.UseNumber()
	n := json.NewDecoder(bytes.NewReader(installed))
	n.UseNumber()
	if d.Decode(&a) != nil || n.Decode(&b) != nil {
		return false
	}
	changes := map[string]string{}
	for _, pin := range p.Pins {
		changes[pin.Previous] = pin.Installed
	}
	var eq func(string, any, any) bool
	eq = func(field string, left, right any) bool {
		switch x := left.(type) {
		case map[string]any:
			y, ok := right.(map[string]any)
			if !ok || len(x) != len(y) {
				return false
			}
			for k, v := range x {
				w, ok := y[k]
				if !ok || !eq(k, v, w) {
					return false
				}
			}
			return true
		case []any:
			y, ok := right.([]any)
			if !ok || len(x) != len(y) {
				return false
			}
			for i, v := range x {
				if !eq(field, v, y[i]) {
					return false
				}
			}
			return true
		case json.Number:
			if x == "1" && (field == "expected_generation" || field == "writer_generation") {
				return right == json.Number("2")
			}
		case string:
			if next, ok := changes[x]; ok {
				if strings.HasSuffix(field, "_leaf") || strings.HasSuffix(field, "_leaf_fingerprint") || field == "client_fingerprint" || field == "writer_authority_id" || field == "dir_lane_provisioners" || field == "provider_fingerprints" || field == "source_fingerprints" || field == "provider_inspection_fingerprint" {
					return right == next
				}
				if x != next {
					return false
				}
			}
		}
		return reflect.DeepEqual(left, right)
	}
	return eq("", a, b)
}

func (t PostTerminalGitHubTransport) inspect(p DIRRenewalPlan, now time.Time) (string, []string, bool) {
	if p.PostTerminal == nil || p.PostTerminalValidThrough == nil || !p.PostTerminalValidThrough.After(now) || t.ConfigPath != gitHubLaneConfigPath || !bindingName(t.SnapshotAlias) {
		return "", nil, false
	}
	var b Tier1BirthScope
	found := false
	for _, x := range p.Original.Spec.BirthScopes {
		if x.Scope.PoolID == t.Pool && x.Scope.Host == t.Host {
			b = x
			found = true
		}
	}
	if !found || (t.Host != "host-a" && t.Host != "host-b") || b.Authority.ProviderName != t.Host {
		return "", nil, false
	}
	old, ok := githubTransportDocument(t.PreviousConfig)
	next, ok2 := githubTransportDocument(t.InstalledConfig)
	if !ok || !ok2 || !githubTransportRecipeEqual(t.PreviousConfig, t.InstalledConfig, p) || !reflect.DeepEqual(old, next) || old.Lane.Controller != p.Original.Spec.ControllerID || len(old.Lane.Hosts) != 1 || old.Lane.Hosts[0].Host != t.Host || old.Lane.Hosts[0].Allocation.Pool != t.Pool || old.Lane.Hosts[0].Allocation.Host != t.Host || old.Lane.Hosts[0].Allocation.Controller != p.Original.Spec.ControllerID || old.Lane.Hosts[0].Allocation.Group != b.Scope.GroupID || old.Lane.Hosts[0].Allocation.Repository != b.Scope.RepositoryID || old.Demand.Group != b.Scope.GroupID {
		return "", nil, false
	}
	gh := old.Demand.GitHub
	if gh.Endpoint != "https://api.github.com" || gh.Authority != "github.com" || gh.Reference != "garm-mumbai-pilot-read-only" || gh.TokenFile != "/etc/garm-dir-lane/github-reader.token" || gh.TLS.Certificate != "/etc/garm-dir-lane/github-client.pem" || gh.TLS.CA != "/etc/garm-dir-lane/github-api-ca.pem" || gh.TLS.Key != "/etc/garm-dir-lane/github-client.key" || gh.TLS.Certificate == gh.TLS.CA || gh.TLS.Certificate == gh.TLS.Key || gh.TLS.CA == gh.TLS.Key || gh.TokenFile == gh.TLS.Certificate || gh.TokenFile == gh.TLS.CA || gh.TokenFile == gh.TLS.Key {
		return "", nil, false
	}
	if len(old.Lane.AllowedRepositories) != 1 || len(old.Lane.AllowedWorkflows) != 1 || len(old.Lane.AllowedWorkflows[old.Demand.Group]) == 0 || old.Lane.RepositoryIDs[b.Scope.RepositoryNumericID] != b.Scope.RepositoryID || !slices.Contains(old.Demand.RepositoryIDs, b.Scope.RepositoryID) || !slices.Contains(old.Demand.Providers, b.Authority.ProviderName) || !slices.Contains(old.Lane.AllowedRepositories[old.Demand.Group], b.Scope.RepositoryNumericID) || len(old.Demand.RepositoryIDs) != len(gh.Repositories) {
		return "", nil, false
	}
	// The exact approved pair is the only permitted repository set. Both
	// lanes may observe both members of their original shared-cap group.
	allowed := map[string]int64{}
	names := map[string]string{}
	for _, x := range p.Original.Spec.BirthScopes {
		allowed[x.Scope.RepositoryID] = x.Scope.RepositoryNumericID
		if x.Scope.Host == "host-a" {
			names[x.Scope.RepositoryID] = "garm-mumbai-qualification"
		} else if x.Scope.Host == "host-b" {
			names[x.Scope.RepositoryID] = "garm-mumbai-turnover-b"
		}
	}
	if len(old.Demand.Providers) != 2 {
		return "", nil, false
	}
	providerSet := map[string]bool{}
	for _, v := range old.Demand.Providers {
		if (v != "host-a" && v != "host-b") || providerSet[v] {
			return "", nil, false
		}
		providerSet[v] = true
	}
	seen := map[string]bool{}
	for _, r := range gh.Repositories {
		id, ok := allowed[r.GarmID]
		if !ok || seen[r.GarmID] || r.Owner != "ShortCipher5" || r.Name != names[r.GarmID] || old.Lane.RepositoryIDs[id] != r.GarmID || !slices.Contains(old.Demand.RepositoryIDs, r.GarmID) || !slices.Contains(old.Lane.AllowedRepositories[old.Demand.Group], id) {
			return "", nil, false
		}
		seen[r.GarmID] = true
	}
	if len(seen) != 2 || !seen[b.Scope.RepositoryID] || len(old.Lane.RepositoryIDs) != len(seen) || len(old.Lane.AllowedRepositories[old.Demand.Group]) != len(seen) {
		return "", nil, false
	}
	a, ok := githubTransportCert(t.PreviousLeaf)
	z, ok2 := githubTransportCert(t.InstalledLeaf)
	if !ok || !ok2 || !a.IsCA || !z.IsCA || !a.BasicConstraintsValid || !z.BasicConstraintsValid || !bytes.Equal(a.RawSubject, a.RawIssuer) || !bytes.Equal(z.RawSubject, z.RawIssuer) || a.Subject.CommonName != "garm-pilot-provisioner-github-"+strings.TrimPrefix(t.Host, "host-") || !bytes.Equal(a.RawSubjectPublicKeyInfo, z.RawSubjectPublicKeyInfo) || !sameRenewalScope(a, z, true, false) || !slices.Equal(a.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) || len(a.UnknownExtKeyUsage) != 0 || !slices.Equal(z.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) || len(z.UnknownExtKeyUsage) != 0 || a.CheckSignature(a.SignatureAlgorithm, a.RawTBSCertificate, a.Signature) != nil || z.CheckSignature(z.SignatureAlgorithm, z.RawTBSCertificate, z.Signature) != nil || a.NotBefore.After(now) || z.NotBefore.After(now) || !z.NotAfter.After(now) || !z.NotAfter.After(*p.PostTerminalValidThrough) || bytes.Equal(a.Raw, z.Raw) {
		return "", nil, false
	}
	critical := false
	for _, e := range a.Extensions {
		if e.Id.String() == "2.5.29.19" && e.Critical {
			critical = true
		}
	}
	if !critical {
		return "", nil, false
	}
	keys, ok := githubTransportBundle(t.TrustBundle)
	key := renewalKeyDigest(a.PublicKey)
	if !ok || slices.Contains(keys, key) {
		return "", nil, false
	}
	return key, keys, true
}

// The two special census rows per lane are explicit: one self-signed
// transport certificate, one raw public trust-bank byte digest. Neither
// asserts an issuer relationship or adds a ledger principal.
func (p DIRRenewalPlan) githubTransportSourceMatches(ref PostTerminalRoleSource) bool {
	for _, t := range p.PostTerminalGitHubTransport {
		if ref.Role != "github-transport/"+t.Pool || ref.Source != t.Host || ref.SnapshotAlias != t.SnapshotAlias ||
			ref.ConfigSHA256 != evidenceDigest(t.PreviousConfig) || ref.Reference != "" || ref.ConfigBaseDir != "" {
			continue
		}
		cfg, ok := githubTransportDocument(t.PreviousConfig)
		if !ok {
			return false
		}
		switch ref.Kind {
		case "leaf":
			cert, ok := githubTransportCert(t.PreviousLeaf)
			return ok && ref.ConfigField == "/demand_garm/github/tls/certificate" && ref.CertificatePath == cfg.Demand.GitHub.TLS.Certificate && ref.PreviousDER == evidenceDigest(cert.Raw) && ref.PreviousBundleSHA256 == ""
		case "public-trust":
			return ref.ConfigField == "/demand_garm/github/tls/ca" && ref.CertificatePath == cfg.Demand.GitHub.TLS.CA && ref.PreviousDER == "" && ref.PreviousBundleSHA256 == evidenceDigest(t.TrustBundle)
		}
	}
	return false
}

func (p DIRRenewalPlan) validGitHubTransport(now time.Time) bool {
	if len(p.PostTerminalGitHubTransport) == 0 {
		return true
	}
	if len(p.PostTerminalGitHubTransport) != 2 || p.Reboot != nil || p.PostTerminal == nil || p.PostTerminal.GatewaySuccessorExclusion == nil {
		return false
	}
	fence, e := hex.DecodeString(p.PostTerminalFencePublicKey)
	if e != nil || len(fence) != ed25519.PublicKeySize {
		return false
	}
	claimed := map[string]bool{GatewaySuccessorReviewKeySHA256(ed25519.PublicKey(fence)): true, p.PostTerminal.GatewaySuccessorExclusion.ReviewKeySHA256: true}
	private := map[string]bool{GatewaySuccessorReviewKeySHA256(ed25519.PublicKey(fence)): true, p.PostTerminal.GatewaySuccessorExclusion.ReviewKeySHA256: true}
	for _, r := range p.Pins {
		claimed[r.LeafKey] = true
		claimed[r.PreviousCAKey] = true
		claimed[r.InstalledCAKey] = true
		private[r.LeafKey] = true
		if r.Role != PublicWebhookRenewalRole {
			private[r.PreviousCAKey] = true
			private[r.InstalledCAKey] = true
		}
	}
	for _, r := range p.PostTerminalTrustPins {
		claimed[r.KeySHA256] = true
		private[r.KeySHA256] = true
	}
	if q := p.PostTerminalPublicWebhookChain; q != nil {
		for _, raw := range [][]byte{q.OriginalBundle, q.CurrentBundle()} {
			chain, ok := publicCerts(raw, 8)
			if !ok || len(chain) < 2 {
				return false
			}
			for _, cert := range chain {
				claimed[renewalKeyDigest(cert.PublicKey)] = true
			}
		}
	}
	hosts, pools, aliases := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var clients, issuers []string
	for i, t := range p.PostTerminalGitHubTransport {
		if hosts[t.Host] || pools[t.Pool] || aliases[t.SnapshotAlias] || i > 0 && (p.PostTerminalGitHubTransport[i-1].Pool >= t.Pool || !bytes.Equal(p.PostTerminalGitHubTransport[0].TrustBundle, t.TrustBundle)) {
			return false
		}
		hosts[t.Host], pools[t.Pool], aliases[t.SnapshotAlias] = true, true, true
		key, keys, ok := t.inspect(p, now)
		if !ok || claimed[key] {
			return false
		}
		for _, issuer := range keys {
			if private[issuer] {
				return false
			}
		}
		claimed[key] = true
		clients = append(clients, key)
		issuers = append(issuers, keys...)
	}
	for _, key := range clients {
		if slices.Contains(issuers, key) {
			return false
		}
	}
	return true
}

func bindGitHubTransport(req DIRRenewalRequest, p *DIRRenewalPlan, now time.Time) error {
	if len(req.PostTerminalGitHubTransport) == 0 {
		return nil
	}
	if len(req.PostTerminalGitHubTransport) != 2 || p.PostTerminal == nil {
		return ErrRenewal
	}
	for _, in := range req.PostTerminalGitHubTransport {
		t := PostTerminalGitHubTransport{Pool: in.Pool, Host: in.Host, SnapshotAlias: in.SnapshotAlias, ConfigPath: gitHubLaneConfigPath}
		var e error
		if t.PreviousConfig, e = securefiles.Read(in.PreviousConfig, 1<<20); e != nil {
			return ErrRenewal
		}
		if t.InstalledConfig, e = securefiles.Read(in.InstalledConfig, 1<<20); e != nil {
			return ErrRenewal
		}
		if t.PreviousLeaf, e = securefiles.Read(in.PreviousLeaf, 64<<10); e != nil {
			return ErrRenewal
		}
		if t.InstalledLeaf, e = securefiles.Read(in.InstalledLeaf, 64<<10); e != nil {
			return ErrRenewal
		}
		if t.TrustBundle, e = securefiles.Read(in.PreviousTrustBundle, 512<<10); e != nil {
			return ErrRenewal
		}
		next, e := securefiles.Read(in.InstalledTrustBundle, 512<<10)
		if e != nil || !bytes.Equal(t.TrustBundle, next) {
			return ErrRenewal
		}
		p.PostTerminalGitHubTransport = append(p.PostTerminalGitHubTransport, t)
	}
	slices.SortFunc(p.PostTerminalGitHubTransport, func(a, b PostTerminalGitHubTransport) int { return strings.Compare(a.Pool, b.Pool) })
	if !p.validGitHubTransport(now) {
		return ErrRenewal
	}
	return nil
}

// VerifyGitHubTransportInstalled checks exact local public evidence on a
// still-fenced host after the independent host approval. No key, token,
// service, network, or ledger is accessed. It does not grant activation.
func (p DIRRenewalPlan) VerifyGitHubTransportInstalled(pool string, now time.Time) bool {
	if len(p.PostTerminalGitHubTransport) != 2 || p.NextGeneration != 2 || !p.Authority.GrantsPaused || !p.validGitHubTransport(now) || !p.validPostTerminalRoleRoster() {
		return false
	}
	next, e := p.successor()
	if e != nil || !reflect.DeepEqual(next, p.Next) {
		return false
	}
	b, ok := p.Next.PendingBirthScope(pool)
	if !ok {
		return false
	}
	marker, e := securefiles.ReadRootPublicRecord("/etc/garm-dir-renewal-" + pool)
	if e != nil || strings.TrimSuffix(string(marker), "\n") != p.HostReview(pool, b).Digest() {
		return false
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || strings.TrimSpace(string(boot)) != b.BootID {
		return false
	}
	for _, t := range p.PostTerminalGitHubTransport {
		if t.Pool != pool {
			continue
		}
		cfg, ok := githubTransportDocument(t.InstalledConfig)
		if !ok {
			return false
		}
		raw, e := securefiles.Read(t.ConfigPath, 1<<20)
		if e != nil || !bytes.Equal(raw, t.InstalledConfig) {
			return false
		}
		leaf, e := securefiles.Read(cfg.Demand.GitHub.TLS.Certificate, 64<<10)
		if e != nil || !bytes.Equal(leaf, t.InstalledLeaf) {
			return false
		}
		ca, e := securefiles.Read(cfg.Demand.GitHub.TLS.CA, 512<<10)
		return e == nil && bytes.Equal(ca, t.TrustBundle)
	}
	return false
}
