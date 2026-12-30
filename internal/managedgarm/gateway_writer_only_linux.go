//go:build linux

package managedgarm

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

// The gateway-only variant is deliberately restricted to the original two
// statically pinned DIR lanes, managed loopback demand, and the single active
// writer mTLS endpoint. Unknown or future local services must not inherit the
// narrower network-policy review silently.
func writerOnlyGatewayConfig(raw []byte, p EnrolledControllerPlan, pair poolPair) error {
	_, e := decodeWriterOnlyGatewayConfig(raw, p, pair)
	return e
}

func decodeWriterOnlyGatewayConfig(raw []byte, p EnrolledControllerPlan, pair poolPair) ([4]securefiles.TLSFiles, error) {
	var zero [4]securefiles.TLSFiles
	type writerConfig struct {
		Endpoint                string          `json:"endpoint"`
		RelayTLSServerName      string          `json:"relay_tls_server_name,omitempty"`
		ServerLeafFingerprint   string          `json:"server_leaf_fingerprint"`
		ExpectedLineageID       string          `json:"expected_lineage_id"`
		ExpectedQualificationID string          `json:"expected_qualification_id"`
		ExpectedGeneration      uint64          `json:"expected_generation"`
		GatewayTLS              json.RawMessage `json:"gateway_tls"`
		AllocatorTLS            json.RawMessage `json:"allocator_tls"`
		GuardedDirLanePools     []string        `json:"guarded_dir_lane_pools"`
	}
	type stockConfig struct {
		ManagedProxy      bool              `json:"managed_proxy"`
		ProxyServerKeyPin string            `json:"proxy_server_key_pin"`
		Endpoint          string            `json:"endpoint"`
		TokenFile         string            `json:"token_file"`
		TLS               json.RawMessage   `json:"tls"`
		Providers         []string          `json:"providers"`
		ScaleSets         map[uint64]string `json:"scalesets"`
	}
	type allocatorConfig struct {
		RepositoryIDs   []string `json:"repository_ids"`
		IntervalSeconds int      `json:"interval_seconds"`
		GrantTTLSeconds int      `json:"grant_ttl_seconds"`
	}
	var c struct {
		Listen                        string                     `json:"listen"`
		Controller                    string                     `json:"controller"`
		Database                      string                     `json:"database"`
		IdentityFile                  string                     `json:"identity_file"`
		InitialPolicy                 json.RawMessage            `json:"initial_policy"`
		Pools                         map[string]json.RawMessage `json:"pools"`
		Hosts                         map[string]json.RawMessage `json:"hosts"`
		Garm                          stockConfig                `json:"garm"`
		ServerTLS                     json.RawMessage            `json:"server_tls"`
		ProviderFingerprints          []string                   `json:"provider_fingerprints"`
		ProviderInspectionFingerprint string                     `json:"provider_inspection_fingerprint"`
		SourceFingerprints            []string                   `json:"source_fingerprints"`
		Active                        writerConfig               `json:"active_tier1_writer"`
		Allocator                     allocatorConfig            `json:"allocator_loop"`
		Scopes                        []gatewayrpc.StockScope    `json:"stock_provider_scopes"`
	}
	if p.PausedWriter == nil || gatewayrpc.Decode(bytes.NewReader(raw), &c) != nil || c.Listen != "127.0.0.1:9443" || c.Controller != p.Original.Enrollment.ControllerID || c.Database != "" || c.IdentityFile != "" || len(c.Hosts) != 0 || !c.Garm.ManagedProxy || c.Garm.TokenFile != "" || c.Garm.Endpoint != "https://127.0.0.1:9445" || !digest.MatchString(c.Garm.ProxyServerKeyPin) || len(c.Garm.ScaleSets) != 0 || len(c.Scopes) != 2 || len(c.Pools) != 2 || len(c.ProviderFingerprints) != 0 || len(c.SourceFingerprints) != 0 || c.ProviderInspectionFingerprint != "" || c.Active.Endpoint != "https://"+p.Relay.Config.WriterEndpoint || c.Active.ExpectedLineageID != p.LineageID || c.Active.ExpectedQualificationID != p.PausedWriter.QualificationID || c.Active.ExpectedGeneration != p.PausedWriter.Generation || !digest.MatchString(c.Active.ServerLeafFingerprint) || c.Active.ServerLeafFingerprint != p.PausedWriter.WriterServerLeafSHA256 || len(c.Active.GatewayTLS) == 0 || len(c.Active.AllocatorTLS) == 0 || bytes.Equal(c.Active.GatewayTLS, c.Active.AllocatorTLS) || len(c.ServerTLS) == 0 || len(c.Garm.TLS) == 0 {
		return zero, ErrBoundary
	}
	pairEqual := func(values []string, want [2]string) bool {
		if len(values) != 2 {
			return false
		}
		vals := append([]string(nil), values...)
		ex := []string{want[0], want[1]}
		sort.Strings(vals)
		sort.Strings(ex)
		return reflect.DeepEqual(vals, ex) && vals[0] != vals[1]
	}
	providers := [2]string{p.Original.Pools[0].ProviderName, p.Original.Pools[1].ProviderName}
	if !pairEqual(c.Active.GuardedDirLanePools, pair.IDs) || !pairEqual(c.Allocator.RepositoryIDs, pair.Binding.Repositories) || !pairEqual(c.Garm.Providers, providers) || c.Allocator.IntervalSeconds < 60 || c.Allocator.IntervalSeconds > 3600 || c.Allocator.GrantTTLSeconds < 60 || c.Allocator.GrantTTLSeconds > 3600 {
		return zero, ErrBoundary
	}
	seen := map[string]bool{}
	for _, s := range c.Scopes {
		i := -1
		for j, id := range pair.IDs {
			if id == s.PoolID {
				i = j
			}
		}
		if i < 0 || seen[s.PoolID] || c.Pools[s.PoolID] == nil || s.Controller != c.Controller || s.ProviderName != providers[i] || !digest.MatchString(s.ClientFingerprint) {
			return zero, ErrBoundary
		}
		seen[s.PoolID] = true
	}
	inputs := [4]json.RawMessage{c.ServerTLS, c.Garm.TLS, c.Active.GatewayTLS, c.Active.AllocatorTLS}
	var files [4]securefiles.TLSFiles
	seenFiles := map[string]bool{}
	for i, v := range inputs {
		if gatewayrpc.Decode(bytes.NewReader(v), &files[i]) != nil {
			return zero, ErrBoundary
		}
		for _, name := range []string{files[i].CA, files[i].Certificate, files[i].Key} {
			if !strings.HasPrefix(name, "/run/controlplane/config/") || filepath.Clean(name) != name {
				return zero, ErrBoundary
			}
		}
		for _, name := range []string{files[i].Certificate, files[i].Key} {
			if seenFiles[name] {
				return zero, ErrBoundary
			}
			seenFiles[name] = true
		}
	}
	return files, nil
}
func verifyWriterOnlyGateway(spec Specification, p EnrolledControllerPlan, o enrolledObservation) error {
	if p.Relay.Config.OwnerAEndpoint != "" || p.Relay.Config.OwnerBEndpoint != "" || p.Relay.Config.IngressPeer == "" || p.Relay.Config.WriterEndpoint == "" {
		return ErrBoundary
	}
	root, e := os.OpenRoot(filepath.Join(filepath.Dir(spec.AdminSecretDirectory), "controller-config"))
	if e != nil {
		return ErrBoundary
	}
	defer root.Close()
	raw, hostInfo, e := providerFile(root, "gateway.json", 1<<20, 65532, false)
	if e != nil || hashBytes(raw) != o.GatewayConfigSHA256 {
		return ErrBoundary
	}
	if p.postTerminalPinned() {
		f, e := openBootstrapFiles(spec.AdminSecretDirectory, 0)
		if e != nil {
			return ErrBoundary
		}
		defer f.root.Close()
		if verifyReviewedHeldGatewayInstallation(f, p, root, raw) != nil {
			return ErrBoundary
		}
		effective, e := verifyPostTerminalStock(f, p, time.Now().UTC())
		if e != nil {
			return ErrBoundary
		}
		effectiveSHA, e := effective.validate(o.Pair, p.LineageID)
		b, be := json.Marshal(effective)
		if e != nil || be != nil || effectiveSHA != o.EffectivePausedWriterSHA256 || string(b) != o.EffectivePausedWriterBinding {
			return ErrBoundary
		}
		// Use a local copy exclusively for current config validation; the historic
		// plan and original gateway-successor receipt stay bound to the old writer.
		p.PausedWriter = &effective
	}
	files, e := decodeWriterOnlyGatewayConfig(raw, p, o.Pair)
	if e != nil {
		return ErrBoundary
	}
	// Historical stock-provider and gateway-server leaf pins are immutable.
	f, e := openBootstrapFiles(spec.AdminSecretDirectory, 0)
	if e != nil {
		return ErrBoundary
	}
	defer f.root.Close()
	var historical initialProviderJournal
	if f.read("initial-provider-transition-intent.json", &historical) != nil || historical.Stage == nil {
		return ErrBoundary
	}
	expected := [4]string{historical.Stage.GatewayServerLeafSHA256, "", p.PausedWriter.GatewayClientLeafSHA256, p.PausedWriter.AllocatorClientLeafSHA256}
	for i, v := range files {
		name := strings.TrimPrefix(v.Certificate, "/run/controlplane/config/")
		certRaw, _, e := providerFile(root, name, 64<<10, 65532, false)
		cert, rem := pem.Decode(certRaw)
		if e != nil || cert == nil || cert.Type != "CERTIFICATE" || len(bytes.TrimSpace(rem)) != 0 {
			return ErrBoundary
		}
		if _, e := x509.ParseCertificate(cert.Bytes); e != nil {
			return ErrBoundary
		}
		if expected[i] != "" && hashBytes(cert.Bytes) != expected[i] {
			return ErrBoundary
		}
	}
	// Match the two reviewed stock leaf permissions, not owner or maintenance
	// certificates. The gateway accepts only these scopes and the writer roles.
	var scopes struct {
		Scopes []gatewayrpc.StockScope `json:"stock_provider_scopes"`
	}
	if json.Unmarshal(raw, &scopes) != nil || len(scopes.Scopes) != 2 {
		return ErrBoundary
	}
	for _, scope := range scopes.Scopes {
		if scope.ClientFingerprint != historical.Stage.RoleLeafPins[scope.ProviderName+"-stock"] {
			return ErrBoundary
		}
	}
	mounted, e := os.OpenRoot(fmt.Sprintf("/proc/%d/root/run/controlplane/config", o.Generation.PIDs[1]))
	if e != nil {
		return ErrBoundary
	}
	defer mounted.Close()
	mountedRaw, mountedInfo, e := providerFile(mounted, "gateway.json", 1<<20, 65532, false)
	if e != nil || !os.SameFile(hostInfo, mountedInfo) || !bytes.Equal(raw, mountedRaw) {
		return ErrBoundary
	}
	return nil
}
