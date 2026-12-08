//go:build linux

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	common "github.com/cloudbase/garm-provider-common/params"
)

type activeGWTestPKI struct {
	dir    string
	caPath string
	caCert *x509.Certificate
	caDER  []byte
	caKey  *ecdsa.PrivateKey
	roots  *x509.CertPool
	serial int64
}

func newActiveGWTestPKI(t *testing.T) *activeGWTestPKI {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "active-gw-test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &activeGWTestPKI{dir: dir, caPath: caPath, caCert: cert, caDER: der, caKey: key, roots: roots, serial: 1}
}

func (p *activeGWTestPKI) mint(t *testing.T, name string, client bool) (securefiles.TLSFiles, *tls.Config, string) {
	t.Helper()
	p.serial++
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usage := x509.ExtKeyUsageServerAuth
	if client {
		usage = x509.ExtKeyUsageClientAuth
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.caCert, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(p.dir, name+".crt")
	keyPath := filepath.Join(p.dir, name+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	files := securefiles.TLSFiles{CA: p.caPath, Certificate: certPath, Key: keyPath}
	tlsCfg := &tls.Config{
		RootCAs:      p.roots.Clone(),
		Certificates: []tls.Certificate{{Certificate: [][]byte{der, p.caDER}, PrivateKey: k}},
		MinVersion:   tls.VersionTLS13,
	}
	return files, tlsCfg, tier1writer.LeafFingerprint(leaf)
}

func TestActiveTier1WriterDefaultOffAndConflictRefusals(t *testing.T) {
	pki := newActiveGWTestPKI(t)
	gwSrvFiles, _, _ := pki.mint(t, "gw-server", false)
	_, _, writerFP := pki.mint(t, "writer-server", false)
	gwClientFiles, _, _ := pki.mint(t, "gw-writer-client", true)
	allocClientFiles, _, _ := pki.mint(t, "alloc-writer-client", true)
	garmClientFiles, _, _ := pki.mint(t, "garm-client", true)
	_, _, stockLeafFP := pki.mint(t, "stock-provider", true)

	controllerID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	poolID := "11111111-1111-4111-8111-111111111111"
	repoID := "22222222-2222-4222-8222-222222222222"

	valid := configuration{
		EnableActiveTier1Writer: true,
		Listen:                  "127.0.0.1:8443",
		Controller:              controllerID,
		Pools: map[string]gateway.PoolPolicy{
			poolID: {
				Host: "host-a", CPU: 1000, RAM: 1024, Flavor: "small", Image: "prebuilt",
				Fingerprint: strings.Repeat("f", 64), Profiles: []string{"runner"},
				Type: "container", Arch: common.Amd64,
			},
		},
		Garm: garmConfiguration{
			ManagedProxy:      true,
			ProxyServerKeyPin: strings.Repeat("9", 64),
			Endpoint:          "https://127.0.0.1:9445",
			TLS:               garmClientFiles,
			Providers:         []string{"stock"},
		},
		ServerTLS: gwSrvFiles,
		AllocatorLoop: &allocatorLoopConfiguration{
			RepositoryIDs:   []string{repoID},
			IntervalSeconds: 60,
			GrantTTLSeconds: 60,
		},
		StockProviderScopes: []gatewayrpc.StockScope{{
			Controller: controllerID, PoolID: poolID, ProviderName: "stock", ClientFingerprint: stockLeafFP,
		}},
		ActiveTier1Writer: &activeTier1WriterConfiguration{
			Endpoint:                "https://127.0.0.1:9444",
			ServerLeafFingerprint:   writerFP,
			ExpectedLineageID:       strings.Repeat("d", 64),
			ExpectedQualificationID: strings.Repeat("e", 64),
			ExpectedGeneration:      1,
			GatewayTLS:              gwClientFiles,
			AllocatorTLS:            allocClientFiles,
		},
	}

	if (configuration{}).EnableActiveTier1Writer {
		t.Fatal("EnableActiveTier1Writer must default to false")
	}
	if err := checkStaticConfig(valid, false); err != nil {
		t.Fatalf("expected valid active Tier 1 writer config to pass static check, got %v", err)
	}
	withPressure := valid
	pinnedWriter := *valid.ActiveTier1Writer
	withPressure.ActiveTier1Writer, withPressure.EnableTier3PressureAdvisory = &pinnedWriter, true
	tokenPath := filepath.Join(pki.dir, "pressure-token")
	if err := os.WriteFile(tokenPath, []byte(strings.Repeat("a", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	pinnedWriter.PressureAdvisory = &allocatorPressureAdvisoryConfig{Endpoint: "https://127.0.0.1:9446",
		TLS: securefiles.TLSFiles{CA: pki.caPath}, ServerSPKI: strings.Repeat("b", 64), TokenFile: tokenPath,
		Host: "host-a", Epoch: 1, Roster: strings.Repeat("c", 64)}
	if err := checkStaticConfig(withPressure, false); err != nil {
		t.Fatalf("active pressure inspection did not accept the explicit local trust contract: %v", err)
	}
	pinnedWriter.PressureAdvisory.TLS = allocClientFiles
	if err := checkStaticConfig(withPressure, false); err != errStaticConfig {
		t.Fatalf("observer reader accepted a writer credential: %v", err)
	}

	noFlag := valid
	noFlag.EnableActiveTier1Writer = false
	if err := validateActiveTier1WriterConfig(noFlag, false); !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatalf("expected ErrConfiguration without opt-in flag, got %v", err)
	}
	if err := checkStaticConfig(noFlag, false); err != errStaticConfig {
		t.Fatalf("expected checkStaticConfig failure without opt-in flag, got %v", err)
	}

	mutations := []struct {
		name   string
		mutate func(*configuration)
	}{
		{"pressure_flag_without_config", func(c *configuration) { c.EnableTier3PressureAdvisory = true }},
		{"pressure_config_without_flag", func(c *configuration) {
			cp := *c.ActiveTier1Writer
			cp.PressureAdvisory = &allocatorPressureAdvisoryConfig{}
			c.ActiveTier1Writer = &cp
		}},
		{"database_set", func(c *configuration) { c.Database = "/tmp/must-not-open.db" }},
		{"identity_set", func(c *configuration) { c.IdentityFile = "/tmp/must-not-open.id" }},
		{"guarded_offline_mix", func(c *configuration) { c.EnableGuardedNativeStock = true }},
		{"legacy_stock_mix", func(c *configuration) { c.EnableStockProvider = true }},
		{"native_stock_map_mix", func(c *configuration) { c.NativeStock = map[string]nativeStockPoolConfiguration{poolID: {}} }},
		{"missing_writer_block", func(c *configuration) { c.ActiveTier1Writer = nil }},
		{"missing_writer_generation", func(c *configuration) {
			cp := *c.ActiveTier1Writer
			cp.ExpectedGeneration = 0
			c.ActiveTier1Writer = &cp
		}},
		{"reused_gateway_allocator_leaf", func(c *configuration) {
			cp := *c.ActiveTier1Writer
			cp.AllocatorTLS = cp.GatewayTLS
			c.ActiveTier1Writer = &cp
		}},
		{"reused_server_leaf", func(c *configuration) {
			cp := *c.ActiveTier1Writer
			cp.GatewayTLS = c.ServerTLS
			c.ActiveTier1Writer = &cp
		}},
	}
	for _, tc := range mutations {
		cp := valid
		tc.mutate(&cp)
		if err := checkStaticConfig(cp, false); err == nil {
			t.Fatalf("case %s: expected checkStaticConfig refusal", tc.name)
		}
	}
	if err := checkStaticConfig(valid, true); err == nil {
		t.Fatal("expected checkStaticConfig refusal when provision=true is combined with EnableActiveTier1Writer")
	}
}

func TestActiveTier1WriterStartupRequiresInstalledCustody(t *testing.T) {
	ctx := context.Background()
	pki := newActiveGWTestPKI(t)

	controllerID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	poolA := "11111111-1111-4111-8111-111111111111"
	repoA := "22222222-2222-4222-8222-222222222222"
	groupID := "88888888-8888-4888-8888-888888888888"
	domain := strings.Repeat("d", 64)
	qualID := strings.Repeat("e", 64)

	_, writerTLS, writerFP := pki.mint(t, "writer-server", false)
	gwSrvFiles, _, _ := pki.mint(t, "gw-server", false)
	gwClientFiles, _, gwFP := pki.mint(t, "gw-writer-client", true)
	allocClientFiles, _, allocFP := pki.mint(t, "alloc-writer-client", true)
	_, opTLS, opFP := pki.mint(t, "operator-client", true)
	_, _, stockLeafFP := pki.mint(t, "stock-provider-a", true)
	_, _, ownerClientFP := pki.mint(t, "owner-client", true)
	_, ownerObserverTLS, _ := pki.mint(t, "owner-observer", true)
	_, ownerServerTLS, ownerServerFP := pki.mint(t, "owner-server", false)
	garmClientFiles, garmClientTLS, _ := pki.mint(t, "garm-client", true)
	_, garmSrvTLS, _ := pki.mint(t, "garm-proxy", false)

	poolAJSON := map[string]any{
		"id": poolA, "repo_id": repoA, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 1, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-a"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	garmSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("1", 64))
		w.Header().Set(managedsource.ControllerHeader, controllerID)
		switch r.URL.Path {
		case "/api/v1/pools":
			_ = json.NewEncoder(w).Encode([]any{poolAJSON})
		case "/api/v1/pools/" + poolA:
			_ = json.NewEncoder(w).Encode(poolAJSON)
		case "/api/v1/jobs":
			_ = json.NewEncoder(w).Encode([]any{})
		case "/api/v1/instances":
			_ = json.NewEncoder(w).Encode([]any{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	garmSrv.TLS = &tls.Config{
		Certificates: garmSrvTLS.Certificates,
		ClientCAs:    pki.roots.Clone(),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	garmSrv.StartTLS()
	defer garmSrv.Close()
	garmSPKI := sha256.Sum256(garmSrv.Certificate().RawSubjectPublicKeyInfo)
	garmSrvPin := hex.EncodeToString(garmSPKI[:])

	files := map[string]string{"bin/Runner.Listener": strings.Repeat("1", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	rawFiles, _ := json.Marshal(files)
	img := protectedboot.ImageDescriptor{
		InitSHA256: strings.Repeat("3", 64), LauncherSHA256: strings.Repeat("4", 64),
		BundleDigest: protectedboot.Hash(rawFiles), RunnerRelease: "2.321.0", UID: 1001, GID: 1001, Files: files,
	}
	policy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{
		Version: nativeapi.ProtectedPolicyVersion, Controller: controllerID, Host: "host-a", DomainID: domain,
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4",
		Pools: map[string]nativeapi.Pool{
			poolA: {
				Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("f", 64),
				Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"},
				StoragePool: "storage", Bridge: "bridge", ZFSDataset: "private", ProtectedImage: &img,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	desc := nativeidentity.Descriptor{
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf:     ownerServerFP,
		OwnerClientLeaf:     ownerClientFP,
		NativeServerKey:     strings.Repeat("e", 64),
		NativeOrigin:        nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)),
		NativeScope:         nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")),
		NativeServerName:    "tier1-host-a",
		NativeServerVersion: "6.0.4",
	}
	ownerEpoch, ownerScope := strings.Repeat("7", 64), strings.Repeat("8", 64)
	observerLeaf := nativeidentity.Fingerprint(ownerObserverTLS.Certificates[0].Certificate[0])
	ownerSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 ||
			nativeidentity.Fingerprint(r.TLS.PeerCertificates[0].Raw) != observerLeaf {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if epoch, scope := r.Header.Get(nativeidentity.OwnerEpochHeader), r.Header.Get(nativeidentity.OwnerEpochScopeHeader); (epoch != "" && epoch != ownerEpoch) || (scope != "" && scope != ownerScope) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(nativeidentity.OwnerEpochHeader, ownerEpoch)
		w.Header().Set(nativeidentity.OwnerEpochScopeHeader, ownerScope)
		switch r.URL.Path {
		case nativeidentity.Path:
			_ = json.NewEncoder(w).Encode(desc)
		case nativeidentity.OwnerEpochPath:
			challenge := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
			nonce, err := hex.DecodeString(challenge)
			if err != nil || len(nonce) != 32 || hex.EncodeToString(nonce) != challenge {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(nativeidentity.OwnerEpochRecord{
				Version: nativeidentity.OwnerEpochVersion, DomainID: desc.DomainID, PolicyDigest: desc.PolicyDigest,
				OwnerClientLeaf: desc.OwnerClientLeaf, OwnerServerLeaf: desc.OwnerServerLeaf,
				ScopeSHA256: ownerScope, Incarnation: ownerEpoch, Challenge: challenge,
				NativeServerKey: desc.NativeServerKey, NativeOrigin: desc.NativeOrigin, NativeScope: desc.NativeScope,
				NativeServerName: desc.NativeServerName, NativeServerVersion: desc.NativeServerVersion,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	ownerSrv.TLS = &tls.Config{
		Certificates: ownerServerTLS.Certificates,
		ClientCAs:    pki.roots.Clone(),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	ownerSrv.StartTLS()
	defer ownerSrv.Close()

	dbPath := filepath.Join(pki.dir, "canonical-active.db")
	idPath := filepath.Join(pki.dir, "canonical-active.id")
	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	if err := admission.InitializeSQLite(dbPath, idPath, admission.Config{
		MaxObservationAge: time.Hour, Global: budget,
		Hosts: map[string]admission.Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{poolA: {Budget: budget, Hosts: []string{"host-a"}}},
	}); err != nil {
		t.Fatal(err)
	}
	rawID, err := os.ReadFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	lineageID := strings.TrimSuffix(string(rawID), "\n")

	initStore, err := admission.OpenRuntimeSQLite(dbPath, idPath)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := initStore.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	obsDesc, err := nativeidentity.Observe(ctx, nativeidentity.Configuration{
		Endpoint: ownerSrv.URL, TLS: ownerObserverTLS, DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf: ownerServerFP, OwnerClientLeaf: ownerClientFP,
	})
	if err != nil {
		t.Fatal(err)
	}
	hb, err := admission.ObservedNativeHostBinding("host-a", obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := initStore.BindHostIdentities(ctx, fence, []admission.HostBinding{hb}); err != nil {
		t.Fatal(err)
	}
	hostBinding, err := initStore.LookupHostBinding(ctx, "host-a")
	if err != nil {
		t.Fatal(err)
	}
	domainBinding, err := initStore.EnrollNativeDomain(ctx, admission.NativeDomainSpec{
		Controller: controllerID, Host: "host-a", HostBindingSequence: hostBinding.Sequence,
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerClientLeaf: ownerClientFP, OwnerServerLeaf: ownerServerFP,
	}, obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := initStore.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{
		Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true,
	}}}); err != nil {
		t.Fatal(err)
	}

	ownershipA := stockidentity.Configuration{
		Endpoint: garmSrv.URL, Provider: "stock", Pool: poolA, TLS: garmClientTLS,
		ManagedServerKeyPin: garmSrvPin, ManagedControllerID: controllerID,
	}
	obsPoolA, err := stockidentity.Observe(ctx, ownershipA)
	if err != nil {
		t.Fatal(err)
	}
	if err := initStore.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	authA := admission.StockProviderAuthority{
		Controller: controllerID, PoolID: poolA, ProviderName: "stock", ClientFingerprint: stockLeafFP,
	}
	execImg := admission.ExecutionImage{
		Controller: controllerID, Flavor: "small", Image: "prebuilt",
		Fingerprint: strings.Repeat("f", 64), Profiles: []string{"runner"}, Type: "container", Arch: "amd64",
	}
	if _, err := initStore.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
		SourceIdentity: obsPoolA.SourceIdentity(), SizeProfile: "small", Authority: authA, Execution: execImg,
	}, obsPoolA, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
		t.Fatal(err)
	}
	if err := initStore.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{
			{ID: repoA, Weight: 1, MaxRunners: 1, Pools: []admission.BrokerPoolPolicy{{ID: poolA, MaxRunners: 1}}},
		},
		Groups: []admission.ServerGroup{{
			ID: groupID, Name: "gw-shared-cap-one", Hosts: []string{"host-a"}, Repositories: []string{repoA}, Pools: []string{},
			Limit: admission.Resources{CPU: 2000, RAM: 2048, Runners: 1},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	_ = initStore.Close()

	if err := admission.MigrateActiveTier1SQLite(ctx, dbPath, idPath); err != nil {
		t.Fatal(err)
	}
	if _, err := admission.ActivateTier1ActiveLedger(ctx, dbPath, idPath, admission.Tier1ActivationSpec{
		Version: admission.Tier1ActiveActivationVersion, LineageID: lineageID,
		WriterAuthorityID: writerFP, ControllerID: controllerID,
		GatewayClientLeaf: gwFP, AllocatorClientLeaf: allocFP, OperatorClientLeaf: opFP,
		Owners: []admission.Tier1OwnerIdentityPin{{
			Host: "host-a", DomainBindingSequence: domainBinding.Sequence,
			DomainID: policy.DomainID(), PolicyDigest: policy.Digest(),
			OwnerClientLeaf: ownerClientFP, OwnerServerLeaf: ownerServerFP,
		}},
		Scopes: []admission.Tier1ScopePin{{
			GroupID: groupID, RepositoryID: repoA, PoolID: poolA, Host: "host-a", Authority: authA,
		}},
		QualificationID: qualID,
	}); err != nil {
		t.Fatal(err)
	}

	writerSrv, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{
		Database: dbPath, IdentityFile: idPath, ServerTLS: writerTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer writerSrv.Close()

	metaA, err := stockjit.NewManaged(ctx, stockjit.Policy{
		MetadataURL: garmSrv.URL + "/api/v1/metadata", ControllerID: controllerID, PoolID: poolA, GitHubURL: "https://github.com/org/repo-a",
	}, ownershipA)
	if err != nil {
		t.Fatal(err)
	}
	defer metaA.Close()

	activeNS, err := gateway.NewActiveGuardedNativeStock(ctx, writerSrv.Store(), controllerID, map[string]gateway.NativeStockPool{
		poolA: {
			Metadata: metaA, Ownership: ownershipA,
			Hosts: map[string]nativecontroller.Configuration{
				"host-a": {
					Store: writerSrv.Store(), Policy: policy, DomainBindingSequence: domainBinding.Sequence, RequireOwnerEpoch: true,
					Owner: nativeidentity.Configuration{
						Endpoint: ownerSrv.URL, TLS: ownerObserverTLS,
						DomainID: policy.DomainID(), PolicyDigest: policy.Digest(),
						OwnerClientLeaf: ownerClientFP, OwnerServerLeaf: ownerServerFP,
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writerSrv.AttachActiveNativeStock(activeNS); err != nil {
		t.Fatal(err)
	}

	writerHTTP := httptest.NewUnstartedServer(writerSrv)
	writerHTTP.TLS = writerSrv.TLSConfig()
	writerHTTP.StartTLS()
	defer writerHTTP.Close()

	gwCfg := configuration{
		EnableActiveTier1Writer: true,
		Listen:                  "127.0.0.1:0",
		Controller:              controllerID,
		Pools: map[string]gateway.PoolPolicy{
			poolA: {
				Host: "host-a", CPU: 1000, RAM: 1024, Flavor: "small", Image: "prebuilt",
				Fingerprint: strings.Repeat("f", 64), Profiles: []string{"runner"},
				Type: "container", Arch: common.Amd64,
			},
		},
		Garm: garmConfiguration{
			ManagedProxy: true, ProxyServerKeyPin: garmSrvPin, Endpoint: garmSrv.URL,
			TLS: garmClientFiles, Providers: []string{"stock"},
		},
		ServerTLS: gwSrvFiles,
		AllocatorLoop: &allocatorLoopConfiguration{
			RepositoryIDs: []string{repoA}, IntervalSeconds: 60, GrantTTLSeconds: 60,
		},
		StockProviderScopes: []gatewayrpc.StockScope{{
			Controller: controllerID, PoolID: poolA, ProviderName: "stock", ClientFingerprint: stockLeafFP,
		}},
		ActiveTier1Writer: &activeTier1WriterConfiguration{
			Endpoint:                writerHTTP.URL,
			ServerLeafFingerprint:   writerFP,
			ExpectedLineageID:       lineageID,
			ExpectedQualificationID: qualID,
			ExpectedGeneration:      1,
			GatewayTLS:              gwClientFiles,
			AllocatorTLS:            allocClientFiles,
		},
	}

	// 1. Fail closed on mismatched qualification ID.
	badQualCfg := gwCfg
	cpQual := *gwCfg.ActiveTier1Writer
	cpQual.ExpectedQualificationID = strings.Repeat("f", 64)
	badQualCfg.ActiveTier1Writer = &cpQual
	lnBad, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := serveOnListener(ctx, badQualCfg, false, false, lnBad); !errors.Is(err, tier1writer.ErrConflict) {
		t.Fatalf("expected ErrConflict on mismatched qualification ID, got %v", err)
	}
	for _, change := range []struct {
		name string
		edit func(*activeTier1WriterConfiguration)
	}{
		{"generation", func(c *activeTier1WriterConfiguration) { c.ExpectedGeneration++ }},
		{"lineage", func(c *activeTier1WriterConfiguration) { c.ExpectedLineageID = strings.Repeat("f", 64) }},
	} {
		t.Run(change.name, func(t *testing.T) {
			wrong := gwCfg
			pin := *gwCfg.ActiveTier1Writer
			change.edit(&pin)
			wrong.ActiveTier1Writer = &pin
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			if err := serveOnListener(ctx, wrong, false, false, ln); !errors.Is(err, tier1writer.ErrConflict) {
				t.Fatalf("expected stale writer pin to prevent startup, got %v", err)
			}
		})
	}

	// 2. Fail closed when writer endpoint is unavailable.
	badEndpointCfg := gwCfg
	cpEP := *gwCfg.ActiveTier1Writer
	cpEP.Endpoint = "https://127.0.0.1:1"
	badEndpointCfg.ActiveTier1Writer = &cpEP
	lnDown, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := serveOnListener(ctx, badEndpointCfg, false, false, lnDown); !errors.Is(err, tier1writer.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable when writer is unreachable, got %v", err)
	}

	// A valid model writer still lacks proof of installed custody.
	gwLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := serveOnListener(ctx, gwCfg, false, false, gwLn); !errors.Is(err, errInstalledTier1Custody) {
		t.Fatalf("expected custody refusal for an unattested writer, got %v", err)
	}

	// Fence writer authority and confirm gateway refuses to start (fail closed).
	opClient, err := tier1writer.NewClient(tier1writer.ClientConfig{
		Endpoint: writerHTTP.URL, ServerLeafFingerprint: writerFP, ExpectedLineageID: lineageID,
	}, opTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer opClient.Close()
	if _, err := opClient.FenceAuthority(ctx, tier1writer.DeterministicOperationID("fence", "test"), 1, "test-fence"); err != nil {
		t.Fatal(err)
	}
	lnFenced, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := serveOnListener(ctx, gwCfg, false, false, lnFenced); !errors.Is(err, tier1writer.ErrUnavailable) {
		t.Fatalf("expected gateway startup refusal when writer authority is fenced, got %v", err)
	}
}
