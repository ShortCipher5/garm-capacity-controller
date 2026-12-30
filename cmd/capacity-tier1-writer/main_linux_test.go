//go:build linux

package main

import (
	"bytes"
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

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type cliTestPKI struct {
	dir    string
	caPath string
	caCert *x509.Certificate
	caDER  []byte
	caKey  *ecdsa.PrivateKey
	roots  *x509.CertPool
	serial int64
}

func newCLITestPKI(t *testing.T) *cliTestPKI {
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
		Subject:      pkix.Name{CommonName: "tier1-writer-cli-ca"},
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
	return &cliTestPKI{dir: dir, caPath: caPath, caCert: cert, caDER: der, caKey: key, roots: roots, serial: 1}
}

func (p *cliTestPKI) mintFiles(t *testing.T, name string, client bool) (securefiles.TLSFiles, *tls.Config, string) {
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

func makeCLIProtectedPolicySpec(controllerID, host, domainID, poolA string) nativeapi.PolicySpec {
	files := map[string]string{"bin/Runner.Listener": strings.Repeat("1", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	rawFiles, _ := json.Marshal(files)
	img := protectedboot.ImageDescriptor{
		InitSHA256: strings.Repeat("3", 64), LauncherSHA256: strings.Repeat("4", 64),
		BundleDigest: protectedboot.Hash(rawFiles), RunnerRelease: "2.321.0", UID: 1001, GID: 1001, Files: files,
	}
	poolSpec := nativeapi.Pool{
		Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("f", 64),
		Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"},
		StoragePool: "storage", Bridge: "bridge", ZFSDataset: "private", ProtectedImage: &img,
	}
	return nativeapi.PolicySpec{
		Version: nativeapi.ProtectedPolicyVersion, Controller: controllerID, Host: host, DomainID: domainID,
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4",
		Pools: map[string]nativeapi.Pool{poolA: poolSpec},
	}
}

func setupActivatedCLILedger(t *testing.T, pki *cliTestPKI, recipes ...*adminview.BrokerProfileRecipe) (dbPath, idPath, lineageID, writerFP, nextWriterFP string, writerTLS *tls.Config, opFiles securefiles.TLSFiles) {
	return setupActivatedCLIWithPoolLimit(t, pki, 1, recipes...)
}
func setupActivatedCLIWithPoolLimit(t *testing.T, pki *cliTestPKI, limit int64, recipes ...*adminview.BrokerProfileRecipe) (dbPath, idPath, lineageID, writerFP, nextWriterFP string, writerTLS *tls.Config, opFiles securefiles.TLSFiles) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dbPath = filepath.Join(dir, "canonical-active.db")
	idPath = filepath.Join(dir, "canonical-active.id")

	controllerID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	poolA := "11111111-1111-4111-8111-111111111111"
	repoA := "22222222-2222-4222-8222-222222222222"
	groupID := "88888888-8888-4888-8888-888888888888"
	domain := strings.Repeat("d", 64)

	_, writerTLS, writerFP = pki.mintFiles(t, "writer-gen1", false)
	_, _, nextWriterFP = pki.mintFiles(t, "writer-gen2", false)
	_, _, gwFP := pki.mintFiles(t, "gateway", true)
	_, _, allocFP := pki.mintFiles(t, "allocator", true)
	opFiles, _, opFP := pki.mintFiles(t, "operator", true)
	_, _, stockAFP := pki.mintFiles(t, "stock-a", true)

	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	cfg := admission.Config{
		MaxObservationAge: time.Hour,
		Global:            budget,
		Hosts:             map[string]admission.Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools:             map[string]admission.Pool{poolA: {Budget: budget, Hosts: []string{"host-a"}}},
	}
	if err := admission.InitializeSQLite(dbPath, idPath, cfg); err != nil {
		t.Fatal(err)
	}
	rawID, err := os.ReadFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	lineageID = strings.TrimSuffix(string(rawID), "\n")

	store, err := admission.OpenRuntimeSQLite(dbPath, idPath)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := nativeapi.NewPolicy(makeCLIProtectedPolicySpec(controllerID, "host-a", domain, poolA))
	if err != nil {
		t.Fatal(err)
	}
	var desc nativeidentity.Descriptor
	ownerSrv, ownerCliTLS, ownerAuthTLS := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == nativeidentity.Path {
			_ = json.NewEncoder(w).Encode(desc)
			return
		}
		w.WriteHeader(404)
	}))
	desc = nativeidentity.Descriptor{
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf:     nativeidentity.Fingerprint(ownerSrv.TLS.Certificates[0].Certificate[0]),
		OwnerClientLeaf:     nativeidentity.Fingerprint(ownerAuthTLS.Certificates[0].Certificate[0]),
		NativeServerKey:     strings.Repeat("e", 64),
		NativeOrigin:        nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)),
		NativeScope:         nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")),
		NativeServerName:    "tier1-host-a",
		NativeServerVersion: "6.0.4",
	}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	obsDesc, err := nativeidentity.Observe(ctx, nativeidentity.Configuration{
		Endpoint: ownerSrv.URL, TLS: ownerCliTLS, DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf: desc.OwnerServerLeaf, OwnerClientLeaf: desc.OwnerClientLeaf,
	})
	if err != nil {
		t.Fatal(err)
	}
	hb, err := admission.ObservedNativeHostBinding("host-a", obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindHostIdentities(ctx, fence, []admission.HostBinding{hb}); err != nil {
		t.Fatal(err)
	}
	hostBinding, err := store.LookupHostBinding(ctx, "host-a")
	if err != nil {
		t.Fatal(err)
	}
	domainBinding, err := store.EnrollNativeDomain(ctx, admission.NativeDomainSpec{
		Controller: controllerID, Host: "host-a", HostBindingSequence: hostBinding.Sequence,
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerClientLeaf: desc.OwnerClientLeaf, OwnerServerLeaf: desc.OwnerServerLeaf,
	}, obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{
		Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true,
	}}}); err != nil {
		t.Fatal(err)
	}

	poolAJSON := map[string]any{
		"id": poolA, "repo_id": repoA, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 1, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-a"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	stockSrv, stockTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("1", 64))
		w.Header().Set(managedsource.ControllerHeader, controllerID)
		if r.URL.Path == "/api/v1/pools/"+poolA {
			_ = json.NewEncoder(w).Encode(poolAJSON)
			return
		}
		w.WriteHeader(404)
	}))
	spki := sha256.Sum256(stockSrv.Certificate().RawSubjectPublicKeyInfo)
	sourcePin := hex.EncodeToString(spki[:])
	stockConfig := stockidentity.Configuration{
		Endpoint: stockSrv.URL, Provider: "stock", Pool: poolA, TLS: stockTrust,
		ManagedServerKeyPin: sourcePin, ManagedControllerID: controllerID,
	}
	obsA, err := stockidentity.Observe(ctx, stockConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	authA := admission.StockProviderAuthority{
		Controller: controllerID, PoolID: poolA, ProviderName: "stock", ClientFingerprint: stockAFP,
	}
	execImg := admission.ExecutionImage{
		Controller: controllerID, Flavor: "small", Image: "prebuilt",
		Fingerprint: strings.Repeat("f", 64), Profiles: []string{"runner"}, Type: "container", Arch: "amd64",
	}
	for _, recipe := range recipes {
		*recipe = adminview.BrokerProfileRecipe{
			ID: "existing-pool", TrustIdentity: sourcePin, Transport: stockConfig,
			Request:  admission.BrokerPoolProfileRequest{SourceIdentity: obsA.SourceIdentity(), Authority: authA, Execution: execImg},
			Policies: map[int64]nativeapi.Policy{domainBinding.Sequence: policy},
			AllowedSizes: map[string]admission.Resources{
				"small":          {CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1},
				"medium":         {CPU: 2000, RAM: 4096, Disk: 2048, Runners: 1},
				"browser-medium": {CPU: 2000, RAM: 3072, Disk: 8192, Runners: 1},
			},
		}
	}
	if _, err := store.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
		SourceIdentity: obsA.SourceIdentity(), SizeProfile: "small", Authority: authA, Execution: execImg,
	}, obsA, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{
			{ID: repoA, Weight: 1, MaxRunners: limit, Pools: []admission.BrokerPoolPolicy{{ID: poolA, MaxRunners: limit}}},
		},
		Groups: []admission.ServerGroup{{
			ID: groupID, Name: "cli-shared-cap-one", Hosts: []string{"host-a"}, Repositories: []string{repoA}, Pools: []string{},
			Limit: admission.Resources{CPU: 2000, RAM: 2048, Runners: 1},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	if err := admission.MigrateActiveTier1SQLite(ctx, dbPath, idPath); err != nil {
		t.Fatal(err)
	}
	if _, err := admission.ActivateTier1ActiveLedger(ctx, dbPath, idPath, admission.Tier1ActivationSpec{
		Version:             admission.Tier1ActiveActivationVersion,
		LineageID:           lineageID,
		WriterAuthorityID:   writerFP,
		ControllerID:        controllerID,
		GatewayClientLeaf:   gwFP,
		AllocatorClientLeaf: allocFP,
		OperatorClientLeaf:  opFP,
		Owners: []admission.Tier1OwnerIdentityPin{{
			Host:                  "host-a",
			DomainBindingSequence: domainBinding.Sequence,
			DomainID:              policy.DomainID(),
			PolicyDigest:          policy.Digest(),
			OwnerClientLeaf:       desc.OwnerClientLeaf,
			OwnerServerLeaf:       desc.OwnerServerLeaf,
		}},
		Scopes: []admission.Tier1ScopePin{{
			GroupID:      groupID,
			RepositoryID: repoA,
			PoolID:       poolA,
			Host:         "host-a",
			Authority:    authA,
		}},
		QualificationID: strings.Repeat("e", 64),
	}); err != nil {
		t.Fatal(err)
	}
	return dbPath, idPath, lineageID, writerFP, nextWriterFP, writerTLS, opFiles
}

func TestCapacityTier1WriterServeDefaultOffAndValidation(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	// Default-off: serving without --allow-experimental-tier1-writer MUST fail.
	err := run(ctx, []string{"serve", "--config", "/nonexistent.json"}, &stdout, &stderr)
	if !errors.Is(err, errOptInRequired) {
		t.Fatalf("expected errOptInRequired without opt-in flag, got %v", err)
	}

	// Wildcard or public listen addresses must be refused.
	for _, bad := range []string{"0.0.0.0:8443", "8.8.8.8:8443", ":8443", "not-an-addr"} {
		if err := validateListenAddr(bad); !errors.Is(err, errConfig) {
			t.Fatalf("expected errConfig for listen=%q, got %v", bad, err)
		}
	}
	for _, okAddr := range []string{"127.0.0.1:8443", "10.0.0.10:8443", "192.168.1.5:8443"} {
		if err := validateListenAddr(okAddr); err != nil {
			t.Fatalf("expected valid loopback/private listen=%q, got %v", okAddr, err)
		}
	}

	// An explicit opt-in with valid static configuration still requires
	// independently pinned owner custody before reading any runtime files.
	pki := newCLITestPKI(t)
	srvFiles, _, _ := pki.mintFiles(t, "srv-v32", false)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "v32.db")
	idPath := filepath.Join(dir, "v32.id")
	poolA := "11111111-1111-4111-8111-111111111111"
	controllerID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	budget := admission.Resources{CPU: 2000, RAM: 4096, Disk: 8192, Runners: 2}
	if err := admission.InitializeSQLite(dbPath, idPath, admission.Config{
		MaxObservationAge: time.Hour, Global: budget,
		Hosts: map[string]admission.Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{poolA: {Budget: budget, Hosts: []string{"host-a"}}},
	}); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	badCfg := writerServeConfig{
		Listen:       ln.Addr().String(),
		Controller:   controllerID,
		Database:     dbPath,
		IdentityFile: idPath,
		ServerTLS:    srvFiles,
		Garm: writerGarmConfig{
			ManagedProxy:      true,
			ProxyServerKeyPin: strings.Repeat("9", 64),
			Endpoint:          "https://127.0.0.1:9445",
			TLS:               srvFiles,
		},
		Pools: map[string]writerPoolConfig{
			poolA: {
				ProviderName:      "stock",
				ClientFingerprint: strings.Repeat("c", 64),
				MetadataURL:       "https://127.0.0.1:9445/api/v1/metadata",
				GitHubURL:         "https://github.com/org/repo-a",
				Hosts: map[string]writerHostConfig{
					"host-a": {
						DomainBindingSequence: 1,
						Policy:                makeCLIProtectedPolicySpec(controllerID, "host-a", strings.Repeat("d", 64), poolA),
						OwnerEndpoint:         "https://127.0.0.1:9446",
						OwnerTLS:              srvFiles,
						OwnerClientLeaf:       strings.Repeat("d", 64),
						OwnerServerLeaf:       strings.Repeat("e", 64),
						ExpectedOwnerEpoch:    strings.Repeat("7", 64),
						ExpectedOwnerScope:    strings.Repeat("8", 64),
					},
				},
			},
		},
	}
	for _, invalid := range []string{"garbage", strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("a", 66)} {
		candidate := badCfg
		candidate.GatewaySuccessorReviewPublicKey = invalid
		if err := validateServeConfig(candidate); !errors.Is(err, errConfig) {
			t.Fatalf("malformed reviewer key passed validation: %v", err)
		}
	}
	for _, valid := range []string{"", strings.Repeat("a", 64)} {
		candidate := badCfg
		candidate.GatewaySuccessorReviewPublicKey = valid
		if err := validateServeConfig(candidate); err != nil {
			t.Fatalf("default-off or canonical public key validation: %v", err)
		}
	}
	badCfg.ServerTLS = securefiles.TLSFiles{}
	if err := serveWriterWithListener(ctx, badCfg, ln); !errors.Is(err, errGuardedOwnerCustody) {
		t.Fatalf("expected missing custody before runtime file reads, got %v", err)
	}
	hosts := badCfg.Pools[poolA].Hosts
	host := hosts["host-a"]
	missingEpoch := host
	missingEpoch.ExpectedOwnerEpoch = ""
	hosts["host-a"] = missingEpoch
	if err := validateServeConfig(badCfg); !errors.Is(err, errGuardedOwnerEpoch) {
		t.Fatalf("expected a specific missing owner pin refusal, got %v", err)
	}
	pool := host.Policy.Pools[poolA]
	pool.ZFSDataset = ""
	host.Policy.Pools[poolA] = pool
	hosts["host-a"] = host
	if err := validateServeConfig(badCfg); !errors.Is(err, errGuardedZFS) {
		t.Fatalf("expected a specific unqualified storage refusal, got %v", err)
	}
}

func TestCapacityTier1WriterOperatorCLILifecycle(t *testing.T) {
	ctx := context.Background()
	pki := newCLITestPKI(t)
	dbPath, idPath, lineageID, writerFP, nextWriterFP, writerTLS, opFiles := setupActivatedCLILedger(t, pki)

	srv, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{
		Database:     dbPath,
		IdentityFile: idPath,
		ServerTLS:    writerTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = srv.TLSConfig()
	ts.StartTLS()
	defer ts.Close()

	opCfgPath := filepath.Join(pki.dir, "operator.json")
	opCfgRaw, err := json.Marshal(writerOperatorConfig{
		Endpoint:              ts.URL,
		ServerLeafFingerprint: writerFP,
		ExpectedLineageID:     lineageID,
		TLS:                   opFiles,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opCfgPath, opCfgRaw, 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Status reports active generation 1.
	var stdout, stderr bytes.Buffer
	if err := run(ctx, []string{"status", "--config", opCfgPath}, &stdout, &stderr); err != nil {
		t.Fatalf("status failed: %v (%s)", err, stderr.String())
	}
	var st admission.Tier1ActiveStatusReport
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.State != "active" || !st.Activated || st.Generation != 1 || st.GrantsPaused || st.HeldChargeCount != 0 {
		t.Fatalf("unexpected initial status: %+v", st)
	}
	var readiness struct {
		RetirementCustodyReady *bool `json:"retirement_custody_ready"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &readiness); err != nil || readiness.RetirementCustodyReady == nil || *readiness.RetirementCustodyReady {
		t.Fatalf("CLI did not explicitly report missing installed custody: %s", &stdout)
	}

	// 2. Pause new grants without stopping existing jobs.
	stdout.Reset()
	if err := run(ctx, []string{"pause", "--config", opCfgPath}, &stdout, &stderr); err != nil {
		t.Fatalf("pause failed: %v", err)
	}
	stdout.Reset()
	if err := run(ctx, []string{"status", "--config", opCfgPath}, &stdout, &stderr); err != nil {
		t.Fatalf("status after pause failed: %v", err)
	}
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.State != "grants_paused" || !st.GrantsPaused {
		t.Fatalf("expected grants_paused status, got %+v", st)
	}

	// 3. Resume new grants.
	stdout.Reset()
	if err := run(ctx, []string{"resume", "--config", opCfgPath}, &stdout, &stderr); err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	stdout.Reset()
	if err := run(ctx, []string{"status", "--config", opCfgPath}, &stdout, &stderr); err != nil {
		t.Fatalf("status after resume failed: %v", err)
	}
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.State != "active" || st.GrantsPaused {
		t.Fatalf("expected active status after resume, got %+v", st)
	}

	// 4. Prepare and commit generation handover 1 -> 2.
	reqID := strings.Repeat("5", 64)
	stdout.Reset()
	if err := run(ctx, []string{"prepare-handover", "--config", opCfgPath, "--request-id", reqID, "--to-authority", nextWriterFP}, &stdout, &stderr); err != nil {
		t.Fatalf("prepare-handover failed: %v", err)
	}
	stdout.Reset()
	if err := run(ctx, []string{"status", "--config", opCfgPath}, &stdout, &stderr); err != nil {
		t.Fatalf("status after prepare-handover failed: %v", err)
	}
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.State != "handover_pending" || !st.HandoverPending || st.PendingHandover == nil || st.PendingHandover.NextGeneration != 2 {
		t.Fatalf("expected handover_pending status, got %+v", st)
	}

	stdout.Reset()
	if err := run(ctx, []string{"commit-handover", "--config", opCfgPath, "--request-id", reqID, "--next-generation", "2", "--to-authority", nextWriterFP}, &stdout, &stderr); err != nil {
		t.Fatalf("commit-handover failed: %v", err)
	}
	// Old gen-1 writer must now be rejected after handover commit.
	stdout.Reset()
	if err := run(ctx, []string{"status", "--config", opCfgPath}, &stdout, &stderr); err == nil {
		t.Fatal("expected old gen-1 writer to be refused after commit-handover")
	}

	// 5. Fence authority on a fresh ledger and verify fail-closed status.
	db2, id2, lin2, w2FP, _, w2TLS, op2Files := setupActivatedCLILedger(t, pki)
	srv2, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{Database: db2, IdentityFile: id2, ServerTLS: w2TLS})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	ts2 := httptest.NewUnstartedServer(srv2)
	ts2.TLS = srv2.TLSConfig()
	ts2.StartTLS()
	defer ts2.Close()

	opCfg2 := filepath.Join(pki.dir, "operator2.json")
	raw2, err := json.Marshal(writerOperatorConfig{Endpoint: ts2.URL, ServerLeafFingerprint: w2FP, ExpectedLineageID: lin2, TLS: op2Files})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opCfg2, raw2, 0600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := run(ctx, []string{"fence", "--config", opCfg2, "--reason", "operator-emergency-stop"}, &stdout, &stderr); err != nil {
		t.Fatalf("fence failed: %v", err)
	}
	stdout.Reset()
	if err := run(ctx, []string{"status", "--config", opCfg2}, &stdout, &stderr); err != nil {
		t.Fatalf("status after fence failed: %v", err)
	}
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.State != "fenced" || !st.Fenced {
		t.Fatalf("expected fenced status, got %+v", st)
	}
	if err := run(ctx, []string{"pause", "--config", opCfg2}, &stdout, &stderr); err == nil {
		t.Fatal("expected pause on fenced authority to fail closed")
	}
}
