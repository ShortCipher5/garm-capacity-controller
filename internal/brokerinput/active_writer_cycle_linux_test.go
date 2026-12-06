//go:build linux

package brokerinput

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func mintActiveCyclePKI(t *testing.T) (*x509.CertPool, func(cn string, client bool) (*tls.Config, string)) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "active-cycle-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	var serial int64 = 1
	return roots, func(cn string, client bool) (*tls.Config, string) {
		serial++
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		usage := x509.ExtKeyUsageServerAuth
		if client {
			usage = x509.ExtKeyUsageClientAuth
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Config{
			RootCAs:      roots.Clone(),
			Certificates: []tls.Certificate{{Certificate: [][]byte{der, caDER}, PrivateKey: k}},
			MinVersion:   tls.VersionTLS13,
		}, tier1writer.LeafFingerprint(leaf)
	}
}

func TestActiveWriterFixedPoolCapOneContentionReadOnlyDenialAndReleaseAdmission(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const (
		controllerID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		poolA        = "11111111-1111-4111-8111-111111111111"
		repoA        = "22222222-2222-4222-8222-222222222222"
		poolB        = "66666666-6666-4666-8666-666666666666"
		repoB        = "77777777-7777-4777-8777-777777777777"
		groupID      = "88888888-8888-4888-8888-888888888888"
	)

	_, mint := mintActiveCyclePKI(t)
	writerTLS, writerFP := mint("writer-srv", false)
	gatewayTLS, gatewayFP := mint("gateway", true)
	allocatorTLS, allocatorFP := mint("allocator", true)
	_, operatorFP := mint("operator", true)

	dbPath := filepath.Join(dir, "active-cap1.db")
	idPath := filepath.Join(dir, "active-cap1.id")
	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	cfg := admission.Config{
		MaxObservationAge: time.Hour,
		Global:            budget,
		Hosts:             map[string]admission.Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{
			poolA: {Budget: budget, Hosts: []string{"host-a"}},
			poolB: {Budget: budget, Hosts: []string{"host-a"}},
		},
	}
	if err := admission.InitializeSQLite(dbPath, idPath, cfg); err != nil {
		t.Fatal(err)
	}
	rawID, err := os.ReadFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	lineageID := strings.TrimSuffix(string(rawID), "\n")

	store, err := admission.OpenRuntimeSQLite(dbPath, idPath)
	if err != nil {
		t.Fatal(err)
	}
	domain := strings.Repeat("d", 64)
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
	policy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{
		Version: nativeapi.ProtectedPolicyVersion, Controller: controllerID, Host: "host-a", DomainID: domain,
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4",
		Pools: map[string]nativeapi.Pool{poolA: poolSpec, poolB: poolSpec},
	})
	if err != nil {
		t.Fatal(err)
	}

	var desc nativeidentity.Descriptor
	fixtureIncarnation, fixtureScope := strings.Repeat("7", 64), strings.Repeat("8", 64)
	ownerSrv, ownerCliTLS, ownerAuthTLS := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == nativeidentity.OwnerEpochPath {
			w.Header().Set(nativeidentity.OwnerEpochHeader, fixtureIncarnation)
			w.Header().Set(nativeidentity.OwnerEpochScopeHeader, fixtureScope)
			_ = json.NewEncoder(w).Encode(nativeidentity.OwnerEpochRecord{
				Version: nativeidentity.OwnerEpochVersion, DomainID: desc.DomainID, PolicyDigest: desc.PolicyDigest,
				OwnerServerLeaf: desc.OwnerServerLeaf, OwnerClientLeaf: desc.OwnerClientLeaf,
				NativeServerKey: desc.NativeServerKey, NativeOrigin: desc.NativeOrigin, NativeScope: desc.NativeScope,
				NativeServerName: desc.NativeServerName, NativeServerVersion: desc.NativeServerVersion,
				ScopeSHA256: fixtureScope, Incarnation: fixtureIncarnation, Challenge: r.Header.Get(nativeidentity.OwnerEpochChallengeHeader),
			})
			return
		}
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
		"max_runners": 2, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-a-isolated"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	poolBJSON := map[string]any{
		"id": poolB, "repo_id": repoB, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 2, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-b-isolated"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	var garmMu sync.Mutex
	jobAQueued, jobBQueued := true, false
	stockSrv, stockTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		garmMu.Lock()
		defer garmMu.Unlock()
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("1", 64))
		w.Header().Set(managedsource.ControllerHeader, controllerID)
		if strings.HasPrefix(r.URL.Path, "/api/v1/pools") && r.Method != http.MethodGet {
			t.Errorf("forbidden dynamic GARM pool write: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(405)
			return
		}
		switch r.URL.Path {
		case "/api/v1/pools":
			_ = json.NewEncoder(w).Encode([]any{poolAJSON, poolBJSON})
		case "/api/v1/pools/" + poolA:
			_ = json.NewEncoder(w).Encode(poolAJSON)
		case "/api/v1/pools/" + poolB:
			_ = json.NewEncoder(w).Encode(poolBJSON)
		case "/api/v1/jobs":
			jobs := []any{}
			if jobAQueued {
				jobs = append(jobs, map[string]any{
					"workflow_job_id": 1001, "repo_id": repoA, "status": "queued",
					"labels":     []string{"self-hosted", "linux", "x64", "repo-a-isolated"},
					"created_at": time.Now().Add(-2 * time.Minute), "locked_by": "00000000-0000-0000-0000-000000000000",
				})
			}
			if jobBQueued {
				jobs = append(jobs, map[string]any{
					"workflow_job_id": 2002, "repo_id": repoB, "status": "queued",
					"labels":     []string{"self-hosted", "linux", "x64", "repo-b-isolated"},
					"created_at": time.Now().Add(-time.Minute), "locked_by": "00000000-0000-0000-0000-000000000000",
				})
			}
			_ = json.NewEncoder(w).Encode(jobs)
		case "/api/v1/instances":
			_ = json.NewEncoder(w).Encode([]any{})
		default:
			w.WriteHeader(404)
		}
	}))
	spki := sha256.Sum256(stockSrv.Certificate().RawSubjectPublicKeyInfo)
	sourcePin := hex.EncodeToString(spki[:])
	obsA, err := stockidentity.Observe(ctx, stockidentity.Configuration{
		Endpoint: stockSrv.URL, Provider: "stock", Pool: poolA, TLS: stockTrust,
		ManagedServerKeyPin: sourcePin, ManagedControllerID: controllerID,
	})
	if err != nil {
		t.Fatal(err)
	}
	obsB, err := stockidentity.Observe(ctx, stockidentity.Configuration{
		Endpoint: stockSrv.URL, Provider: "stock", Pool: poolB, TLS: stockTrust,
		ManagedServerKeyPin: sourcePin, ManagedControllerID: controllerID,
	})
	if err != nil {
		t.Fatal(err)
	}
	authA := admission.StockProviderAuthority{Controller: controllerID, PoolID: poolA, ProviderName: "stock", ClientFingerprint: strings.Repeat("5", 64)}
	authB := admission.StockProviderAuthority{Controller: controllerID, PoolID: poolB, ProviderName: "stock", ClientFingerprint: strings.Repeat("6", 64)}
	if err := store.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	execImg := admission.ExecutionImage{
		Controller: controllerID, Flavor: "small", Image: "prebuilt",
		Fingerprint: strings.Repeat("f", 64), Profiles: []string{"runner"}, Type: "container", Arch: "amd64",
	}
	if _, err := store.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
		SourceIdentity: obsA.SourceIdentity(), SizeProfile: "small", Authority: authA, Execution: execImg,
	}, obsA, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
		SourceIdentity: obsB.SourceIdentity(), SizeProfile: "small", Authority: authB, Execution: execImg,
	}, obsB, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{
			{ID: repoA, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: poolA, MaxRunners: 2}}},
			{ID: repoB, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: poolB, MaxRunners: 2}}},
		},
		Groups: []admission.ServerGroup{{
			ID: groupID, Name: "shared-cap-one",
			Hosts: []string{"host-a"}, Repositories: []string{repoA, repoB}, Pools: []string{},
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
		GatewayClientLeaf:   gatewayFP,
		AllocatorClientLeaf: allocatorFP,
		OperatorClientLeaf:  operatorFP,
		Owners: []admission.Tier1OwnerIdentityPin{{
			Host: "host-a", DomainBindingSequence: domainBinding.Sequence,
			DomainID: domain, PolicyDigest: policy.Digest(),
			OwnerClientLeaf: desc.OwnerClientLeaf, OwnerServerLeaf: desc.OwnerServerLeaf,
		}},
		Scopes: []admission.Tier1ScopePin{
			{GroupID: groupID, RepositoryID: repoA, PoolID: poolA, Host: "host-a", Authority: authA},
			{GroupID: groupID, RepositoryID: repoB, PoolID: poolB, Host: "host-a", Authority: authB},
		},
		QualificationID: strings.Repeat("9", 64),
	}); err != nil {
		t.Fatal(err)
	}

	writerSrv, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{
		Database: dbPath, IdentityFile: idPath, ServerTLS: writerTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	pools := map[string]gateway.NativeStockPool{}
	for _, pool := range []string{poolA, poolB} {
		source := stockidentity.Configuration{Endpoint: stockSrv.URL, Provider: "stock", Pool: pool, TLS: stockTrust, ManagedServerKeyPin: sourcePin, ManagedControllerID: controllerID}
		meta, err := stockjit.NewManaged(ctx, stockjit.Policy{ControllerID: controllerID, PoolID: pool,
			MetadataURL: "https://stock.invalid/api/v1/metadata", GitHubURL: "https://github.com/example/private-repo"}, source)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(meta.Close)
		pools[pool] = gateway.NativeStockPool{Metadata: meta, Ownership: source, Hosts: map[string]nativecontroller.Configuration{"host-a": {
			Store: writerSrv.Store(), Policy: policy, DomainBindingSequence: domainBinding.Sequence, RequireOwnerEpoch: true,
			Owner: nativeidentity.Configuration{Endpoint: ownerSrv.URL, TLS: ownerCliTLS, DomainID: domain,
				PolicyDigest: policy.Digest(), OwnerServerLeaf: desc.OwnerServerLeaf, OwnerClientLeaf: desc.OwnerClientLeaf},
		}}}
	}
	nativeStock, err := gateway.NewActiveGuardedNativeStock(ctx, writerSrv.Store(), controllerID, pools)
	if err != nil {
		t.Fatal(err)
	}
	if err := writerSrv.AttachActiveNativeStock(nativeStock); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(writerSrv)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = writerSrv.TLSConfig()
	ts.StartTLS()
	defer func() {
		ts.Close()
		_ = writerSrv.Close()
	}()

	allocClient, err := tier1writer.NewClient(tier1writer.ClientConfig{
		Endpoint: ts.URL, ServerLeafFingerprint: writerFP, ExpectedLineageID: lineageID,
	}, allocatorTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer allocClient.Close()
	gwClient, err := tier1writer.NewClient(tier1writer.ClientConfig{
		Endpoint: ts.URL, ServerLeafFingerprint: writerFP, ExpectedLineageID: lineageID,
	}, gatewayTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer gwClient.Close()

	demand, err := garmapi.NewManagedDemand(stockSrv.URL, sourcePin, controllerID, stockTrust, []string{"stock"}, []string{repoA, repoB})
	if err != nil {
		t.Fatal(err)
	}
	defer demand.Close()
	opt := capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 100}

	// Step 1: Repo A queued -> issues 1 grant through active writer RPC -> gateway consumes A's grant.
	resA, err := ActiveGrantCycleWithSharedCapEvidence(ctx, allocClient, demand, opt, 5*time.Minute, "")
	if err != nil || len(resA.Cycle.Grants) != 1 || resA.Cycle.Grants[0].Spec.Authority.PoolID != poolA {
		t.Fatalf("expected 1 active grant for Repo A, got %+v err=%v", resA, err)
	}
	execA := execImg
	execA.Name = "runner-a"
	sumA := sha256.Sum256([]byte(controllerID + "\x00" + poolA + "\x00" + execA.Name))
	keyA := hex.EncodeToString(sumA[:])
	admitA, err := gwClient.AdmitStockPlacement(ctx, tier1writer.DeterministicOperationID("admit", "a"), 1, admission.PlacementRequest{
		Key: keyA, Pool: poolA, Resources: admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1},
		Execution: execA, Hosts: []string{"host-a"}, Strategy: "first_fit",
	}, authA, tier1writer.DeterministicOperationID("cmd", "a"))
	if err != nil || admitA.Plan.Request.Key != keyA {
		t.Fatalf("gateway active admission for A failed: %+v err=%v", admitA, err)
	}

	// Step 2: Repo B queues while A occupies cap=1 -> B gets 0 grants, read-only denial binds keyA with zero writes.
	garmMu.Lock()
	jobAQueued = false
	jobBQueued = true
	garmMu.Unlock()

	stBeforeDenial, err := allocClient.Status(ctx)
	if err != nil || stBeforeDenial.GroupCharged[groupID] != 1 {
		t.Fatalf("expected group charge 1 before denial, got %+v err=%v", stBeforeDenial, err)
	}
	// Passing runner name instead of reservation request_key must NOT bind OccupyingRunnerBound.
	resBName, err := ActiveGrantCycleWithSharedCapEvidence(ctx, allocClient, demand, opt, 5*time.Minute, "runner-a")
	if err != nil || len(resBName.Cycle.Grants) != 0 || len(resBName.SharedCapDenials) != 1 || resBName.SharedCapDenials[0].OccupyingRunnerBound {
		t.Fatalf("runner name unexpectedly bound denial occupant: %+v err=%v", resBName, err)
	}
	// Passing A's charged reservation request_key binds exactly without mutating audit or grants.
	resB, err := ActiveGrantCycleWithSharedCapEvidence(ctx, allocClient, demand, opt, 5*time.Minute, keyA)
	if err != nil || len(resB.Cycle.Grants) != 0 || len(resB.SharedCapDenials) != 1 {
		t.Fatalf("expected 0 grants and 1 read-only denial for B, got %+v err=%v", resB, err)
	}
	d := resB.SharedCapDenials[0]
	if d.ObservationKind != admission.SharedGroupCapReadOnlyObservationKind || !d.ReadOnly || !d.MatchesDecisionSequence ||
		!d.OccupyingRunnerBound || d.OccupyingRunner.RequestKey != keyA || d.GroupID != groupID || d.GroupRunnerLimit != 1 || d.ChargedGroupRunners != 1 {
		t.Fatalf("unexpected read-only denial evidence: %+v", d)
	}
	stAfterDenial, err := allocClient.Status(ctx)
	if err != nil || stAfterDenial.AuditSequence != stBeforeDenial.AuditSequence {
		t.Fatalf("read-only denial observer mutated audit sequence: before=%d after=%d", stBeforeDenial.AuditSequence, stAfterDenial.AuditSequence)
	}

	// Step 3: Race where A's slot frees between decision and read-only observation MUST issue ZERO grants.
	resRace, err := activeGrantCycleWithSharedCapEvidence(ctx, allocClient, demand, opt, 5*time.Minute, keyA, func() {
		rawDB, e := sql.Open("sqlite3", dbPath)
		if e != nil {
			t.Fatal(e)
		}
		defer rawDB.Close()
		tomb, _ := json.Marshal(admission.Release{Request: admitA.Plan.Request, AbsenceDigest: strings.Repeat("9", 64), ReleasedAt: time.Now().UTC()})
		if _, e := rawDB.Exec(
			`INSERT INTO releases(request_key,pool,host,cpu,ram,disk,runners,absence_digest,record,released_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			keyA, poolA, "host-a", 1000, 1024, 4096, 1, strings.Repeat("9", 64), tomb, time.Now().UTC().Format(time.RFC3339Nano),
		); e != nil {
			t.Fatal(e)
		}
	})
	if err != nil || len(resRace.Cycle.Grants) != 0 || len(resRace.SharedCapDenials) != 0 {
		t.Fatalf("slot freeing before read-only observation issued a grant or false denial: %+v err=%v", resRace, err)
	}

	// A free slot can still be held for new placements. The pressure check
	// sees the exact candidate before the writer receives a new grant request.
	beforePressure, err := allocClient.ReadPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authorize := func(_ context.Context, state tier1writer.PlanningStateResponse, grants []admission.BrokerGrantSpec) (time.Time, error) {
		if state.Generation != beforePressure.Generation || len(grants) != 1 || grants[0].Authority.PoolID != poolB || grants[0].Host != "host-a" {
			t.Fatalf("pressure veto received the wrong grant scope: generation=%d %+v", state.Generation, grants)
		}
		return time.Time{}, ErrPlacementPressureHeld
	}
	if held, _, err := activeGrantCycleCore(ctx, allocClient, demand, opt, 5*time.Minute, authorize); !errors.Is(err, ErrPlacementPressureHeld) || len(held.Grants) != 0 {
		t.Fatalf("pressure did not hold new grant: %+v %v", held, err)
	}
	if stale, _, err := activeGrantCycleCore(ctx, allocClient, demand, opt, 5*time.Minute,
		func(context.Context, tier1writer.PlanningStateResponse, []admission.BrokerGrantSpec) (time.Time, error) {
			return time.Now(), nil
		}); !errors.Is(err, ErrPlacementPressureUnavailable) || len(stale.Grants) != 0 {
		t.Fatalf("expired health evidence allowed a new grant: %+v %v", stale, err)
	}
	if after, err := allocClient.ReadPlanningState(ctx); err != nil || after.State.Sequence != beforePressure.State.Sequence {
		t.Fatalf("placement veto changed the canonical ledger: before=%d after=%d %v", beforePressure.State.Sequence, after.State.Sequence, err)
	}
	// Step 4: Fresh clearance permits the normal writer RPC and B consumes its grant once.
	resBAdmit, _, err := activeGrantCycleCore(ctx, allocClient, demand, opt, 5*time.Minute,
		func(context.Context, tier1writer.PlanningStateResponse, []admission.BrokerGrantSpec) (time.Time, error) {
			return time.Now().Add(10 * time.Second), nil
		})
	if err != nil || len(resBAdmit.Grants) != 1 || resBAdmit.Grants[0].Spec.Authority.PoolID != poolB {
		t.Fatalf("expected 1 active grant for B after A's release, got %+v err=%v", resBAdmit, err)
	}
	execB := execImg
	execB.Name = "runner-b"
	sumB := sha256.Sum256([]byte(controllerID + "\x00" + poolB + "\x00" + execB.Name))
	keyB := hex.EncodeToString(sumB[:])
	admitB, err := gwClient.AdmitStockPlacement(ctx, tier1writer.DeterministicOperationID("admit", "b"), 1, admission.PlacementRequest{
		Key: keyB, Pool: poolB, Resources: admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1},
		Execution: execB, Hosts: []string{"host-a"}, Strategy: "first_fit",
	}, authB, tier1writer.DeterministicOperationID("cmd", "b"))
	if err != nil || admitB.Plan.Request.Key != keyB {
		t.Fatalf("gateway active admission for B failed: %+v err=%v", admitB, err)
	}
	stFinal, err := allocClient.Status(ctx)
	if err != nil || stFinal.GroupCharged[groupID] != 1 {
		t.Fatalf("expected final group charge 1 (B holding slot), got %+v err=%v", stFinal, err)
	}
}
