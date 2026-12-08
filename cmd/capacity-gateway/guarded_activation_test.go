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
	"fmt"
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
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeretained"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	common "github.com/cloudbase/garm-provider-common/params"
)

func TestGuardedNativeStockActivationDefaultOffAndNoOwnerEpochShortcut(t *testing.T) {
	keys := credentials(t)
	dir := t.TempDir()
	token := filepath.Join(dir, "garm.token")
	if err := os.WriteFile(token, []byte("fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	controllerID := "11111111-1111-4111-8111-111111111111"
	repoID := "22222222-2222-4222-8222-222222222222"
	poolID := "33333333-3333-4333-8333-333333333333"
	pin := strings.Repeat("a", 64)

	base := configuration{
		Listen:       "127.0.0.1:8443",
		Controller:   controllerID,
		Database:     filepath.Join(dir, "must-not-exist.db"),
		IdentityFile: filepath.Join(dir, "must-not-exist.identity"),
		Pools: map[string]gateway.PoolPolicy{
			poolID: {
				Host: "host-a", CPU: 1000, RAM: 1024, Flavor: "small", Image: "linux",
				Fingerprint: strings.Repeat("d", 64), Profiles: []string{"runner"},
				Type: "container", Arch: common.Amd64,
			},
		},
		Hosts: map[string]hostConfiguration{
			"host-a": {Endpoint: "https://incus.invalid", Project: "runners", TLS: keys.otherFiles},
		},
		Garm: garmConfiguration{
			ManagedProxy:      true,
			ProxyServerKeyPin: pin,
			Endpoint:          "https://127.0.0.1:9445",
			TLS:               keys.otherFiles,
			Providers:         []string{"stock"},
		},
		ServerTLS:            keys.serverFiles,
		ProviderFingerprints: []string{strings.Repeat("b", 64)},
		StockProviderScopes: []gatewayrpc.StockScope{{
			Controller: controllerID, PoolID: poolID, ProviderName: "stock",
			ClientFingerprint: strings.Repeat("c", 64),
		}},
	}

	if base.EnableGuardedNativeStock {
		t.Fatal("guarded native stock activation must be off by default")
	}

	// Owner-epoch flag alone MUST NOT activate guarded mode or silently fall
	// through to building an unguarded NewNativeStock facade.
	ownerEpochOnly := base
	ownerEpochOnly.EnableStockProvider = true
	ownerEpochOnly.NativeStock = map[string]nativeStockPoolConfiguration{
		poolID: {
			Hosts: map[string]nativeStockHostConfiguration{
				"host-a": {RequireOwnerEpoch: true},
			},
		},
	}
	if err := validateNativeStockActivation(ownerEpochOnly); err != gatewayrpc.ErrConfiguration {
		t.Fatalf("expected ErrConfiguration for owner-epoch flag without guarded activation, got %v", err)
	}
	if _, err := nativeStockScopes(ownerEpochOnly); err != gatewayrpc.ErrConfiguration {
		t.Fatalf("nativeStockScopes accepted owner-epoch without guarded activation: %v", err)
	}
	if err := checkStaticConfig(ownerEpochOnly, false); err != errStaticConfig {
		t.Fatalf("checkStaticConfig accepted owner-epoch without guarded activation: %v", err)
	}
	if f, cleanup, err := buildNativeStock(context.Background(), nil, ownerEpochOnly, "", nil); err != gatewayrpc.ErrConfiguration || f != nil {
		cleanup()
		t.Fatalf("buildNativeStock accepted owner-epoch without guarded activation: %v", err)
	}
	if h, err := stockProviderHandler(ownerEpochOnly, nil); err != gatewayrpc.ErrConfiguration || h != nil {
		t.Fatalf("stockProviderHandler accepted owner-epoch without guarded activation: %v", err)
	}

	// Guarded activation requested without NativeStock, without AllocatorLoop,
	// without RepositoryIDs, with empty hosts, or with observation mode must fail
	// closed with zero fallback.
	guarded := base
	guarded.EnableGuardedNativeStock = true
	guarded.NativeStock = map[string]nativeStockPoolConfiguration{
		poolID: {
			Hosts: map[string]nativeStockHostConfiguration{
				"host-a": {OwnerEndpoint: "https://127.0.0.1:9446"},
			},
		},
	}
	guarded.AllocatorLoop = &allocatorLoopConfiguration{
		RepositoryIDs:   []string{repoID},
		IntervalSeconds: 60,
		GrantTTLSeconds: 300,
	}
	if err := checkStaticConfig(guarded, false); err != nil {
		t.Fatalf("single explicit guarded activation static check failed: %v", err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*configuration)
	}{
		{"missing native stock", func(c *configuration) { c.NativeStock = nil }},
		{"empty pool hosts", func(c *configuration) { c.NativeStock = map[string]nativeStockPoolConfiguration{poolID: {}} }},
		{"missing allocator loop", func(c *configuration) { c.AllocatorLoop = nil }},
		{"missing allocator repositories", func(c *configuration) {
			cp := *c.AllocatorLoop
			cp.RepositoryIDs = nil
			c.AllocatorLoop = &cp
		}},
		{"out of bounds allocator interval", func(c *configuration) {
			cp := *c.AllocatorLoop
			cp.IntervalSeconds = 10
			c.AllocatorLoop = &cp
		}},
		{"missing stock scopes", func(c *configuration) { c.StockProviderScopes = nil }},
		{"incus observation mode conflict", func(c *configuration) {
			h := c.Hosts["host-a"]
			h.ObservationServerKeyPin = strings.Repeat("e", 64)
			c.Hosts = map[string]hostConfiguration{"host-a": h}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copyCfg := guarded
			tc.mutate(&copyCfg)
			if err := checkStaticConfig(copyCfg, false); err == nil {
				t.Fatalf("expected static check failure for %s", tc.name)
			}
		})
	}
}

func TestGuardedNativeStockRuntimeStoreFailsClosedBeforeCredentialsAndNeverFallsBack(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	budget := admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
	policy := admission.Config{
		MaxObservationAge: time.Hour,
		Global:            budget,
		Hosts:             map[string]admission.Host{"host": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools:             map[string]admission.Pool{"pool": {Budget: budget, Hosts: []string{"host"}}},
	}
	db, id := filepath.Join(dir, "ledger.db"), filepath.Join(dir, "identity")
	if err := admission.InitializeSQLite(db, id, policy); err != nil {
		t.Fatal(err)
	}
	store, err := admission.OpenRuntimeSQLite(db, id)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	before, err := store.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cfg := configuration{
		Controller:               "11111111-1111-4111-8111-111111111111",
		EnableGuardedNativeStock: true,
		Garm: garmConfiguration{
			ManagedProxy:      true,
			ProxyServerKeyPin: strings.Repeat("a", 64),
			Endpoint:          "https://must-not-contact.invalid",
			TLS:               securefiles.TLSFiles{CA: "/missing-ca", Certificate: "/missing-cert", Key: "/missing-key"},
			Providers:         []string{"stock"},
		},
		AllocatorLoop: &allocatorLoopConfiguration{
			RepositoryIDs:   []string{"22222222-2222-4222-8222-222222222222"},
			IntervalSeconds: 60,
			GrantTTLSeconds: 300,
		},
		NativeStock: map[string]nativeStockPoolConfiguration{
			"pool": {
				MetadataURL: "https://must-not-contact.invalid",
				Hosts: map[string]nativeStockHostConfiguration{
					"host": {
						OwnerEndpoint: "https://must-not-contact.invalid",
						OwnerTLS:      securefiles.TLSFiles{CA: "/missing-owner-ca", Certificate: "/missing-owner-cert", Key: "/missing-owner-key"},
					},
				},
			},
		},
	}

	// Runtime-lineage store MUST fail closed in BOTH allocator and native stock
	// builders BEFORE opening any credential files or mutating the ledger.
	svc, stopAlloc, err := startConfiguredAllocatorLoop(context.Background(), cfg, store)
	stopAlloc()
	if !errors.Is(err, brokerinput.ErrRuntimeAuthority) || svc != nil {
		t.Fatalf("expected ErrRuntimeAuthority for guarded runtime allocator, got svc=%v err=%v", svc, err)
	}

	facade, closeNative, err := buildNativeStock(context.Background(), store, cfg, "", nil)
	closeNative()
	if !errors.Is(err, gatewayrpc.ErrConfiguration) || facade != nil {
		t.Fatalf("expected ErrConfiguration for guarded runtime native stock, got facade=%v err=%v", facade, err)
	}

	// Guarded stock handler MUST never fall back to base or legacy handler.
	if h, err := stockProviderHandler(cfg, nil); err != gatewayrpc.ErrConfiguration || h != nil {
		t.Fatalf("expected ErrConfiguration for guarded handler without facade, got h=%v err=%v", h, err)
	}
	if _, err := gatewayrpc.NewGuardedNativeStockHandler(nil, nil, nil); err != gatewayrpc.ErrConfiguration {
		t.Fatalf("expected ErrConfiguration for nil guarded handler facade, got %v", err)
	}

	after, err := store.Snapshot(context.Background())
	if err != nil || len(before.Audit) != len(after.Audit) || before.Epoch != after.Epoch {
		t.Fatalf("blocked runtime activation changed ledger: %v", err)
	}
}

type guardedGatewayTestCA struct {
	dir    string
	caDER  []byte
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	roots  *x509.CertPool
	caPath string
	serial int64
}

func newGuardedGatewayTestCA(t *testing.T) *guardedGatewayTestCA {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "guarded-gateway-test-ca"},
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
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return &guardedGatewayTestCA{dir: dir, caDER: caDER, caCert: caCert, caKey: caKey, roots: roots, caPath: caPath, serial: 1}
}

func (c *guardedGatewayTestCA) mint(t *testing.T, name string, client bool) (tls.Certificate, securefiles.TLSFiles) {
	t.Helper()
	c.serial++
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usage := x509.ExtKeyUsageServerAuth
	if client {
		usage = x509.ExtKeyUsageClientAuth
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(c.serial),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.caCert, &k.PublicKey, c.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(c.dir, name+".pem")
	keyPath := filepath.Join(c.dir, name+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, c.caDER}, PrivateKey: k},
		securefiles.TLSFiles{CA: c.caPath, Certificate: certPath, Key: keyPath}
}

type gatewayTestExecState struct {
	parent              admission.FreshNativeClaim
	create, start       admission.NativeOperationClaim
	bootstrap           admission.NativeBootstrapClaim
	retireIntent        admission.NativeRetirementIntent
	stopClaim           admission.NativeRetirementClaim
	deleteClaim         admission.NativeRetirementClaim
	createOpID          string
	startOpID           string
	stopOpID            string
	deleteOpID          string
	resourceID          string
	generation          string
	datasetGUID         string
	pidnsIno, cgroupIno uint64
	journalRecordedAt   time.Time
}

type gatewayTestGuardedOwner struct {
	t            *testing.T
	mu           sync.Mutex
	incarnation  string
	scopeSHA256  string
	descriptor   nativeidentity.Descriptor
	store        *admission.SQLiteStore
	authority    admission.NativeOwnerAuthority
	execs        map[string]*gatewayTestExecState
	byStep       map[string]*gatewayTestExecState
	byRetireStep map[string]*gatewayTestExecState
}

func (o *gatewayTestGuardedOwner) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	w.Header().Set(nativeidentity.OwnerEpochHeader, o.incarnation)
	w.Header().Set(nativeidentity.OwnerEpochScopeHeader, o.scopeSHA256)

	if r.URL.Path == "/test/auth" {
		auth, err := admission.AuthenticateNativeOwner(r.TLS)
		if err != nil {
			o.t.Error(err)
		}
		o.authority = auth
		w.WriteHeader(204)
		return
	}
	if r.URL.Path == nativeidentity.OwnerEpochPath {
		ch := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
		_ = json.NewEncoder(w).Encode(nativeidentity.OwnerEpochRecord{
			Version: nativeidentity.OwnerEpochVersion, DomainID: o.descriptor.DomainID,
			PolicyDigest: o.descriptor.PolicyDigest, OwnerServerLeaf: o.descriptor.OwnerServerLeaf,
			OwnerClientLeaf: o.descriptor.OwnerClientLeaf, NativeServerKey: o.descriptor.NativeServerKey,
			NativeOrigin: o.descriptor.NativeOrigin, NativeScope: o.descriptor.NativeScope,
			NativeServerName: o.descriptor.NativeServerName, NativeServerVersion: o.descriptor.NativeServerVersion,
			ScopeSHA256: o.scopeSHA256, Incarnation: o.incarnation, Challenge: ch,
		})
		return
	}
	if r.URL.Path == nativeidentity.Path {
		_ = json.NewEncoder(w).Encode(o.descriptor)
		return
	}
	if r.Header.Get(nativeidentity.OwnerEpochHeader) != o.incarnation ||
		r.Header.Get(nativeidentity.OwnerEpochScopeHeader) != o.scopeSHA256 {
		w.WriteHeader(409)
		return
	}

	if r.Method == http.MethodPost && r.URL.Path == "/v1/native/executions" {
		var in struct {
			Envelope admission.NativeExecutionEnvelope `json:"envelope"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(400)
			return
		}
		digest, err := admission.NativeEnvelopeDigest(in.Envelope)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		parent, err := o.store.ConsumeNativeExecution(r.Context(), o.authority, in.Envelope.PermitID, digest)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		claim, err := o.store.ClaimNativeCreate(r.Context(), o.authority, parent.Envelope.PermitID, parent.EnvelopeDigest, parent.ClaimID)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		st := &gatewayTestExecState{
			parent: parent, create: claim,
			createOpID:  "00000001-1111-4111-8111-000000000001",
			startOpID:   "00000002-1111-4111-8111-000000000002",
			stopOpID:    "00000003-1111-4111-8111-000000000003",
			deleteOpID:  "00000004-1111-4111-8111-000000000004",
			resourceID:  "00000005-1111-4111-8111-000000000005",
			generation:  "00000006-1111-4111-8111-000000000006",
			datasetGUID: "90001", pidnsIno: 4026532001, cgroupIno: 820001,
		}
		o.execs[parent.Envelope.PermitID] = st
		o.byStep[claim.ID] = st
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]string{"create_step_claim_id": claim.ID})
		return
	}
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/bootstrap") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/bootstrap")
		st := o.execs[permit]
		if st == nil {
			w.WriteHeader(404)
			return
		}
		claim, err := o.store.ClaimNativeBootstrap(r.Context(), o.authority, st.parent.Envelope.PermitID, st.parent.EnvelopeDigest, st.parent.ClaimID)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		st.bootstrap = claim
		o.byStep[claim.ID] = st
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]string{"bootstrap_claim_id": claim.ID})
		return
	}
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/start")
		st := o.execs[permit]
		if st == nil {
			w.WriteHeader(404)
			return
		}
		claim, err := o.store.ClaimNativeStart(r.Context(), o.authority, st.parent.Envelope.PermitID, st.parent.EnvelopeDigest, st.parent.ClaimID)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		st.start = claim
		o.byStep[claim.ID] = st
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]string{"start_step_claim_id": claim.ID})
		return
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/current-incarnation") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/current-incarnation")
		ch := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
		st := o.execs[permit]
		if st == nil || st.start.ID == "" {
			w.WriteHeader(409)
			return
		}
		p := st.parent.Envelope
		_ = json.NewEncoder(w).Encode(nativeidentity.CurrentIncarnationRecord{
			PermitID: p.PermitID, DomainID: p.DomainID, PolicyDigest: p.PolicyDigest,
			OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
			NativeName: p.NativeName, CreateOperationID: st.createOpID, StartOperationID: st.startOpID,
			ResourceID: st.resourceID, Generation: st.generation, StorageBackend: "zfs",
			Dataset: "private/containers/" + p.NativeName, DatasetGUID: st.datasetGUID,
			PIDNamespaceInode: st.pidnsIno, CgroupInode: st.cgroupIno,
			ContainerState: "running", Challenge: ch,
		})
		return
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/journal") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/journal")
		st := o.execs[permit]
		if st == nil || st.journalRecordedAt.IsZero() {
			w.WriteHeader(503)
			return
		}
		p := st.parent.Envelope
		_ = json.NewEncoder(w).Encode(nativeidentity.ProtectedJournalRecord{
			PermitID: p.PermitID, EnvelopeDigest: st.parent.EnvelopeDigest,
			DomainID: p.DomainID, PolicyDigest: p.PolicyDigest, NativeName: p.NativeName,
			ResourceID: st.resourceID, ImageFingerprint: p.Execution.Fingerprint,
			InitSHA256: strings.Repeat("3", 64), State: "process_tree_exited_unqualified",
			RecordAt: st.journalRecordedAt, GuestNetworkClosed: true, ExitCode: 0,
		})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/bootstraps/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/native/bootstraps/")
		st := o.byStep[id]
		if st == nil || st.bootstrap.ID != id {
			w.WriteHeader(404)
			return
		}
		p := st.bootstrap.Plan
		_ = json.NewEncoder(w).Encode(nativeidentity.BootstrapRecord{
			ClaimID: st.bootstrap.ID, PlanDigest: st.bootstrap.PlanDigest,
			PermitID: p.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ParentClaimID,
			DomainID: p.DomainID, PolicyDigest: p.PolicyDigest, NativeName: p.NativeName,
			ResourceID: p.ResourceID, ImageFingerprint: p.ImageFingerprint, Outcome: "verified",
			LaunchSHA256: p.LaunchSHA256, LaunchBytes: p.LaunchBytes, JITSHA256: p.JITSHA256, JITBytes: p.JITBytes,
			LaunchMode: "0600", LaunchType: "file", JITMode: "0600", JITType: "file",
		})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/operations/") {
		rest := strings.TrimPrefix(r.URL.Path, "/v1/native/operations/")
		terminal := strings.HasSuffix(rest, "/terminal")
		id := strings.TrimSuffix(rest, "/terminal")
		st := o.byStep[id]
		if st == nil {
			w.WriteHeader(404)
			return
		}
		claim, opID := st.create, st.createOpID
		if id == st.start.ID {
			claim, opID = st.start, st.startOpID
		}
		outcome, rid := "accepted", ""
		if claim.Step == admission.NativeStart || terminal {
			rid = st.resourceID
		}
		if terminal {
			outcome = "succeeded"
		}
		_ = json.NewEncoder(w).Encode(nativeidentity.OperationRecord{
			PermitID: claim.PermitID, EnvelopeDigest: claim.EnvelopeDigest, ParentClaimID: claim.ParentClaimID,
			Step: claim.Step, StepClaimID: claim.ID, DomainID: st.parent.Envelope.DomainID,
			PolicyDigest: st.parent.Envelope.PolicyDigest, NativeName: st.parent.Envelope.NativeName,
			OperationID: opID, Outcome: outcome, ResourceID: rid,
		})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/quotas/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/native/quotas/")
		st := o.byStep[id]
		if st == nil || st.create.ID != id {
			w.WriteHeader(404)
			return
		}
		env := st.parent.Envelope
		bytes := env.Resources.Disk * (1 << 20)
		_ = json.NewEncoder(w).Encode(nativeidentity.QuotaRecord{
			PermitID: st.create.PermitID, EnvelopeDigest: st.create.EnvelopeDigest, ParentClaimID: st.create.ParentClaimID,
			CreateStepClaimID: st.create.ID, DomainID: env.DomainID, PolicyDigest: env.PolicyDigest,
			NativeName: env.NativeName, ResourceID: st.resourceID, CreateOperationID: st.createOpID,
			Backend: "zfs", Dataset: "private/containers/" + env.NativeName, DatasetGUID: st.datasetGUID,
			QuotaKind: "quota", RequestedBytes: bytes, EnforcedBytes: bytes, InstanceState: "stopped",
		})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/identities/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/native/identities/")
		st := o.byStep[id]
		if st == nil || st.start.ID != id {
			w.WriteHeader(404)
			return
		}
		p := st.parent
		_ = json.NewEncoder(w).Encode(nativeidentity.IdentityRecord{
			PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
			DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest, NativeName: p.Envelope.NativeName,
			CreateStepClaimID: st.create.ID, CreateOperationID: st.createOpID,
			StartStepClaimID: st.start.ID, StartOperationID: st.startOpID,
			ResourceID: st.resourceID, Generation: st.generation, DatasetGUID: st.datasetGUID,
		})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/physical-identities/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/native/physical-identities/")
		st := o.byStep[id]
		if st == nil || st.start.ID != id {
			w.WriteHeader(404)
			return
		}
		p := st.parent
		_ = json.NewEncoder(w).Encode(nativeidentity.PhysicalIdentityRecord{
			PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
			DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest,
			OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
			NativeName: p.Envelope.NativeName, CreateStepClaimID: st.create.ID, CreateOperationID: st.createOpID,
			StartStepClaimID: st.start.ID, StartOperationID: st.startOpID,
			ResourceID: st.resourceID, Generation: st.generation,
			StorageBackend: "zfs", Dataset: "private/containers/" + p.Envelope.NativeName, DatasetGUID: st.datasetGUID,
			PIDNamespaceInode: st.pidnsIno, CgroupInode: st.cgroupIno,
		})
		return
	}
	if r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/retire-stop") || strings.HasSuffix(r.URL.Path, "/retire-delete")) {
		step := admission.NativeRetireStop
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/retire-stop")
		if strings.HasSuffix(r.URL.Path, "/retire-delete") {
			step = admission.NativeRetireDelete
			permit = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/retire-delete")
		}
		st := o.execs[permit]
		if st == nil {
			w.WriteHeader(409)
			return
		}
		var in admission.NativeRetirementIntent
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(400)
			return
		}
		rawIntent, _ := json.Marshal(in)
		claim, err := o.store.ClaimNativeRetirement(r.Context(), o.authority, in.PermitID, nativeidentity.Fingerprint(rawIntent), step)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		st.retireIntent = in
		o.byRetireStep[claim.ID] = st
		if step == admission.NativeRetireStop {
			st.stopClaim = claim
		} else {
			st.deleteClaim = claim
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]string{"retirement_claim_id": claim.ID})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/retirement-operations/") {
		rest := strings.TrimPrefix(r.URL.Path, "/v1/native/retirement-operations/")
		if strings.HasSuffix(rest, "/physical-proof") {
			claimID := strings.TrimSuffix(rest, "/physical-proof")
			ch := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
			st := o.byRetireStep[claimID]
			if st == nil || st.deleteClaim.ID != claimID {
				w.WriteHeader(409)
				return
			}
			now := time.Now().UTC()
			p := st.parent
			in := st.retireIntent
			delRec := nativeidentity.RetirementOperationRecord{
				PermitID: in.PermitID, IntentDigest: st.deleteClaim.IntentDigest, ClaimID: st.deleteClaim.ID,
				RequestDigest: st.deleteClaim.RequestDigest, DomainID: in.DomainID, PolicyDigest: in.PolicyDigest,
				NativeName: in.NativeName, ResourceID: in.ResourceID, Dataset: in.Dataset,
				DatasetGUID: in.DatasetGUID, Step: admission.NativeRetireDelete, OperationID: st.deleteOpID, Outcome: "succeeded",
			}
			origRec := nativeidentity.PhysicalIdentityRecord{
				PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
				DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest,
				OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
				NativeName: p.Envelope.NativeName, CreateStepClaimID: st.create.ID, CreateOperationID: st.createOpID,
				StartStepClaimID: st.start.ID, StartOperationID: st.startOpID,
				ResourceID: st.resourceID, Generation: st.generation,
				StorageBackend: "zfs", Dataset: "private/containers/" + p.Envelope.NativeName, DatasetGUID: st.datasetGUID,
				PIDNamespaceInode: st.pidnsIno, CgroupInode: st.cgroupIno,
			}
			_ = json.NewEncoder(w).Encode(nativeretained.PhysicalProofDescriptor{
				Version: nativeretained.PhysicalProofVersion, Challenge: ch, IssuedAt: now,
				OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
				Owner: o.descriptor, Original: origRec, Delete: delRec, StorageBackend: "zfs",
				CgroupInode: st.cgroupIno, CgroupRemoved: true, CgroupObservedAt: now,
				NamespaceInode: st.pidnsIno, NamespaceTerminated: true, NamespaceObservedAt: now,
				InstanceAbsent: true, InstanceObservedAt: now,
				DatasetIdentityAbsent: true, DatasetObservedAt: now, StorageObservedAt: now,
				RootGUID: "111", RootQuotaBytes: 16 << 30, RootUsedBytes: 1 << 20, RootAvailableBytes: 15 << 30,
				PoolGUID: "222", PoolLoadGUID: "333", PoolFreeingBytes: 0,
				PoolAllocatedBytes: 1 << 20, PoolFreeBytes: 31 << 30, PoolSizeBytes: 32 << 30,
			})
			return
		}
		terminal := strings.HasSuffix(rest, "/terminal")
		claimID := strings.TrimSuffix(rest, "/terminal")
		st := o.byRetireStep[claimID]
		if st == nil {
			w.WriteHeader(404)
			return
		}
		claim, opID := st.stopClaim, st.stopOpID
		if claimID == st.deleteClaim.ID {
			claim, opID = st.deleteClaim, st.deleteOpID
		}
		outcome := "accepted"
		if terminal {
			outcome = "succeeded"
		}
		in := st.retireIntent
		_ = json.NewEncoder(w).Encode(nativeidentity.RetirementOperationRecord{
			PermitID: in.PermitID, IntentDigest: claim.IntentDigest, ClaimID: claim.ID,
			RequestDigest: claim.RequestDigest, DomainID: in.DomainID, PolicyDigest: in.PolicyDigest,
			NativeName: in.NativeName, ResourceID: in.ResourceID, Dataset: in.Dataset,
			DatasetGUID: in.DatasetGUID, Step: claim.Step, OperationID: opID, Outcome: outcome,
		})
		return
	}
	w.WriteHeader(404)
}

func TestGuardedNativeStockGatewayAndAllocatorConsumeFixedPoolGrantsEndToEnd(t *testing.T) {
	// Bound the whole loopback scenario independently of the write and
	// readback deadlines exercised below.
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	const (
		controllerID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		poolID       = "11111111-1111-4111-8111-111111111111"
		repoID       = "22222222-2222-4222-8222-222222222222"
		groupID      = "88888888-8888-4888-8888-888888888888"
	)

	ca := newGuardedGatewayTestCA(t)
	ownerSrvCert, _ := ca.mint(t, "owner-server", false)
	ownerCliCert, ownerCliFiles := ca.mint(t, "owner-client", true)
	ownerAuthCert, _ := ca.mint(t, "owner-auth", true)
	garmSrvCert, _ := ca.mint(t, "garm-server", false)
	_, garmCliFiles := ca.mint(t, "garm-client", true)
	rpcSrvCert, _ := ca.mint(t, "rpc-server", false)
	stockCliCert, _ := ca.mint(t, "stock-client", true)
	baseCliCert, _ := ca.mint(t, "base-client", true)

	owner := &gatewayTestGuardedOwner{
		t:            t,
		incarnation:  strings.Repeat("7", 64),
		scopeSHA256:  strings.Repeat("8", 64),
		execs:        map[string]*gatewayTestExecState{},
		byStep:       map[string]*gatewayTestExecState{},
		byRetireStep: map[string]*gatewayTestExecState{},
	}
	ownerSrv := httptest.NewUnstartedServer(http.HandlerFunc(owner.serve))
	ownerSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
	ownerSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{ownerSrvCert},
		ClientCAs:    ca.roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	ownerSrv.StartTLS()
	defer ownerSrv.Close()

	domain := strings.Repeat("a", 64)
	files := map[string]string{"bin/Runner.Listener": strings.Repeat("1", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	rawFiles, _ := json.Marshal(files)
	imgDesc := protectedboot.ImageDescriptor{
		InitSHA256: strings.Repeat("3", 64), LauncherSHA256: strings.Repeat("4", 64),
		BundleDigest: protectedboot.Hash(rawFiles), RunnerRelease: "2.321.0", UID: 1001, GID: 1001, Files: files,
	}
	policySpec := nativeapi.PolicySpec{
		Version: nativeapi.ProtectedPolicyVersion, Controller: controllerID, Host: "a", DomainID: domain,
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4",
		Pools: map[string]nativeapi.Pool{
			poolID: {
				Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("d", 64),
				Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"},
				StoragePool: "storage", Bridge: "bridge", ZFSDataset: "private", ProtectedImage: &imgDesc,
			},
		},
	}
	policy, err := nativeapi.NewPolicy(policySpec)
	if err != nil {
		t.Fatal(err)
	}
	owner.descriptor = nativeidentity.Descriptor{
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf:     nativeidentity.Fingerprint(ownerSrvCert.Certificate[0]),
		OwnerClientLeaf:     nativeidentity.Fingerprint(ownerAuthCert.Certificate[0]),
		NativeServerKey:     strings.Repeat("e", 64),
		NativeOrigin:        nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)),
		NativeScope:         nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")),
		NativeServerName:    "guarded-owner",
		NativeServerVersion: "6.0.4",
	}

	budget := admission.Resources{CPU: 2000, RAM: 4096, Disk: 16384, Runners: 2}
	ledgerCfg := admission.Config{
		Global:            budget,
		Hosts:             map[string]admission.Host{"a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools:             map[string]admission.Pool{poolID: {Budget: budget, Hosts: []string{"a"}}},
		MaxObservationAge: time.Hour,
	}
	dbPath := filepath.Join(ca.dir, "tier1-qualification.db")
	store, err := admission.OpenSQLite(dbPath, ledgerCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := admission.PrepareGuardedTier1SQLiteFile(ctx, dbPath); err != nil {
		t.Fatal(err)
	}
	store, err = admission.OpenSQLite(dbPath, admission.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	owner.store = store

	ownerClientTLS := &tls.Config{RootCAs: ca.roots, Certificates: []tls.Certificate{ownerCliCert}, MinVersion: tls.VersionTLS13}
	ownerAuthTLS := &tls.Config{RootCAs: ca.roots, Certificates: []tls.Certificate{ownerAuthCert}, MinVersion: tls.VersionTLS13}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	obsDesc, err := nativeidentity.Observe(ctx, nativeidentity.Configuration{
		Endpoint: ownerSrv.URL, TLS: ownerClientTLS, DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf: owner.descriptor.OwnerServerLeaf, OwnerClientLeaf: owner.descriptor.OwnerClientLeaf,
	})
	if err != nil {
		t.Fatal(err)
	}
	measuredHost, err := admission.ObservedNativeHostBinding("a", obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindHostIdentities(ctx, fence, []admission.HostBinding{measuredHost}); err != nil {
		t.Fatal(err)
	}
	hostBinding, err := store.LookupHostBinding(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	domainBinding, err := store.EnrollNativeDomain(ctx, admission.NativeDomainSpec{
		Controller: controllerID, Host: "a", HostBindingSequence: hostBinding.Sequence,
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerClientLeaf: owner.descriptor.OwnerClientLeaf, OwnerServerLeaf: owner.descriptor.OwnerServerLeaf,
	}, obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{
		Host: "a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true,
	}}}); err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{TLSClientConfig: ownerAuthTLS, DisableKeepAlives: true}
	resp, err := (&http.Client{Transport: tr}).Get(ownerSrv.URL + "/test/auth")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	tr.CloseIdleConnections()

	// Managed fixed-pool GARM proxy (read-only pools/jobs/instances + JIT metadata).
	poolJSON := map[string]any{
		"id": poolID, "repo_id": repoID, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 2, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-isolated"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	var garmMu sync.Mutex
	runnerCreated := false
	garmSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		garmMu.Lock()
		defer garmMu.Unlock()
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("1", 64))
		w.Header().Set(managedsource.ControllerHeader, controllerID)
		if strings.HasPrefix(r.URL.Path, "/api/v1/pools") && r.Method != http.MethodGet {
			t.Errorf("forbidden dynamic pool mutation: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(405)
			return
		}
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/managed/metadata/") {
			rest := strings.TrimPrefix(r.URL.Path, "/v1/managed/metadata/")
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["instance_token"] != "instance-secret" {
				w.WriteHeader(401)
				return
			}
			switch {
			case rest == poolID+"/runner-a/runner":
				fmt.Fprint(w, `{"agentId":777,"agentName":"runner-a","gitHubUrl":"https://github.com/example/private-repo","ephemeral":true,"workFolder":"_work","disableUpdate":true}`)
			case strings.HasSuffix(rest, "/credentials"):
				fmt.Fprint(w, `{"scheme":"OAuth","secret":"fixture"}`)
			case strings.HasSuffix(rest, "/credentials_rsaparams"):
				fmt.Fprint(w, `{"D":"fixture"}`)
			default:
				w.WriteHeader(404)
			}
			return
		}
		switch r.URL.Path {
		case "/api/v1/pools":
			_ = json.NewEncoder(w).Encode([]any{poolJSON})
		case "/api/v1/pools/" + poolID:
			_ = json.NewEncoder(w).Encode(poolJSON)
		case "/api/v1/jobs":
			_ = json.NewEncoder(w).Encode([]any{map[string]any{
				"workflow_job_id": 1001, "repo_id": repoID, "status": "queued",
				"labels":     []string{"self-hosted", "linux", "x64", "repo-isolated"},
				"created_at": time.Now().Add(-time.Minute), "locked_by": "00000000-0000-0000-0000-000000000000",
			}})
		case "/api/v1/instances":
			if runnerCreated {
				_ = json.NewEncoder(w).Encode([]any{map[string]any{
					"id": "99999999-9999-4999-8999-111111111111", "name": "runner-a", "pool_id": poolID,
					"provider_name": "stock", "agent_id": 777, "status": "creating", "runner_status": "pending",
				}})
				return
			}
			_ = json.NewEncoder(w).Encode([]any{})
		default:
			w.WriteHeader(404)
		}
	}))
	garmSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
	garmSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{garmSrvCert},
		ClientCAs:    ca.roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	garmSrv.StartTLS()
	defer garmSrv.Close()

	garmSPKI := sha256.Sum256(garmSrv.Certificate().RawSubjectPublicKeyInfo)
	garmPin := hex.EncodeToString(garmSPKI[:])
	garmClientTLS, err := securefiles.LoadTLS(garmCliFiles)
	if err != nil {
		t.Fatal(err)
	}

	stockFP := nativeidentity.Fingerprint(stockCliCert.Certificate[0])
	baseFP := nativeidentity.Fingerprint(baseCliCert.Certificate[0])
	authority := admission.StockProviderAuthority{
		Controller: controllerID, PoolID: poolID, ProviderName: "stock", ClientFingerprint: stockFP,
	}
	obsPool, err := stockidentity.Observe(ctx, stockidentity.Configuration{
		Endpoint: garmSrv.URL, Provider: "stock", Pool: poolID, TLS: garmClientTLS,
		ManagedServerKeyPin: garmPin, ManagedControllerID: controllerID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	execImg := admission.ExecutionImage{
		Controller: controllerID, Flavor: "small", Image: "prebuilt",
		Fingerprint: strings.Repeat("d", 64), Profiles: []string{"runner"}, Type: "container", Arch: "amd64",
	}
	if _, err := store.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
		SourceIdentity: obsPool.SourceIdentity(), SizeProfile: "small", Authority: authority, Execution: execImg,
	}, obsPool, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{
			{ID: repoID, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: poolID, MaxRunners: 2}}},
		},
		Groups: []admission.ServerGroup{{
			ID: groupID, Name: "fixed-pool-shared-cap",
			Hosts: []string{"a"}, Repositories: []string{repoID}, Pools: []string{},
			Limit: admission.Resources{CPU: 2000, RAM: 2048, Runners: 1},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	// Single explicit guarded activation switch (EnableStockProvider intentionally false!).
	cfg := configuration{
		Controller:               controllerID,
		EnableGuardedNativeStock: true,
		Pools: map[string]gateway.PoolPolicy{
			poolID: {
				Host: "a", SizeProfile: "small", Flavor: "small", Image: "prebuilt",
				Fingerprint: strings.Repeat("d", 64), Profiles: []string{"runner"},
				Type: "container", Arch: common.Amd64,
			},
		},
		Garm: garmConfiguration{
			ManagedProxy:      true,
			ProxyServerKeyPin: garmPin,
			Endpoint:          garmSrv.URL,
			TLS:               garmCliFiles,
			Providers:         []string{"stock"},
		},
		ProviderFingerprints: []string{baseFP},
		StockProviderScopes: []gatewayrpc.StockScope{{
			Controller: controllerID, PoolID: poolID, ProviderName: "stock", ClientFingerprint: stockFP,
		}},
		AllocatorLoop: &allocatorLoopConfiguration{
			RepositoryIDs:   []string{repoID},
			IntervalSeconds: 60,
			GrantTTLSeconds: 300,
		},
		NativeStock: map[string]nativeStockPoolConfiguration{
			poolID: {
				MetadataURL: "https://stock.invalid/api/v1/metadata",
				GitHubURL:   "https://github.com/example/private-repo",
				Hosts: map[string]nativeStockHostConfiguration{
					"a": {
						DomainBindingSequence: domainBinding.Sequence,
						Policy:                policySpec,
						OwnerEndpoint:         ownerSrv.URL,
						OwnerTLS:              ownerCliFiles,
						OwnerClientLeaf:       owner.descriptor.OwnerClientLeaf,
						OwnerServerLeaf:       owner.descriptor.OwnerServerLeaf,
					},
				},
			},
		},
	}

	// 1. Shipped allocator wiring issues a real fixed-pool grant into SQLite.
	allocSvc, stopAlloc, err := startConfiguredAllocatorLoop(ctx, cfg, store)
	if err != nil {
		t.Fatalf("startConfiguredAllocatorLoop failed: %v", err)
	}
	defer stopAlloc()

	deadline := time.Now().Add(5 * time.Second)
	for {
		snap := allocSvc.Snapshot()
		if snap.SuccessCount >= 1 && snap.LastGrantCount == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("allocator loop did not issue expected fixed-pool grant: %+v", snap)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 2. Shipped gateway wiring builds NewGuardedNativeStock (Guarded() == true)
	// and NewGuardedNativeStockHandler (refusing any unguarded facade).
	guardedFacade, closeNative, err := buildNativeStock(ctx, store, cfg, "", nil)
	if err != nil {
		t.Fatalf("buildNativeStock(guarded) failed: %v", err)
	}
	defer closeNative()
	if !guardedFacade.Guarded() {
		t.Fatal("buildNativeStock with EnableGuardedNativeStock did not construct NewGuardedNativeStock")
	}

	baseFacade, err := gateway.New(ctx, store, controllerID, cfg.Pools, map[string]gateway.Backend{"a": struct{ gateway.Backend }{}})
	if err != nil {
		t.Fatal(err)
	}
	baseRPC, err := gatewayrpc.NewHandler(baseFacade, []string{baseFP}, false)
	if err != nil {
		t.Fatal(err)
	}

	// Verify an unguarded NativeStock facade is refused when guarded activation is requested.
	unguardedCfg := cfg
	unguardedCfg.EnableGuardedNativeStock = false
	unguardedCfg.EnableStockProvider = true
	unguardedFacade, closeUnguarded, err := buildNativeStock(ctx, store, unguardedCfg, "", nil)
	if err != nil {
		t.Fatalf("buildNativeStock(unguarded) failed: %v", err)
	}
	defer closeUnguarded()
	if unguardedFacade.Guarded() {
		t.Fatal("legacy non-guarded config unexpectedly built guarded facade")
	}
	if h, err := stockProviderHandler(cfg, baseRPC, unguardedFacade); err != gatewayrpc.ErrConfiguration || h != nil {
		t.Fatalf("stockProviderHandler fell back to unguarded facade when guarded mode requested: h=%v err=%v", h, err)
	}

	rpcHandler, err := stockProviderHandler(cfg, baseRPC, guardedFacade)
	if err != nil {
		t.Fatalf("stockProviderHandler(guarded) failed: %v", err)
	}
	rpcSrv := httptest.NewUnstartedServer(rpcHandler)
	rpcSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
	rpcSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{rpcSrvCert},
		ClientCAs:    ca.roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	rpcSrv.StartTLS()
	defer rpcSrv.Close()

	rpcClient, err := gatewayrpc.NewClient(rpcSrv.URL, &tls.Config{
		RootCAs:      ca.roots,
		Certificates: []tls.Certificate{stockCliCert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. Consume the allocator-issued grant through the shipped guarded RPC
	// handler: CREATE -> Get -> List -> refuse undrained Delete -> drain +
	// Delete -> one-time release.
	// Use the same repository and metadata origin reviewed by the configured
	// native pool. The callback and tool URL are stock command-identity inputs;
	// this protected fixture does not contact them or download the runner.
	nativePool := cfg.NativeStock[poolID]
	toolOS, toolArch := "linux", "x64"
	toolURL, toolName := "https://stock.invalid/fixture/actions-runner-linux-x64.tar.gz", "actions-runner-linux-x64.tar.gz"
	boot := common.BootstrapInstance{
		Name: "runner-a", InstanceToken: "instance-secret", OSArch: common.Amd64, OSType: common.Linux,
		Flavor: "small", Image: "prebuilt", PoolID: poolID, JitConfigEnabled: true,
		RepoURL: nativePool.GitHubURL, MetadataURL: nativePool.MetadataURL,
		CallbackURL: "https://stock.invalid/api/v1/instances/callback",
		Tools: []common.RunnerApplicationDownload{{
			OS: &toolOS, Architecture: &toolArch, DownloadURL: &toolURL, Filename: &toolName,
		}},
	}
	if _, err := gateway.StockCommandDigest(controllerID, authority.ProviderName, boot); err != nil {
		t.Fatalf("invalid registered stock bootstrap fixture: %v", err)
	}
	garmMu.Lock()
	runnerCreated = true
	garmMu.Unlock()
	created, err := rpcClient.CreateNativeStockProvider(ctx, boot)
	if err != nil {
		t.Fatalf("CreateNativeStockProvider failed consuming allocator grant: %v", err)
	}
	handle, err := stockhandle.Parse(created.ProviderID)
	if err != nil {
		t.Fatalf("expected opaque stock handle, got %q (%v)", created.ProviderID, err)
	}

	got, err := rpcClient.GetNativeStockProvider(ctx, gatewayrpc.NativeStockIdentity{Handle: created.ProviderID, PoolID: poolID})
	if err != nil || got.ProviderID != created.ProviderID || got.Status != common.InstanceRunning {
		t.Fatalf("GetNativeStockProvider failed on guarded facade: got=%+v err=%v", got, err)
	}

	list, err := rpcClient.ListNativeStockProvider(ctx, poolID)
	if err != nil || len(list) != 1 || list[0].ProviderID != created.ProviderID {
		t.Fatalf("ListNativeStockProvider failed on guarded facade: list=%+v err=%v", list, err)
	}

	// Undrained runner deletion must fail closed before job completion & root fence.
	if _, err := rpcClient.DeleteNativeStockProvider(ctx, gatewayrpc.NativeStockDeletionRequest{
		Controller: controllerID, Handle: created.ProviderID, PoolID: poolID,
	}); err == nil {
		t.Fatal("undrained guarded runner deletion unexpectedly succeeded")
	}

	// Record terminal GitHub job completion for runner 777 and mark guest root
	// fence ready (process_tree_exited_unqualified + guest_network_closed).
	physical, err := store.LookupGuardedStockPhysicalBinding(ctx, authority, handle)
	if err != nil {
		t.Fatalf("LookupGuardedStockPhysicalBinding failed: %v", err)
	}
	owner.mu.Lock()
	state := owner.execs[physical.PermitID]
	var originalStart admission.NativeOperationClaim
	var originalStartOperation string
	if state != nil {
		originalStart = state.start
		originalStartOperation = state.startOpID
	}
	owner.mu.Unlock()
	if originalStart.ID == "" || originalStart.ID != physical.StartStepClaimID ||
		originalStart.PermitID != physical.PermitID || originalStartOperation != physical.StartOperationID ||
		originalStart.ClaimedAt.IsZero() || physical.RecordedAt.Before(originalStart.ClaimedAt) {
		t.Fatal("fixture does not hold the original physical runner's START claim")
	}
	// The positive job begins after the original START is confirmed, not at
	// an arbitrary clock offset. First publish the otherwise identical job
	// just before that exact claim to prove it cannot release the charge.
	var ghURL string
	var jobMu sync.Mutex
	premature := true
	completedAt := time.Now().UTC()
	ghSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/example/private-repo/actions/jobs/1001" {
			w.WriteHeader(404)
			return
		}
		jobMu.Lock()
		startedAt := physical.RecordedAt
		if premature {
			startedAt = originalStart.ClaimedAt.Add(-time.Nanosecond)
		}
		jobMu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": 1001, "run_id": 10, "run_attempt": 1, "runner_id": 777, "runner_name": "runner-a",
			"url": ghURL + r.URL.Path, "run_url": ghURL + "/repos/example/private-repo/actions/runs/10",
			"status": "completed", "conclusion": "success", "started_at": startedAt, "completed_at": completedAt,
		})
	}))
	defer ghSrv.Close()
	ghURL = ghSrv.URL
	ghRoots := x509.NewCertPool()
	ghRoots.AddCert(ghSrv.Certificate())
	repoDesc := demandrepair.Repository{GarmID: repoID, Host: "github.com", Owner: "example", Name: "private-repo"}
	ghClient, err := demandrepair.NewGitHub(ghSrv.URL, "github.com", "token", func(context.Context, string) (string, error) {
		return "token", nil
	}, &tls.Config{RootCAs: ghRoots}, []demandrepair.Repository{repoDesc})
	if err != nil {
		t.Fatal(err)
	}
	defer ghClient.Close()

	ownership := stockidentity.Configuration{
		Endpoint: garmSrv.URL, Provider: "stock", Pool: poolID, TLS: garmClientTLS,
		ManagedServerKeyPin: garmPin, ManagedControllerID: controllerID,
	}
	metaClient, err := stockjit.NewManaged(ctx, stockjit.Policy{
		MetadataURL: "https://stock.invalid/api/v1/metadata", ControllerID: controllerID,
		PoolID: poolID, GitHubURL: "https://github.com/example/private-repo",
	}, ownership)
	if err != nil {
		t.Fatal(err)
	}
	defer metaClient.Close()
	jitSource, err := metaClient.FetchProtected(ctx, controllerID, boot, imgDesc, ownership)
	if err != nil {
		t.Fatal(err)
	}
	earlyObs, err := ghClient.ObserveJobLifecycle(ctx, repoDesc, 1001, jitSource.Observation())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordNativeJob(ctx, physical.PermitID, earlyObs); !errors.Is(err, admission.ErrNativeJob) {
		t.Fatalf("a GitHub job started before the original START claim must be refused: %v", err)
	}
	stillHeld, err := store.ReadSnapshot(ctx)
	if err != nil || stillHeld.Allocated.Global.Runners != 1 ||
		stillHeld.Reservations[physical.RequestKey].Request.Key != physical.RequestKey {
		t.Fatalf("a refused job timestamp did not retain the exact runner charge: %v", err)
	}

	jobMu.Lock()
	premature = false
	jobMu.Unlock()
	compObs, err := ghClient.ObserveJobLifecycle(ctx, repoDesc, 1001, jitSource.Observation())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordNativeJob(ctx, physical.PermitID, compObs); err != nil {
		t.Fatalf("terminal job for the exact started runner: %v", err)
	}

	owner.mu.Lock()
	st := owner.execs[physical.PermitID]
	if st == nil {
		owner.mu.Unlock()
		t.Fatal("fixture lost the original runner before freezing its guest journal")
	}
	st.journalRecordedAt = completedAt.Add(time.Nanosecond)
	owner.mu.Unlock()

	deleted, err := rpcClient.DeleteNativeStockProvider(ctx, gatewayrpc.NativeStockDeletionRequest{
		Controller: controllerID, Handle: created.ProviderID, PoolID: poolID,
	})
	if err != nil || deleted.Outcome != gatewayrpc.OutcomeReleased || deleted.Resources == nil || deleted.Resources.Runners != 1 {
		t.Fatalf("DeleteNativeStockProvider failed on guarded facade: deleted=%+v err=%v", deleted, err)
	}
}
