//go:build linux

package admission

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirroster"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func dormantTestScopes() (Config, []Tier1BirthScope) {
	r := Resources{CPU: 1000, RAM: 1024, Disk: 1024, Runners: 1}
	c := Config{Global: r, Hosts: map[string]Host{}, Pools: map[string]Pool{}, MaxObservationAge: time.Minute}
	var scopes []Tier1BirthScope
	id := func(i int) string { return fmt.Sprintf("%08x-1111-4111-8111-111111111111", i) }
	for i := range 2 {
		h := func(s string) string { return evidenceDigest([]byte(fmt.Sprintf("%d-%s", i, s))) }
		s := dircommission.Scope{Host: fmt.Sprintf("host-%d", i), Controller: id(9), GroupID: id(1),
			RepositoryID: id(i + 10), RepositoryNumericID: int64(i + 100), PoolID: id(i + 20), DomainID: h("domain"),
			PolicyDigest: h("policy"), OwnerIncarnation: h("incarnation"), OwnerScopeSHA256: h("scope"),
			NativeServerKey: h("native-key"), OwnerClientLeaf: h("owner-client"), OwnerServerLeaf: h("owner-server"),
			RequestKey: h("request"), HostIdentitySHA256: h("site"), OnboardingSHA256: h("onboarding"), BirthClientLeaf: h("birth-client")}
		c.Hosts[s.Host] = Host{Mode: "disabled", Budget: r, ObservedAt: time.Now().UTC()}
		c.Pools[s.PoolID] = Pool{Hosts: []string{s.Host}, Budget: r}
		scopes = append(scopes, Tier1BirthScope{Scope: s, BootID: id(i + 30)})
	}
	return c, scopes
}

func TestDormantBirthPolicyExactZeroCapacity(t *testing.T) {
	c, s := dormantTestScopes()
	p, err := dormantTwoLanePolicy(c, s)
	if err != nil || len(p.Groups) != 1 || p.Groups[0].Limit.Runners != 1 || p.Repositories[0].MaxRunners != 0 ||
		p.Repositories[1].Pools[0].MaxRunners != 0 || p.Repositories[0].Pools[0].WarmIdle != 0 || p.Revision != 0 {
		t.Fatalf("policy=%+v, err=%v", p, err)
	}
	for _, alter := range []func(*Config, []Tier1BirthScope){
		func(c *Config, s []Tier1BirthScope) {
			h := c.Hosts[s[0].Scope.Host]
			h.Mode = "enabled"
			c.Hosts[s[0].Scope.Host] = h
		},
		func(c *Config, s []Tier1BirthScope) { s[1].Scope.RepositoryNumericID = s[0].Scope.RepositoryNumericID },
		func(c *Config, s []Tier1BirthScope) { s[1].Scope.PoolID = s[0].Scope.PoolID },
		func(c *Config, s []Tier1BirthScope) { s[1].Scope.HostIdentitySHA256 = s[0].Scope.HostIdentitySHA256 },
		func(c *Config, s []Tier1BirthScope) {
			x := c.Pools[s[1].Scope.PoolID]
			x.Hosts = []string{s[0].Scope.Host}
			c.Pools[s[1].Scope.PoolID] = x
		},
	} {
		c, s := dormantTestScopes()
		alter(&c, s)
		if _, err := dormantTwoLanePolicy(c, s); err == nil {
			t.Fatal("scope substitution accepted")
		}
	}
}

func TestDormantBirthPhysicalMustBeFreshExplicitlyEmpty(t *testing.T) {
	_, s := dormantTestScopes()
	b := s[0]
	now := time.Now().UTC()
	o := dirinventory.Observation{Host: b.Scope.Host, HostIdentitySHA256: b.Scope.HostIdentitySHA256, BootID: b.BootID, ObservedAt: now, Generations: []dirinventory.Generation{}}
	if !dormantPhysicalMatches(o, b, now) {
		t.Fatal("exact empty scope refused")
	}
	for _, alter := range []func(*dirinventory.Observation){
		func(x *dirinventory.Observation) { x.Generations = nil },
		func(x *dirinventory.Observation) { x.Generations = append(x.Generations, dirinventory.Generation{}) },
		func(x *dirinventory.Observation) { x.ObservedAt = now.Add(-31 * time.Second) },
		func(x *dirinventory.Observation) { x.ObservedAt = now.Add(time.Second) },
		func(x *dirinventory.Observation) { x.BootID = s[1].BootID },
		func(x *dirinventory.Observation) { x.Host = s[1].Scope.Host },
		func(x *dirinventory.Observation) { x.HostIdentitySHA256 = s[1].Scope.HostIdentitySHA256 },
	} {
		copy := o
		alter(&copy)
		if dormantPhysicalMatches(copy, b, now) {
			t.Fatal("incomplete/changed physical accepted")
		}
	}
}

func TestDormantBirthMissingEvidenceNeverWritesPolicyOrReady(t *testing.T) {
	c, _ := dormantTestScopes()
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	path, identity := filepath.Join(d, "ledger"), filepath.Join(d, "identity")
	if e := InitializeSQLite(path, identity, c); e != nil {
		t.Fatal(e)
	}
	store, e := OpenRuntimeSQLite(path, identity)
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	ctx := context.Background()
	if e := store.readTransaction(ctx, func(tx *sql.Tx) error { return dormantBirthHistoryClear(tx) }); e != nil {
		t.Fatalf("clean v32 ledger refused before proof: %v", e)
	}
	if _, e := store.InitializeDormantBirthGroup(ctx, make([]DormantBirthLaneEvidence, 2), stockidentity.EmptyManagedInventory{}); e == nil {
		t.Fatal("unverified group committed")
	}
	if p, e := store.BrokerPolicy(ctx); e != nil || p.Revision != 0 || len(p.Groups) != 0 {
		t.Fatalf("policy changed: %+v / %v", p, e)
	}
	if s, e := store.Snapshot(ctx); e != nil || s.Ready {
		t.Fatalf("readiness changed: %v / %v", s.Ready, e)
	}
}

func TestDormantBirthFreshTLSFixturesCommitOnlyZeroCap(t *testing.T) {
	c, scopes := dormantTestScopes()
	pk := newRenewalTestPKI(t, scopes)
	var renewalLanes []renewalTestLane
	if pk != nil {
		if os.Getenv("GARM_TEST_RENEWAL_CONTINUATION") == "1" {
			boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if e != nil {
				t.Fatal(e)
			}
			scopes[0].BootID = strings.TrimSpace(string(boot))
		}
		for i := range scopes {
			b := &scopes[i]
			id := b.Scope.PoolID
			b.Scope.BirthClientLeaf = pk.roles["birth/"+id].old
			b.Scope.OwnerClientLeaf = pk.roles["owner-client/"+id].old
			b.Scope.OwnerServerLeaf = pk.roles["owner-server/"+id].old
		}
	}
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	path, identity := filepath.Join(d, "ledger"), filepath.Join(d, "identity")
	if e := InitializeSQLite(path, identity, c); e != nil {
		t.Fatal(e)
	}
	store, e := OpenRuntimeSQLite(path, identity)
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()

	ctx := t.Context()
	if p, err := store.BrokerPolicy(ctx); err != nil || p.Revision != 0 || len(p.Groups) != 0 {
		t.Fatalf("new ledger has broker policy: %+v / %v", p, err)
	}
	if err := store.ProfileUpsert(ctx, "small", c.Global.CPU, c.Global.RAM, c.Global.Disk); err != nil {
		t.Fatal(err)
	}
	controller := scopes[0].Scope.Controller
	source := evidenceDigest([]byte("managed-fixture"))
	mux := http.NewServeMux()
	wire := managedsource.DormantStock022{ExecutableSHA256: evidenceDigest([]byte("reviewed stock ELF fixture"))}
	for _, b := range scopes {
		sc := b.Scope
		provider := "provider-" + sc.Host
		raw := []byte(fmt.Sprintf(`{"id":%q,"repo_id":%q,"provider_name":%q,"flavor":"small","image":"stock","os_type":"linux","os_arch":"amd64","max_runners":1}`, sc.PoolID, sc.RepositoryID, provider))
		normalized, err := stockidentity.NormalizeDormantStock022(raw)
		if err != nil {
			t.Fatal(err)
		}
		wire.Scope.Pools = append(wire.Scope.Pools, sc.PoolID)
		wire.Scope.Providers = append(wire.Scope.Providers, provider)
		wire.Scope.Repositories = append(wire.Scope.Repositories, sc.RepositoryID)
		wire.Pools = append(wire.Pools, normalized)
		mux.HandleFunc("/api/v1/pools/"+sc.PoolID, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(managedsource.SourceHeader, source)
			w.Header().Set(managedsource.ControllerHeader, controller)
			w.Write(raw)
		})
	}
	mux.HandleFunc(managedsource.DormantInventoryPath, func(w http.ResponseWriter, r *http.Request) {
		if pk != nil && os.Getenv("GARM_TEST_RENEWAL_ROSTER") == "1" {
			expected := evidenceDigest([]byte("recovery-roster-native-fixture/stock generation"))
			if n := r.Header.Get(managedsource.DormantRecoveryNonceHeader); n != "" {
				if r.Header.Get(managedsource.DormantGenerationHeader) != expected {
					w.WriteHeader(403)
					return
				}
				w.Header().Set(managedsource.DormantRecoveryNonceHeader, n)
				w.Header().Set(managedsource.DormantGenerationHeader, expected)
			}
		}
		w.Header().Set(managedsource.SourceHeader, source)
		w.Header().Set(managedsource.ControllerHeader, controller)
		json.NewEncoder(w).Encode(wire)
	})
	stock, trust, _ := testsupport.NativeTLS(t, mux)
	if pk != nil {
		stock, trust = pk.tlsPair(mux, "external-server/test-stock", "external-client/test-stock-reader")
	}
	last := stockidentity.Configuration{Endpoint: stock.URL, ManagedControllerID: controller,
		ManagedServerKeyPin: nativeidentity.Fingerprint(stock.Certificate().RawSubjectPublicKeyInfo), TLS: trust}
	var evidence []DormantBirthLaneEvidence
	for i := range scopes {
		b := &scopes[i]
		// Both proof consumers below traverse actual TLS fixture handlers. The
		// namespace/stock actors here are simulated, not installed evidence.
		commMux := http.NewServeMux()
		comm, cc, _ := testsupport.NativeTLS(t, commMux)
		if pk != nil {
			comm, cc = pk.tlsPair(commMux, "external-server/test-comm-"+b.Scope.Host, "observer/"+b.Scope.PoolID)
		}
		native, _, _ := testsupport.NativeTLS(t, http.NotFoundHandler())
		cert := native.TLS.Certificates[0]
		cert.Certificate = cert.Certificate[:1]
		b.Scope.NativeServerKey = nativeidentity.Fingerprint(native.Certificate().RawSubjectPublicKeyInfo)
		b.CommissionerSPKI = nativeidentity.Fingerprint(comm.Certificate().RawSubjectPublicKeyInfo)
		pin := func(purpose string) string { return evidenceDigest([]byte(b.Scope.Host + "/" + purpose)) }
		profiles := []string{"default"}
		img := &protectedboot.ImageDescriptor{InitSHA256: pin("init"), LauncherSHA256: pin("init"), BundleDigest: pin("layout"),
			RunnerRelease: protectedboot.PinnedRunnerRelease, UID: 1001, GID: 1001,
			Layout: &protectedboot.ImageLayout{Version: protectedboot.RunnerLayoutV4Version, SHA256: pin("layout"), ListenerSHA256: pin("listener")}}
		policy, err := nativeapi.NewGuardedDirPolicy(nativeapi.PolicySpec{Version: nativeapi.GuardedDirPolicyVersion,
			ServerVersion: nativeapi.GuardedDirNativeVersion, Controller: controller, Host: b.Scope.Host, DomainID: b.Scope.DomainID,
			NativeSHA256: pin("native"), LauncherSHA256: pin("launcher"), EgressDigest: pin("egress"), Pools: map[string]nativeapi.Pool{
				b.Scope.PoolID: {Flavor: "small", Image: "stock", Fingerprint: pin("image"), Type: "container", Arch: "amd64",
					ExpectedProfiles: profiles, StoragePool: "isolated", Bridge: "garmintake0", ProtectedImage: img},
			}})
		if err != nil {
			t.Fatal(err)
		}
		b.Scope.PolicyDigest = policy.Digest()
		h, err := dircommission.Handler(b.Scope, nativeidentity.Fingerprint(cc.Certificates[0].Certificate[0]),
			b.CommissionerSPKI, cert, func(context.Context) (string, error) { return b.BootID, nil })
		if err != nil {
			t.Fatal(err)
		}
		commMux.Handle(dircommission.Path, h)
		seal, err := dircommission.Observe(ctx, comm.URL, b.CommissionerSPKI, cc, b.Scope)
		if err != nil {
			t.Fatal(err)
		}
		imux := http.NewServeMux()
		isrv, ic, _ := testsupport.NativeTLS(t, imux)
		if pk != nil {
			isrv, ic = pk.tlsPair(imux, "external-server/test-reader-"+b.Scope.Host, "reader/"+b.Scope.PoolID)
		}
		ih, err := dirinventory.Handler(nativeidentity.Fingerprint(ic.Certificates[0].Certificate[0]), func(context.Context) (dirinventory.Observation, error) {
			return dirinventory.Observation{Host: b.Scope.Host, HostIdentitySHA256: b.Scope.HostIdentitySHA256, BootID: b.BootID, Generations: []dirinventory.Generation{}}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		var recovery atomic.Pointer[dirroster.Graph]
		imux.HandleFunc(dirinventory.Path, func(w http.ResponseWriter, r *http.Request) {
			g := recovery.Load()
			if g == nil {
				ih.ServeHTTP(w, r)
				return
			}
			h, e := dirinventory.RecoveryHandler(nativeidentity.Fingerprint(ic.Certificates[0].Certificate[0]), g.Digest(), func(context.Context) (dirinventory.Observation, error) {
				return dirinventory.Observation{Host: b.Scope.Host, HostIdentitySHA256: b.Scope.HostIdentitySHA256, BootID: b.BootID, Generations: []dirinventory.Generation{}, RecoveryRosterSHA256: g.Digest(), RecoveryProcessSHA256: evidenceDigest([]byte("synthetic measured graph fixture"))}, nil
			})
			if e != nil {
				w.WriteHeader(409)
				return
			}
			h.ServeHTTP(w, r)
		})
		target := dirinventory.ClientConfig{Endpoint: isrv.URL, ServerSPKI: nativeidentity.Fingerprint(isrv.Certificate().RawSubjectPublicKeyInfo), Host: b.Scope.Host, HostIdentitySHA256: b.Scope.HostIdentitySHA256}
		icl, err := dirinventory.NewClient(target, ic)
		if err != nil {
			t.Fatal(err)
		}
		physical, err := icl.ObserveEmpty(ctx)
		icl.Close()
		if err != nil {
			t.Fatal(err)
		}
		last.Pool, last.Provider = b.Scope.PoolID, "provider-"+b.Scope.Host
		pool, err := stockidentity.Observe(ctx, last)
		if err != nil {
			t.Fatal(err)
		}
		evidence = append(evidence, DormantBirthLaneEvidence{Commission: seal, Physical: physical, PhysicalEndpoint: target.Endpoint, PhysicalServerSPKI: target.ServerSPKI})
		request := BrokerPoolProfileRequest{SizeProfile: "small", SourceIdentity: pool.SourceIdentity(),
			Authority: StockProviderAuthority{Controller: controller, PoolID: b.Scope.PoolID, ProviderName: last.Provider, ClientFingerprint: pin("stock-leaf")},
			Execution: ExecutionImage{Controller: controller, Flavor: "small", Image: "stock", Arch: "amd64", Type: "container", Fingerprint: pin("image"), Profiles: profiles}}
		if pk != nil {
			request.Authority.ClientFingerprint = pk.roles["provider/"+b.Scope.PoolID].old
		}
		receipt, err := store.PrepareDirBirthScope(ctx, seal, pool, request, policy, b.Scope.BirthClientLeaf)
		if err != nil {
			t.Fatalf("prepare birth scope with existing disabled config: %v", err)
		}
		*b = receipt
		if pk != nil {
			renewalLanes = append(renewalLanes, renewalTestLane{commission: comm, commissionTLS: cc, physical: isrv, physicalTLS: ic, target: target, scope: receipt, setRecovery: recovery.Store})
		}
	}
	observed, err := stockidentity.ObserveEmptyManagedInventory(ctx, last)
	if err != nil {
		t.Fatal(err)
	}
	for i := range evidence {
		evidence[i].Pool = observed.Pool(evidence[i].Commission.Scope().PoolID)
	}
	for name, bad := range map[string]func([]DormantBirthLaneEvidence){
		"duplicate":               func(p []DormantBirthLaneEvidence) { p[1] = p[0] },
		"wrong pool read":         func(p []DormantBirthLaneEvidence) { p[1].Pool = p[0].Pool },
		"wrong physical host":     func(p []DormantBirthLaneEvidence) { p[1].Physical = p[0].Physical },
		"incomplete physical":     func(p []DormantBirthLaneEvidence) { p[1].Physical = dirinventory.EmptyObservation{} },
		"wrong physical SPKI":     func(p []DormantBirthLaneEvidence) { p[1].PhysicalServerSPKI = p[0].PhysicalServerSPKI },
		"wrong physical endpoint": func(p []DormantBirthLaneEvidence) { p[1].PhysicalEndpoint = p[0].PhysicalEndpoint },
	} {
		copy := append([]DormantBirthLaneEvidence(nil), evidence...)
		bad(copy)
		if _, err = store.InitializeDormantBirthGroup(ctx, copy, observed); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	r, err := store.InitializeDormantBirthGroup(ctx, evidence, observed)
	if err != nil || len(r.Lanes) != 2 || !nonZeroDigest(r.ReceiptSHA256) {
		t.Fatalf("commit refused: %v, receipt %s", err, r.ReceiptSHA256)
	}
	if _, err = store.InitializeDormantBirthGroup(ctx, evidence, observed); err == nil {
		t.Fatal("duplicate use committed")
	}
	snap, err := store.Snapshot(ctx)
	if err != nil || snap.Ready {
		t.Fatalf("generic readiness changed: %+v %v", snap, err)
	}
	p, err := store.BrokerPolicy(ctx)
	if err != nil || p.Revision != 1 || len(p.Groups) != 1 || p.Groups[0].Limit.Runners != 1 {
		t.Fatalf("wrong saved policy %+v %v", p, err)
	}
	for _, repo := range p.Repositories {
		if repo.MaxRunners != 0 || len(repo.Pools) != 1 || repo.Pools[0].MaxRunners != 0 || repo.Pools[0].WarmIdle != 0 {
			t.Fatal("runnable policy committed")
		}
	}
	// Continue the actual v32 prospective fixture into v33, without creating
	// any owner/Scope rows or running a workload. The read-only observer must
	// accept genuine guarded inventory reconciliation while pause stays fixed.
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	if err = MigrateActiveTier1SQLite(ctx, path, identity); err != nil {
		t.Fatal(err)
	}
	pin := func(p string) string { return evidenceDigest([]byte("prospective-pilot-fixture/" + p)) }
	spec := Tier1ActivationSpec{Version: Tier1ActiveActivationVersion, LineageID: tier1ReadLineageFile(t, identity), WriterAuthorityID: pin("writer"), ControllerID: controller, GatewayClientLeaf: pin("gateway"), AllocatorClientLeaf: pin("allocator"), OperatorClientLeaf: pin("operator"), QualificationID: pin("qualification"), BirthScopes: scopes}
	if pk != nil {
		spec.WriterAuthorityID = pk.roles["writer"].old
		spec.GatewayClientLeaf = pk.roles["gateway"].old
		spec.AllocatorClientLeaf = pk.roles["allocator"].old
		spec.OperatorClientLeaf = pk.roles["operator"].old
	}
	act, err := ActivateTier1ActiveLedger(ctx, path, identity, spec)
	if err != nil {
		t.Fatal("activate prospective fixture", err)
	}
	// The tested read-only observer does not open or grant a writer handle.
	// The fixture uses the native unactivated opener only for simulated
	// reconciliation and pause; installed startup remains separately qualified.
	writer, err := OpenActiveTier1UnactivatedSQLite(ctx, path, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	fence, err := writer.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pause, _, seq, err := writer.SetActiveTier1GrantsPaused(ctx, Tier1WriterEnvelope{OperationID: pin("pause"), Generation: 1, Role: Tier1RoleOperator, CallerFingerprint: spec.OperatorClientLeaf, RequestDigest: pin("pause-request")}, true)
	if err != nil || !pause.GrantsPaused {
		t.Fatal("pause fixture failed", err)
	}
	status, err := writer.InspectActiveTier1Status(ctx)
	if err != nil || len(status.GuardedDirPools) != 0 {
		t.Fatalf("expected native pre-birth projection empty, err=%v", err)
	}
	authStatus := PilotWriterObservation{ObservedAt: time.Now().UTC(), Status: status}
	proof, err := InspectPausedProspectivePilot(ctx, path, identity, authStatus)
	if err != nil || proof.Prospective.PauseOperationSequence != seq || proof.Prospective.ActivationSHA256 != act.PayloadHash || proof.Prospective.OpenReconciliationAtPauseSequence == 0 || len(proof.Prospective.BirthScopes) != 2 {
		t.Fatalf("native paused proof failed: %v", err)
	}
	inv := GuardedDirInventory{StockSource: scopes[0].SourceIdentity, StockObservedAt: time.Now().UTC(), Stock: []GuardedDirInventoryStock{}}
	for _, b := range scopes {
		inv.Hosts = append(inv.Hosts, GuardedDirInventoryHost{Host: b.Scope.Host, HostIdentitySHA256: b.Scope.HostIdentitySHA256, BootID: b.BootID, ObservedAt: time.Now().UTC(), Generations: []dirinventory.Generation{}})
	}
	if err = writer.CompleteGuardedDirInventory(ctx, fence, inv); err != nil {
		t.Fatal("real empty guarded reconciliation fixture", err)
	}
	later, err := InspectPausedProspectivePilot(ctx, path, identity, authStatus)
	if err != nil || later.Prospective.PauseOperationSequence != seq || later.Prospective.PauseOperationSHA256 != proof.Prospective.PauseOperationSHA256 || later.Prospective.AuditSequence <= proof.Prospective.AuditSequence || !later.Prospective.ValidAuditSuffix() {
		t.Fatalf("valid reconciliation progression refused: %v", err)
	}
	// Observe itself must not write or advance the ledger.
	lastStatus, err := writer.InspectActiveTier1Status(ctx)
	if err != nil || lastStatus.AuditSequence != later.Prospective.AuditSequence {
		t.Fatal("read-only observer advanced audit", err)
	}
	// Acquire a durable exclusion against the original exact pause and
	// prospective proof. Nothing else can mutate during it, including at expiry.
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	req := GatewaySuccessorExclusionRequest{
		OperationID: pin("lock1"), PlanSHA256: pin("plan1"), LineageID: later.Prospective.LineageID, AuthorityID: later.Prospective.AuthorityID,
		ControllerID: later.Prospective.ControllerID, QualificationID: later.Prospective.QualificationID, ActivationSHA256: later.Prospective.ActivationSHA256,
		PauseOperationSHA256: later.Prospective.PauseOperationSHA256, PauseOperationSequence: seq, Generation: 1,
		ReviewKeySHA256: GatewaySuccessorReviewKeySHA256(pub), HeldUntil: time.Now().UTC().Add(time.Minute),
	}
	if pk != nil {
		req.HeldUntil = time.Now().UTC().Add(6 * time.Second)
	}
	if _, e := writer.AcquireGatewaySuccessorExclusion(ctx, spec.GatewayClientLeaf, pub, req); e == nil {
		t.Fatal("gateway acquired operator lock")
	}
	wrong := req
	wrong.PlanSHA256 = "invalid"
	if _, e := writer.AcquireGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, pub, wrong); e == nil {
		t.Fatal("invalid plan accepted")
	}
	wrong = req
	wrong.PauseOperationSHA256 = pin("wrong-pause")
	if _, e := writer.AcquireGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, pub, wrong); e == nil {
		t.Fatal("wrong pause accepted")
	}
	lock, e := writer.AcquireGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, pub, req)
	if e != nil {
		t.Fatal("acquire", e)
	}
	replayed, e := writer.AcquireGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, pub, req)
	if e != nil || replayed != lock {
		t.Fatal("exact acquisition replay", e)
	}
	if _, e = writer.BeginReconciliation(ctx); !errors.Is(e, ErrGatewaySuccessorExclusion) {
		t.Fatal("reconciliation bypass", e)
	}
	if _, _, _, e = writer.SetActiveTier1GrantsPaused(ctx, Tier1WriterEnvelope{OperationID: pin("blocked-resume"), Generation: 1, Role: Tier1RoleOperator, CallerFingerprint: spec.OperatorClientLeaf, RequestDigest: pin("resume-request")}, false); !errors.Is(e, ErrGatewaySuccessorExclusion) {
		t.Fatal("resume bypass", e)
	}
	if _, _, e = writer.ReplaceActiveBrokerPolicy(ctx, Tier1WriterEnvelope{OperationID: pin("blocked-policy"), Generation: 1, Role: Tier1RoleOperator, CallerFingerprint: spec.OperatorClientLeaf}, p); !errors.Is(e, ErrGatewaySuccessorExclusion) {
		t.Fatal("policy write bypass", e)
	}
	if e = writer.transaction(ctx, func(*sql.Tx) error { t.Fatal("direct write body reached"); return nil }); !errors.Is(e, ErrGatewaySuccessorExclusion) {
		t.Fatal("direct transaction bypass", e)
	}
	lockedStatus, e := writer.InspectActiveTier1Status(ctx)
	if e != nil || lockedStatus.GatewaySuccessorExclusion == nil || *lockedStatus.GatewaySuccessorExclusion != lock {
		t.Fatal("status lock omitted", e)
	}
	lockedProof, e := InspectPausedProspectivePilot(ctx, path, identity, PilotWriterObservation{ObservedAt: time.Now().UTC(), Status: lockedStatus})
	if e != nil || !lockedProof.Prospective.ValidAuditSuffix() || *lockedProof.Prospective.GatewaySuccessorExclusion != lock {
		t.Fatal("lock proof refused", e)
	}
	checkOld := func() {
		if bin := os.Getenv("GARM_OLD_EXCLUSION_SCHEMA_TEST_BINARY"); bin != "" {
			cmd := exec.Command(bin, "-test.run=^TestOldWriterRejectsExclusionLedger$", "-test.v")
			cmd.Env = append(os.Environ(), "GARM_OLD_EXCLUSION_LEDGER="+path, "GARM_OLD_EXCLUSION_IDENTITY="+identity)
			if data, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("old exact writer rejection: %v %s", e, data)
			} else {
				t.Logf("old exact writer rejection: %s", data)
			}
		}
	}
	checkOld()
	// New writer restart preserves the held exclusion; it has no timeout unlock.
	if e = writer.Close(); e != nil {
		t.Fatal(e)
	}
	writer, e = OpenActiveTier1UnactivatedSQLite(ctx, path, identity)
	if e != nil {
		t.Fatal("new writer reopen", e)
	}
	defer writer.Close()
	now := req.HeldUntil.Add(time.Second)
	rel := GatewaySuccessorExclusionRelease{LockID: lock.LockID, PlanSHA256: lock.PlanSHA256, LineageID: lock.LineageID, AuthorityID: lock.AuthorityID, ControllerID: lock.ControllerID, QualificationID: lock.QualificationID, Generation: 1, AcquisitionSequence: lock.AuditSequence, OperationID: pin("release1"), Outcome: "aborted-before-intent", EvidenceSHA256: pin("terminal-evidence"), ReceiptSHA256: pin("abandon-marker"), IssuedAt: now}
	sign := func(r GatewaySuccessorExclusionRelease) string {
		return hex.EncodeToString(ed25519.Sign(private, GatewaySuccessorExclusionReleaseSigningBytes(r)))
	}
	if _, e = writer.ReleaseGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, rel, sign(rel)); e == nil {
		t.Fatal("early release accepted")
	}
	writer.now = func() time.Time { return now }
	if _, e = writer.BeginReconciliation(ctx); !errors.Is(e, ErrGatewaySuccessorExclusion) {
		t.Fatal("expiry unlocked", e)
	}
	if _, e = writer.ReleaseGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, rel, hex.EncodeToString(make([]byte, 64))); e == nil {
		t.Fatal("unsigned release accepted")
	}
	released, e := writer.ReleaseGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, rel, sign(rel))
	if e != nil || released.AuditSequence != lock.AuditSequence+1 {
		t.Fatal("signed abort release", e)
	}
	req2 := req
	req2.OperationID = pin("lock2")
	req2.HeldUntil = now.Add(time.Minute)
	if pk != nil {
		req2.HeldUntil = now.Add(time.Second)
	}
	if _, e = writer.AcquireGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, pub, req2); e == nil {
		t.Fatal("reused abandoned plan accepted")
	}
	req2.PlanSHA256 = pin("plan2")
	lock2, e := writer.AcquireGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, pub, req2)
	if e != nil || lock2.LockID == lock.LockID {
		t.Fatal("new epoch after abort", e)
	}
	if _, e = writer.ReleaseGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, rel, sign(rel)); e == nil {
		t.Fatal("stale earlier release unlocked latest")
	}
	now = req2.HeldUntil.Add(time.Second)
	rel2 := rel
	rel2.LockID = lock2.LockID
	rel2.PlanSHA256 = lock2.PlanSHA256
	rel2.AcquisitionSequence = lock2.AuditSequence
	rel2.OperationID = pin("release2")
	rel2.Outcome = "completed"
	rel2.IssuedAt = now
	var publicFixture *publicWebhookFixture
	if pk == nil || os.Getenv("GARM_TEST_PUBLIC_WEBHOOK_CHAIN") == "1" || os.Getenv("GARM_TEST_PUBLIC_WEBHOOK_SUCCESSOR") == "1" {
		f := publicWebhookTestFixture(t, lock2.ControllerID, lock2.LineageID, lock2.PlanSHA256, private, now)
		if pk == nil || os.Getenv("GARM_TEST_PUBLIC_WEBHOOK_SUCCESSOR") == "1" {
			// Lifecycle fixture with original current-at-observation leaf but
			// insufficient retained horizon, and later same-key successor.
			f = publicWebhookTestFixtureAt(t, lock2.ControllerID, lock2.LineageID, lock2.PlanSHA256, private, now, now.Add(time.Hour))
		}
		publicFixture = &f
		rel2.ReceiptSHA256 = evidenceDigest(f.chain.OriginalSuccessorReceipt)
	}
	if _, e = writer.ReleaseGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, rel2, sign(rel2)); e != nil {
		t.Fatal("completed release", e)
	}
	if _, e = writer.BeginReconciliation(ctx); e != nil {
		t.Fatal("retained incomplete reconciliation", e)
	}
	finalStatus, e := writer.InspectActiveTier1Status(ctx)
	if e != nil || len(finalStatus.GatewaySuccessorExclusionHistory) != 2 {
		t.Fatal("history missing", e)
	}
	finalProof, e := InspectPausedProspectivePilot(ctx, path, identity, PilotWriterObservation{ObservedAt: time.Now().UTC(), Status: finalStatus})
	if e != nil || !finalProof.Prospective.ValidAuditSuffix() {
		t.Fatal("history proof refused", e)
	}
	// A completed (not merely aborted or pending) pre-enable exclusion
	// allows the explicitly reviewed offline certificate plan to preserve
	// a nonzero reconciliation epoch without mutating original history.
	// The signed receipt itself is tested independently below.
	if pk != nil {
		pk.integrate(ctx, writer, path, identity, *finalProof.Prospective, finalStatus, last, renewalLanes, private, wire.ExecutableSHA256, publicFixture)
		return
	}
	floor := now.Add(48 * time.Hour)
	priorProof := *finalProof.Prospective
	priorProof.ObservedAt = now.Add(time.Second)
	writer.now = func() time.Time { return now.Add(2 * time.Second) }
	var post DIRRenewalPlan
	input := DIRRenewalRequest{PostTerminal: &priorProof, PostTerminalIdentityFile: identity, PostTerminalValidThrough: &floor, PostTerminalManagedEvidenceSHA256: pin("managed-stage")}
	e = writer.readTransaction(ctx, func(tx *sql.Tx) error {
		ac, au, e := writer.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if e != nil {
			return e
		}
		_, ready, epoch, nonce, e := sqliteMetadata(tx)
		if e != nil || ready || epoch == 0 || nonce == "" {
			t.Fatal("fixture missing retained reconciliation epoch")
		}
		post = DIRRenewalPlan{Original: ac, Authority: au, LastAudit: finalStatus.AuditSequence}
		if e = writer.bindPostTerminalRenewal(tx, input, &post, epoch, nonce); e != nil {
			return e
		}
		if post.PostTerminalEpoch != epoch || !samePredecessorPrefix(priorProof, *post.PostTerminal) {
			t.Fatal("offline plan did not preserve prefix/epoch")
		}
		mismatch := priorProof
		mismatch.IdentityInode++
		bad := input
		bad.PostTerminal = &mismatch
		if e = writer.bindPostTerminalRenewal(tx, bad, &post, epoch, nonce); e == nil {
			t.Fatal("different identity accepted")
		}
		bad = input
		bad.PostTerminalValidThrough = nil
		if e = writer.bindPostTerminalRenewal(tx, bad, &post, epoch, nonce); e == nil {
			t.Fatal("missing expiry floor accepted")
		}
		if e = writer.bindPostTerminalRenewal(tx, input, &post, 0, ""); e == nil {
			t.Fatal("missing retained epoch accepted")
		}
		return nil
	})
	if e != nil {
		t.Fatal("post-terminal offline plan", e)
	}
	post.NextGeneration = 2
	fencePub, fencePrivate, _ := ed25519.GenerateKey(rand.Reader)
	post.PostTerminalFencePublicKey = hex.EncodeToString(fencePub)
	post.PostTerminalTrustPins = []PostTerminalTrustPin{{Role: "upstream-stock-ingress", Endpoint: "172.31.250.3:18443", PreviousConfigCertificatePath: "/fixture/old-anchor.pem", InstalledConfigCertificatePath: "/fixture/new-anchor.pem", PreviousConfigSHA256: pin("old-ingress-config"), InstalledConfigSHA256: pin("new-ingress-config"), IngressExecutableSHA256: pin("ingress-bin"), PreviousIngressExpiresAt: now.Add(-time.Hour), IngressExpiresAt: now.Add(2 * time.Hour), Previous: pin("old-upstream-anchor"), Installed: pin("new-upstream-anchor"), KeySHA256: pin("upstream-anchor-key"), PreviousValidUntil: now.Add(-time.Hour), ValidUntil: floor.Add(time.Hour)}}
	post.PostTerminalExpiredRoles = []string{"operator", "writer"}
	post.RecipeSHA, post.InstallationSHA, post.StockBinary = pin("recipe"), pin("install"), pin("stock-bin")
	post.PolicySHA = pin("policy exact fixture")
	post.Readers = map[string]RenewalInventoryPin{}
	for _, b := range post.Original.Spec.BirthScopes {
		post.Readers[b.Scope.PoolID] = RenewalInventoryPin{EndpointSHA: pin("reader endpoint " + b.Scope.PoolID), ServerSPKI: pin("reader key " + b.Scope.PoolID)}
	}
	roles := renewalRoles(&post.Original.Spec)
	for _, b := range post.Original.Spec.BirthScopes {
		roles["external-client/stock-maintenance-"+b.Authority.ProviderName] = nil
	}
	roles["external-server/managed-gateway-stock"] = nil
	roles["external-server/fixture-proxy"] = nil
	roles["external-client/fixture-stock-reader"] = nil
	post.PostTerminalRoleRoster = map[string]string{}
	for role, old := range roles {
		prev := pin("old-" + role)
		if old != nil {
			prev = *old
		}
		post.PostTerminalRoleRoster[role] = prev
		post.Pins = append(post.Pins, RenewalPin{Role: role, Previous: prev, Installed: pin("new-" + role), PreviousCA: pin("old-ca"), InstalledCA: pin("new-ca"), ValidUntil: floor.Add(time.Hour), LeafKey: pin("key-" + role), PreviousCAKey: pin("ca-old-key"), InstalledCAKey: pin("ca-new-key")})
	}
	slices.SortFunc(post.Pins, func(a, b RenewalPin) int { return strings.Compare(a.Role, b.Role) })
	for _, cert := range post.Pins {
		post.PostTerminalRoleSources = append(post.PostTerminalRoleSources,
			PostTerminalRoleSource{Role: cert.Role, Kind: "leaf", Source: "fixture", SnapshotAlias: "fixture", ConfigField: "/certificate", ConfigSHA256: pin("config"), CertificatePath: "/fixture/leaf.pem", PreviousDER: cert.Previous},
			PostTerminalRoleSource{Role: cert.Role, Kind: "issuer", Source: "fixture", SnapshotAlias: "fixture", ConfigField: "/ca", ConfigSHA256: pin("config"), CertificatePath: "/fixture/ca.pem", PreviousDER: cert.PreviousCA})
	}
	slices.SortFunc(post.PostTerminalRoleSources, func(a, b PostTerminalRoleSource) int { return strings.Compare(a.key(), b.key()) })
	post.Next, e = post.successor()
	if e != nil {
		t.Fatal(e)
	}
	w := DIRRenewalWitness{Plan: post.Digest(), Fence: pin("fence"), Queue: pin("queue"), Installed: post.InstallationSHA, Observed: now.Add(2 * time.Second).Unix(), Signature: hex.EncodeToString(make([]byte, 64))}
	w.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(private, PostTerminalRenewalSigningBytes(w)))
	w.Signature = hex.EncodeToString(ed25519.Sign(fencePrivate, PostTerminalFenceSigningBytes(w)))
	receipt := DIRRenewalReceipt{Plan: post, Witness: w, Applied: now.Add(3 * time.Second)}
	if !receipt.ValidPostTerminalTransition() {
		t.Fatal("valid original-review transition refused")
	}
	// A genuine held recipe needs fresh independent review in addition to
	// both ordinary transition signatures. Preserve prior receipt encoding.
	held := post
	held.Pins = slices.Clone(post.Pins)
	held.PostTerminalRoleSources = slices.Clone(post.PostTerminalRoleSources)
	for i := range held.Pins {
		pin := &held.Pins[i]
		pin.InstalledCA, pin.InstalledCAKey = pin.PreviousCA, pin.PreviousCAKey
		if strings.HasPrefix(pin.Role, "provider/") || strings.HasPrefix(pin.Role, "external-client/stock-maintenance-") || pin.Role == "external-server/managed-gateway-stock" {
			pin.Installed = pin.Previous
		}
	}
	held.Next, e = held.successor()
	if e != nil {
		t.Fatal(e)
	}
	base := "/fixture/control/deployment"
	for _, pin := range held.Pins {
		if pin.Role == "external-server/managed-gateway-stock" {
			held.PostTerminalRoleSources = append(held.PostTerminalRoleSources,
				PostTerminalRoleSource{Role: pin.Role, Kind: "leaf", Source: "fixture", SnapshotAlias: "sealed-stock-gateway", ConfigField: HeldGatewayPinField(pin.Role), ConfigSHA256: pinDigestForFixture("sealed"), CertificatePath: base + "/supervisor-admin/initial-provider-tls/gateway-server-cert.pem", PreviousDER: pin.Previous, Reference: "sealed-gateway-pin"},
				PostTerminalRoleSource{Role: pin.Role, Kind: "issuer", Source: "fixture", SnapshotAlias: "sealed-stock-gateway", ConfigField: HeldGatewayPinField(pin.Role), ConfigSHA256: pinDigestForFixture("sealed"), CertificatePath: base + "/garm-config/provider-fixture-ca.pem", PreviousDER: pin.PreviousCA, Reference: "sealed-gateway-pin"})
		}
	}
	slices.SortFunc(held.PostTerminalRoleSources, func(a, b PostTerminalRoleSource) int { return strings.Compare(a.key(), b.key()) })
	b := held.Original.Spec.BirthScopes[0]
	review := PostTerminalHeldGatewayReview{
		Version: "held-gateway-review/v1", PriorWriterProofSHA256: held.PostTerminalPriorSHA256,
		PriorReviewPacketSHA256: pin("historical held packet"), HeldPlanSHA256: pin("held recipe"),
		SealedStockReceiptSHA256: pinDigestForFixture("sealed"), SuccessorConfigSHA256: pin("staged gateway"), RoleSourcesSHA256: PostTerminalRoleSourcesDigest(held.PostTerminalRoleSources),
		Host: b.Scope.Host, BootID: b.BootID, ConfigDirectory: base + "/controller-config", ConfigDirectoryDevice: 1, ConfigDirectoryInode: 2,
		SealedLeafSource:    HeldGatewayPublicFile{Path: base + "/supervisor-admin/initial-provider-tls/gateway-server-cert.pem", Device: 1, Inode: 3, PEMSHA256: pin("leaf PEM")},
		SealedIssuerSource:  HeldGatewayPublicFile{Path: base + "/garm-config/provider-fixture-ca.pem", Device: 1, Inode: 4, PEMSHA256: pin("issuer PEM")},
		UnitInventorySHA256: pin("units"), ProcessInventorySHA256: pin("processes"), SocketInventorySHA256: pin("sockets"),
		NativeGatewayUnits: []string{}, NativeGatewayProcesses: []string{}, NativeGatewaySockets: []string{},
		OriginalWriterEndpoint: "https://172.31.254.2:9440", WriterRelayEndpoint: "https://172.31.248.1:19440", WriterRelayTLSServerName: "172.31.254.2", ManagedStockEndpoint: "https://127.0.0.1:9445", ManagedStockServerSPKI: pin("key-external-server/fixture-proxy"), ManagedStockServerRole: "external-server/fixture-proxy", NativeListen: "127.0.0.1:9443", ObservedUnix: w.Observed,
	}
	for _, item := range []struct{ base, role string }{
		{"/active_tier1_writer/gateway_tls", "gateway"}, {"/active_tier1_writer/allocator_tls", "allocator"}, {"/server_tls", "external-server/managed-gateway-stock"}, {"/garm/tls", "external-client/fixture-stock-reader"},
	} {
		review.TLSReferences = append(review.TLSReferences, HeldGatewayTLSReference{Field: item.base + "/certificate", Role: item.role, Kind: "leaf", ConfigPath: "/run/controlplane/config/cert.pem", StagedPublicPEM: "/fixture/staged-cert.pem"}, HeldGatewayTLSReference{Field: item.base + "/ca", Role: item.role, Kind: "issuer", ConfigPath: "/run/controlplane/config/ca.pem", StagedPublicPEM: "/fixture/staged-ca.pem"})
	}
	review.Signature = hex.EncodeToString(ed25519.Sign(private, PostTerminalHeldGatewaySigningBytes(review)))
	if !VerifyPostTerminalHeldGatewayReview(review, priorProof, time.Unix(w.Observed, 0)) {
		t.Fatal("signed fresh held review rejected")
	}
	held.PostTerminalHeldGateway = &review
	signHeld := func(plan DIRRenewalPlan) DIRRenewalReceipt {
		hw := w
		hw.Plan = plan.Digest()
		hw.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(private, PostTerminalRenewalSigningBytes(hw)))
		hw.Signature = hex.EncodeToString(ed25519.Sign(fencePrivate, PostTerminalFenceSigningBytes(hw)))
		return DIRRenewalReceipt{Plan: plan, Witness: hw, Applied: receipt.Applied}
	}
	if !signHeld(held).ValidPostTerminalTransition() {
		t.Fatal("actual prior proof plus signed held review rejected")
	}
	// The separate offline approval may be exchanged well before the
	// independent live witness, but it cannot outlast or refresh this exact
	// held review. Test the full portable receipt with the existing real
	// synthetic prior history and original signer roles.
	testPostTerminalOfflineApproval(t, held, signHeld(held), fencePrivate, private)
	testPostTerminalContinuation(t, held, signHeld(held), fencePrivate, private)
	t.Run("versioned thirty-minute offline approval and continuation", func(t *testing.T) {
		newHeld := held
		fresh := *held.PostTerminalHeldGateway
		fresh.Version = PostTerminalHeldGatewayReviewVersion
		fresh.Signature = hex.EncodeToString(ed25519.Sign(private, PostTerminalHeldGatewaySigningBytes(fresh)))
		newHeld.PostTerminalHeldGateway = &fresh
		observed := time.Unix(fresh.ObservedUnix, 0)
		at := observed.Add(16 * time.Minute)
		if held.validHeldGateway(at) || !newHeld.validHeldGateway(at) {
			t.Fatal("legacy held review was resurrected or fresh v2 rejected")
		}
		if newHeld.validHeldGateway(observed.Add(60*time.Minute + time.Second)) {
			t.Fatal("v2 held review outlived bounded policy")
		}
		permit, err := NewPostTerminalOfflineApproval(newHeld, fencePrivate, observed.Add(time.Minute))
		if err != nil || permit.Expires != observed.Add(31*time.Minute).Unix() {
			t.Fatal("v2 permit did not bind 30-minute held window", err)
		}
		if !permit.verify(newHeld, fencePrivate.Public().(ed25519.PublicKey), at, at) ||
			permit.verify(newHeld, fencePrivate.Public().(ed25519.PublicKey), observed.Add(31*time.Minute), observed.Add(31*time.Minute)) {
			t.Fatal("30-minute permit did not enforce exact cutoff")
		}
		if _, err := NewPostTerminalOfflineApproval(newHeld, fencePrivate, observed.Add(31*time.Minute)); err == nil {
			t.Fatal("short v2 permit issued when fewer than thirty minutes remain")
		}
		oldPermit := permit
		oldPermit.Version = "post-terminal-offline-approval/v1"
		oldPermit.Signature = hex.EncodeToString(ed25519.Sign(fencePrivate, PostTerminalOfflineApprovalSigningBytes(oldPermit)))
		if oldPermit.verify(newHeld, fencePrivate.Public().(ed25519.PublicKey), at, at) {
			t.Fatal("legacy permit silently gained v2 duration")
		}
		testPostTerminalOfflineApproval(t, newHeld, signHeld(newHeld), fencePrivate, private)
		testPostTerminalContinuation(t, newHeld, signHeld(newHeld), fencePrivate, private)
	})

	t.Run("public webhook successor native signatures and continuation", func(t *testing.T) {
		if publicFixture == nil {
			t.Fatal("missing original public review fixture")
		}
		chain := publicFixture.chain
		chain.PreviousConfigSHA256 = held.PostTerminalTrustPins[0].PreviousConfigSHA256
		chain.InstalledConfigSHA256 = held.PostTerminalTrustPins[0].InstalledConfigSHA256
		chain.Successor = &PublicWebhookSuccessorChain{Bundle: successorPublicFixture(t, *publicFixture, now, now.Add(4*24*time.Hour), false, false, false), ValidThrough: floor}
		successor := held
		successor.PostTerminalPublicWebhookChain = &chain
		successor.PostTerminalTrustPins = slices.Clone(held.PostTerminalTrustPins)
		successor.PostTerminalTrustPins[0].PublicCertificate = chain.SourceCertificatePath
		pubPin, ok := chain.pin(successor, time.Unix(w.Observed, 0))
		if !ok {
			t.Fatal("successor fixture refused")
		}
		successor.Pins = append(slices.Clone(held.Pins), pubPin)
		slices.SortFunc(successor.Pins, func(a, b RenewalPin) int { return strings.Compare(a.Role, b.Role) })
		successor.PostTerminalRoleRoster = make(map[string]string, len(held.PostTerminalRoleRoster)+1)
		for k, v := range held.PostTerminalRoleRoster {
			successor.PostTerminalRoleRoster[k] = v
		}
		successor.PostTerminalRoleRoster[pubPin.Role] = pubPin.Previous
		successor.PostTerminalRoleSources = append(slices.Clone(held.PostTerminalRoleSources), PostTerminalRoleSource{Role: pubPin.Role, Kind: "leaf", Source: chain.SourceHost, SnapshotAlias: "external-trust/upstream-stock-ingress", ConfigField: "/PublicCertificate", ConfigSHA256: chain.PreviousConfigSHA256, CertificatePath: chain.SourceCertificatePath, PreviousDER: pubPin.Previous})
		slices.SortFunc(successor.PostTerminalRoleSources, func(a, b PostTerminalRoleSource) int { return strings.Compare(a.key(), b.key()) })
		review := *held.PostTerminalHeldGateway
		review.RoleSourcesSHA256 = PostTerminalRoleSourcesDigest(successor.PostTerminalRoleSources)
		review.PublicWebhookSuccessorSHA256 = chain.SuccessorReviewDigest()
		review.Signature = hex.EncodeToString(ed25519.Sign(private, PostTerminalHeldGatewaySigningBytes(review)))
		successor.PostTerminalHeldGateway = &review
		var err error
		successor.Next, err = successor.successor()
		if err != nil || !signHeld(successor).ValidPostTerminalTransition() {
			t.Fatal("same-key successor native signed receipt refused", err)
		}
		// The full original owner/reviewer/floor, and same-plan continuation,
		// paths must bind the successor bytes without a new unsigned exception.
		testPostTerminalOfflineApproval(t, successor, signHeld(successor), fencePrivate, private)
		testPostTerminalContinuation(t, successor, signHeld(successor), fencePrivate, private)
		oldPermit, err := NewPostTerminalOfflineApproval(held, fencePrivate, time.Unix(review.ObservedUnix+60, 0))
		if err != nil {
			t.Fatal(err)
		}
		legacyWitness := signHeld(successor).Witness
		legacyWitness.PostTerminalOfflineApproval = &oldPermit
		if legacyWitness.ValidPostTerminalOfflineWitnessForReview(successor, time.Unix(review.ObservedUnix+61, 0)) {
			t.Fatal("old exact-plan permit authorized new public chain")
		}
		tampered := successor
		modified := chain
		candidate := *chain.Successor
		modified.Successor = &candidate
		candidate.Bundle = successorPublicFixture(t, *publicFixture, now, now.Add(4*24*time.Hour), false, false, false)
		tampered.PostTerminalPublicWebhookChain = &modified
		if signHeld(tampered).ValidPostTerminalTransition() {
			t.Fatal("different successor chain accepted after old review")
		}
	})
	changed := review
	changed.HeldPlanSHA256 = pin("forged held recipe")
	alteredHeld := held
	alteredHeld.PostTerminalHeldGateway = &changed
	if signHeld(alteredHeld).ValidPostTerminalTransition() {
		t.Fatal("newly asserted held predecessor accepted even with transition signatures")
	}
	stale := review
	stale.ObservedUnix -= 3600
	stale.Signature = hex.EncodeToString(ed25519.Sign(private, PostTerminalHeldGatewaySigningBytes(stale)))
	alteredHeld.PostTerminalHeldGateway = &stale
	if signHeld(alteredHeld).ValidPostTerminalTransition() {
		t.Fatal("stale held review accepted")
	}
	changed = review
	changed.NativeGatewayProcesses = []string{"capacity-gateway"}
	changed.Signature = hex.EncodeToString(ed25519.Sign(private, PostTerminalHeldGatewaySigningBytes(changed)))
	alteredHeld.PostTerminalHeldGateway = &changed
	if signHeld(alteredHeld).ValidPostTerminalTransition() {
		t.Fatal("present gateway accepted")
	}
	badReceipt := receipt
	badReceipt.Plan.PostTerminalEpoch++
	if badReceipt.ValidPostTerminalTransition() {
		t.Fatal("changed epoch accepted")
	}
	badReceipt = receipt
	badReceipt.Witness.PostTerminalSignature = hex.EncodeToString(make([]byte, 64))
	if badReceipt.ValidPostTerminalTransition() {
		t.Fatal("unsigned transition accepted")
	}
	badReceipt = receipt
	badReceipt.Applied = now.Add(90 * time.Second)
	if badReceipt.ValidPostTerminalTransition() {
		t.Fatal("stale witness accepted")
	}
	newProof := priorProof
	newProof.PostTerminalRenewal = &receipt
	newProof.RenewalAuditSequence = post.LastAudit + 1
	newProof.AuditSequence = newProof.RenewalAuditSequence
	newProof.AuditSuffix = append(slices.Clone(priorProof.AuditSuffix), ProspectivePilotAudit{Sequence: newProof.RenewalAuditSequence, Kind: renewalAudit, LockID: receipt.Digest()})
	newProof.Generation = 2
	newProof.AuthorityID = post.Next.WriterAuthorityID
	newProof.GatewayClientLeafSHA256 = post.Next.GatewayClientLeaf
	newProof.AllocatorClientLeafSHA256 = post.Next.AllocatorClientLeaf
	_, newProof.ActivationSHA256, e = canonicalTier1ActivationPayload(post.Next)
	if e != nil {
		t.Fatal(e)
	}
	newProof.BirthScopes = nil
	for _, b := range post.Next.BirthScopes {
		sc := b.Scope
		newProof.BirthScopes = append(newProof.BirthScopes, ProspectivePilotScope{sc.PoolID, sc.RepositoryID, sc.Host, sc.GroupID, b.Authority.ProviderName, b.Authority.ClientFingerprint, b.ReceiptSHA256, sc.RepositoryNumericID})
	}
	newProof.ObservedAt = now.Add(4 * time.Second)
	if !newProof.ValidAuditSuffix() {
		t.Fatal("valid successor proof refused")
	}
	// Representative production-like encoded footprint: two copies of an
	// audited 6,000-event prefix and a measured 200-reference source roster.
	// This is a size probe, not a purported native historical proof.
	largeReceipt := receipt
	largeOld := *receipt.Plan.PostTerminal
	largeOld.AuditSuffix = slices.Clone(largeOld.AuditSuffix)
	for i := 0; i < 6000; i++ {
		kind := "reconciliation_started"
		if i%2 == 1 {
			kind = GuardedInventoryStockHeld
		}
		largeOld.AuditSuffix = append(largeOld.AuditSuffix, ProspectivePilotAudit{Sequence: largeOld.AuditSequence + int64(i) + 1, Kind: kind})
	}
	largeReceipt.Plan.PostTerminal = &largeOld
	largeReceipt.Plan.PostTerminalRoleSources = slices.Clone(largeReceipt.Plan.PostTerminalRoleSources)
	largeReceipt.Plan.Pins = slices.Clone(largeReceipt.Plan.Pins)
	for i := 0; i < 110; i++ {
		role := fmt.Sprintf("external-client/actual-like-role-%d", i)
		largeReceipt.Plan.Pins = append(largeReceipt.Plan.Pins, RenewalPin{Role: role, Previous: pin(role + "-old"), Installed: pin(role + "-next"), PreviousCA: pin(role + "-old-ca"), InstalledCA: pin(role + "-next-ca"), LeafKey: pin(role + "-key"), PreviousCAKey: pin(role + "-old-ca-key"), InstalledCAKey: pin(role + "-next-ca-key"), ValidUntil: floor})
	}
	for i := 0; i < 200; i++ {
		largeReceipt.Plan.PostTerminalRoleSources = append(largeReceipt.Plan.PostTerminalRoleSources, PostTerminalRoleSource{Role: "external-client/example", Kind: "leaf", Source: "actual-like-fixture", SnapshotAlias: fmt.Sprintf("fixture-role-config-%d", i), ConfigField: "/tls/certificate", ConfigSHA256: pin("old-config"), CertificatePath: "/etc/garm-pilot/example/long-role-scope/tls/example-certificate.pem", PreviousDER: pin("old-der")})
	}
	largeProof := newProof
	largeProof.PostTerminalRenewal = &largeReceipt
	largeProof.AuditSuffix = slices.Clone(largeOld.AuditSuffix)
	bigBytes, e := json.Marshal(largeProof)
	if e != nil || len(bigBytes) > PostTerminalProofMaxBytes {
		t.Fatalf("bounded production-like proof size=%d, err=%v", len(bigBytes), e)
	}
	var decoded ProspectivePilotProof
	if e = json.Unmarshal(bigBytes, &decoded); e != nil || len(decoded.AuditSuffix) != len(largeProof.AuditSuffix) || len(decoded.PostTerminalRenewal.Plan.Pins) != len(largeReceipt.Plan.Pins) {
		t.Fatal("representative bounded proof decoding", e)
	}
	t.Logf("production-like 6000-event prior/current, %d role pins and 200 extra source references: %d bytes", len(largeReceipt.Plan.Pins), len(bigBytes))
	badProof := newProof
	badProof.AuditSuffix = slices.Clone(newProof.AuditSuffix)
	badProof.AuditSuffix[len(badProof.AuditSuffix)-1].LockID = pin("unbound")
	if badProof.ValidAuditSuffix() {
		t.Fatal("unbound renewal event accepted")
	}
	badProof = newProof
	badProof.LedgerInode++
	if badProof.ValidAuditSuffix() {
		t.Fatal("new ledger accepted")
	}
	req3 := req2
	req3.OperationID = pin("lock3")
	req3.PlanSHA256 = pin("plan3")
	req3.HeldUntil = now.Add(time.Minute)
	if _, e = writer.AcquireGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, pub, req3); e == nil {
		t.Fatal("new lock after completed effect")
	}
	checkOld()
	writer.now = time.Now
	if _, _, _, err = writer.SetActiveTier1GrantsPaused(ctx, Tier1WriterEnvelope{OperationID: pin("resume"), Generation: 1, Role: Tier1RoleOperator, CallerFingerprint: spec.OperatorClientLeaf, RequestDigest: pin("resume-request")}, false); err != nil {
		t.Fatal(err)
	}
	if _, err = InspectPausedProspectivePilot(ctx, path, identity, authStatus); err == nil {
		t.Fatal("stale paused status after real resume accepted")
	}

}

func pinDigestForFixture(s string) string { return evidenceDigest([]byte(s)) }
