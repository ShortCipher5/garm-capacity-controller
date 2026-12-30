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
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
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

func dormantBirthWriter(t *testing.T, setup *pairedRenewalFixture) (*SQLiteStore, Tier1ActivationRecord, string, string, DormantBirthGroupReceipt) {
	t.Helper()
	c, scopes := dormantTestScopes()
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
		w.Header().Set(managedsource.SourceHeader, source)
		w.Header().Set(managedsource.ControllerHeader, controller)
		json.NewEncoder(w).Encode(wire)
	})
	stock, trust, _ := testsupport.NativeTLS(t, mux)
	last := stockidentity.Configuration{Endpoint: stock.URL, ManagedControllerID: controller,
		ManagedServerKeyPin: nativeidentity.Fingerprint(stock.Certificate().RawSubjectPublicKeyInfo), TLS: trust}
	if setup != nil {
		setup.issue(t, scopes)
		setup.request.StockBinary = wire.ExecutableSHA256
	}
	var evidence []DormantBirthLaneEvidence
	for i := range scopes {
		b := &scopes[i]
		// Both proof consumers below traverse actual TLS fixture handlers. The
		// namespace/stock actors here are simulated, not installed evidence.
		commMux := http.NewServeMux()
		comm, cc, _ := testsupport.NativeTLS(t, commMux)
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
		ih, err := dirinventory.Handler(nativeidentity.Fingerprint(ic.Certificates[0].Certificate[0]), func(context.Context) (dirinventory.Observation, error) {
			return dirinventory.Observation{Host: b.Scope.Host, HostIdentitySHA256: b.Scope.HostIdentitySHA256, BootID: b.BootID, Generations: []dirinventory.Generation{}}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		imux.Handle(dirinventory.Path, ih)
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
		if setup != nil {
			request.Authority.ClientFingerprint = setup.previous["provider/"+b.Scope.PoolID]
			setup.stock = last
			lane := setup.lane(t, *b, cert, comm.TLS, cc, isrv.TLS, ic, ih)
			lane.Commission = seal
			evidence[i] = lane
		}
		receipt, err := store.PrepareDirBirthScope(ctx, seal, pool, request, policy, b.Scope.BirthClientLeaf)
		if err != nil {
			t.Fatalf("prepare birth scope with existing disabled config: %v", err)
		}
		*b = receipt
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
	if setup != nil {
		spec.WriterAuthorityID = setup.previous["writer"]
		spec.GatewayClientLeaf = setup.previous["gateway"]
		spec.AllocatorClientLeaf = setup.previous["allocator"]
		spec.OperatorClientLeaf = setup.previous["operator"]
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
	return writer, act, path, identity, r
}

func TestDormantBirthFreshTLSFixturesCommitOnlyZeroCap(t *testing.T) {
	ctx := t.Context()
	writer, act, path, identity, _ := dormantBirthWriter(t, nil)
	defer writer.Close()
	spec := act.Spec
	scopes := spec.BirthScopes
	pin := func(p string) string { return evidenceDigest([]byte("prospective-pilot-fixture/" + p)) }
	p, err := writer.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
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
	if _, e = writer.ReleaseGatewaySuccessorExclusion(ctx, spec.OperatorClientLeaf, rel2, sign(rel2)); e != nil {
		t.Fatal("completed release", e)
	}
	finalStatus, e := writer.InspectActiveTier1Status(ctx)
	if e != nil || len(finalStatus.GatewaySuccessorExclusionHistory) != 2 {
		t.Fatal("history missing", e)
	}
	finalProof, e := InspectPausedProspectivePilot(ctx, path, identity, PilotWriterObservation{ObservedAt: time.Now().UTC(), Status: finalStatus})
	if e != nil || !finalProof.Prospective.ValidAuditSuffix() {
		t.Fatal("history proof refused", e)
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
