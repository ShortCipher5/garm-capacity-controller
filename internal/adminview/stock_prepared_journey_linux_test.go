//go:build linux

package adminview

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"

	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

type stockScopeFixture struct {
	repo, pool string
	github     int64
	pin        admission.Tier2StockStageTargetPin
	readPool   func() map[string]any
}

func stockFixtureDigest(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }

type commissioningBrowser struct {
	url, spki string
	input     *bufio.Scanner
}

func startCommissioningBrowser(t *testing.T, h *Handler) *commissioningBrowser {
	assets := os.Getenv("GARM_COMMISSIONING_BROWSER_ASSETS")
	if assets == "" {
		return nil
	}
	root, err := os.OpenRoot(assets)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	h.assets = root
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	return &commissioningBrowser{srv.URL, base64.StdEncoding.EncodeToString(sum[:]), bufio.NewScanner(os.Stdin)}
}

func (b *commissioningBrowser) step(t *testing.T, phase, host, repo, pool string, selected ...string) {
	t.Helper()
	input := map[string]string{"phase": phase, "url": b.url, "spki": b.spki, "host": host, "repo": repo, "pool": pool}
	if len(selected) > 0 {
		input["selection"] = selected[0]
	}
	message, _ := json.Marshal(input)
	fmt.Println("Commissioning browser " + string(message))
	if !b.input.Scan() || b.input.Text() != "applied "+phase+" "+pool {
		t.Fatal("browser did not finish original action", phase)
	}
}

func activateNewStockFixture(t *testing.T, h *Handler, read, write, ledger, identity, controller string, scopes []stockScopeFixture, pins []admission.StockRouteActivationPin, browser *commissioningBrowser, githubJobs *demandrepair.GitHubClient, enableStock func()) {
	t.Helper()
	ctx := t.Context()
	group := "55001111-1111-4111-8111-111111111111"
	policy, err := h.store.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	g := admission.ServerGroup{ID: group, Name: "shared-new-hosts", Repositories: []string{}, ProfileLimits: map[string]int64{}, Limit: admission.Resources{CPU: 2000, RAM: 4096, Disk: 8192, Runners: 2}}
	for _, s := range scopes {
		if !slices.Contains(g.Hosts, s.pin.HostID) {
			g.Hosts = append(g.Hosts, s.pin.HostID)
		}
		g.Pools = append(g.Pools, s.pool)

	}
	policy.Groups = []admission.ServerGroup{g}
	doc, _ := json.Marshal(policy)
	if browser != nil {
		browser.step(t, "group", scopes[0].pin.HostID, scopes[0].repo, scopes[0].pool)
		saved, err := h.store.BrokerPolicy(ctx)
		if err != nil || len(saved.Groups) != 1 || len(saved.Groups[0].Hosts) != 2 || len(saved.Groups[0].Repositories) != 2 || saved.Groups[0].Limit != g.Limit {
			t.Fatalf("first browser group %+v %v", saved, err)
		}
		group = saved.Groups[0].ID
	} else if res := post(t, h, "PUT", "/admin/api/v1/broker-policy", write, string(doc)); res.Code != 200 {
		t.Fatalf("first group: %d %s", res.Code, res.Body)
	}
	if err = h.store.ProfileUpsert(ctx, "small", 1000, 1024, 2048); err != nil {
		t.Fatal(err)
	}
	priv := func(s string) string { return stockFixtureDigest([]byte(s)) }
	const jobID = 701
	stock, stockTLS, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(managedsource.SourceHeader, priv("fixture managed source"))
		w.Header().Set(managedsource.ControllerHeader, controller)
		if r.Method != "GET" {
			http.NotFound(w, r)
			return
		}
		enc := json.NewEncoder(w)
		var pools []map[string]any
		for _, s := range scopes {
			row := s.readPool()
			if r.URL.Path == "/api/v1/pools/"+s.pool {
				_ = enc.Encode(row)
				return
			}
			pools = append(pools, row)
		}
		switch r.URL.Path {
		case "/api/v1/instances":
			_ = enc.Encode([]any{})
			return
		case "/api/v1/pools":
			_ = enc.Encode(pools)
			return
		case "/api/v1/jobs":
			_ = enc.Encode([]map[string]any{{"workflow_job_id": jobID, "repo_id": scopes[0].repo, "status": "queued", "labels": []string{"linux"}, "created_at": time.Now().UTC().Add(-time.Minute)}})
			return
		}
		http.NotFound(w, r)
	}))
	stockKey := stockFixtureDigest(stock.Certificate().RawSubjectPublicKeyInfo)
	var recipes []BrokerProfileRecipe
	hostInventory := map[string]tier1writer.GuardedDirHostInventory{}
	labels := []string{"runner"}
	resources := admission.Resources{CPU: 1000, RAM: 1024, Disk: 2048, Runners: 1}
	for _, s := range scopes {
		host := s.pin.HostID
		key := host
		if len(scopes) > 2 {
			key = s.pool
		}
		boot := scopes[0].repo
		if host != scopes[0].pin.HostID {
			boot = scopes[1].repo
		}
		transport := stockidentity.Configuration{Endpoint: stock.URL, TLS: stockTLS, ManagedServerKeyPin: stockKey, ManagedControllerID: controller, Pool: s.pool, Provider: "capacity"}
		ownership, err := stockidentity.Observe(ctx, transport)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]string{"bin/Runner.Listener": priv("listener"), "bin/Runner.Listener.dll": priv("library")}
		raw, _ := json.Marshal(files)
		desc := protectedboot.ImageDescriptor{InitSHA256: priv("init"), LauncherSHA256: priv("launch"), BundleDigest: protectedboot.Hash(raw), RunnerRelease: protectedboot.PinnedRunnerRelease, UID: 1001, GID: 1001, Files: files}
		pool := nativeapi.Pool{Flavor: "small", Image: "linux", Fingerprint: priv("image"), Type: "container", Arch: "amd64", ExpectedProfiles: labels, StoragePool: "runner-pool", Bridge: "runnerbr", ProtectedImage: &desc}
		native, err := nativeapi.NewGuardedDirPolicy(nativeapi.PolicySpec{Version: nativeapi.GuardedDirPolicyVersion, ServerVersion: nativeapi.GuardedDirNativeVersion, Controller: controller, Host: host, DomainID: priv(key + "domain"), EgressDigest: priv("egress"), LauncherSHA256: priv("launcher"), NativeSHA256: priv("native"), Pools: map[string]nativeapi.Pool{s.pool: pool}})
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		commission, observer, other := testsupport.NativeTLS(t, mux)
		signing := other.Certificates[0]
		signing.Certificate = signing.Certificate[:1]
		leaf, err := x509.ParseCertificate(signing.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		spki := stockFixtureDigest(commission.Certificate().RawSubjectPublicKeyInfo)
		enrolled, err := h.store.Tier2StockStageEnrollment(ctx, s.pin)
		if err != nil {
			t.Fatal(err)
		}
		sc := dircommission.Scope{Controller: controller, GroupID: group, Host: host, RepositoryID: s.repo, RepositoryNumericID: s.github, PoolID: s.pool,
			DomainID: native.DomainID(), PolicyDigest: native.Digest(), OwnerIncarnation: priv(key + "incarnation"), OwnerScopeSHA256: priv(key + "owner scope"),
			OwnerClientLeaf: priv(key + "owner client"), OwnerServerLeaf: priv(key + "owner server"), NativeServerKey: stockFixtureDigest(leaf.RawSubjectPublicKeyInfo),
			HostIdentitySHA256: priv(host + "hardware"), OnboardingSHA256: enrolled.OriginSHA256, RequestKey: priv(key + "first request"), BirthClientLeaf: priv(key + "birth")}
		handle, err := dircommission.Handler(sc, stockFixtureDigest(observer.Certificates[0].Certificate[0]), spki, signing, func(context.Context) (string, error) { return boot, nil })
		if err != nil {
			t.Fatal(err)
		}
		mux.Handle(dircommission.Path, handle)
		if _, exists := hostInventory[host]; !exists {
			invMux := http.NewServeMux()
			invServer, invClient, _ := testsupport.NativeTLS(t, invMux)
			reader, err := dirinventory.NewClient(dirinventory.ClientConfig{Host: host, HostIdentitySHA256: sc.HostIdentitySHA256, Endpoint: invServer.URL, ServerSPKI: stockFixtureDigest(invServer.Certificate().RawSubjectPublicKeyInfo)}, invClient)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(reader.Close)
			invHandler, err := dirinventory.Handler(stockFixtureDigest(invClient.Certificates[0].Certificate[0]), func(context.Context) (dirinventory.Observation, error) {
				return dirinventory.Observation{Host: host, HostIdentitySHA256: sc.HostIdentitySHA256, BootID: boot, Generations: []dirinventory.Generation{}}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			invMux.Handle(dirinventory.Path, invHandler)
			hostInventory[host] = func(ctx context.Context) (admission.GuardedDirInventoryHost, error) {
				o, err := reader.Inventory(ctx)
				if err != nil || o.Generations == nil || len(o.Generations) != 0 {
					return admission.GuardedDirInventoryHost{}, dirinventory.ErrIncomplete
				}
				return admission.GuardedDirInventoryHost{Host: o.Host, HostIdentitySHA256: o.HostIdentitySHA256, BootID: o.BootID, ObservedAt: o.ObservedAt, Generations: []admission.GuardedDirInventoryGeneration{}}, nil
			}
		}
		recipes = append(recipes, BrokerProfileRecipe{ID: key, TrustIdentity: priv(key + "trust"), Transport: transport,
			Request:      admission.BrokerPoolProfileRequest{SourceIdentity: ownership.SourceIdentity(), Authority: admission.StockProviderAuthority{PoolID: s.pool, Controller: controller, ProviderName: "capacity", ClientFingerprint: priv(key + "provider")}, Execution: admission.ExecutionImage{Controller: controller, Image: "linux", Flavor: "small", Fingerprint: pool.Fingerprint, Arch: "amd64", Type: "container", Profiles: labels}},
			AllowedSizes: map[string]admission.Resources{"small": resources}, FirstBirth: &BrokerBirthRecipe{Host: dircommission.ReaderConfig{Endpoint: commission.URL, ServerSPKI: spki, Scope: sc}, Policy: native, Trust: observer}})
	}
	if err = h.SetBrokerProfileRecipes(recipes); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(identity)
	if err != nil {
		t.Fatal(err)
	}
	spec := admission.Tier1ActivationSpec{Version: admission.Tier1ActiveActivationVersion, LineageID: strings.TrimSpace(string(raw)), ControllerID: controller, QualificationID: priv("qualification"),
		GatewayClientLeaf: priv("gateway"), OperatorClientLeaf: priv("operator"), AllocatorClientLeaf: priv("allocator"), WriterAuthorityID: priv("writer"), PreparedStockRoutes: pins}
	const mapping = "/admin/api/v1/broker-profiles"
	for _, r := range recipes {
		result := request(t, h, "GET", mapping, read)
		var view struct {
			Recipes []struct{ ID, Revision, Purpose, Host, Pool string }
		}
		if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &view) != nil {
			t.Fatal(result.Code, result.Body)
		}
		revision := ""
		for _, c := range view.Recipes {
			if c.ID == r.ID && c.Host == r.FirstBirth.Host.Scope.Host && c.Purpose == "prepare_first_birth" && c.Pool == r.Transport.Pool {
				revision = c.Revision
			}
		}
		if revision == "" {
			t.Fatal("missing commissioning recipe")
		}
		body := fmt.Sprintf(`{"recipe":%q,"recipe_revision":%q,"size_profile":"small","expected_sequence":0,"resources":{"cpu_millis":1000,"ram_mib":1024,"disk_mib":2048,"runners":1}}`, r.ID, revision)
		if browser != nil {
			browser.step(t, "birth", r.FirstBirth.Host.Scope.Host, r.FirstBirth.Host.Scope.RepositoryID, r.Transport.Pool, r.ID)
			arr, err := h.store.PreparedDirBirthScopes(ctx)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, b := range arr {
				if b.Scope == r.FirstBirth.Host.Scope {
					spec.BirthScopes = append(spec.BirthScopes, b)
					found = true
				}
			}
			if !found {
				t.Fatal("browser did not record protected birth")
			}
			continue
		}
		result = post(t, h, "POST", mapping, write, body)
		var out struct {
			Birth admission.Tier1BirthScope `json:"birth_scope"`
			Saved bool
		}
		if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &out) != nil || !out.Saved || out.Birth.Scope != r.FirstBirth.Host.Scope {
			t.Fatalf("birth %s: %d %s", r.ID, result.Code, result.Body)
		}
		spec.BirthScopes = append(spec.BirthScopes, out.Birth)
	}
	profiles, err := h.store.CurrentBrokerPoolProfiles(ctx)
	if err != nil || len(profiles) != 0 {
		t.Fatal("preparation minted a physical profile", profiles, err)
	}
	if len(spec.BirthScopes) != len(scopes) || len(pins) != len(scopes) {
		t.Fatal("incomplete commissioning")
	}
	seenReceipts := map[string]bool{}
	for _, receipt := range spec.BirthScopes {
		if receipt.Scope.GroupID != group || seenReceipts[receipt.ReceiptSHA256] {
			t.Fatal("unexpected first-birth receipt", receipt.Scope)
		}
		seenReceipts[receipt.ReceiptSHA256] = true
	}
	if err = h.store.Close(); err != nil {
		t.Fatal(err)
	}
	if err = admission.MigrateActiveTier1SQLite(ctx, ledger, identity); err != nil {
		t.Fatal(err)
	}
	missing := spec
	missing.PreparedStockRoutes = pins[:1]
	if _, err = admission.ActivateTier1ActiveLedger(ctx, ledger, identity, missing); err == nil {
		t.Fatal("activated without both stock route receipts")
	}
	swapped := spec
	swapped.PreparedStockRoutes = append([]admission.StockRouteActivationPin(nil), pins...)
	swapped.PreparedStockRoutes[0].Sequence = pins[1].Sequence
	if _, err = admission.ActivateTier1ActiveLedger(ctx, ledger, identity, swapped); err == nil {
		t.Fatal("borrowed route receipt accepted")
	}
	activation, err := admission.ActivateTier1ActiveLedger(ctx, ledger, identity, spec)
	if err != nil {
		t.Fatal(err)
	}
	if activation.RecordSequence <= pins[1].Sequence || len(activation.Spec.BirthScopes) != len(scopes) || len(activation.Spec.Owners) != 0 {
		t.Fatal("unexpected activation", activation)
	}
	store, err := admission.OpenActiveTier1WriterSQLite(ctx, ledger, identity, spec.WriterAuthorityID)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	stockReader, err := garmapi.NewManagedControllerInventory(stock.URL, stockKey, controller, stockTLS, []string{"capacity"})
	if err != nil {
		t.Fatal(err)
	}
	defer stockReader.Close()
	inventory := tier1writer.GuardedDirInventoryReconciler{Store: store, Stock: stockReader, Hosts: hostInventory}
	if err = inventory.Refresh(ctx); err != nil {
		t.Fatal("initial source-complete inventory", err)
	}
	first := spec.BirthScopes[0]
	sc := first.Scope
	env := admission.Tier1WriterEnvelope{OperationID: priv("operator host"), Generation: 1, Role: admission.Tier1RoleOperator, CallerFingerprint: spec.OperatorClientLeaf}
	before, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = store.MutateActiveHost(ctx, env, admission.PolicyChange{Revision: admission.PolicyRevision(before.Config), Action: "host_mode", Target: sc.Host, Mode: "enabled", Reason: "fixture authorize commissioned host"}); err != nil {
		t.Fatal("enable original host", err)
	}
	if err = inventory.Refresh(ctx); err != nil {
		t.Fatal("refresh after host policy", err)
	}
	view, err := store.ReadFleetScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var row admission.FleetScopeRow
	for _, r := range view.Scopes {
		if r.PoolID == sc.PoolID {
			row = r
		}
	}
	if row.Status != "ready_to_enable_first_birth" || row.BirthReceipt != first.ReceiptSHA256 {
		t.Fatal("first scope unavailable", row)
	}
	env.OperationID = priv("operator pool")
	if _, _, err = store.EnableCommissionedPool(ctx, env, admission.FleetScopeChange{Host: sc.Host, GroupID: sc.GroupID, RepositoryID: sc.RepositoryID, PoolID: sc.PoolID, Review: row.Review, Revision: view.Revision, MaxRunners: 1, Reason: "fixture first reservation"}); err != nil {
		t.Fatal("enable original pool", err)
	}
	// A distinct native stock administrator enables the original staged pool.
	// Its managed observation is still required even after the writer policy changes.
	r := recipes[0]
	lane := tier1writer.GuardedDirWriterEnrollment{QueuedWorkflowDefinitionID: githubJobs.QueuedWorkflowDefinitionID, Provider: &tier1writer.GuardedDirProviderEnrollment{Stock: r.Transport}, Route: admission.GuardedDirRoute{Allocation: nativeidentity.DirAllocation{Controller: controller, RepositoryID: sc.RepositoryID}}}
	job := admission.DirLaneReservation{LaneID: priv("first scoped lane"), Controller: controller, GroupID: sc.GroupID, Host: sc.Host, Pool: sc.PoolID, Epoch: 1, RequestKey: sc.RequestKey, RepositoryNumericID: sc.RepositoryNumericID, WorkflowDefinitionID: 123, WorkflowJobID: jobID}
	disabledCheck, err := lane.ObservePendingBirthJob(ctx, first, job)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := disabledCheck(first, job, time.Now()); ok {
		t.Fatal("disabled native stock pool eligible for first job")
	}
	if browser != nil {
		active, err := New(store, read, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if err = active.SetFleetConsole(browser.url); err != nil {
			t.Fatal(err)
		}
		pending := startCommissioningBrowser(t, active)
		pending.step(t, "pending", sc.Host, sc.RepositoryID, sc.PoolID)
	}
	enableStock()
	wrongWorkflow := job
	wrongWorkflow.WorkflowDefinitionID++
	if check, err := lane.ObservePendingBirthJob(ctx, first, wrongWorkflow); err == nil {
		if _, ok := check(first, wrongWorkflow, time.Now()); ok {
			t.Fatal("wrong GitHub parent qualified")
		}
	}
	queued, err := lane.ObservePendingBirthJob(ctx, first, job)
	if err != nil {
		t.Fatal(err)
	}
	ownership, err := stockidentity.Observe(ctx, r.Transport)
	if err != nil {
		t.Fatal(err)
	}
	host, err := dircommission.Observe(ctx, r.FirstBirth.Host.Endpoint, r.FirstBirth.Host.ServerSPKI, r.FirstBirth.Trust, sc)
	if err != nil {
		t.Fatal(err)
	}
	status, err := store.InspectActiveTier1Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	birthEnv := admission.Tier1WriterEnvelope{OperationID: priv("fixture first reservation"), Generation: 1, CallerFingerprint: first.BirthClientLeaf, Role: admission.Tier1RoleBirth, RequestDigest: priv("fixture original reservation"), ExpectedSequence: status.AuditSequence, RequireSequence: true}
	reserved, _, _, err := store.ReserveDirLane(ctx, birthEnv, job, admission.DirLanePlanFence{PendingJob: queued, PendingOwnership: ownership, PendingHost: host, Until: time.Now().Add(time.Second * 10), BackingBytes: 1 << 29})
	if err != nil {
		t.Fatal("first reservation", err)
	}
	reserved, err = store.LookupDirLaneReservation(ctx, sc.RequestKey)
	if err != nil || reserved.State != "reserved" || reserved.FrozenDiskMiB != resources.Disk {
		t.Fatalf("first correctly sized birth reservation %+v %v", reserved, err)
	}

}
