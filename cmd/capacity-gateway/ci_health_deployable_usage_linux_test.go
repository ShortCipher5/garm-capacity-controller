//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	common "github.com/cloudbase/garm-provider-common/params"
)

func TestDeployableInstalledProviderUsageValidationFailsClosed(t *testing.T) {
	histDir := testReviewDirectory(t)
	usageDir := testReviewDirectory(t)
	hDev, hIno := dirPin(t, histDir)
	uDev, uIno := dirPin(t, usageDir)
	zero := int64(0)
	const (
		controllerID = "11111111-1111-4111-8111-111111111111"
		repoID       = "22222222-2222-4222-8222-222222222222"
		poolID       = "33333333-3333-4333-8333-333333333333"
		digestA      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		digestB      = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		digestC      = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	)

	base := func() configuration {
		return configuration{
			Controller:                      controllerID,
			EnableCIHealth:                  true,
			EnableCIHealthHistory:           true,
			EnableCIHealthUsage:             true,
			EnableInstalledProviderJobUsage: true,
			EnableJobObserver:               true,
			DemandObserverConfigFile:        "fixture",
			Admin:                           &adminConfiguration{Listen: "127.0.0.1:0"},
			Garm: garmConfiguration{
				ManagedProxy:      true,
				ProxyServerKeyPin: digestA,
				Endpoint:          "https://127.0.0.1:9443",
				Providers:         []string{"stock"},
			},
			JobObserver: &jobObserverConfiguration{
				Repositories:       []demandrepair.Repository{{GarmID: repoID, Host: "github.example", Owner: "fixture", Name: "example"}},
				ExactRepositoryIDs: map[string]int64{repoID: 22},
				Owners: []nativeStockHostConfiguration{{
					OwnerEndpoint: "https://127.0.0.1:9444", ExpectedOwnerEpoch: digestA, ExpectedOwnerScope: digestB,
				}},
				IntervalSeconds: 60,
				LookbackSeconds: 3600,
			},
			CIHealth: &ciHealthConfiguration{
				Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: repoID, GitHubID: 22}},
				History: &ciHealthHistoryConfiguration{
					Directory: histDir, Device: hDev, Inode: hIno,
					SnapshotSHA256: digestA, SourceID: digestB,
					Workflows: []ciHealthHistoryScope{{RepositoryID: 22, WorkflowID: 11, Revision: &zero, Checkpoint: &zero}},
				},
				Usage: &ciHealthUsageConfiguration{
					Directory: usageDir, Device: uDev, Inode: uIno,
					ProviderScopes: []ciHealthUsageProviderScopeConfiguration{{
						SourceIdentity:       digestC,
						RepositoryID:         repoID,
						PoolID:               poolID,
						ProviderName:         "stock",
						OwnershipFingerprint: digestB,
					}},
				},
			},
		}
	}

	if err := validateCIHealthConfiguration(base()); err != nil {
		t.Fatalf("valid installed provider usage config refused: %v", err)
	}

	// EnableCIHealthUsage alone MUST never become a trust grant.
	usageOnly := base()
	usageOnly.EnableInstalledProviderJobUsage = false
	usageOnly.CIHealth.Usage.ProviderScopes = nil
	if err := validateCIHealthConfiguration(usageOnly); err != nil {
		t.Fatalf("ordinary usage config refused: %v", err)
	}
	if inst, closeFn, err := buildInstalledProviderUsageCustody(usageOnly, nil); inst != nil || err != nil {
		closeFn()
		t.Fatalf("EnableCIHealthUsage alone constructed custody install: inst=%v err=%v", inst, err)
	}

	cases := map[string]func(*configuration){
		"provider_scopes without opt-in flag": func(c *configuration) {
			c.EnableInstalledProviderJobUsage = false
		},
		"opt-in flag without ci_health": func(c *configuration) {
			c.CIHealth = nil
			c.EnableCIHealth = false
			c.EnableCIHealthHistory = false
			c.EnableCIHealthUsage = false
		},
		"missing job observer opt-in": func(c *configuration) {
			c.EnableJobObserver = false
		},
		"missing exact repository IDs": func(c *configuration) {
			c.JobObserver.ExactRepositoryIDs = nil
		},
		"missing job observer owners": func(c *configuration) {
			c.JobObserver.Owners = nil
		},
		"missing exact owner scope": func(c *configuration) {
			c.JobObserver.Owners[0].ExpectedOwnerScope = ""
		},
		"non-managed GARM proxy": func(c *configuration) {
			c.Garm.ManagedProxy = false
		},
		"direct GARM token file forbidden": func(c *configuration) {
			c.Garm.TokenFile = "/tmp/token"
		},
		"missing provider scopes": func(c *configuration) {
			c.CIHealth.Usage.ProviderScopes = nil
		},
		"unapproved provider name": func(c *configuration) {
			c.CIHealth.Usage.ProviderScopes[0].ProviderName = "other"
		},
		"mismatched GitHub repo ID between CI Health and JobObserver": func(c *configuration) {
			c.JobObserver.ExactRepositoryIDs[repoID] = 999
		},
		"duplicate repository/pool scope": func(c *configuration) {
			c.CIHealth.Usage.ProviderScopes = append(c.CIHealth.Usage.ProviderScopes, c.CIHealth.Usage.ProviderScopes[0])
		},
		"invalid ownership fingerprint": func(c *configuration) {
			c.CIHealth.Usage.ProviderScopes[0].OwnershipFingerprint = "not-a-digest"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := base()
			mutate(&cfg)
			if err := validateCIHealthConfiguration(cfg); !errors.Is(err, errCIHealthConfiguration) {
				t.Fatalf("case %q was not refused: %v", name, err)
			}
		})
	}
}

func TestDeployableInstalledProviderUsageEndToEndStartupToCIHealthViews(t *testing.T) {
	ctx := t.Context()
	const (
		controllerID      = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		repoID            = "22222222-2222-4222-8222-222222222222"
		poolID            = "11111111-1111-4111-8111-111111111111"
		rowID             = "33333333-3333-4333-8333-333333333333"
		resourceID        = "33333333-3333-4333-8333-333333333333"
		createOpID        = "11111111-1111-4111-8111-111111111111"
		startOpID         = "22222222-2222-4222-8222-222222222222"
		stockSourceHeader = "1111111111111111111111111111111111111111111111111111111111111111"
		githubRepoID      = int64(22)
		workflowID        = int64(11)
		runID             = int64(9)
		jobID             = int64(7)
		runnerID          = int64(123)
	)
	domainID := strings.Repeat("a", 64)
	ownerEpoch, ownerScope := strings.Repeat("8", 64), strings.Repeat("9", 64)
	const generation = "66666666-6666-4666-8666-666666666666"

	// 1. Build real SQLite admission store and real host-domain owner fixture
	// serving discovery, create/bootstrap/start, journal, AND counter-window on
	// the exact same pinned TLS 1.3 mTLS endpoint.
	filesMap := map[string]string{"bin/Runner.Listener": strings.Repeat("1", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	rawFiles, _ := json.Marshal(filesMap)
	imgDesc := protectedboot.ImageDescriptor{
		InitSHA256: strings.Repeat("3", 64), LauncherSHA256: strings.Repeat("4", 64),
		BundleDigest: protectedboot.Hash(rawFiles), RunnerRelease: "2.321.0", UID: 1001, GID: 1001, Files: filesMap,
	}
	policySpec := nativeapi.PolicySpec{
		Version: nativeapi.ProtectedPolicyVersion, Controller: controllerID, Host: "a", DomainID: domainID,
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4",
		Pools: map[string]nativeapi.Pool{poolID: {
			Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("d", 64), Type: "container",
			Arch: "amd64", ExpectedProfiles: []string{"runner"}, StoragePool: "storage", Bridge: "bridge",
			ZFSDataset: "private", ProtectedImage: &imgDesc,
		}},
	}
	policy, err := nativeapi.NewPolicy(policySpec)
	if err != nil {
		t.Fatal(err)
	}

	var ownerMu sync.Mutex
	var ownerDescriptor nativeidentity.Descriptor
	var ownerStore *admission.SQLiteStore
	var ownerAuthority admission.NativeOwnerAuthority
	var ownerParent admission.FreshNativeClaim
	var ownerCreate, ownerStart admission.NativeOperationClaim
	var ownerBootstrap admission.NativeBootstrapClaim
	var ownerPayload protectedboot.Payload
	var ownerBoundAt time.Time
	var counterWindowCalls atomic.Int32

	ownerSrv, ownerControllerTLS, ownerClientTLS := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ownerMu.Lock()
		defer ownerMu.Unlock()
		w.Header().Set(nativeidentity.OwnerEpochHeader, ownerEpoch)
		w.Header().Set(nativeidentity.OwnerEpochScopeHeader, ownerScope)
		switch {
		case r.URL.Path == "/test/auth":
			a, err := admission.AuthenticateNativeOwner(r.TLS)
			if err != nil {
				t.Error(err)
			}
			ownerAuthority = a
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == nativeidentity.Path:
			_ = json.NewEncoder(w).Encode(ownerDescriptor)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/counter-window"):
			if r.Header.Get(nativeidentity.OwnerEpochHeader) != ownerEpoch || r.Header.Get(nativeidentity.OwnerEpochScopeHeader) != ownerScope {
				w.WriteHeader(http.StatusConflict)
				return
			}
			counterWindowCalls.Add(1)
			var req nativecontrol.CounterWindowRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			zero := uint64(0)
			ramPeak := uint64(64 << 20)
			pt1 := req.StartedAt
			pt2 := req.EndedAt
			resp := nativecontrol.CounterWindowResponse{
				Request:    req,
				OwnerEpoch: strings.Repeat("f", 64),
				Runtime: cihealth.StockRunnerIncarnation{
					PeerFingerprint:   strings.Repeat("5", 64),
					Member:            "host-a",
					Project:           "default",
					InstanceName:      "runner-test",
					UUID:              resourceID,
					Generation:        generation,
					BootID:            "11111111-2222-4333-8444-555555555555",
					ProcessStartTicks: 4242,
					StartedAt:         ownerBoundAt.Add(-time.Minute),
				},
				InstanceCreatedAt:    ownerBoundAt.Add(-2 * time.Minute),
				AllocationObservedAt: ownerBoundAt,
				OpeningObservedAt:    req.StartedAt.Add(-time.Second),
				ClosingObservedAt:    time.Now().UTC(),
				Points: []nativecontrol.CounterWindowPoint{
					{Before: pt1, After: pt1, CPUNanos: &zero, MemoryBytes: &ramPeak},
					{Before: pt2.Add(-5 * time.Millisecond), After: pt2, CPUNanos: &zero, MemoryBytes: &ramPeak},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/journal"):
			env := ownerParent.Envelope
			_ = json.NewEncoder(w).Encode(nativeidentity.ProtectedJournalRecord{
				PermitID: env.PermitID, EnvelopeDigest: ownerParent.EnvelopeDigest, DomainID: env.DomainID,
				PolicyDigest: env.PolicyDigest, NativeName: env.NativeName, ResourceID: resourceID,
				ImageFingerprint: env.Execution.Fingerprint, InitSHA256: strings.Repeat("3", 64),
				State: "process_tree_exited_unqualified", RecordAt: time.Now().UTC(),
				GuestNetworkClosed: true, ExitCode: 0,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/native/executions":
			var in struct {
				Envelope admission.NativeExecutionEnvelope `json:"envelope"`
				UserData string                            `json:"user_data"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			payload, err := protectedboot.Decode([]byte(in.UserData))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			ownerPayload = payload
			digest, err := admission.NativeEnvelopeDigest(in.Envelope)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			parent, err := ownerStore.ConsumeNativeExecution(r.Context(), ownerAuthority, in.Envelope.PermitID, digest)
			if err != nil {
				w.WriteHeader(http.StatusConflict)
				return
			}
			ownerParent = parent
			claim, err := ownerStore.ClaimNativeCreate(r.Context(), ownerAuthority, parent.Envelope.PermitID, parent.EnvelopeDigest, parent.ClaimID)
			if err != nil {
				w.WriteHeader(http.StatusConflict)
				return
			}
			ownerCreate = claim
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"create_step_claim_id": claim.ID})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/bootstrap"):
			claim, err := ownerStore.ClaimNativeBootstrap(r.Context(), ownerAuthority, ownerParent.Envelope.PermitID, ownerParent.EnvelopeDigest, ownerParent.ClaimID)
			if err != nil {
				w.WriteHeader(http.StatusConflict)
				return
			}
			files, err := protectedboot.Materialize(ownerPayload, protectedboot.Binding{
				DomainID: claim.Plan.DomainID, PolicyDigest: claim.Plan.PolicyDigest,
				ResourceID: claim.Plan.ResourceID, ImageFingerprint: claim.Plan.ImageFingerprint,
			})
			if err != nil || files[0].SHA256 != claim.Plan.LaunchSHA256 || files[1].SHA256 != claim.Plan.JITSHA256 {
				w.WriteHeader(http.StatusConflict)
				return
			}
			ownerBootstrap = claim
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"bootstrap_claim_id": claim.ID})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/native/bootstraps/"+ownerBootstrap.ID:
			c := ownerBootstrap
			p := c.Plan
			_ = json.NewEncoder(w).Encode(nativeidentity.BootstrapRecord{
				ClaimID: c.ID, PlanDigest: c.PlanDigest, PermitID: p.PermitID, EnvelopeDigest: p.EnvelopeDigest,
				ParentClaimID: p.ParentClaimID, DomainID: p.DomainID, PolicyDigest: p.PolicyDigest,
				NativeName: p.NativeName, ResourceID: p.ResourceID, ImageFingerprint: p.ImageFingerprint,
				Outcome: "verified", LaunchSHA256: p.LaunchSHA256, LaunchBytes: p.LaunchBytes,
				JITSHA256: p.JITSHA256, JITBytes: p.JITBytes,
				LaunchMode: "0600", LaunchType: "file", JITMode: "0600", JITType: "file",
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			claim, err := ownerStore.ClaimNativeStart(r.Context(), ownerAuthority, ownerParent.Envelope.PermitID, ownerParent.EnvelopeDigest, ownerParent.ClaimID)
			if err != nil {
				w.WriteHeader(http.StatusConflict)
				return
			}
			ownerStart = claim
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"start_step_claim_id": claim.ID})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/operations/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/native/operations/")
			terminal := strings.HasSuffix(id, "/terminal")
			id = strings.TrimSuffix(id, "/terminal")
			claim, op := ownerCreate, createOpID
			if id == ownerStart.ID {
				claim, op = ownerStart, startOpID
			}
			if id != claim.ID {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			outcome, rid := "accepted", ""
			if claim.Step == admission.NativeStart {
				rid = resourceID
			}
			if terminal {
				outcome, rid = "succeeded", resourceID
			}
			_ = json.NewEncoder(w).Encode(nativeidentity.OperationRecord{
				PermitID: claim.PermitID, EnvelopeDigest: claim.EnvelopeDigest, ParentClaimID: claim.ParentClaimID,
				Step: claim.Step, StepClaimID: claim.ID, DomainID: ownerParent.Envelope.DomainID,
				PolicyDigest: ownerParent.Envelope.PolicyDigest, NativeName: ownerParent.Envelope.NativeName,
				OperationID: op, Outcome: outcome, ResourceID: rid,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/native/quotas/"+ownerCreate.ID:
			env := ownerParent.Envelope
			bytes := env.Resources.Disk * (1 << 20)
			_ = json.NewEncoder(w).Encode(nativeidentity.QuotaRecord{
				PermitID: ownerCreate.PermitID, EnvelopeDigest: ownerCreate.EnvelopeDigest,
				ParentClaimID: ownerCreate.ParentClaimID, CreateStepClaimID: ownerCreate.ID,
				DomainID: env.DomainID, PolicyDigest: env.PolicyDigest, NativeName: env.NativeName,
				ResourceID: resourceID, CreateOperationID: createOpID, Backend: "zfs",
				Dataset: "private/containers/" + env.NativeName, DatasetGUID: "1234",
				QuotaKind: "quota", RequestedBytes: bytes, EnforcedBytes: bytes, InstanceState: "stopped",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/native/identities/"+ownerStart.ID:
			p := ownerParent
			_ = json.NewEncoder(w).Encode(nativeidentity.IdentityRecord{
				PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
				DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest, NativeName: p.Envelope.NativeName,
				CreateStepClaimID: ownerCreate.ID, CreateOperationID: createOpID,
				StartStepClaimID: ownerStart.ID, StartOperationID: startOpID,
				ResourceID: resourceID, Generation: generation, DatasetGUID: "1234",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ownerSrv.Close()

	ownerServerLeaf := nativeidentity.Fingerprint(ownerSrv.TLS.Certificates[0].Certificate[0])
	ownerControllerLeaf := nativeidentity.Fingerprint(ownerControllerTLS.Certificates[0].Certificate[0])
	ownerDescriptor = nativeidentity.Descriptor{
		DomainID: domainID, PolicyDigest: policy.Digest(),
		OwnerServerLeaf: ownerServerLeaf, OwnerClientLeaf: nativeidentity.Fingerprint(ownerClientTLS.Certificates[0].Certificate[0]),
		NativeServerKey:  strings.Repeat("e", 64),
		NativeOrigin:     nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domainID)),
		NativeScope:      nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domainID + "\x00default")),
		NativeServerName: "test-owner", NativeServerVersion: "6.0.4",
	}

	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	store, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), admission.Config{
		Global: budget, Hosts: map[string]admission.Host{"a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{poolID: {Budget: budget, Hosts: []string{"a"}}}, MaxObservationAge: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
		t.Fatal(err)
	}
	ownerStore = store

	ownerConnCfg := nativeidentity.Configuration{
		Endpoint: ownerSrv.URL, TLS: ownerControllerTLS, DomainID: domainID, PolicyDigest: policy.Digest(),
		OwnerServerLeaf: ownerServerLeaf, OwnerClientLeaf: ownerDescriptor.OwnerClientLeaf,
	}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	obsOwner, err := nativeidentity.Observe(ctx, ownerConnCfg)
	if err != nil {
		t.Fatal(err)
	}
	measuredHost, err := admission.ObservedNativeHostBinding("a", obsOwner)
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
		DomainID: domainID, PolicyDigest: policy.Digest(),
		OwnerClientLeaf: ownerDescriptor.OwnerClientLeaf, OwnerServerLeaf: ownerServerLeaf,
	}, obsOwner)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{
		Hosts: []admission.HostObservation{{Host: "a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}},
	}); err != nil {
		t.Fatal(err)
	}
	authTransport := &http.Transport{TLSClientConfig: ownerClientTLS, DisableKeepAlives: true}
	authResp, err := (&http.Client{Transport: authTransport}).Get(ownerSrv.URL + "/test/auth")
	if err != nil {
		t.Fatal(err)
	}
	authResp.Body.Close()
	authTransport.CloseIdleConnections()
	nativeCfg := nativecontroller.Configuration{
		Store: store, Owner: ownerConnCfg, Policy: policy,
		DomainBindingSequence: domainBinding.Sequence,
		PollInterval:          10 * time.Millisecond, TerminalTimeout: 10 * time.Second,
	}

	// 2. Managed GARM proxy fixture + provision one real NativeRunnerBinding.
	var pending, running atomic.Bool
	var providerID atomic.Value
	providerID.Store("")
	poolJSON := map[string]any{
		"id": poolID, "repo_id": repoID, "provider_name": "stock", "generation": 1,
		"enabled": true, "max_runners": 1, "min_idle_runners": 0,
		"tags": []map[string]string{{"name": "linux"}}, "flavor": "small",
		"image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	originalRunner := `{"agentId":123,"agentName":"runner-test","gitHubUrl":"https://github.com/example/disposable","ephemeral":true,"workFolder":"_work","disableUpdate":true}`
	stockSrv, stockClientTLS, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(managedsource.SourceHeader, stockSourceHeader)
		w.Header().Set(managedsource.ControllerHeader, controllerID)
		if r.Method == http.MethodPost {
			prefix := "/v1/managed/metadata/" + poolID + "/runner-test/"
			switch strings.TrimPrefix(r.URL.Path, prefix) {
			case "runner":
				fmt.Fprint(w, originalRunner)
			case "credentials":
				fmt.Fprint(w, `{"scheme":"OAuth","secret":"offline-fixture"}`)
			case "credentials_rsaparams":
				fmt.Fprint(w, `{"D":"offline-rsa-fixture"}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		st, rst := "creating", "pending"
		if running.Load() {
			st, rst = "running", "active"
		}
		inst := map[string]any{
			"id": rowID, "name": "runner-test", "pool_id": poolID, "provider_name": "stock",
			"agent_id": runnerID, "generation": 1, "status": st, "runner_status": rst,
		}
		if pid, _ := providerID.Load().(string); pid != "" {
			inst["provider_id"] = pid
		}
		switch r.URL.Path {
		case "/api/v1/pools":
			_ = json.NewEncoder(w).Encode([]any{poolJSON})
		case "/api/v1/pools/" + poolID:
			_ = json.NewEncoder(w).Encode(poolJSON)
		case "/api/v1/instances":
			if pending.Load() || running.Load() {
				_ = json.NewEncoder(w).Encode([]any{inst})
				return
			}
			_ = json.NewEncoder(w).Encode([]any{})
		case "/api/v1/instances/" + rowID:
			_ = json.NewEncoder(w).Encode(inst)
		case "/api/v1/jobs":
			_ = json.NewEncoder(w).Encode([]any{map[string]any{
				"workflow_job_id": 1, "repo_id": repoID, "status": "queued",
				"labels": []string{"linux"}, "created_at": time.Now().Add(-time.Minute),
				"locked_by": "00000000-0000-0000-0000-000000000000",
			}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer stockSrv.Close()

	stockPin := sha256.Sum256(stockSrv.Certificate().RawSubjectPublicKeyInfo)
	stockPinHex := hex.EncodeToString(stockPin[:])
	ownershipCfg := stockidentity.Configuration{
		Endpoint: stockSrv.URL, Provider: "stock", Pool: poolID, TLS: stockClientTLS,
		ManagedServerKeyPin: stockPinHex, ManagedControllerID: controllerID,
	}
	obsStock, err := stockidentity.Observe(ctx, ownershipCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	stockAuth := admission.StockProviderAuthority{
		Controller: controllerID, ProviderName: "stock", PoolID: poolID,
		ClientFingerprint: strings.Repeat("9", 64),
	}
	if _, err := store.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
		SourceIdentity: obsStock.SourceIdentity(), SizeProfile: "small", Authority: stockAuth,
		Execution: admission.ExecutionImage{
			Controller: controllerID, Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("d", 64),
			Profiles: []string{"runner"}, Type: "container", Arch: "amd64",
		},
	}, obsStock, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{{
			ID: repoID, Weight: 1, MaxRunners: 1,
			Pools: []admission.BrokerPoolPolicy{{ID: poolID, MaxRunners: 1}},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	seedDemand, err := garmapi.NewManagedDemand(stockSrv.URL, stockPinHex, controllerID, stockClientTLS, []string{"stock"}, []string{repoID})
	if err != nil {
		t.Fatal(err)
	}
	defer seedDemand.Close()
	if _, err := brokerinput.GrantCycle(ctx, store, seedDemand, capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 10}, time.Minute); err != nil {
		t.Fatal(err)
	}
	pending.Store(true)
	jitPolicy := stockjit.Policy{
		MetadataURL: "https://stock.invalid/api/v1/metadata", ControllerID: controllerID,
		PoolID: poolID, GitHubURL: "https://github.com/example/disposable",
	}
	metadata, err := stockjit.NewManaged(ctx, jitPolicy, ownershipCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer metadata.Close()
	facade, err := gateway.NewNativeStock(ctx, store, controllerID, map[string]gateway.NativeStockPool{
		poolID: {Metadata: metadata, Ownership: ownershipCfg, Hosts: map[string]nativecontroller.Configuration{"a": nativeCfg}},
	})
	if err != nil {
		t.Fatal(err)
	}
	osType, arch := "linux", "x64"
	download, filename := "https://example.invalid/disposable-runner.tar.gz", "actions-runner-linux-x64.tar.gz"
	bootParams := common.BootstrapInstance{
		Name: "runner-test", PoolID: poolID, Flavor: "small", Image: "prebuilt",
		MetadataURL: jitPolicy.MetadataURL, InstanceToken: "instance-secret",
		OSType: common.Linux, OSArch: common.Amd64,
		RepoURL: "https://github.com/example/disposable", CallbackURL: "https://example.invalid/callback",
		ExtraSpecs: []byte("{}"), JitConfigEnabled: true,
		Tools: []common.RunnerApplicationDownload{{OS: &osType, Architecture: &arch, DownloadURL: &download, Filename: &filename}},
	}
	created, err := facade.CreateStockProvider(ctx, bootParams, stockAuth)
	if err != nil || created.Status != common.InstanceRunning {
		ownerMu.Lock()
		parent, create, bootstrap, start := ownerParent.ClaimID != "", ownerCreate.ID != "", ownerBootstrap.ID != "", ownerStart.ID != ""
		ownerMu.Unlock()
		t.Fatalf("CreateStockProvider failed: %v (parent=%t create=%t bootstrap=%t start=%t)", err, parent, create, bootstrap, start)
	}
	providerID.Store(created.ProviderID)
	running.Store(true)

	ownerMu.Lock()
	permit := ownerParent.Envelope.PermitID
	ownerMu.Unlock()
	binding, err := store.LookupNativeRunnerBinding(ctx, permit)
	if err != nil {
		t.Fatal(err)
	}
	ownerMu.Lock()
	ownerBoundAt = binding.BoundAt
	ownerMu.Unlock()

	// GitHub rounds the fixture clock to seconds. Runner registration was
	// bound before START, so round forward from the completed CREATE readback.
	jobStart := time.Now().UTC().Truncate(time.Second).Add(time.Second)
	if wait := time.Until(jobStart.Add(20 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}

	// 3. GitHub mock server supporting both jobobserver and CI Health timing/history.
	var ghMu sync.Mutex
	ghStatus := "in_progress"
	var jobEnd time.Time
	var ghAPI string
	ghSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghMu.Lock()
		st := ghStatus
		ended := jobEnd
		ghMu.Unlock()
		switch r.URL.Path {
		case "/repos/example/disposable":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": githubRepoID, "full_name": "example/disposable"})
		case "/repos/example/disposable/actions/runs":
			run := map[string]any{
				"id": runID, "workflow_id": workflowID, "run_attempt": 1, "name": "CI",
				"repository":     map[string]any{"id": githubRepoID, "full_name": "example/disposable"},
				"created_at":     jobStart.Add(-2 * time.Second).Format(time.RFC3339),
				"run_started_at": jobStart.Format(time.RFC3339),
				"status":         st,
			}
			if st == "completed" {
				run["conclusion"] = "success"
			}
			rows := []any{}
			if q := r.URL.Query().Get("status"); q == "" || q == st {
				rows = append(rows, run)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(rows), "workflow_runs": rows})
		case "/repos/example/disposable/actions/runs/9/jobs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"jobs":        []any{map[string]any{"id": jobID, "run_id": runID, "status": st, "labels": []string{"linux"}}},
			})
		case "/repos/example/disposable/actions/runs/9", "/repos/example/disposable/actions/runs/9/attempts/1":
			run := map[string]any{
				"id": runID, "workflow_id": workflowID, "run_attempt": 1, "name": "CI",
				"repository":     map[string]any{"id": githubRepoID, "full_name": "example/disposable"},
				"created_at":     jobStart.Add(-2 * time.Second).Format(time.RFC3339),
				"run_started_at": jobStart.Format(time.RFC3339),
				"status":         st,
			}
			if st == "completed" {
				run["conclusion"] = "success"
			}
			_ = json.NewEncoder(w).Encode(run)
		case "/repos/example/disposable/actions/runs/9/attempts/1/jobs":
			j := map[string]any{
				"id": jobID, "run_id": runID, "run_attempt": 1, "name": "build",
				"runner_id": runnerID, "runner_name": "runner-test",
				"status": st, "started_at": jobStart.Format(time.RFC3339),
			}
			if st == "completed" {
				j["conclusion"] = "success"
				j["completed_at"] = ended.Format(time.RFC3339)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []any{j}})
		case "/repos/example/disposable/actions/jobs/7":
			var conclusion, completedAt any
			if st == "completed" {
				conclusion = "success"
				completedAt = ended.Format(time.RFC3339)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": jobID, "run_id": runID, "run_attempt": 1,
				"runner_id": runnerID, "runner_name": "runner-test",
				"url":     ghAPI + "/repos/example/disposable/actions/jobs/7",
				"run_url": ghAPI + "/repos/example/disposable/actions/runs/9",
				"status":  st, "conclusion": conclusion,
				"started_at": jobStart.Format(time.RFC3339), "completed_at": completedAt,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()
	ghAPI = ghSrv.URL

	// 4. Write real PEM credential files on disk (deployable startup composition,
	// no test-injected clients or custody handles).
	credDir := t.TempDir()
	if err := os.Chmod(credDir, 0700); err != nil {
		t.Fatal(err)
	}
	ghTokenFile := filepath.Join(credDir, "gh-token")
	ghCAFile := filepath.Join(credDir, "gh-ca")
	if err := os.WriteFile(ghTokenFile, []byte("fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ghCAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ghSrv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	stockTLSFiles := writeClaimTLS(t, stockClientTLS.Certificates[0], stockSrv.Certificate().Raw)
	ownerTLSFiles := writeClaimTLS(t, ownerControllerTLS.Certificates[0], ownerSrv.Certificate().Raw)

	// Offline-initialize reviewed timing history & qualified usage sidecar directories.
	histDir := testReviewDirectory(t)
	usageDir := testReviewDirectory(t)
	hRoot, err := os.OpenRoot(histDir)
	if err != nil {
		t.Fatal(err)
	}
	uRoot, err := os.OpenRoot(usageDir)
	if err != nil {
		hRoot.Close()
		t.Fatal(err)
	}
	seedHist, err := cihealth.OpenHistory(ctx, cihealth.HistoryInput{Enabled: true, Root: hRoot, Initialize: true})
	if err != nil {
		t.Fatal(err)
	}
	seedUsage, err := cihealth.OpenQualifiedUsageAttachments(ctx, cihealth.UsageAttachmentInput{
		Enabled: true, Root: uRoot, History: seedHist, Initialize: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	repo := demandrepair.Repository{GarmID: repoID, Host: "github.com", Owner: "example", Name: "disposable"}
	demandCfg := demandobserver.Config{
		Enabled: true, GitHubEndpoint: ghSrv.URL, GitHubAuthority: repo.Host,
		GitHubTokenFile: ghTokenFile, GitHubCAFile: ghCAFile,
		Repositories: []demandrepair.Repository{repo}, CheckpointPath: filepath.Join(credDir, "unused"),
		InitialFrom: time.Now().UTC().Add(-time.Hour), IntervalSeconds: 60, MaxBackoffSeconds: 60,
	}
	hDev, hIno := dirPin(t, histDir)
	uDev, uIno := dirPin(t, usageDir)
	zero := int64(0)

	// Probe exact source ID, enroll repository scope in sidecar, close seed handles.
	probeCfg := configuration{
		EnableCIHealth: true, DemandObserverConfigFile: "fixture",
		Admin: &adminConfiguration{Listen: "127.0.0.1:0"},
		CIHealth: &ciHealthConfiguration{
			Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: repoID, GitHubID: githubRepoID}},
		},
	}
	probeRT, err := buildCIHealth(probeCfg, &demandCfg)
	if err != nil {
		t.Fatal(err)
	}
	sourceID := probeRT.source.SourceID()
	probeRT.close()

	if err := seedUsage.SetEnrolled(ctx, cihealth.UsageAttachmentScope{Source: sourceID, RepositoryID: githubRepoID}, true); err != nil {
		t.Fatal(err)
	}
	if err := seedUsage.Close(); err != nil {
		t.Fatal(err)
	}
	if err := seedHist.Close(); err != nil {
		t.Fatal(err)
	}
	_ = uRoot.Close()
	_ = hRoot.Close()

	snapSHA := fileSHA256(t, filepath.Join(histDir, testHistorySnapshot))

	// 5. Real deployable gateway configuration (ZERO test-injected custody).
	cfg := configuration{
		Controller:                      controllerID,
		EnableCIHealth:                  true,
		EnableCIHealthHistory:           true,
		EnableCIHealthUsage:             true,
		EnableInstalledProviderJobUsage: true,
		EnableJobObserver:               true,
		DemandObserverConfigFile:        "fixture",
		Admin:                           &adminConfiguration{Listen: "127.0.0.1:0"},
		Garm: garmConfiguration{
			ManagedProxy:      true,
			ProxyServerKeyPin: stockPinHex,
			Endpoint:          stockSrv.URL,
			TLS:               stockTLSFiles,
			Providers:         []string{"stock"},
		},
		JobObserver: &jobObserverConfiguration{
			GitHubEndpoint:     ghSrv.URL,
			GitHubAuthority:    repo.Host,
			TokenFile:          ghTokenFile,
			CAFile:             ghCAFile,
			Repositories:       []demandrepair.Repository{repo},
			ExactRepositoryIDs: map[string]int64{repoID: githubRepoID},
			Owners: []nativeStockHostConfiguration{{
				Policy:             policySpec,
				OwnerEndpoint:      ownerSrv.URL,
				OwnerTLS:           ownerTLSFiles,
				OwnerServerLeaf:    ownerServerLeaf,
				OwnerClientLeaf:    ownerControllerLeaf,
				ExpectedOwnerEpoch: ownerEpoch,
				ExpectedOwnerScope: ownerScope,
			}},
			IntervalSeconds: 60,
			LookbackSeconds: 3600,
		},
		CIHealth: &ciHealthConfiguration{
			Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: repoID, GitHubID: githubRepoID}},
			History: &ciHealthHistoryConfiguration{
				Directory: histDir, Device: hDev, Inode: hIno,
				SnapshotSHA256: snapSHA, SourceID: sourceID,
				Workflows: []ciHealthHistoryScope{{RepositoryID: githubRepoID, WorkflowID: workflowID, Revision: &zero, Checkpoint: &zero}},
			},
			Usage: &ciHealthUsageConfiguration{
				Directory: usageDir, Device: uDev, Inode: uIno,
				ProviderScopes: []ciHealthUsageProviderScopeConfiguration{{
					SourceIdentity:       obsStock.SourceIdentity(),
					RepositoryID:         repoID,
					PoolID:               poolID,
					ProviderName:         "stock",
					OwnershipFingerprint: obsStock.Facts().Fingerprint(),
				}},
			},
		},
	}

	// Execute real deployable startup composition!
	ciHealth, err := buildCIHealth(cfg, &demandCfg)
	if err != nil {
		t.Fatalf("buildCIHealth failed: %v", err)
	}
	defer ciHealth.close()
	observer, closeObserver, err := buildJobObserver(cfg, store)
	if err != nil {
		t.Fatalf("buildJobObserver failed: %v", err)
	}
	defer closeObserver()

	collected := make(chan cihealth.UsageOmissionReason, 4)
	install, closeInstall, err := buildInstalledProviderUsageCustody(cfg, store)
	if err != nil || install == nil {
		t.Fatalf("buildInstalledProviderUsageCustody failed: install=%v err=%v", install, err)
	}
	defer closeInstall()
	install.OnResult = func(reason cihealth.UsageOmissionReason) {
		collected <- reason
	}

	if err := attachConfiguredCIHistoryWithQualifiedUsage(ctx, cfg, ciHealth, install); err != nil {
		t.Fatalf("attachConfiguredCIHistoryWithQualifiedUsage failed: %v", err)
	}
	if !ciHealth.hasUsageCollector() {
		t.Fatal("usage collector was not attached by deployable startup")
	}
	if err := observer.SetExactUsageCompletionHook(ctx, ciHealth.submitRemoteCompletedUsage); err != nil {
		t.Fatalf("SetExactUsageCompletionHook failed: %v", err)
	}
	defer observer.CloseUsageBridge()

	// 6. Real lifecycle: in_progress -> completed WITHOUT pre-polling CI Health!
	res1, err := observer.Cycle(ctx)
	if err != nil {
		t.Fatalf("in_progress observer.Cycle failed: %v", err)
	}
	afterCycle1 := time.Now().UTC()

	ghMu.Lock()
	jobEnd = time.Now().UTC().Truncate(time.Second)
	for !jobEnd.After(jobStart.Add(time.Second)) || !jobEnd.After(afterCycle1) {
		ghMu.Unlock()
		time.Sleep(200 * time.Millisecond)
		ghMu.Lock()
		jobEnd = time.Now().UTC().Truncate(time.Second)
	}
	ghStatus = "completed"
	ghMu.Unlock()

	res2, err := observer.Cycle(ctx)
	if err != nil {
		t.Fatalf("completed observer.Cycle failed: %v", err)
	}

	select {
	case reason := <-collected:
		if reason != cihealth.UsageOmissionNone {
			t.Fatalf("deployable off-critical-path collection failed: %q", reason)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for off-critical-path usage collection (res1=%+v res2=%+v counterCalls=%d)", res1, res2, counterWindowCalls.Load())
	}
	if counterWindowCalls.Load() != 1 {
		t.Fatalf("expected 1 pinned mTLS counter-window request, got %d", counterWindowCalls.Load())
	}

	// Duplicate completion cycle must not re-collect.
	if _, err := observer.Cycle(ctx); err != nil {
		t.Fatalf("repeat completed observer.Cycle failed: %v", err)
	}
	if counterWindowCalls.Load() != 1 {
		t.Fatalf("duplicate completion triggered extra counter-window request: %d", counterWindowCalls.Load())
	}

	// Unapproved domain/pool event must be rejected immediately and release receipt.
	var unapprovedReleased atomic.Bool
	if accepted := ciHealth.submitRemoteCompletedUsage(jobobserver.ExactCompletionUsageEvent{
		Ctx:     ctx,
		Release: func() { unapprovedReleased.Store(true) },
		Binding: admission.NativeRunnerBinding{DomainID: strings.Repeat("d", 64)},
	}); accepted || unapprovedReleased.Load() {
		t.Fatalf("unapproved domain accepted=%v (hook must return false so caller releases)", accepted)
	}

	// 7. Verify REAL /admin/api/v1/ci-health serves BOTH exact job CPU/RAM
	// (preserving measured zero) AND workflow history views!
	const adminToken = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	h, err := adminview.New(store, adminToken, nil, false)
	if err != nil || h.SetCIHealthSnapshot(ciHealth.snapshot) != nil {
		t.Fatalf("adminview setup failed: %v", err)
	}

	// Legacy client without X-GARM-CI-Usage receives timing + workflow history without resource_usage.
	legacyReq := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/ci-health", nil)
	legacyReq.Header.Set("Authorization", "Bearer "+adminToken)
	legacyResp := httptest.NewRecorder()
	h.ServeHTTP(legacyResp, legacyReq)
	if legacyResp.Code != http.StatusOK || strings.Contains(legacyResp.Body.String(), `"resource_usage"`) ||
		strings.Contains(legacyResp.Body.String(), `"retained_usage"`) || !strings.Contains(legacyResp.Body.String(), `"history":`) {
		t.Fatalf("legacy client response unexpected: %d %s", legacyResp.Code, legacyResp.Body.String())
	}

	// Usage-capable CI Health client receives exact job measured zero CPU + RAM peak + workflow history!
	usageReq := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/ci-health", nil)
	usageReq.Header.Set("Authorization", "Bearer "+adminToken)
	usageReq.Header.Set("X-GARM-CI-Usage", "leased-v1")
	usageResp := httptest.NewRecorder()
	h.ServeHTTP(usageResp, usageReq)
	body := usageResp.Body.String()
	if usageResp.Code != http.StatusOK ||
		!strings.Contains(body, `"resource_usage":`) ||
		!strings.Contains(body, `"average_millicpu":"0"`) ||
		!strings.Contains(body, `"sample_peak_bytes":"67108864"`) ||
		!strings.Contains(body, `"disk_not_independently_measured"`) ||
		!strings.Contains(body, `"history":`) {
		t.Fatalf("usage CI Health view missing verified job metrics or workflow history: %d %s", usageResp.Code, body)
	}

	historyReq := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/ci-health", nil)
	historyReq.Header.Set("Authorization", "Bearer "+adminToken)
	historyReq.Header.Set("X-GARM-CI-Retained-Usage", "leased-v1")
	historyResp := httptest.NewRecorder()
	h.ServeHTTP(historyResp, historyReq)
	var historical struct {
		Retained struct {
			Jobs []struct {
				Repository string        `json:"repository_id"`
				Workflow   string        `json:"workflow_id"`
				Run        string        `json:"run_id"`
				Attempt    string        `json:"attempt"`
				Job        string        `json:"job_id"`
				Usage      cihealth.Wire `json:"resource_usage"`
			} `json:"jobs"`
		} `json:"retained_usage"`
	}
	if err := json.Unmarshal(historyResp.Body.Bytes(), &historical); historyResp.Code != http.StatusOK || err != nil || len(historical.Retained.Jobs) != 1 {
		t.Fatalf("qualified completion did not appear in retained history: status=%d jobs=%d err=%v", historyResp.Code, len(historical.Retained.Jobs), err)
	}
	original := historical.Retained.Jobs[0]
	if original.Repository != fmt.Sprint(githubRepoID) || original.Workflow != fmt.Sprint(workflowID) ||
		original.Run != fmt.Sprint(runID) || original.Attempt != "1" || original.Job != fmt.Sprint(jobID) {
		t.Fatal("retained completion is attached to the wrong exact job")
	}
	measured := original.Usage.Measured
	if measured == nil || measured.Placement == nil || measured.Placement.Server != "a" || measured.Placement.Profile != "small" ||
		measured.Placement.Revision <= 0 || measured.Placement.RunnerID <= 0 {
		t.Fatalf("missing original runner placement in retained evidence: %+v", measured)
	}
	if measured == nil || measured.CPU == nil || measured.CPU.AverageMilliCPU != "0" ||
		measured.RAM == nil || measured.RAM.SamplePeakBytes != "67108864" || measured.Disk.State != cihealth.VerifiedUsageUnavailable {
		t.Fatal("retained history did not preserve exact CPU, memory and unsupported disk evidence")
	}
}
