//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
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

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	common "github.com/cloudbase/garm-provider-common/params"
)

// UnattendedFixture belongs to the test binary. Only the external demand and
// physical host effects are fixtures. The writer opens its activated SQLite
// database, authenticates each client and performs all accounting.
type UnattendedFixture struct {
	history            *turnoverHistorySource
	fixturePKI         sync.Mutex
	f                  *activeWriterFixture
	t                  *testing.T
	Server             *Server
	http               *httptest.Server
	Allocator, Gateway *Client
	Demand             *garmapi.DemandClient
	Hosts              []*UnattendedHost
	Controller, Group  string
	firstKey           func(controller, group, host string) string
}

type UnattendedHost struct {
	capsule    *installedPathDirOwner
	continuity *dirintake.ContinuityClient

	first             *prospectiveHostFixture
	dispatch          *atomic.Pointer[http.Handler]
	ownerKey          ed25519.PrivateKey
	stockTLS          *tls.Config
	PoolScoped        bool
	broker            atomic.Pointer[dirintake.Broker]
	signer            ed25519.PrivateKey
	Template          GuardedDirWriterEnrollment
	Client            *Client
	ownerClient       *Client
	Spec              dircustody.AllocateSpec
	Numeric, Workflow int64
	trust             *tls.Config
	config            nativeidentity.Configuration
	active            atomic.Pointer[nativeidentity.DirAllocation]
	current           atomic.Pointer[turnoverDirOwner]
	enableProof       atomic.Bool
	holdCommission    atomic.Bool
	enrolled          atomic.Bool
	reportedPolicy    atomic.Value
	signedPolicy      atomic.Value
	fence             atomic.Pointer[dirfence.Client]
	promoter          *dirfence.Client
	allocations       atomic.Int32
	fx                *UnattendedFixture
}

// The first-birth platform checks the independent fixture fence after preparation.
func (h *UnattendedHost) Current(ctx context.Context) (dirfence.GenerationRecord, error) {
	if r := h.fence.Load(); r != nil {
		return r.Current(ctx)
	}
	return dirfence.GenerationRecord{}, ErrUnavailable
}

func (h *UnattendedHost) Promote(ctx context.Context, previous string, a nativeidentity.DirAllocation) (dirfence.GenerationRecord, error) {
	if h.promoter == nil {
		return dirfence.GenerationRecord{}, ErrUnavailable
	}
	return h.promoter.Promote(ctx, previous, a)
}

func (h *UnattendedHost) VerifyCurrent(ctx context.Context, a nativeidentity.DirAllocation) error {
	r := h.fence.Load()
	if r == nil {
		return ErrUnavailable
	}
	return r.VerifyCurrent(ctx, a)
}
func (h *UnattendedHost) WithCurrent(ctx context.Context, a nativeidentity.DirAllocation, run func(context.Context) error) error {
	r := h.fence.Load()
	if r == nil {
		return ErrUnavailable
	}
	return r.WithCurrent(ctx, a, run)
}
func (h *UnattendedHost) VerifyClosed(ctx context.Context, target admission.GuardedDirDrainTarget) (string, error) {
	o := h.current.Load()
	if o == nil {
		return "", ErrUnavailable
	}
	return o.VerifyClosed(ctx, target)
}

func NewUnattendedFixture(t *testing.T, size ...admission.Profile) *UnattendedFixture {
	return newUnattendedFixture(t, fixtureLayout{}, size...)
}
func NewBirthUnattendedFixture(t *testing.T, firstKey func(controller, group, host string) string) *UnattendedFixture {
	t.Helper()
	return newUnattendedFixture(t, fixtureLayout{firstKey: firstKey})
}

// NewBirthOnlyRolloutFixture recreates a newly commissioned empty host:
// the signed birth receipt exists, but no allocation-specific proof has
// been recorded and full live eligibility has not been attested.
func NewBirthOnlyRolloutFixture(t *testing.T, firstKey func(controller, group, host string) string) *UnattendedFixture {
	t.Helper()
	return prospectiveOnly(NewBirthUnattendedFixture(t, firstKey))
}
func prospectiveOnly(x *UnattendedFixture) *UnattendedFixture {
	x.Server.mu.Lock()
	defer x.Server.mu.Unlock()
	for _, template := range x.Server.dirLaneTemplates {
		host := template.Route.Allocation.Host
		admission := template.Rollout.AdmittedHosts[host]
		admission.Eligible = false
		admission.Commissioned = false
		admission.ProspectiveBirth = true
		template.Rollout.AdmittedHosts[host] = admission
	}
	return x
}

// NewExpandableBirthFixture activates two guarded hosts and two repositories,
// and stages a third prospective host and repository for post-activation
// scope expansion.
func NewExpandableBirthFixture(t *testing.T, firstKey func(controller, group, host string) string) *UnattendedFixture {
	t.Helper()
	return newUnattendedFixture(t, fixtureLayout{firstKey: firstKey, thirdRepoHost: "host-c"})
}

// NewExpandableSiblingFixture stages an independent third repository on
// host-a after the original two repositories have been commissioned.
func NewExpandableSiblingFixture(t *testing.T, firstKey func(controller, group, host string) string, poolKey func(controller, group, host, pool string) string) *UnattendedFixture {
	t.Helper()
	x := newUnattendedFixture(t, fixtureLayout{firstKey: firstKey, thirdRepoHost: "host-a"})
	x.firstKey = func(c, g, h string) string { return poolKey(c, g, h, x.f.poolC) }
	x.Hosts[2].PoolScoped = true
	return x
}

func NewSharedHostUnattendedFixture(t *testing.T, size admission.Profile) *UnattendedFixture {
	return newUnattendedFixture(t, fixtureLayout{shared: true}, size)
}
func newUnattendedFixture(t *testing.T, layout fixtureLayout, size ...admission.Profile) *UnattendedFixture {
	shared := layout.shared
	t.Helper()
	var poolBSize *admission.Profile
	if len(size) > 0 {
		poolBSize = &size[0]
	}
	bridge := "bridge"
	if layout.capsule {
		bridge = nativeidentity.DirCapsuleBridge
	}
	f := setupTier1PoolSizes(t, nativeidentity.DirStorageBackend, bridge, true, false, poolBSize, layout)
	x := &UnattendedFixture{t: t, f: f, Controller: f.controllerID, Group: f.groupID, firstKey: layout.firstKey}
	rollout := &GuardedDirRolloutPolicy{Mode: GuardedDirModeCommissionedLive, AllowedRepositoryIDs: []int64{30, 31, 32}, AllowedWorkflowIDs: []int64{40, 41, 42}, AdmittedHosts: map[string]GuardedDirHostAdmission{}}
	if layout.thirdRepoHost != "" {
		f.addFixtureRoute(t, f.dirPolicySpec, f.dirPoolSpec, fixturePoolRoute{host: layout.thirdRepoHost, pool: f.poolC, repo: f.repoC, git: "repo-c", numeric: 32, workflow: 42})
		f.extraStockPools.Store(f.poolC, map[string]any{
			"id": f.poolC, "repo_id": f.repoC, "provider_name": "stock", "generation": 1, "enabled": true,
			"max_runners": 2, "min_idle_runners": 0,
			"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-c"}},
			"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
		})
	}
	var repos []demandrepair.CIRepository
	for idx, r := range f.unattendedRoutes(shared) {
		host := r.host
		rollout.AdmittedHosts[host] = GuardedDirHostAdmission{Host: host, HostMode: dircustody.HostModeDedicated, OnboardingConfigSHA256: strings.Repeat("1", 64), Eligible: true, Commissioned: true}
		cfg, policy, trust, pool, repo, git := r.owner.Connection, r.owner.Policy, r.trust, r.pool, r.repo, r.git
		cfg.StorageBackend = nativeidentity.DirStorageBackend
		var e nativeidentity.OwnerEpochRecord
		if first := r.first; first != nil {
			e = nativeidentity.OwnerEpochRecord{NativeServerKey: first.nativeSPKI, NativeOrigin: first.original.NativeOrigin, NativeScope: first.original.NativeScope, DomainID: cfg.DomainID, PolicyDigest: cfg.PolicyDigest, Incarnation: cfg.ExpectedOwnerEpoch, ScopeSHA256: cfg.ExpectedOwnerScope}
		} else {
			obs, err := nativeidentity.ObserveOwnerEpoch(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			e = obs.Record()
		}
		h := &UnattendedHost{PoolScoped: shared || layout.poolKey != nil, first: r.first, dispatch: r.dispatch, stockTLS: r.stockTLS, config: cfg, trust: trust, fx: x, Numeric: r.numeric, Workflow: r.workflow}
		h.enrolled.Store(layout.thirdRepoHost == "" || idx < 2)
		h.Spec = dircustody.AllocateSpec{Host: host, Controller: f.controllerID, GroupID: f.groupID, RepositoryID: repo, GARMPoolID: pool,
			AllocationID: strings.Repeat("1", 64), NativeServerKey: e.NativeServerKey, NativeOrigin: e.NativeOrigin, NativeScope: e.NativeScope, DomainID: e.DomainID,
			PolicyDigest: e.PolicyDigest, OwnerIncarnation: e.Incarnation, OwnerScopeSHA256: e.ScopeSHA256, NativeProject: "default", NativePool: "storage",
			BackingDirectory: "/fixture/backing", BackingFileName: "lane.img", SourceDirectory: "/fixture/source", AllocatedBytes: 1 << 30,
			MKFSPath: "/fixture/mkfs", MKFSSHA256: strings.Repeat("1", 64), LoopReservationDir: "/fixture/loop", ReservationDir: "/fixture/state"}
		material := func(b byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32)) }
		ownerKey, storageKey := material(7), material(9)
		if layout.poolKey != nil {
			ownerKey, storageKey = material(byte(31+idx)), material(byte(41+idx))
		}
		h.ownerKey = ownerKey
		pin := admission.GuardedDirRoute{OwnerKey: hex.EncodeToString(ownerKey.Public().(ed25519.PublicKey)), StorageKey: hex.EncodeToString(storageKey.Public().(ed25519.PublicKey)), FreeFloor: 1 << 20, PolicyGeneration: 3, ExclusionPolicySHA256: strings.Repeat("3", 64)}
		pin.Allocation = nativeidentity.DirAllocation{Controller: f.controllerID, GroupID: f.groupID, Host: host, GARMPoolID: pool, RepositoryID: repo}
		h.SetCustodyPolicy(pin.ExclusionPolicySHA256, pin.ExclusionPolicySHA256)
		cs, ct, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			send := func(value any) {
				raw, _ := json.Marshal(value)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(raw)
			}
			a := h.active.Load()
			if a == nil {
				w.WriteHeader(409)
				return
			}
			if r.URL.Path == "/v1/status" {
				send(dircustody.StatusReport{State: "active", Host: a.Host, BootID: a.BootID, OwnerIncarnation: a.OwnerIncarnation, AllocationSHA256: a.Digest(),
					LoopIndex: a.LoopIndex, DiskSequence: a.DiskSequence, DMName: a.DeviceMapper.Name, DMUUID: a.DeviceMapper.UUID, DMDiskSequence: a.DeviceMapper.DiskSequence,
					PolicyGeneration: pin.PolicyGeneration, PolicySHA256: h.reportedPolicy.Load().(string)})
				return
			}
			now := time.Now().UTC()
			if r.URL.Path == "/v1/lease" {
				var req dircustody.LeaseRequest
				if json.NewDecoder(r.Body).Decode(&req) != nil {
					w.WriteHeader(400)
					return
				}
				l := nativeidentity.DirLeaseStatement{Version: nativeidentity.DirLeaseVersion, StorageBackend: a.StorageBackend, AllocationSHA256: a.Digest(), Challenge: req.Challenge, ObservedAt: now, ExpiresAt: now.Add(8 * time.Second)}
				if req.AttestExclusionPolicy {
					l.PolicyGeneration = pin.PolicyGeneration
					l.PolicySHA256 = h.signedPolicy.Load().(string)
				}
				if req.PreStart != nil {
					l.PreStartSHA256 = req.PreStart.Digest()
				}
				m := nativeidentity.DirHeadroomStatement{Version: nativeidentity.DirHeadroomVersion, StorageBackend: a.StorageBackend, AllocationSHA256: a.Digest(), Challenge: req.Challenge, ObservedAt: now, ExpiresAt: l.ExpiresAt, BackingDirectory: a.BackingDirectory, AvailableBytes: 64 << 30}
				send(dircustody.LeaseReply{Lease: nativeidentity.DirLeaseEnvelope{Statement: l, Signature: dirFixtureSign(storageKey, l.Version, l)}, Headroom: nativeidentity.DirHeadroomEnvelope{Statement: m, Signature: dirFixtureSign(storageKey, m.Version, m)}})
				return
			}
			var req dircustody.RetainedReceiptRequest
			if !h.enableProof.Load() || json.NewDecoder(r.Body).Decode(&req) != nil || req.Original.PreStart.Allocation != *a {
				w.WriteHeader(409)
				return
			}
			head := writeranchor.Head{Epoch: 2, CheckpointSHA256: strings.Repeat("e", 64)}
			if r.URL.Path == "/v1/checkpoint" {
				send(head)
				return
			}
			if r.URL.Path != "/v1/receipt" {
				w.WriteHeader(404)
				return
			}
			v := nativeidentity.DirStorageRetirement{Version: nativeidentity.DirStorageRetirementVersion, StorageBackend: a.StorageBackend, OriginalSHA256: req.Original.Digest(), AllocationSHA256: a.Digest(),
				PolicyGeneration: pin.PolicyGeneration, ExclusionPolicySHA: pin.ExclusionPolicySHA256, DeleteClaim: req.DeleteClaim, DeleteOperation: req.DeleteID, LoopIndex: a.LoopIndex, OriginalDiskSeq: a.DiskSequence,
				LoopResult: nativeidentity.DirLoopWithdrawn, BackingResult: nativeidentity.DirBackingRetired, SurvivingReferences: nativeidentity.DirSurvivingReferencesNone, TerminalRecord: strings.Repeat("f", 64),
				CheckpointSHA256: head.CheckpointSHA256, CheckpointEpoch: head.Epoch, Challenge: req.Challenge, CompletedAt: now, ObservedAt: now, ExpiresAt: now.Add(8 * time.Second)}
			send(nativeidentity.DirStorageRetirementEnvelope{Statement: v, Signature: dirFixtureSign(storageKey, v.Version, v)})
		}))
		spki := writeranchor.CheckpointKey(cs.Certificate())
		custody, err := dircustody.NewClient(cs.URL, spki, ct)
		if err != nil {
			t.Fatal(err)
		}
		stock := f.dirStockSource
		stock.Pool = pool
		metadata, err := stockjit.NewManaged(t.Context(), stockjit.Policy{ControllerID: f.controllerID, PoolID: pool, MetadataURL: "https://stock.invalid/api/v1/metadata", GitHubURL: "https://github.example/example/" + git}, stock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(metadata.Close)
		dispatch, err := NewGuardedDirOwnerClient(cfg.Endpoint, cfg.OwnerServerLeaf, cfg.TLS)
		if err != nil {
			t.Fatal(err)
		}
		h.signer = material(byte(61 + idx))
		h.Template = GuardedDirWriterEnrollment{Route: pin, Lease: custody, Reader: custody, OwnerEndpoint: cfg.Endpoint, OwnerTLS: cfg.TLS, CreateSigner: material(8),
			LaneLeaseEndpoint: cs.URL, LaneLeaseServerKeySHA256: spki, Rollout: rollout, RepositoryNumericID: h.Numeric, AllowedWorkflowIDs: []int64{h.Workflow},
			RequirePolicyPins: true, Fence: h, Intake: h, ObservePool: func(ctx context.Context, _ admission.StockProviderAuthority) (stockidentity.Observation, error) {
				return stockidentity.Observe(ctx, stock)
			},
			Provider: &GuardedDirProviderEnrollment{Policy: policy, Metadata: metadata, Stock: stock, Owner: dispatch, RepositoryNumericID: h.Numeric, AllowedWorkflowIDs: []int64{h.Workflow}, RequireBrokerCommission: true, BrokerPublicKey: h.signer.Public().(ed25519.PublicKey), BrokerCommission: h}}
		if layout.capsule {
			h.Template.RequireContinuity = true
			h.Template.ContinuityPin, h.continuity, h.Template.Continuity = fixtureContinuityReaders(t, f, h.signer, new(atomic.Int32), func() dirintake.ContinuityBinding {
				if h.capsule != nil {
					if reg := h.capsule.registration.Load(); reg != nil {
						return dirintake.BindContinuity(h.capsule.pin.Allocation, reg.RunnerID, reg.RunnerName)
					}
				}
				return dirintake.ContinuityBinding{}
			})
		}
		if first := r.first; first != nil {
			h.Template.ObserveInitialCommission = first.observe
		}
		x.Hosts = append(x.Hosts, h)
		if idx < 2 || layout.thirdRepoHost != "" && idx == 2 {
			repos = append(repos, demandrepair.CIRepository{Repository: demandrepair.Repository{GarmID: repo, Host: "github.example", Owner: "example", Name: git}, GitHubID: h.Numeric})
		}
	}
	source := f.dirStockSource
	var err error
	demandRepos := []string{f.repoA, f.repoB}
	if layout.thirdRepoHost != "" {
		demandRepos = append(demandRepos, f.repoC)
	}
	x.Demand, err = garmapi.NewManagedDemand(source.Endpoint, source.ManagedServerKeyPin, f.controllerID, source.TLS, []string{"stock"}, demandRepos)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(x.Demand.Close)
	x.history = newTurnoverHistorySource(t, repos)
	x.Restart()
	return x
}

func (x *UnattendedFixture) Restart() {
	t, f := x.t, x.f
	if x.http != nil {
		x.http.Close()
		_ = x.Server.Close()
	}
	var provisioners []string
	for _, h := range x.Hosts {
		if !h.enrolled.Load() {
			continue
		}
		if p := h.first; p != nil {
			provisioners = append(provisioners, p.birthLeaf)
		} else {
			provisioners = append(provisioners, h.config.OwnerClientLeaf)
		}
	}
	x.Server, x.http = startTestWriterServer(t, t.Context(), f, f.writer1TLS, provisioners...)
	client := func(cfg *tls.Config) *Client {
		c, err := NewClient(ClientConfig{Endpoint: x.http.URL, ServerLeafFingerprint: f.writer1FP}, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	x.Allocator, x.Gateway = client(f.allocatorTLS), client(f.gatewayTLS)
	for _, h := range x.Hosts {
		h.Template.QueuedWorkflowDefinitionID = x.history.dashboard.QueuedWorkflowDefinitionID
		h.ownerClient = client(h.trust)
		h.Client = h.ownerClient
		if first := h.first; first != nil {
			h.Client = client(first.birthTLS)
		}
		if o := h.current.Load(); o != nil {
			o.writer.Store(h.ownerClient)
		}
		if !h.enrolled.Load() {
			continue
		}
		if err := x.Server.RegisterDirLaneTemplate(h.Spec.Host, h.Template); err != nil {
			t.Fatal("restore lane template", err)
		}
	}
}

// ThirdHostEnrollment observes the staged third host and stock pool and
// returns the exact reviewed enrollment candidate for post-activation tests.
func (x *UnattendedFixture) ThirdHostEnrollment(t *testing.T) (admission.ActiveScopeEnrollment, dircommission.Observation, stockidentity.Observation, nativeapi.Policy) {
	t.Helper()
	f, h := x.f, x.Hosts[2]
	policy := h.Template.Provider.Policy
	cfg := h.config
	scope := dircommission.Scope{
		BirthClientLeaf: h.first.birthLeaf, Controller: x.Controller, Host: h.Spec.Host, GroupID: x.Group,
		RepositoryID: f.repoC, RepositoryNumericID: h.Numeric, PoolID: f.poolC,
		DomainID: cfg.DomainID, PolicyDigest: cfg.PolicyDigest, OwnerIncarnation: cfg.ExpectedOwnerEpoch, OwnerScopeSHA256: cfg.ExpectedOwnerScope,
		NativeServerKey: h.first.nativeSPKI, OwnerClientLeaf: cfg.OwnerClientLeaf, OwnerServerLeaf: cfg.OwnerServerLeaf,
		RequestKey: x.firstKey(x.Controller, x.Group, h.Spec.Host), HostIdentitySHA256: nativeidentity.Fingerprint([]byte(h.Spec.Host)), OnboardingSHA256: strings.Repeat("1", 64),
	}
	hostObs := h.first.commission(t, scope, f.repoB)
	h.Template.ObserveInitialCommission = h.first.observe
	source := f.dirStockSource
	source.Pool = f.poolC
	stockObs, err := stockidentity.Observe(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	authority := f.extraRoutes[len(f.extraRoutes)-1].stock
	req := admission.BrokerPoolProfileRequest{SourceIdentity: stockObs.SourceIdentity(), SizeProfile: "small", Authority: authority, Execution: f.execImg}
	birth := admission.NewProspectiveBirthScope(f.lineageID, hostObs, stockObs, req, admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1})
	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	return admission.ActiveScopeEnrollment{
		Host: h.Spec.Host, GroupID: f.groupID, RepositoryID: f.repoC, PoolID: f.poolC,
		HostBudget: budget, PoolBudget: budget, Birth: &birth, Reason: "enroll third host and repository",
	}, hostObs, stockObs, policy
}

// RegisterExpandedHost activates a newly enrolled host's lane template and
// provisioner identity on the already running writer without restarting it.
func (x *UnattendedFixture) RegisterExpandedHost(index int) {
	t := x.t
	h := x.Hosts[index]
	h.enrolled.Store(true)
	peer := h.config.OwnerClientLeaf
	if h.first != nil {
		peer = h.first.birthLeaf
	}
	if err := x.Server.RegisterDirLaneProvisioner(peer); err != nil {
		t.Fatal("register expanded provisioner", err)
	}
	if err := x.Server.RegisterDirLaneTemplate(h.Spec.Host, h.Template); err != nil {
		t.Fatal("register expanded template", err)
	}
}
func (h *UnattendedHost) AllocationCount() int32 { return h.allocations.Load() }

func (h *UnattendedHost) ActiveAllocation() *nativeidentity.DirAllocation { return h.active.Load() }

func (h *UnattendedHost) RunningOriginal() *nativeidentity.DirIncarnation {
	if o := h.current.Load(); o != nil && !o.closed.Load() {
		return o.original.Load()
	}
	return nil
}

func (h *UnattendedHost) Retired() bool {
	o := h.current.Load()
	return o != nil && o.closed.Load()
}

func (h *UnattendedHost) ClientLeaf() string {
	if h.first != nil {
		return h.first.birthLeaf
	}
	return h.config.OwnerClientLeaf
}

func (x *UnattendedFixture) StockConfiguration() stockidentity.Configuration {
	return x.f.dirStockSource
}

func (x *UnattendedFixture) OperatorLeaf() string {
	leaf := x.f.operatorTLS.Certificates[0].Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(x.f.operatorTLS.Certificates[0].Certificate[0])
		if err != nil {
			return ""
		}
		leaf = parsed
	}
	return LeafFingerprint(leaf)
}
func (h *UnattendedHost) Allocate(ctx context.Context, spec dircustody.AllocateSpec) (dircustody.AllocationResult, error) {
	f, t := h.fx.f, h.fx.t
	if spec.Host != h.Spec.Host || spec.RepositoryID != h.Spec.RepositoryID || spec.GARMPoolID != h.Spec.GARMPoolID {
		return dircustody.AllocationResult{}, ErrConflict
	}
	row, err := h.Client.ReadDirLaneStatus(ctx, GuardedDirLaneStatusRequest{Generation: 1, RequestKey: spec.AllocationID})
	if err != nil || row.State != "reserved" || row.Host != spec.Host || row.RepositoryNumericID != h.Numeric {
		return dircustody.AllocationResult{}, fmt.Errorf("allocation without durable own reservation: %w", err)
	}
	// The native endpoint does not exist until this host performs the first
	// allocation against its exact, committed reservation.
	if first := h.first; first != nil {
		first.running.Store(true)
	}
	cfg := h.config
	prev := h.active.Load()
	if prev != nil {
		// The authorized host fixture supplies a genuinely new private daemon identity.
		seed := byte('c')
		if spec.Host == "host-b" {
			seed = 'd'
		}
		policy, err := h.Template.Provider.Policy.GuardedDirGeneration(strings.Repeat(string(seed), 64))
		if err != nil {
			return dircustody.AllocationResult{}, err
		}
		cfg.DomainID, cfg.PolicyDigest = policy.DomainID(), policy.Digest()
		cfg.ExpectedOwnerEpoch, cfg.ExpectedOwnerScope = strings.Repeat("4", 64), strings.Repeat("5", 64)
		successor := &nativeidentity.OwnerEpochRecord{Version: nativeidentity.OwnerEpochVersion, DomainID: cfg.DomainID, PolicyDigest: cfg.PolicyDigest,
			OwnerClientLeaf: cfg.OwnerClientLeaf, OwnerServerLeaf: cfg.OwnerServerLeaf, Incarnation: cfg.ExpectedOwnerEpoch, ScopeSHA256: cfg.ExpectedOwnerScope,
			NativeServerKey: strings.Repeat("6", 64), NativeOrigin: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + cfg.DomainID)),
			NativeScope: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + cfg.DomainID + "\x00default")), NativeServerName: "successor", NativeServerVersion: nativeidentity.DirIncusVersion}
		if spec.Host == "host-b" {
			f.dirSuccessorEpochB.Store(successor)
		} else {
			f.dirSuccessorEpoch.Store(successor)
		}
	}
	obs, err := nativeidentity.ObserveOwnerEpoch(ctx, cfg)
	if err != nil {
		return dircustody.AllocationResult{}, err
	}
	a := fixtureDirAllocation(f, obs)
	if h.continuity != nil {
		a.StorageLayout = nativeidentity.DirCapsuleLayout
	}
	a.Version, a.ID, a.RequestKey = nativeidentity.DirStagedAllocationVersion, spec.AllocationID, spec.AllocationID
	a.Host, a.RepositoryID, a.GARMPoolID = spec.Host, spec.RepositoryID, spec.GARMPoolID
	// Independent sibling mounts share only the host backing directory.
	if spec.GARMPoolID == fourRoutePoolD || spec.GARMPoolID == f.poolC {
		a.BackingFile.Inode += 10
		a.SourceDirectory.MountID += 10
		a.LoopIndex += 10
		a.SourceDirectory.DeviceMinor = a.LoopIndex
		a.DiskSequence += 10
		a.FilesystemUUID = spec.GARMPoolID
	}
	if prev == nil {
		h.fx.fixturePKI.Lock()
		_, _, fence, promoter, _ := startFixtureDirFence(t, f, a)
		h.fx.fixturePKI.Unlock()
		h.fence.Store(fence)
		h.promoter = promoter
	} else {
		a.BackingFile.Inode++
		a.SourceDirectory.MountID++
		a.FilesystemUUID = f.poolA
		a.DiskSequence++
		if _, err := h.promoter.Promote(ctx, prev.Digest(), a); err != nil {
			return dircustody.AllocationResult{}, err
		}
	}
	o := &turnoverDirOwner{private: h.ownerKey}
	if h.continuity != nil {
		h.capsule = &installedPathDirOwner{registration: new(atomic.Pointer[nativeidentity.DirStockRegistration]), loseCreateACK: true, expectedProxyURL: "http://10.200.9.1:9448"}
		o = &h.capsule.turnoverDirOwner
		o.private = h.ownerKey
	}
	o.writer.Store(h.ownerClient)
	h.current.Store(o)
	leaf := nativeidentity.Fingerprint(cfg.TLS.Certificates[0].Certificate[0])
	dispatch := GuardedDirOwnerHandler(nil, o, leaf)
	if h.capsule != nil {
		dispatch = GuardedDirOwnerHandler(nil, h.capsule, leaf)
	}
	h.dispatch.Store(&dispatch)
	h.startBroker(a)
	h.active.Store(&a)
	h.allocations.Add(1)
	h.enableProof.Store(false)
	return dircustody.AllocationResult{Allocation: a}, nil
}
func (h *UnattendedHost) SetCustodyPolicy(reported, signed string) {
	h.reportedPolicy.Store(reported)
	h.signedPolicy.Store(signed)
}

func (h *UnattendedHost) HoldCommission(held bool) {
	h.holdCommission.Store(held)
}
func (h *UnattendedHost) Commission(ctx context.Context, req dirintake.CommissionRequest) (dirintake.CommissionReceipt, error) {
	b := h.broker.Load()
	if b == nil || h.holdCommission.Load() {
		return dirintake.CommissionReceipt{}, ErrUnavailable
	}
	return b.Commission(ctx, req)
}
func (h *UnattendedHost) ReadCommission(ctx context.Context, req dirintake.CommissionRequest) (dirintake.CommissionReceipt, error) {
	b := h.broker.Load()
	if b == nil {
		return dirintake.CommissionReceipt{}, ErrUnavailable
	}
	return b.ReadCommission(ctx, req)
}
func (h *UnattendedHost) startBroker(a nativeidentity.DirAllocation) {
	t := h.fx.t
	cert, key, sha, err := dirintake.GenerateMediationCA("test-"+a.ID[:12], time.Hour*12)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := dirintake.LoadMediationCA(cert, key, sha)
	if err != nil {
		t.Fatal(err)
	}
	state, err := os.MkdirTemp(".", ".lane-broker-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(state) })
	root, err := filepath.Abs(state)
	if err != nil {
		t.Fatal(err)
	}
	stateDir, anchorDir := filepath.Join(root, "state"), filepath.Join(root, "anchor")
	for _, path := range []string{stateDir, anchorDir} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	anchor := filepath.Join(anchorDir, "broker.db")
	binding := writeranchor.Binding{Authority: strings.Repeat("7", 64), Scope: a.Digest(), Lineage: strings.Repeat("6", 64)}
	head := writeranchor.Head{Epoch: 1, CheckpointSHA256: strings.Repeat("a", 64)}
	egress := dirintake.MediatedEgressSpec{TableName: "fixture_egress", GuestInterface: "fixture_veth", GuestIP: "10.200.9.2", HostTransitIP: "10.200.9.1", BrokerPort: 9448}
	enrollment := dirintake.BrokerEnrollment{Allocation: a, Paths: remotedisktelemetry.GuardedDirPaths{BackingDirectory: "/fixture/backing", BackingFile: "/fixture/backing/lane.img", SourceDirectory: "/fixture/source"},
		AllowDynamicCommission: true, RunnerRelease: protectedboot.PinnedRunnerRelease, RunnerArch: "x64", RunnerArchiveSHA256: protectedboot.PinnedRunnerArchiveSHA256LinuxX64,
		ProtocolProfile: protectedboot.PinnedRunnerProtocolProfile, WorkflowLane: protectedboot.WorkflowLaneControlledTest, AllowedWorkflowIDs: []int64{h.Workflow}, RepositoryNumericID: h.Numeric, AllowedRepositoryIDs: []int64{30, 31, 32},
		AllowedUpstreamHosts: []string{"broker.actions.githubusercontent.com", "pipelines.actions.githubusercontent.com"}, MediationCASHA256: sha, NoDirectPathEgress: &egress, InitialHead: head}
	if h.capsule != nil {
		enrollment.RequireContinuity = true
		h.capsule.expectedCASHA = sha
	}
	if _, err := dirintake.ProvisionBroker(t.Context(), stateDir, anchor, binding, enrollment); err != nil {
		t.Fatal("broker provision", err)
	}
	config := dirintake.BrokerConfig{Enrollment: enrollment, StateDir: stateDir, AnchorPath: anchor, AnchorBinding: binding,
		PinnedHead: head, Signer: h.signer, MediationCA: ca, VerifyJob: func(context.Context, admission.GuardedDirDrainTarget) error { return ErrUnavailable }}
	if h.capsule != nil {
		config.Continuity = h.continuity.Read
		config.ContinuityPin = h.Template.ContinuityPin
	}
	br, err := dirintake.OpenBroker(t.Context(), config)
	if err != nil {
		t.Fatal("broker open", err)
	}
	t.Cleanup(func() { _ = br.Close() })
	h.broker.Store(br)
}

func (x *UnattendedFixture) Queue(repo int, jobID int64) {
	var jobs [3]int64
	jobs[repo] = jobID
	x.QueueBoth(jobs[0], jobs[1], jobs[2])
}
func (x *UnattendedFixture) QueueLocked(repo int, jobID int64, lockOwner string) {
	x.Queue(repo, jobID)
	jobs := *x.f.laneJobs.Load()
	locked := make(map[string]any, len(jobs[0])+1)
	for k, v := range jobs[0] {
		locked[k] = v
	}
	locked["locked_by"] = lockOwner
	rows := []map[string]any{locked}
	x.f.laneJobs.Store(&rows)
}

func (x *UnattendedFixture) QueueBoth(jobIDs ...int64) {
	items := []map[string]any{}
	now := time.Now().UTC().Add(-time.Minute)
	for repo, id := range jobIDs {
		if id > 0 {
			labels := []string{"self-hosted", "linux", "x64", []string{"repo-a", "repo-b", "repo-c"}[repo]}
			host := x.Hosts[repo]
			x.history.publishQueued(fixtureJobParams{RepositoryGarmID: host.Spec.RepositoryID, GitHubID: host.Numeric, WorkflowID: host.Workflow, RunID: id + 100, Attempt: 2, JobID: id}, labels, now)
			items = append(items, map[string]any{"workflow_job_id": id, "repo_id": x.Hosts[repo].Spec.RepositoryID, "status": "queued", "labels": labels, "created_at": now.Add(time.Duration(repo) * time.Second)})
		}
	}
	x.f.laneJobs.Store(&items)
}
func (x *UnattendedFixture) fixtureGitName(h *UnattendedHost) string {
	if h.Spec.RepositoryID == x.f.repoA {
		return "repo"
	}
	if h.Spec.RepositoryID == x.f.repoB {
		return "repo-b"
	}
	if h.Spec.RepositoryID == x.f.repoC {
		return "repo-c"
	}
	x.t.Fatalf("unrecognized stock repository %s", h.Spec.RepositoryID)
	return ""
}

func usesSupplementalStock(repo int, name string) bool {
	return repo >= 2 || name == "runner-b-after"
}

func (x *UnattendedFixture) originalStockCommand(repo int, name string) (common.BootstrapInstance, admission.StockProviderAuthority, string) {
	t, f, ctx := x.t, x.f, x.t.Context()
	h := x.Hosts[repo]
	git := x.fixtureGitName(h)
	state, err := x.Server.Store().ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := state.PoolProfiles[h.Spec.GARMPoolID]
	if !ok || p.Repository != h.Spec.RepositoryID {
		t.Fatalf("missing promoted stock profile for selected pool %s", h.Spec.GARMPoolID)
	}
	auth := p.Authority
	if !usesSupplementalStock(repo, name) {
		switch name {
		case "runner-original":
			f.dirStockCreatesVisible.Store(true)
		case "runner-successor":
			f.dirStockNextCreateVisible.Store(true)
		default:
			f.laneThirdRow.Store(true)
		}
	}
	if state.Allocated.Pools[auth.PoolID].Runners != 1 {
		t.Fatalf("expected one grant: %+v", state.Allocated)
	}
	osName, arch, url := "linux", "amd64", "https://stock.invalid/runner-linux-x64.tar.gz"
	boot := common.BootstrapInstance{Name: name, PoolID: auth.PoolID, RepoURL: "https://github.example/example/" + git, MetadataURL: "https://stock.invalid/api/v1/metadata", JitConfigEnabled: true, InstanceToken: "fixture-token", CallbackURL: "https://stock.invalid/api/callback", OSType: common.Linux, OSArch: common.Amd64, Flavor: p.Execution.Flavor, Image: p.Execution.Image, Tools: []common.RunnerApplicationDownload{{OS: &osName, Architecture: &arch, DownloadURL: &url}}}
	return boot, auth, git
}

func (x *UnattendedFixture) TryStockCreate(repo int, name string) error {
	boot, auth, _ := x.originalStockCommand(repo, name)
	_, err := x.Gateway.CreateStockProvider(x.t.Context(), admission.Tier1GatewayCreateOperationID(auth, name), 1, boot, auth)
	return err
}

// ProbeOriginalStockCreate exposes the first disposable GARM registration
// during this call. GARM withdraws that attempted registration on refusal,
// letting the original queued job participate in a later grant cycle.
func (x *UnattendedFixture) ProbeOriginalStockCreate(repo int) error {
	previous := x.f.dirStockCreatesVisible.Load()
	err := x.TryStockCreate(repo, "runner-original")
	if err != nil {
		x.f.dirStockCreatesVisible.Store(previous)
	}
	return err
}

func (x *UnattendedFixture) PhysicalStarts(repo int) int32 {
	return x.Hosts[repo].current.Load().creates.Load()
}

func (x *UnattendedFixture) StartJob(repo int, jobID int64, name string, runnerID int64) (string, func(bool) GatewayDeleteResponse) {
	t, f, ctx := x.t, x.f, x.t.Context()
	h := x.Hosts[repo]
	a := *h.active.Load()
	if usesSupplementalStock(repo, name) {
		f.supplementalStock.publish(stockFixtureRegistration{pool: h.Spec.GARMPoolID, name: name, repoURL: "https://github.example/example/" + x.fixtureGitName(h), agent: runnerID})
	}
	if h.capsule != nil {
		h.capsule.store = x.Server.Store()
		h.capsule.pin = x.Server.dirEntry(a.RequestKey).Route
		h.capsule.expectedRegistration = nativeidentity.DirStockRegistration{AllocationSHA256: a.Digest(), RunnerName: name, RunnerID: runnerID}
	}
	boot, auth, git := x.originalStockCommand(repo, name)
	_, createErr := x.Gateway.CreateStockProvider(ctx, admission.Tier1GatewayCreateOperationID(auth, name), 1, boot, auth)
	if createErr == nil {
		t.Fatal("lost physical CREATE acknowledgement reported success")
	}
	result, err := x.Gateway.RecoverStockProviderCreate(ctx, 1, boot, auth)
	if err != nil || result.Handle == "" || h.current.Load().creates.Load() != 1 {
		t.Fatalf("recover original %s: first CREATE %v, physical starts %d, recovery %v", name, createErr, h.current.Load().creates.Load(), err)
	}
	if usesSupplementalStock(repo, name) {
		stock := x.stockClientForRoute(h)
		if _, err := stock.ListNativeStockProvider(ctx, x.Hosts[0].Spec.GARMPoolID); err == nil {
			t.Fatal("stock credential read another pool on the same machine")
		}
		instance, err := stock.CreateNativeStockProvider(ctx, boot)
		if err != nil || instance.ProviderID != result.Handle || instance.Name != name || instance.Status != common.InstanceRunning || h.current.Load().creates.Load() != 1 {
			t.Fatalf("stock provider failed to recover its own original: %v", err)
		}
		visible, err := stock.ListNativeStockProvider(ctx, h.Spec.GARMPoolID)
		if err != nil || len(visible) != 1 || visible[0].ProviderID != result.Handle {
			t.Fatalf("stock readback after original CREATE: %v", err)
		}
	}
	op, err := gatewayDeleteOperationID(auth, result.Handle)
	if err != nil {
		t.Fatal(err)
	}
	o := h.current.Load()
	o.wantRunnerID, o.wantJobID = runnerID, jobID
	params := fixtureJobParams{AllocationDigest: a.Digest(), OriginalDigest: o.original.Load().Digest(), StageRequest: a.RequestKey, RepositoryGarmID: a.RepositoryID, GitHubID: h.Numeric, WorkflowID: h.Workflow, JobID: jobID, RunID: jobID + 100, Attempt: 2, RunnerID: runnerID, RunnerName: name, Owner: "example", Name: git}
	pin := x.Server.dirEntry(a.RequestKey).Route
	commission, err := x.Server.Store().ReadGuardedDirBrokerCommission(ctx, pin, 1)
	if err != nil || len(commission) == 0 {
		t.Fatalf("missing durable protected broker receipt for %s: %v", name, err)
	}

	readHistory := x.history.observe(t, x.Server.Store(), pin, params, 1, x.Server)
	return result.Handle, func(proof bool) GatewayDeleteResponse {
		o.closed.Store(true)
		h.enableProof.Store(proof)
		response, err := x.Gateway.DeleteStockProviderWithReason(ctx, op, 1, result.Handle, auth)
		if !proof && (err == nil || response.BlockedReason != gateway.NativeStockBlockedDirRetirement) {
			t.Fatalf("missing storage proof did not hold %s: %+v %v", name, response, err)
		}
		if proof && (err != nil || response.Receipt.Outcome != gateway.DeletionReleased) {
			t.Fatalf("release %s: %+v %v", name, response, err)
		}
		if o.retireWrites.Load() != 1 {
			t.Fatalf("%s had %d physical retirement writes", name, o.retireWrites.Load())
		}
		if proof {
			readHistory(x.Server.Store())
		}
		if proof && usesSupplementalStock(repo, name) {
			f.supplementalStock.retire(a.GARMPoolID, name)
		}
		if proof && repo < 2 && name == "runner-successor" {
			f.dirStockNextCreateVisible.Store(false)
		}
		if proof && repo < 2 && name == "runner-original" {
			f.dirStockOriginalRetired.Store(true)
		}
		if proof && repo < 2 && name == "runner-third" {
			f.laneThirdRow.Store(false)
		}

		return response
	}
}

func NewCapsuleBirthFixture(t *testing.T, firstKey func(controller, group, host string) string, prospective bool) *UnattendedFixture {
	x := newUnattendedFixture(t, fixtureLayout{firstKey: firstKey, capsule: true, inventoryAge: 15 * time.Second})
	if prospective {
		return prospectiveOnly(x)
	}
	return x
}

// Simulated intake closure must refer to the same registered original and
// independently signed continuity interval used by the broker and writer.
func (h *UnattendedHost) VerifyClosedForOpening(ctx context.Context, target admission.GuardedDirDrainTarget, opening dirintake.ContinuityEnvelope) (string, error) {
	binding := dirintake.BindContinuity(target.Original.PreStart.Allocation, target.RunnerID, target.Original.PreStart.NativeName)
	if h.continuity == nil || h.Template.Continuity.VerifyStart(ctx, binding, &opening) != nil {
		return "", dirintake.ErrContinuityBroken
	}
	return h.VerifyClosed(ctx, target)
}

// PendingWithdrawal exposes the disposable host's completed process deletion
// before the fixture releases the independently withheld storage receipt.
func (h *UnattendedHost) PendingWithdrawal() (string, string, string, bool) {
	o := h.current.Load()
	if o == nil || !o.closed.Load() || h.enableProof.Load() {
		return "", "", "", false
	}
	o.retirementMu.Lock()
	defer o.retirementMu.Unlock()
	if o.deleteClaim == "" || o.original.Load() == nil {
		return "", "", "", false
	}
	return o.original.Load().Digest(), o.deleteClaim, fixtureDeleteID, true
}
