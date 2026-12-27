// Package adminview provides separately authorized read and ledger-policy surfaces.
// It cannot provision, retire resources or access provider secrets.
package adminview

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/certhealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/delivery"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeassembly"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeassettransfer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/recoveryset"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/firstboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativebundle"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeplanning"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeregistration"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
	"github.com/ShortCipher5/garm-capacity-controller/internal/onboarding"
	"github.com/ShortCipher5/garm-capacity-controller/internal/overheadrefresh"
	"github.com/ShortCipher5/garm-capacity-controller/internal/retirement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
	"golang.org/x/crypto/ssh"
)

var ErrConfiguration = errors.New("invalid admin configuration")

type Allocation struct {
	Budget    admission.Resources `json:"budget"`
	Allocated admission.Resources `json:"allocated"`
}
type Host struct {
	FairUseParent             string                `json:"fair_use_parent,omitempty"`
	FairUseOverride           bool                  `json:"fair_use_override,omitempty"`
	FairUse                   *admission.FairUse    `json:"fair_use,omitempty"`
	FairStatus                *admission.FairStatus `json:"fair_status,omitempty"`
	WriterRollout             string                `json:"writer_rollout,omitempty"`
	BackendBindingStatus      string                `json:"backend_binding_status"`
	MonitoringBindingSequence int64                 `json:"monitoring_binding_sequence,omitempty"`
	Drain                     retirement.Assessment `json:"drain_assessment"`
	ID                        string                `json:"id"`
	Mode                      string                `json:"mode"`
	Healthy                   bool                  `json:"last_observed_healthy"`
	Fresh                     bool                  `json:"observation_fresh"`
	ObservationValidUntil     *time.Time            `json:"observation_valid_until,omitempty"`
	ObservedAt                time.Time             `json:"observed_at"`
	AdmissionPaused           bool                  `json:"new_claims_paused"`
	CPUCapMillis              int64                 `json:"cpu_cap_millis,omitempty"`
	// Detected is the last discovered physical capacity for this host, when
	// onboarding discovery recorded it. Absent means not discovered; it is
	// display data and never an admission input.
	Detected         *admission.Resources        `json:"detected,omitempty"`
	Metadata         *admission.HostMetadata     `json:"metadata,omitempty"`
	RunnerDiskHealth []runnerDiskHealthView      `json:"runner_disk_health,omitempty"`
	RunnerStates     *admission.HostRunnerStates `json:"runner_states,omitempty"`
	Allocation
}
type Pool struct {
	ID    string   `json:"id"`
	Hosts []string `json:"hosts"`
	Allocation
}
type Event struct {
	Sequence   int64     `json:"sequence"`
	Kind       string    `json:"kind"`
	Host       string    `json:"host,omitempty"`
	RequestKey string    `json:"request_key,omitempty"`
	At         time.Time `json:"at"`
}
type Overview struct {
	FairUseTemplates map[string]admission.FairUse `json:"fair_use_templates,omitempty"`

	ObservationsAvailable        bool                    `json:"observations_available,omitempty"`
	Incidents                    *IncidentReport         `json:"incidents,omitempty"`
	FleetSummary                 *admission.FleetSummary `json:"fleet_summary,omitempty"`
	FleetConsole                 *FleetConsoleCapability `json:"fleet_console,omitempty"`
	FleetPolicyGeneration        uint64                  `json:"fleet_policy_generation,omitempty"`
	NonPoolOverhead              OverheadTotals          `json:"non_pool_overhead"`
	OnboardingPreflightAvailable bool                    `json:"onboarding_preflight_available"`
	ExecutionPlanCount           int64                   `json:"immutable_execution_plans"`
	UnplannedReservationCount    int64                   `json:"legacy_unplanned_reservations"`
	LegacySourcePreparationCount int64                   `json:"legacy_source_preparations"`
	GarmManagementAvailable      bool                    `json:"garm_management_available"`
	StockRepositoryHandoffIDs    []string                `json:"stock_repository_handoff_ids,omitempty"`
	StockRepositoryHandoffID     string                  `json:"stock_repository_handoff_id,omitempty"`
	RepositoryCatalogAvailable   bool                    `json:"repository_catalog_available,omitempty"`
	CIHealthAvailable            bool                    `json:"ci_health_available,omitempty"`
	CIHealthSizingAvailable      bool                    `json:"ci_health_sizing_available,omitempty"`
	PolicyRevision               string                  `json:"policy_revision"`
	ManagementEnabled            bool                    `json:"management_enabled"`
	Mode                         string                  `json:"mode"`
	Provisioning                 bool                    `json:"experimental_provisioning_enabled"`
	Ready                        bool                    `json:"admission_ready"`
	GuardedInventoryHold         string                  `json:"guarded_inventory_hold,omitempty"`
	Epoch                        int64                   `json:"epoch"`
	At                           time.Time               `json:"observed_at"`
	Global                       Allocation              `json:"global"`
	Hosts                        []Host                  `json:"hosts"`
	Pools                        []Pool                  `json:"pools"`
	States                       map[string]int          `json:"states"`
	Events                       []Event                 `json:"events"`
}
type Handler struct {
	delivery                    *delivery.Service
	diagnosticMu                sync.Mutex
	previews                    []diagnosticPreview
	readerEvidence              func() admission.ReaderEvidence
	reviewScope                 string
	database                    atomic.Pointer[databaseHistory]
	backups                     *recoveryset.Service
	workers                     *Workers
	features                    *FleetFeatures
	forecastRoute               ForecastRoute
	jobRepository               func(string, string) string
	reports                     *reportWorker
	overviewScope               string
	certificates                *certhealth.Reader
	observations                *observations.Archive
	incidents                   *IncidentMonitor
	fleetPolicyGeneration       uint64
	fleetConsole                *FleetConsoleCapability
	writerRollout               func(context.Context) map[string]string
	repositoryIdentityReader    repositoryIdentityReader
	repositoryRemoval           RepositoryRemovalBackend
	incusSetup                  *setupHandler
	nativeAssets                map[string]NativeAssetsTarget
	nativeAssetsHash            [32]byte
	nativeAssetRegistry         *nativeassettransfer.Registry
	nativeAssetSlots            map[string]string
	nativeRetirement            *nativecontroller.RetirementService
	demandObserver              *demandobserver.Service
	jobObserver                 JobObserverStatusSource
	nativeRegistration          *nativeregistration.Service
	nativeRegistrationResolvers map[string]func() (ssh.Signer, error)
	nativeConfigured            map[string]nativebundle.RegistrationMetadata
	nativePlanning              *nativeplanning.Service
	nativePlanningHash          [32]byte
	nativePreparationMu         sync.Mutex
	nativeAssembly              *nativeassembly.Service
	nativeAssemblyTargets       map[string]bool
	nativePreparation           map[string]NativePreparationTarget
	nativePreparationHash       [32]byte
	nativeEnrollments           map[string]frozenNativeRecipe
	overheadRefresh             *overheadrefresh.Service
	brokerProfilesMu            sync.RWMutex
	brokerProfiles              map[string]BrokerProfileRecipe
	allocatorStatus             AllocatorStatusSource
	allocatorPlan               allocatorPlanSource
	rotation                    *firstboot.ManagedRotationService
	rotationHash                [32]byte
	firstboot                   *firstboot.Service
	firstbootHash               [32]byte
	bootstrap                   *hostbootstrap.Service
	bootstrapHash               [32]byte
	sshTargets                  *sshinventory.Registry
	sshTargetsHash              [32]byte
	sshInventory                *sshinventory.Service
	sshHash                     [32]byte
	onboarding                  *onboarding.Manager
	onboardingProbe             bool
	guidedOnboarding            bool
	hostEnrollGuard             func(context.Context, admission.DiscoveryReview) error
	tier2Linkage                *Tier2DormantLinkage
	tier2LinkageTarget          string
	tier2StockStage             *tier2StockStageControl
	tier2DormantGroup           *tier2DormantGroupControl
	tier2RepoOrigin             *tier2RepoOriginControl
	stockScopes                 map[string]commissionedStockScope
	stockRepositoryHandoff      *stockRepositoryHandoffControl
	onboardingHash              [32]byte
	runnerDiskHealth            RunnerDiskHealthSource
	ciHealth                    atomic.Pointer[CIHealthSnapshot]
	ciSizing                    atomic.Pointer[CISizingSnapshot]
	store                       *admission.SQLiteStore
	tokenHash                   [32]byte
	writeHash                   [32]byte
	management                  bool
	garm                        GarmManager
	repositoryCatalog           *repositoryCatalogView
	garmWrites                  bool
	garmOriginalAckRecovery     bool
	remoteFlight                chan struct{}
	assets                      *os.Root
	provision                   bool
	inFlight                    chan struct{}
	Audit                       func(string)
}

// Token is 32 random bytes encoded as 64 lowercase hexadecimal characters and
// delivered out-of-band from an owner-only file. It grants READ access only.
func New(store *admission.SQLiteStore, token string, assets *os.Root, provision bool) (*Handler, error) {
	decoded, err := hex.DecodeString(token)
	if store == nil || err != nil || len(decoded) != 32 || token != strings.ToLower(token) {
		return nil, ErrConfiguration
	}
	return &Handler{overviewScope: rand.Text(), store: store, tokenHash: sha256.Sum256([]byte("Bearer " + token)), assets: assets, provision: provision, inFlight: make(chan struct{}, 16)}, nil
}

// SetFleetPolicyGeneration advertises a separately authenticated active-writer
// policy endpoint. The ordinary handler keeps its existing write roles.
func (h *Handler) SetFleetPolicyGeneration(generation uint64) { h.fleetPolicyGeneration = generation }

func (h *Handler) audit(event string) {
	if h.Audit != nil {
		h.Audit(event)
	}
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	fail := func(status int) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("{\"error\":\"admin view unavailable\"}\n"))
	}
	defer func() {
		if recover() != nil {
			h.audit("admin view failed")
			fail(http.StatusServiceUnavailable)
		}
	}()
	if r.TLS == nil {
		fail(http.StatusBadRequest)
		return
	}
	usagePath := strings.HasPrefix(r.URL.Path, "/admin/api/v1/usage/")
	fleetHistoryPath := strings.HasPrefix(r.URL.Path, fleetObservationPath)
	// History and selected stock-pool GET handlers validate their exact query parameters.
	// Credentials are never accepted in URLs.
	stockPoolRecipe := strings.HasPrefix(r.URL.Path, "/admin/api/v1/garm/repository-lifecycle/") && strings.HasPrefix(r.URL.RawQuery, "pool_recipe_id=")
	if r.URL.RawQuery != "" && !((r.URL.Path == playbackPath || r.URL.Path == searchPath || r.URL.Path == timelinePath || r.URL.Path == outstandingPath || usagePath || fleetHistoryPath || stockPoolRecipe || r.URL.Path == observationPath) && r.Method == http.MethodGet) {
		fail(http.StatusBadRequest)
		return
	}
	select {
	case h.inFlight <- struct{}{}:
		defer func() { <-h.inFlight }()
	default:
		fail(http.StatusServiceUnavailable)
		return
	}
	if r.URL.Path == "/admin/api/v1/ci-health" {
		if source := h.ciHealth.Load(); source != nil {
			h.serveCIHealth(w, r, source)
			return
		}
	}
	if r.URL.Path == "/admin/api/v1/ci-health/sizing" {
		if source := h.ciSizing.Load(); source != nil {
			h.serveCISizing(w, r, source)
			return
		}
	}
	if r.URL.Path == repositoryCatalogPath || strings.HasPrefix(r.URL.Path, repositoryCatalogPath+"/") {
		h.serveRepositoryCatalog(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/repository-identity-review" {
		h.serveRepositoryIdentityReview(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/demand-observer-status" {
		h.serveDemandObserver(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/allocator-plan" {
		h.serveAllocatorPlan(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/native-retirement-status" {
		h.serveNativeRetirementStatus(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/job-observer-status" {
		h.serveJobObserverStatus(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/allocator-status" {
		h.serveAllocatorStatus(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/fleet-scopes" {
		if r.Method != http.MethodGet {
			fail(http.StatusMethodNotAllowed)
			return
		}
		if !adminAuthenticated(r, h.tokenHash) {
			fail(http.StatusUnauthorized)
			return
		}
		if h.fleetConsole == nil && h.fleetPolicyGeneration == 0 {
			fail(http.StatusNotFound)
			return
		}
		view, err := h.store.ReadFleetScopes(r.Context())
		if err != nil {
			fail(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(view)
		return
	}
	if r.URL.Path == "/admin/api/v1/readiness" && h.features != nil {
		h.serveReport(w, r, h.readiness)
		return
	}
	if r.URL.Path == "/admin/api/v1/database-health" && h.workers != nil {
		h.serveReport(w, r, h.databaseHealth)
		return
	}
	if r.URL.Path == "/admin/api/v1/backups" && h.workers != nil {
		h.serveReport(w, r, h.backupView)
		return
	}
	if r.URL.Path == "/admin/api/v1/workers" && h.workers != nil {
		h.serveReport(w, r, func(context.Context) (any, error) { return h.workers.View(false), nil })
		return
	}
	if r.URL.Path == "/admin/api/v1/capabilities" && h.features != nil {
		h.serveReport(w, r, func(ctx context.Context) (any, error) { return h.Capabilities(ctx, nil, false) })
		return
	}
	if r.URL.Path == "/admin/api/v1/certificate-health" {
		h.serveReport(w, r, func(context.Context) (any, error) {
			now := time.Now().UTC()
			if h.certificates == nil {
				return certhealth.View{Provenance: "not_configured", Freshness: "unknown", Checked: now}, nil
			}
			return h.certificates.Read(now), nil
		})
		return
	}
	if r.URL.Path == "/admin/api/v1/queue-targets" {
		h.serveReport(w, r, h.readTargets)
		return
	}
	if r.URL.Path == playbackPath {
		h.servePlayback(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/host-forecasts" {
		h.serveReport(w, r, h.readPressure)
		return
	}
	if r.URL.Path == "/admin/api/v1/forecasts" {
		h.serveReport(w, r, h.readForecasts)
		return
	}
	if r.URL.Path == "/admin/api/v1/metrics" {
		h.serveMetrics(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/reports" {
		h.serveReport(w, r, func(context.Context) (any, error) { return h.reportingView(time.Now().UTC()), nil })
		return
	}
	if r.URL.Path == searchPath {
		h.serveSearch(w, r)
		return
	}
	if r.URL.Path == timelinePath {
		h.serveTimeline(w, r)
		return
	}
	if r.URL.Path == outstandingPath {
		h.serveOutstanding(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/capacity-states" {
		h.serveCapacityStates(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/slot-reuse-holds" {
		h.serveSlotReuseHolds(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/inventory-key-rotation" {
		h.serveManagedRotation(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, stockRepositoryHandoffPath) {
		h.serveStockRepositoryHandoff(w, r)
		return
	}
	if r.URL.Path == tier2RepoOriginReviewPath || r.URL.Path == tier2RepoOriginConfirmPath || r.URL.Path == tier2RepoOriginStatusPath {
		h.serveReviewedTier2RepositoryOrigin(w, r)
		return
	}
	if r.URL.Path == tier2GroupReviewPath || r.URL.Path == tier2GroupConfirmPath || r.URL.Path == tier2GroupStatusPath {
		h.serveReviewedTier2DormantGroup(w, r)
		return
	}
	if r.URL.Path == tier2StockStageReviewPath || r.URL.Path == tier2StockStageConfirmPath || r.URL.Path == tier2StockStageStatusPath {
		h.serveReviewedTier2StockStage(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/incus-setup/link/review" || r.URL.Path == "/admin/api/v1/incus-setup/link/confirm" || r.URL.Path == tier2LinkStatusPath {
		h.serveGuidedDormantLinkage(w, r, r.URL.Path == "/admin/api/v1/incus-setup/link/confirm")
		return
	}
	if r.URL.Path == "/admin/api/v1/incus-setup" {
		h.serveIncusSetup(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/firstboot/preflight" {
		h.serveFirstbootPreflight(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/native-planning" {
		h.serveNativePlanning(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/native-registration" {
		h.serveNativeRegistration(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/native-assembly" {
		h.serveNativeAssembly(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/native-asset-plans" {
		h.serveNativeAssetPlans(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/native-assets" {
		h.serveNativeAssets(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/native-preparation/diagnostic" {
		h.serveNativePreparationDiagnostic(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/native-preparation" {
		h.serveNativePreparation(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/firstboot" {
		h.serveFirstboot(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/bootstrap" {
		h.serveBootstrap(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/ssh-targets" {
		h.serveSSHTargets(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/ssh-inventory" {
		h.serveSSHInventory(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/onboarding" || strings.HasPrefix(r.URL.Path, "/admin/api/v1/onboarding/") {
		h.serveOnboarding(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/garm" || strings.HasPrefix(r.URL.Path, "/admin/api/v1/garm/") {
		h.serveGarm(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/runner-mix" || strings.HasPrefix(r.URL.Path, "/admin/api/v1/runner-mix/") {
		h.serveRunnerMix(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/native-enrollment" {
		h.serveNativeEnrollment(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/overhead-refresh" {
		h.serveOverheadRefresh(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/broker-profiles" {
		h.serveBrokerProfiles(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/broker-policy" {
		h.serveBrokerPolicy(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/scaling-summary" {
		h.serveScalingSummary(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/policy" || strings.HasPrefix(r.URL.Path, policyReceiptPrefix) {
		h.servePolicy(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/hosts" {
		h.serveHosts(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/admin/api/v1/hosts/") && strings.HasSuffix(r.URL.Path, "/lifecycle") {
		h.serveHostLifecycle(w, r)
		return
	}
	if r.URL.Path == "/admin/api/v1/profiles" || strings.HasPrefix(r.URL.Path, "/admin/api/v1/profiles/") {
		h.serveProfiles(w, r)
		return
	}
	if usagePath {
		h.serveUsage(w, r)
		return
	}
	if r.URL.Path == observationPath {
		h.serveObservations(w, r)
		return
	}
	if fleetHistoryPath {
		h.serveFleetObservations(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/admin/api/") {
		if r.URL.Path != "/admin/api/v1/overview" {
			fail(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			fail(http.StatusMethodNotAllowed)
			return
		}
		values := r.Header.Values("Authorization")
		var presented [32]byte
		if len(values) == 1 {
			presented = sha256.Sum256([]byte(values[0]))
		}
		if len(values) != 1 || subtle.ConstantTimeCompare(h.tokenHash[:], presented[:]) != 1 {
			h.audit("admin authentication rejected")
			fail(http.StatusUnauthorized)
			return
		}
		snapshot, err := h.store.ReadSnapshot(r.Context())
		if err != nil {
			h.audit("admin snapshot unavailable")
			fail(http.StatusServiceUnavailable)
			return
		}
		view, err := overview(snapshot, h.provision, time.Now().UTC())
		if err != nil {
			fail(http.StatusServiceUnavailable)
			return
		}
		view.FleetSummary = snapshot.FleetSummary
		view.FleetPolicyGeneration = h.fleetPolicyGeneration
		view.FleetConsole = h.fleetConsole
		if h.writerRollout != nil {
			modes := h.writerRollout(r.Context())
			for i, host := range view.Hosts {
				view.Hosts[i].WriterRollout = modes[host.ID]
			}
		}
		view.ManagementEnabled = h.management
		view.GarmManagementAvailable = h.garm != nil
		view.StockRepositoryHandoffIDs = h.commissionedRepositoryIDs("")
		if h.stockRepositoryHandoff != nil {
			view.StockRepositoryHandoffID = h.stockRepositoryHandoff.handoff.RepositoryID()
		}
		view.RepositoryCatalogAvailable = h.repositoryCatalog != nil
		view.OnboardingPreflightAvailable = h.onboarding != nil
		view.ObservationsAvailable = h.observations != nil
		view.CIHealthAvailable = h.ciHealth.Load() != nil
		view.CIHealthSizingAvailable = h.ciSizing.Load() != nil
		h.attachRunnerDiskHealth(&view)
		if h.incidents != nil {
			w.Header().Set("X-GARM-Incident-Evaluator", "writer")
			r := h.incidents.Report()
			view.Incidents = &r
		}
		data, err := json.Marshal(view)
		if view.Incidents != nil && len(data) > 2<<20 {
			view.Incidents.Samples = nil
			data, err = json.Marshal(view)
			if len(data) > 2<<20 {
				view.Incidents = nil
				data, err = json.Marshal(view)
			}
		}
		if err != nil || len(data) > 2<<20 {
			fail(http.StatusServiceUnavailable)
			return
		}
		// Recompute every freshness and eligibility decision under the
		// current authority. Only the read clock can change on a 304.
		observed := view.At
		view.At = time.Time{}
		stable, err := json.Marshal(view)
		if err != nil {
			fail(http.StatusServiceUnavailable)
			return
		}
		scope := sha256.Sum256([]byte(h.overviewScope + "|" + h.store.RuntimeLineageFingerprint()))
		version := sha256.New()
		version.Write(scope[:])
		version.Write(stable)
		tag := `W/"` + hex.EncodeToString(version.Sum(nil)) + `"`
		w.Header().Set("ETag", tag)
		w.Header().Set("X-Overview-Scope", hex.EncodeToString(scope[:]))
		w.Header().Set("X-Overview-At", observed.Format(time.RFC3339Nano))
		w.Header().Set("Vary", "Authorization")
		if tags := r.Header.Values("If-None-Match"); len(tags) == 1 && tags[0] == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(append(data, '\n'))
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		fail(http.StatusMethodNotAllowed)
		return
	}
	asset := "index.html"
	if r.URL.Path != "/" {
		if !strings.HasPrefix(r.URL.Path, "/assets/") {
			fail(http.StatusNotFound)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/assets/")
		if name == "" || len(name) > 128 || strings.ContainsAny(name, "/\\") || strings.HasPrefix(name, ".") {
			fail(http.StatusNotFound)
			return
		}
		for _, char := range name {
			if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || strings.ContainsRune("._-", char)) {
				fail(http.StatusNotFound)
				return
			}
		}
		switch path.Ext(name) {
		case ".js", ".css", ".svg", ".woff2":
		default:
			fail(http.StatusNotFound)
			return
		}
		asset = "assets/" + name
	}
	if h.assets == nil {
		fail(http.StatusNotFound)
		return
	}
	file, err := h.assets.OpenFile(asset, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		fail(http.StatusNotFound)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		fail(http.StatusNotFound)
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, (2<<20)+1))
	if err != nil || len(data) > 2<<20 {
		fail(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", mime.TypeByExtension(path.Ext(asset)))
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}
func overview(state admission.SQLiteSnapshot, provision bool, now time.Time) (Overview, error) {
	overhead, err := overheadTotals(state.Allocated)
	if err != nil {
		return Overview{}, err
	}
	result := Overview{FairUseTemplates: state.Config.FairUseTemplates, NonPoolOverhead: overhead, ExecutionPlanCount: state.ExecutionPlanCount, UnplannedReservationCount: state.UnplannedReservationCount, LegacySourcePreparationCount: state.LegacySourcePreparationCount, PolicyRevision: admission.PolicyRevision(state.Config), Mode: "experimental-ledger", Provisioning: provision, Ready: state.Ready, Epoch: state.Epoch, At: now, Global: Allocation{state.Config.Global, state.Allocated.Global}, Hosts: []Host{}, Pools: []Pool{}, States: map[string]int{}, Events: []Event{}}
	result.GuardedInventoryHold = state.GuardedInventoryHold
	for id, host := range state.Config.Hosts {
		drain, err := retirement.Assess(state, id, now)
		if err != nil {
			return Overview{}, err
		}
		age := now.Sub(host.ObservedAt)
		fresh := age >= 0 && age <= state.Config.MaxObservationAge
		// A read-only client may age this observation out between reads. It
		// cannot renew freshness or infer permission from this deadline.
		var validUntil *time.Time
		if fresh {
			deadline := host.ObservedAt.UTC().Add(state.Config.MaxObservationAge)
			validUntil = &deadline
		}
		bindingStatus := backendBindingStatus(state, id)
		var monitorSequence int64
		if bindingStatus == "bound_observation" {
			monitorSequence = state.HostBindings[id].Sequence
		}
		var runnerStates *admission.HostRunnerStates
		if counts, ok := state.HostRunnerStates[id]; ok {
			runnerStates = &counts
		}
		var fair *admission.FairStatus
		if host.FairUse != nil {
			status, ok := state.FairUse[id]
			if !ok {
				status = host.FairUse.ApplyMode(admission.FairStatus{Held: true, Reason: "Resource policy evidence unavailable"})
			}
			fair = &status
		}
		result.Hosts = append(result.Hosts, Host{FairUseParent: host.FairUseParent, FairUseOverride: host.FairUseOverride, FairUse: host.FairUse, FairStatus: fair, BackendBindingStatus: bindingStatus, MonitoringBindingSequence: monitorSequence, Drain: drain, ID: id, Mode: host.Mode, Healthy: host.Healthy, Fresh: fresh, ObservationValidUntil: validUntil, ObservedAt: host.ObservedAt, AdmissionPaused: fair != nil && fair.Held || bindingStatus != "bound_observation" || !provision || !state.Ready || host.Mode != "enabled" || !host.Healthy || !fresh, CPUCapMillis: host.CPUCapMillis, Detected: host.Detected, Metadata: host.Metadata, RunnerStates: runnerStates, Allocation: Allocation{host.Budget, state.Allocated.Hosts[id]}})
	}
	sort.Slice(result.Hosts, func(i, j int) bool { return result.Hosts[i].ID < result.Hosts[j].ID })
	for id, pool := range state.Config.Pools {
		result.Pools = append(result.Pools, Pool{ID: id, Hosts: append([]string(nil), pool.Hosts...), Allocation: Allocation{pool.Budget, state.Allocated.Pools[id]}})
	}
	sort.Slice(result.Pools, func(i, j int) bool { return result.Pools[i].ID < result.Pools[j].ID })
	linked := map[string]string{}
	for _, resource := range state.Inventory {
		if resource.ReservationKey != "" {
			linked[resource.ReservationKey] = resource.State
		} else {
			result.States[resource.State]++
		}
	}
	for key, reservation := range state.Reservations {
		status := reservation.State
		if physical, ok := linked[key]; ok {
			status = physical
		}
		result.States[status]++
	}
	for _, event := range state.Audit {
		result.Events = append(result.Events, Event{event.Sequence, event.Kind, event.Host, event.RequestKey, event.RecordedAt})
	}
	return result, nil
}

// backendBindingStatus exposes only the classification. An authenticated daemon
// observation is not physical-hardware, whole-host or parent-quota qualification.
// Legacy exclusion wins even if a future inconsistent snapshot also has a bind.
func backendBindingStatus(state admission.SQLiteSnapshot, host string) string {
	for _, legacy := range state.LegacyUnboundHosts {
		if legacy == host {
			return "legacy_scope_import_required"
		}
	}
	if _, exists := state.HostBindings[host]; exists {
		return "bound_observation"
	}
	return "unbound"
}

// SetWriterRollout installs a read-only source before the listener starts.
// Only hosts already in the authorized overview receive a status.
func (h *Handler) SetWriterRollout(read func(context.Context) map[string]string) {
	h.writerRollout = read
}

func (h *Handler) SetCertificateHealth(reader *certhealth.Reader) error {
	if reader == nil {
		return nil
	}
	if !reader.Valid() {
		return ErrConfiguration
	}
	copy := *reader
	copy.Inventory.Required = append([]certhealth.Role(nil), reader.Inventory.Required...)
	h.certificates = &copy
	return nil
}
