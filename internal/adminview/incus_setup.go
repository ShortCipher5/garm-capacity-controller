package adminview

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"golang.org/x/crypto/ssh"
)

type IncusSetupTarget struct {
	Bridge      BridgeSetupBackend
	Profile     string
	EnrollFresh func(context.Context, string, incussetup.Report) error
	VerifyRoute func(context.Context, string, string) bool
	Target      incussetup.Target
	Execute     func(context.Context, *incussetup.Report) (incussetup.Report, error)
	// Optional server-owned scope. A configured target never falls back
	// to a stock package-install review if this function refuses.
	CleanBaselineReview func(incussetup.Report) string
	// RecoverCompletedSetup verifies a durable terminal receipt belonging to the
	// exact pending attempt and publishes its connector after mTLS readback.
	RecoverCompletedSetup func(context.Context, string) error
	// Inspect, when configured, replaces only the ordinary no-previous-report
	// call. It derives a preview from the same single authenticated inspection.
	Inspect func(context.Context) (incussetup.Report, incussetup.BridgeDependencyReview, error)
	// StoragePreflightDriver is deployment intent only; it cannot affect the
	// stock recipe, enrollment, placement, or mint any installation plan.
	// ZFS intent withholds the separate stock-dir setup rather than silently falling back.
	StoragePreflightDriver string
	// ObservePreparedConfigured is optional, stock-dir report-only evidence.
	// Missing or withdrawn evidence never disables the ordinary inspection.
	ObservePreparedConfigured func(context.Context, incussetup.Report, admission.IncusSetupAttempt) (IncusSetupPreparedDiagnostic, bool)
	// ObserveMonitor is an optional commissioned, exact-target read-only
	// source. Generic SSH Incus reports cannot establish monitor inventory.
	ObserveMonitor func(context.Context, string, incussetup.Target, incussetup.Report) incussetup.Tier2MonitorReview
	// InspectStorage owns the same initial authenticated report and the
	// bounded optional passive follow-up; never run after another inspection.
	InspectStorage func(context.Context) (incussetup.Report, incussetup.Tier2StorageProbeEvidence, error)
	// ObserveStorage is the passive follow-up to an existing authenticated
	// bridge inspection. It never grants storage or prerequisite authority.
	ObserveStorage func(context.Context, incussetup.Report) incussetup.Tier2StorageProbeEvidence
	// InspectStoragePlan is an optional commissioned authoritative read-only
	// storage witness path ONLY for sites where a safe active-only no-load
	// source is supported. Never falls back to stock dir or mutates storage.
	InspectStoragePlan func(context.Context) (incussetup.Report, incussetup.Tier2StoragePlan, error)
	ObserveStoragePlan func(context.Context, incussetup.Report) (incussetup.Tier2StoragePlan, error)
}

// IncusSetupPreparedDiagnostic carries only display-safe point-in-time data.
type IncusSetupPreparedDiagnostic struct {
	RootPool            string `json:"root_pool"`
	IncusPackageVersion string `json:"incus_package_version"`
	DNSMasqBaseVersion  string `json:"dnsmasq_base_version"`
}

var preparedDiagnosticPool = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
var preparedDiagnosticIncus = regexp.MustCompile(`^(?:[0-9]+:)?[67][.][0-9][0-9A-Za-z.+~-]*$`)
var preparedDiagnosticDebian = regexp.MustCompile(`^(?:[0-9]+:)?[0-9][0-9A-Za-z.+~-]*$`)

func (d IncusSetupPreparedDiagnostic) valid() bool {
	return preparedDiagnosticPool.MatchString(d.RootPool) &&
		len(d.IncusPackageVersion) <= 80 && preparedDiagnosticIncus.MatchString(d.IncusPackageVersion) && !strings.HasSuffix(d.IncusPackageVersion, "-") &&
		len(d.DNSMasqBaseVersion) <= 80 && preparedDiagnosticDebian.MatchString(d.DNSMasqBaseVersion) && !strings.HasSuffix(d.DNSMasqBaseVersion, "-")
}

type setupReview struct {
	r      incussetup.Report
	digest string
	until  time.Time
}

// The setup application can retain an old target across a gateway restart.
// Bind its next action to the complete reviewed public configuration. This is
// a freshness precondition only. All existing authorization checks still run.
func setupTargetRevision(id string, t IncusSetupTarget) string {
	b, _ := json.Marshal([]any{"setup-target/v1", id, t.Target, t.Target.Bootstrap, t.Profile, incussetup.RecipeHash(), t.StoragePreflightDriver, t.CleanBaselineReview != nil, t.Bridge != nil, t.EnrollFresh != nil})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type setupPhase struct {
	Step   string    `json:"step"`
	Since  time.Time `json:"since"`
	Digest string    `json:"review_digest"`
}
type setupHandler struct {
	hash          [32]byte
	targets       map[string]IncusSetupTarget
	mu            sync.Mutex
	running       map[string]bool
	phases        map[string]setupPhase
	reviews       map[string]setupReview
	bridgeReviews map[string]BridgeSetupReview
	ctx           context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	closed        bool
}

func (h *Handler) SetIncusSetup(targets map[string]IncusSetupTarget, token string) (func(), error) {
	raw, e := hex.DecodeString(token)
	hash := sha256.Sum256([]byte("Bearer " + token))
	if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != token || len(targets) < 1 || len(targets) > 8 {
		return nil, ErrConfiguration
	}
	for _, other := range [][32]byte{h.tokenHash, h.writeHash, h.sshHash, h.sshTargetsHash, h.firstbootHash, h.bootstrapHash, h.rotationHash, h.onboardingHash, h.nativeAssetsHash, h.nativePlanningHash, h.nativePreparationHash} {
		if subtle.ConstantTimeCompare(hash[:], other[:]) == 1 {
			return nil, ErrConfiguration
		}
	}
	owned := map[string]IncusSetupTarget{}
	for id, t := range targets {
		if !admission.ValidOnboardingProfileID(id) || !t.Target.Valid() || t.Execute == nil || !validIncusSetupStoragePreflight(t.StoragePreflightDriver) ||
			(t.InspectStorage != nil && (t.StoragePreflightDriver != "zfs" || t.InspectStoragePlan != nil || t.Inspect != nil || t.Bridge != nil)) ||
			(t.ObserveStorage != nil && (t.StoragePreflightDriver != "zfs" || t.Inspect == nil || t.InspectStorage != nil || t.InspectStoragePlan != nil || t.ObserveStoragePlan != nil)) ||
			(t.InspectStoragePlan != nil && (t.StoragePreflightDriver != "zfs" || t.InspectStorage != nil || t.Inspect != nil || t.Bridge != nil)) ||
			(t.ObserveStoragePlan != nil && (t.StoragePreflightDriver != "zfs" || t.Inspect == nil || t.InspectStorage != nil || t.InspectStoragePlan != nil)) ||
			(t.Bridge != nil && (t.Inspect == nil || t.Bridge.TargetID() != id)) ||
			(t.CleanBaselineReview != nil && (t.StoragePreflightDriver == "zfs" || t.Inspect != nil || t.InspectStorage != nil || t.InspectStoragePlan != nil || t.Bridge != nil || t.Target.Bootstrap == nil || t.EnrollFresh == nil)) {
			return nil, ErrConfiguration
		}
		owned[id] = t
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &setupHandler{hash: hash, targets: owned, running: map[string]bool{}, phases: map[string]setupPhase{}, reviews: map[string]setupReview{}, bridgeReviews: map[string]BridgeSetupReview{}, ctx: ctx, cancel: cancel}
	h.incusSetup = s
	return func() { s.mu.Lock(); s.closed = true; s.cancel(); s.mu.Unlock(); s.wg.Wait() }, nil
}

type incusSetupBridgePreview struct {
	Status                string `json:"status"`
	Package               string `json:"package"`
	Version               string `json:"version"`
	Architecture          string `json:"architecture"`
	ArchiveVerified       bool   `json:"archive_verified,omitempty"`
	RemainingMilliseconds int64  `json:"remaining_ms"`
}

const incusSetupUnresolvedHoldCode = "unresolved_installation_hold"

func (h *Handler) serveIncusSetup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	fail := func(n int, msg string) {
		w.WriteHeader(n)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	s := h.incusSetup
	if s == nil {
		fail(404, "Incus onboarding disabled")
		return
	}
	if !adminAuthenticated(r, s.hash) {
		fail(401, "Incus setup token required")
		return
	}
	if !sameOrigin(r) {
		fail(403, "same origin required")
		return
	}
	if r.Method == "GET" {
		ids := []string{}
		for id := range s.targets {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		targets := []map[string]any{}
		for _, id := range ids {
			t := s.targets[id].Target
			journal, pending, e := h.store.IncusSetupJournal(r.Context(), id)
			var a admission.IncusSetupAttempt
			if len(journal) > 0 {
				a = journal[0]
			}
			if e != nil {
				fail(503, "installation journal unavailable")
				return
			}
			s.mu.Lock()
			busy := s.running[id]
			phase := s.phases[id]
			fresh, reviewed := s.reviews[id]
			s.mu.Unlock()
			currentReview := reviewed && time.Now().Before(fresh.until)
			if cleanReview := s.targets[id].CleanBaselineReview; currentReview && cleanReview != nil {
				currentReview = cleanReview(fresh.r) == fresh.digest
			}
			workflow := projectIncusSetupWorkflow(incusSetupWorkflowInput{
				attempt: a, journalKnown: true, held: pending, running: busy,
				freshReview:  currentReview,
				hasConnector: s.targets[id].Profile != "",
			})
			view := map[string]any{"target_id": id, "address": t.Address, "port": t.Port, "connector_profile": s.targets[id].Profile, "admin_user": t.User, "host_key": t.HostKey, "admin_key_fingerprint": t.AdminFingerprint, "recipe_sha256": incussetup.RecipeHash(), "bootstrap": t.Bootstrap, "running": busy, "last_attempt": a, "unresolved_installation_hold": pending}
			key, err := hostbootstrap.PublicKey(t.HostKey)
			if err != nil {
				fail(503, "target identity unavailable")
				return
			}
			view["host_key_fingerprint"] = ssh.FingerprintSHA256(key)
			view["target_revision"] = setupTargetRevision(id, s.targets[id])
			if busy && phase.Digest != "" && phase.Digest == a.Digest {
				view["progress"] = phase
			}
			if s.targets[id].CleanBaselineReview != nil {
				view["clean_baseline_profile"] = true
			}
			if s.targets[id].RecoverCompletedSetup != nil && pending && a.Status == "unknown" {
				view["completed_setup_recovery_available"] = true
			}
			if s.targets[id].Bridge != nil {
				view["bridge_apply_configured"] = true
			}
			if h.tier2RepoOrigin != nil && h.tier2RepoOrigin.target == id {
				view["repository_origin_target"] = id
			}
			if h.stockRepositoryHandoff != nil && h.stockRepositoryHandoff.target == id {
				view["repository_handoff_target"] = id
			}
			if ids := h.commissionedRepositoryIDs(id); len(ids) > 0 {
				view["repository_handoff_ids"] = ids
				view["repository_handoff_target"], view["stock_stage_target"] = id, id
			}
			if h.tier2StockStage != nil && h.tier2StockStage.target == id {
				view["stock_stage_target"] = id
			}
			if h.tier2DormantGroup != nil && h.tier2DormantGroup.scope.TargetID == id {
				view["group_stage_target"] = id
			}
			if h.tier2Linkage != nil && h.tier2LinkageTarget == id {
				view["dormant_linkage_target"] = id
				workflow.Linkage = incusSetupWorkflowStep{"review_required", "A management credential must review the enrolled host and the exact disabled pool."}
			}
			view["workflow"] = workflow
			view["recent_attempts"] = journal
			targets = append(targets, view)
		}
		json.NewEncoder(w).Encode(map[string]any{"targets": targets})
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "GET, POST")
		fail(405, "GET or POST required")
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" {
		fail(415, "JSON required")
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, 2049))
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var q struct {
		ID       string `json:"target_id"`
		Revision string `json:"target_revision"`
		Action   string `json:"action"`
		Digest   string `json:"review_digest"`
		Confirm  bool   `json:"confirm_install"`
	}
	if e != nil || len(raw) > 2048 || !uniqueJSON(raw) || d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF {
		fail(400, "invalid setup request")
		return
	}
	t, ok := s.targets[q.ID]
	if !ok {
		fail(400, "unknown setup target")
		return
	}
	if q.Revision != "" && q.Revision != setupTargetRevision(q.ID, t) {
		fail(http.StatusPreconditionFailed, "Setup target changed. Reload status and independently verify the destination and host key before continuing.")
		return
	}
	if q.Action == "bridge_review" || q.Action == "bridge_apply" || q.Action == "bridge_receipt" {
		if t.CleanBaselineReview != nil {
			fail(409, "The prepared clean profile never installs packages.")
			return
		}
		h.serveBridgeSetup(w, r, s, t, q.ID, q.Action, q.Digest, q.Confirm, fail)
		return
	}
	s.mu.Lock()
	if s.closed || s.running[q.ID] {
		s.mu.Unlock()
		fail(409, "target busy or unavailable")
		return
	}
	if q.Action == "recover_completed_setup" && !q.Confirm && q.Digest == "" {
		if t.RecoverCompletedSetup == nil {
			s.mu.Unlock()
			fail(404, "completed setup receipt verification unavailable")
			return
		}
		attempt, held, err := h.store.IncusSetupStatus(r.Context(), q.ID)
		if err != nil || !held || attempt.Target != q.ID || attempt.Status != "unknown" {
			s.mu.Unlock()
			fail(409, "no pending prepared setup attempt to verify")
			return
		}
		s.running[q.ID] = true
		s.wg.Add(1)
		s.mu.Unlock()
		defer func() { s.mu.Lock(); delete(s.running, q.ID); s.mu.Unlock(); s.wg.Done() }()
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		stop := context.AfterFunc(s.ctx, cancel)
		defer stop()
		if t.RecoverCompletedSetup(ctx, attempt.Digest) != nil {
			fail(409, "original completed setup receipt and connector could not be verified; installation remains held")
			return
		}
		updated, held, err := h.store.IncusSetupStatus(ctx, q.ID)
		if err != nil || held || updated.Digest != attempt.Digest || updated.Status != "verified" {
			fail(409, "completed setup could not be read back; reload target status")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"target_id": q.ID, "last_attempt": updated, "unresolved_installation_hold": false})
		return
	}
	if q.Action == "inspect" && !q.Confirm && q.Digest == "" {
		s.running[q.ID] = true
		delete(s.reviews, q.ID)
		delete(s.bridgeReviews, q.ID)
		s.wg.Add(1)
		s.mu.Unlock()
		defer func() { s.mu.Lock(); delete(s.running, q.ID); s.mu.Unlock(); s.wg.Done() }()
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		stop := context.AfterFunc(s.ctx, cancel)
		defer stop()
		var result incussetup.Report
		var dependency incussetup.BridgeDependencyReview
		var passive incussetup.Tier2StorageProbeEvidence
		var storagePlan *incussetup.Tier2StoragePlan
		if t.InspectStoragePlan != nil {
			var plan incussetup.Tier2StoragePlan
			result, plan, e = t.InspectStoragePlan(ctx)
			if e == nil {
				storagePlan = &plan
			}
		} else if t.InspectStorage != nil {
			result, passive, e = t.InspectStorage(ctx)
		} else if t.Inspect != nil {
			result, dependency, e = t.Inspect(ctx)
		} else {
			result, e = t.Execute(ctx, nil)
		}
		if e != nil {
			fail(503, "Inspection unavailable. Check the host pin, approved admin key, sudo, Python and local Incus socket.")
			return
		}
		if t.ObserveStoragePlan != nil {
			// A missing witness cannot consume the deadline for inspecting
			// and reviewing the independent prerequisite and connector paths.
			storageCtx, stopStorage := context.WithTimeout(ctx, time.Second)
			plan, err := t.ObserveStoragePlan(storageCtx, result)
			stopStorage()
			if err == nil {
				storagePlan = &plan
			}
		}
		if t.ObserveStorage != nil {
			storageCtx, stopStorage := context.WithTimeout(ctx, time.Second)
			passive = t.ObserveStorage(storageCtx, result)
			stopStorage()
		}
		preflight := projectIncusSetupPreflightWithPlan(ctx, q.ID, t, result, passive, storagePlan)
		// An inspection can diagnose a held host but cannot hand off a
		// mutable plan or a verified connector while the outcome is unknown.
		// This snapshot never supersedes the atomic BeginIncusSetup guard.
		status := func() (attempt admission.IncusSetupAttempt, held, available bool) {
			attempt, held, err := h.store.IncusSetupStatus(ctx, q.ID)
			return attempt, held, err == nil && ctx.Err() == nil
		}
		attempt, held, available := status()
		route := "not_checked"
		if available && !held && result.State == "configured" && t.VerifyRoute != nil {
			route = "unavailable_or_mismatch"
			matched := t.VerifyRoute(ctx, result.Certificate, result.Version)
			attempt, held, available = status()
			if available && !held && matched {
				route = "authenticated_same_daemon"
			}
		}
		digest := ""
		if available && !held && result.Mutable() && !preflight.StockDirApplyWithheld {
			if t.CleanBaselineReview != nil {
				// The stock 'missing' state must not mint a review for this
				// profile. Only positive, exact pristine preparation can.
				if result.State == "pristine" && result.CleanBaselineReceipt != "" {
					digest = t.CleanBaselineReview(result)
				}
			} else {
				digest = t.Target.Review(result)
			}
			if digest != "" {
				s.mu.Lock()
				s.reviews[q.ID] = setupReview{result, digest, time.Now().Add(5 * time.Minute)}
				s.mu.Unlock()
			}
		}
		publicReport := result
		publicReport.CleanBaselineReceipt = "" // Keep the wire-bound receipt on the server.
		reply := map[string]any{"target_id": q.ID, "review_digest": digest, "report": publicReport, "connector_route": route, "connector_profile": t.Profile, "host_preflight": preflight}
		if available && !held && attempt.Target == q.ID && attempt.Status == "verified" && route == "authenticated_same_daemon" &&
			t.CleanBaselineReview != nil && result.Outcome == "observed" && result.State == "configured" && result.RootStorageDriver == "dir" &&
			t.ObservePreparedConfigured != nil {
			// Stay within the ordinary request's 10-second deadline and
			// leave time for its final journal read. Never replace the
			// ordinary setup report or include protected witness inputs.
			deadline, _ := ctx.Deadline()
			diagnosticCtx, cancelDiagnostic := context.WithDeadline(ctx, deadline.Add(-250*time.Millisecond))
			diagnostic, observed := t.ObservePreparedConfigured(diagnosticCtx, result, attempt)
			currentDiagnostic := observed && diagnosticCtx.Err() == nil && diagnostic.valid()
			cancelDiagnostic()
			after, afterHeld, afterAvailable := status()
			if afterAvailable && !afterHeld && after == attempt {
				if currentDiagnostic {
					reply["prepared_configured_diagnostic"] = diagnostic
				}
			} else {
				// The optional delay must not expose a connector that an
				// intervening journal hold or unknown result invalidated.
				route = "unavailable_or_mismatch"
				reply["connector_route"] = route
				attempt, held, available = after, afterHeld, afterAvailable
			}
		}
		if available && held {
			// Additive diagnostic field, also used by the target listing.
			reply["unresolved_installation_hold"] = true
		}
		if available && !held && ctx.Err() == nil && result.State == "pristine_missing_dnsmasq" {
			if p, ok := dependency.Preview(); ok && p.Host.Target.ID == q.ID &&
				p.Host.ObservationNonce == result.Nonce && p.Host.Daemon.CertificateSHA256 == result.Certificate &&
				p.Host.Daemon.Version == result.Version && p.Host.NativeArchitecture == result.NativeArchitecture {
				reply["bridge_dependency_preview"] = incusSetupBridgePreview{
					Status: p.Status, Package: p.Package.Name, Version: p.Package.Version,
					Architecture: p.Package.Architecture, ArchiveVerified: p.ArchiveVerified, RemainingMilliseconds: p.RemainingMilliseconds,
				}
			}
		}
		reply["workflow"] = projectIncusSetupWorkflow(incusSetupWorkflowInput{
			attempt: attempt, journalKnown: available, held: held, inspected: true,
			freshReview: digest != "", dependencyProof: reply["bridge_dependency_preview"] != nil,
			routeVerified: route == "authenticated_same_daemon", hasConnector: t.Profile != "",
		})
		json.NewEncoder(w).Encode(reply)
		return
	}
	// This endpoint applies only the stock-dir initialization/remediation
	// recipe. Do not spend even a previously retained stock review for ZFS.
	if q.Action == "apply" && t.StoragePreflightDriver == "zfs" {
		delete(s.reviews, q.ID)
		s.mu.Unlock()
		fail(409, "ZFS was requested; stock dir setup is withheld. Review ZFS separately; no changes started.")
		return
	}
	review, ok := s.reviews[q.ID]
	if q.Action != "apply" || !q.Confirm || !ok || q.Digest != review.digest || !time.Now().Before(review.until) {
		s.mu.Unlock()
		fail(409, "inspect and confirm this exact fresh host plan")
		return
	}
	delete(s.reviews, q.ID)
	delete(s.bridgeReviews, q.ID)
	if t.CleanBaselineReview != nil && (review.r.State != "pristine" || review.r.CleanBaselineReceipt == "" || t.CleanBaselineReview(review.r) != review.digest) {
		s.mu.Unlock()
		fail(409, "The prepared baseline review is no longer current; no changes started.")
		return
	}
	if err := h.store.BeginIncusSetup(r.Context(), q.ID, q.Digest); err != nil {
		s.mu.Unlock()
		if errors.Is(err, admission.ErrIncusSetupPending) {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"code":  incusSetupUnresolvedHoldCode,
				"error": "An earlier installation outcome is unknown. Installation is on hold for this target. Inspect the host and contact the operator; inspection does not clear the hold.",
			})
			return
		}
		fail(409, "could not durably journal this request; no action started")
		return
	}
	s.running[q.ID] = true
	s.phases[q.ID] = setupPhase{"applying_recipe", time.Now().UTC(), q.Digest}
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer func() { s.mu.Lock(); delete(s.phases, q.ID); delete(s.running, q.ID); s.mu.Unlock(); s.wg.Done() }()
		ctx, cancel := context.WithTimeout(s.ctx, 6*time.Minute)
		defer cancel()
		res, e := t.Execute(ctx, &review.r)
		if e == nil && res.Outcome == "verified" && t.EnrollFresh != nil {
			if t.CleanBaselineReview != nil && t.CleanBaselineReview(review.r) != q.Digest {
				return // An uncertain effect stays held; never publish withdrawn trust.
			}
			s.mu.Lock()
			s.phases[q.ID] = setupPhase{"verifying_connector", time.Now().UTC(), q.Digest}
			s.mu.Unlock()
			_ = t.EnrollFresh(ctx, q.Digest, res) // unknown remains durable if mTLS or storage failed
		} else if e == nil {
			_ = h.store.FinishIncusSetup(ctx, q.ID, q.Digest, res.Outcome)
		}
	}()
	w.WriteHeader(202)
	json.NewEncoder(w).Encode(map[string]string{"target_id": q.ID, "review_digest": q.Digest, "status": "unknown"})
}
