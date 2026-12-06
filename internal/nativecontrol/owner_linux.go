//go:build linux

package nativecontrol

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeartifacts"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeenforcement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativequota"
)

const ExecutionPath = "/v1/native/executions"
const maxOwnerExecutions = 65536

// ownerExecution is never reconstructed from PID, disk JSON or controller input.
// Losing this process quarantines its domain; StartFresh cannot adopt it.
type ownerExecution struct {
	mu                  sync.Mutex
	prepared            nativeapi.Prepared
	parent              admission.FreshNativeClaim
	create, start       *ownerStep
	startUsed           bool
	quota               nativeapi.StoppedQuota
	guest               nativeapi.GuestIncarnation
	originalIdentity    nativeidentity.IdentityRecord
	physicalIdentity    nativeidentity.PhysicalIdentityRecord
	datasetLife         nativeapi.DatasetLifetime
	reclamation         nativeapi.StorageReclamationTracker
	reclamationCaptured bool
	retirement          *ownerRetirement
	userData            string
	bootstrapUsed       bool
	bootstrapClaim      admission.NativeBootstrapClaim
	bootstrapRecord     nativeidentity.BootstrapRecord
}
type ownerStep struct {
	claim    admission.NativeOperationClaim
	op       nativeapi.Operation
	accepted nativeidentity.OperationRecord
	current  nativeidentity.OperationRecord
}
type executionOwner struct {
	epoch             ownerEpoch
	epochServer       *http.Server
	fenceState        ownerFenceState
	controllerLeaf    string
	retirementSteps   map[string]*ownerExecution
	retirementCustody *ownerRetirementCustody
	api               *nativeapi.Client
	policy            nativeapi.Policy
	claims            *ClaimClient
	quota             *nativequota.Reader
	pools             *nativequota.PoolReader
	counters          *ownerCounterBridge
	mu                sync.Mutex
	permits           map[string]*ownerExecution
	names             map[string]bool
	steps             map[string]*ownerExecution
}
type executionRequest struct {
	Envelope admission.NativeExecutionEnvelope `json:"envelope"`
	UserData string                            `json:"user_data"`
}

// NewExecutionServer builds the owner service behind the still-closed execution
// boundary. Both pinned quota and pool readers are mandatory. It never adopts
// an owner, retries mutations or releases charge from accounting diagnostics.
func NewExecutionServer(api *nativeapi.Client, policy nativeapi.Policy, claims *ClaimClient, quota *nativequota.Reader, pools *nativequota.PoolReader, serverTLS, claimTLS *tls.Config, controllerLeaf string) (*http.Server, error) {
	return buildExecutionServer(api, policy, claims, quota, pools, serverTLS, claimTLS, controllerLeaf, false, nil, nil)
}

// NewGuardedExecutionServerWithCounters adds the independently qualified
// advisory sampler to the same epoch-fenced owner and write custody.
func NewGuardedExecutionServerWithCounters(ctx context.Context, api *nativeapi.Client, policy nativeapi.Policy, claims *ClaimClient, quota *nativequota.Reader, pools *nativequota.PoolReader, serverTLS, claimTLS *tls.Config, controllerLeaf string, procRoot *os.File, enroll EnrolledRetirement) (*http.Server, func(), error) {
	return newExecutionServerWithCounters(ctx, api, policy, claims, quota, pools, serverTLS, claimTLS, controllerLeaf, procRoot, true, enroll)
}

func NewExecutionServerWithCounters(ctx context.Context, api *nativeapi.Client, policy nativeapi.Policy, claims *ClaimClient, quota *nativequota.Reader, pools *nativequota.PoolReader, serverTLS, claimTLS *tls.Config, controllerLeaf string, procRoot *os.File) (*http.Server, func(), error) {
	return newExecutionServerWithCounters(ctx, api, policy, claims, quota, pools, serverTLS, claimTLS, controllerLeaf, procRoot, false, nil)
}

func newExecutionServerWithCounters(ctx context.Context, api *nativeapi.Client, policy nativeapi.Policy, claims *ClaimClient, quota *nativequota.Reader, pools *nativequota.PoolReader, serverTLS, claimTLS *tls.Config, controllerLeaf string, procRoot *os.File, guarded bool, enroll EnrolledRetirement) (*http.Server, func(), error) {
	bridge, err := newOwnerCounterBridge(ctx, policy.DomainID(), policy.Digest(), procRoot)
	if err != nil {
		return nil, nil, err
	}
	var custody *ownerRetirementCustody
	if enroll != nil {
		custody = &ownerRetirementCustody{enroll: enroll}
	}
	server, err := buildExecutionServer(api, policy, claims, quota, pools, serverTLS, claimTLS, controllerLeaf, guarded, custody, bridge)
	if err != nil {
		bridge.Close()
		return nil, nil, err
	}
	return server, bridge.Close, nil
}

func buildExecutionServer(api *nativeapi.Client, policy nativeapi.Policy, claims *ClaimClient, quota *nativequota.Reader, pools *nativequota.PoolReader, serverTLS, claimTLS *tls.Config, controllerLeaf string, requireExplicitEpoch bool, custody *ownerRetirementCustody, counters *ownerCounterBridge) (*http.Server, error) {
	if custody != nil && !requireExplicitEpoch {
		return nil, ErrControl
	}
	if !policy.Protected() || api == nil || claims == nil || quota == nil || pools == nil || api.PolicyDigest() != policy.Digest() || claims.config.DomainID != policy.DomainID() || claims.config.PolicyDigest != policy.Digest() || fingerprint(claimTLS) != claims.config.OwnerClientLeaf {
		return nil, ErrControl
	}
	if claims.config.ControllerServerLeaf == fingerprint(serverTLS) || claims.config.ControllerServerLeaf == controllerLeaf {
		return nil, ErrControl
	}
	if api.CheckBoundary(context.Background()) != nil {
		return nil, ErrControl
	}
	if requireExplicitEpoch && api.CheckReportedPrivateAdminV2(context.Background()) != nil {
		return nil, ErrControl
	}
	server, e := NewOwnerServer(api, serverTLS, claimTLS, controllerLeaf)
	if e != nil {
		return nil, e
	}
	if api.ClaimOwner() != nil {
		return nil, ErrControl
	}
	epoch := optionalLocalOwnerEpoch(ownerEpochScope{
		domain: policy.DomainID(), policy: policy.Digest(),
		serverLeaf: fingerprint(server.TLSConfig), claimLeaf: claims.config.OwnerClientLeaf,
		controllerClientLeaf: controllerLeaf, controllerServerLeaf: claims.config.ControllerServerLeaf,
	}, server.TLSConfig, claimEpochTLS(claims))
	if requireExplicitEpoch && (!epoch.scope.valid() || !hash(epoch.incarnation) || !hash(epoch.scope.scopeHash())) {
		return nil, ErrControl
	}
	if api.BindCapsuleOwner(context.Background(), epoch.incarnation, epoch.scope.scopeHash()) != nil {
		return nil, ErrControl
	}
	owner := &executionOwner{
		epoch:             epoch,
		epochServer:       server,
		fenceState:        ownerFenceState{requireExplicit: requireExplicitEpoch, seenChallenges: make(map[[32]byte]struct{})},
		controllerLeaf:    controllerLeaf,
		api:               api,
		policy:            policy,
		claims:            claims,
		quota:             quota,
		pools:             pools,
		counters:          counters,
		retirementCustody: custody,
		permits:           map[string]*ownerExecution{},
		names:             map[string]bool{},
		steps:             map[string]*ownerExecution{},
	}
	serverLeaf, claimLeaf := fingerprint(serverTLS), fingerprint(claimTLS)
	discovery := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !peer(r.TLS, owner.controllerLeaf) {
			http.Error(w, "owner authentication required", 401)
			return
		}
		if owner.serveOwnerEpoch(w, r, serverLeaf, claimLeaf) {
			return
		}
		if owner.serveFencedOperation(w, r) {
			return
		}
		if !owner.enforceRequestEpoch(w, r) {
			return
		}
		if owner.serveRetirementArmed(w, r) {
			return
		}
		if r.URL.Path == cachePath {
			serveCache(w, r, api)
			return
		}
		if r.URL.Path == nativeartifacts.Path {
			serveArtifacts(w, r, api, serverLeaf, claimLeaf)
			return
		}
		if r.URL.Path == nativeenforcement.Path {
			serveEnforcement(w, r, api, serverLeaf, claimLeaf)
			return
		}
		if r.URL.Path == nativeidentity.Path {
			discovery.ServeHTTP(w, r)
			return
		}
		if owner.serveRetainedEvidence(w, r, serverLeaf, claimLeaf) {
			return
		}
		if owner.servePhysicalProof(w, r, serverLeaf, claimLeaf) {
			return
		}
		if owner.counters != nil && owner.counters.serveCounterWindow(w, r) {
			return
		}
		if r.URL.RawQuery != "" {
			http.Error(w, "query not supported", 400)
			return
		}
		if owner.retirementCustody != nil && r.Method == http.MethodPost && !owner.retirementEnrolled(r.Context()) {
			http.Error(w, "retirement owner enrollment unavailable; retain charges", http.StatusServiceUnavailable)
			return
		}
		owner.serve(w, r)
	})
	return server, nil
}
func (o *executionOwner) serve(w http.ResponseWriter, r *http.Request) {
	if o.serveRetirementOperation(w, r) {
		return
	}
	if r.URL.Path == ExecutionPath && r.Method == http.MethodPost {
		if r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "JSON required", 415)
			return
		}
		raw, e := io.ReadAll(io.LimitReader(r.Body, 2<<20+1))
		var in executionRequest
		if e != nil || len(raw) > 2<<20 || decodeCanonical(raw, &in) != nil {
			http.Error(w, "invalid execution", 400)
			return
		}
		id, e := o.create(r.Context(), in)
		if e != nil {
			http.Error(w, "execution unknown or unavailable; no retry", 409)
			return
		}
		respond(w, 201, map[string]string{"create_step_claim_id": id})
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/native/"), "/")
	if len(parts) == 3 && parts[0] == "executions" && parts[2] == "recovery" && r.Method == http.MethodGet {
		o.serveExecutionRecovery(w, r, parts[1])
		return
	}
	if len(parts) == 3 && parts[0] == "executions" && parts[2] == "current-incarnation" && r.Method == http.MethodGet {
		o.serveCurrentIncarnation(w, r, parts[1])
		return
	}
	if len(parts) == 3 && parts[0] == "executions" && parts[2] == "journal" && r.Method == http.MethodGet {
		record, e := o.protectedJournal(r.Context(), parts[1])
		if e != nil {
			http.Error(w, "protected journal unavailable", 503)
			return
		}
		respond(w, 200, record)
		return
	}
	if len(parts) == 3 && parts[0] == "executions" && (parts[2] == "start" || parts[2] == "bootstrap") && r.Method == http.MethodPost {
		raw, e := io.ReadAll(io.LimitReader(r.Body, 3))
		if e != nil || string(raw) != "{}" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "empty canonical JSON required", 400)
			return
		}
		if parts[2] == "bootstrap" {
			id, e := o.bootstrap(r.Context(), parts[1])
			if e != nil {
				http.Error(w, "bootstrap unknown or unavailable; no retry", 409)
				return
			}
			respond(w, 201, map[string]string{"bootstrap_claim_id": id})
			return
		}
		id, e := o.start(r.Context(), parts[1])
		if e != nil {
			http.Error(w, "start unknown or unavailable; no retry", 409)
			return
		}
		respond(w, 201, map[string]string{"start_step_claim_id": id})
		return
	}
	if r.Method == http.MethodGet && len(parts) >= 2 && len(parts) <= 3 && hash(parts[1]) {
		o.mu.Lock()
		execution := o.steps[parts[1]]
		o.mu.Unlock()
		if execution == nil {
			http.NotFound(w, r)
			return
		}
		execution.mu.Lock()
		defer execution.mu.Unlock()
		if parts[0] == "bootstraps" && len(parts) == 2 && execution.bootstrapClaim.ID == parts[1] {
			respond(w, 200, execution.bootstrapRecord)
			return
		}
		step := execution.create
		if step == nil || step.claim.ID != parts[1] {
			step = execution.start
		}
		if step == nil || step.claim.ID != parts[1] {
			http.NotFound(w, r)
			return
		}
		if parts[0] == "operations" && len(parts) == 2 {
			respond(w, 200, step.accepted)
			return
		}
		if parts[0] == "operations" && len(parts) == 3 && parts[2] == "terminal" {
			err := o.observe(r.Context(), execution, step)
			if err != nil && o.isFenced() {
				http.Error(w, "native owner fenced; retain charges", http.StatusConflict)
				return
			}
			respond(w, 200, step.current)
			return
		}
		if parts[0] == "identities" && len(parts) == 2 && step == execution.start {
			// Minted only from the held in-memory chain: exact CREATE and START
			// successes, the bracketed stopped quota and the kernel-held
			// incarnation whose generation was read on both sides of the held
			// PID/cgroup observation. The original storage identity is rechecked
			// live at this boundary: a pre-START disk GUID alone is not proof
			// the disk stayed the same. Anything less is unavailable, never a
			// partial or reconstructed receipt.
			if step.current.Outcome != "succeeded" || execution.create == nil || execution.create.current.Outcome != "succeeded" ||
				!execution.quota.Valid() || execution.quota.ResourceID() != step.current.ResourceID ||
				execution.guest.ResourceID() != step.current.ResourceID || execution.guest.Generation() == "" {
				http.Error(w, "held incarnation unavailable", 409)
				return
			}
			if e := o.withManagedSurface(r.Context(), func() error {
				return o.api.VerifyRunningStorage(r.Context(), execution.prepared, o.quota, execution.quota, execution.guest)
			}); e != nil {
				http.Error(w, "original storage identity unavailable", 409)
				return
			}
			p := execution.parent
			original := nativeidentity.IdentityRecord{
				PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
				DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest, NativeName: p.Envelope.NativeName,
				CreateStepClaimID: execution.create.claim.ID, CreateOperationID: execution.create.current.OperationID,
				StartStepClaimID: step.claim.ID, StartOperationID: step.current.OperationID,
				ResourceID: step.current.ResourceID, Generation: execution.guest.Generation(), DatasetGUID: execution.quota.DatasetGUID(),
			}
			if !original.Valid() || (execution.originalIdentity.Valid() && execution.originalIdentity != original) {
				http.Error(w, "held incarnation conflicts", 409)
				return
			}
			execution.originalIdentity = original
			respond(w, 200, original)
			return
		}
		if parts[0] == "physical-identities" && len(parts) == 2 && step == execution.start {
			physical, err := o.mintPhysicalIdentity(r.Context(), execution, step)
			if err != nil {
				http.Error(w, "held physical incarnation unavailable", 409)
				return
			}
			respond(w, 200, physical)
			return
		}
		if parts[0] == "quotas" && len(parts) == 2 && step == execution.create {
			if step.current.Outcome != "succeeded" {
				http.Error(w, "successful create required", 409)
				return
			}
			var q nativeapi.StoppedQuota
			if e := o.withManagedSurface(r.Context(), func() error {
				verified, err := o.api.VerifyStoppedQuota(r.Context(), execution.prepared, o.quota)
				if err != nil || verified.ResourceID() != step.current.ResourceID {
					return ErrControl
				}
				q = verified
				return nil
			}); e != nil || !q.Valid() || q.ResourceID() != step.current.ResourceID {
				http.Error(w, "quota unavailable", 409)
				return
			}
			if execution.quota.Valid() && (execution.quota.DatasetGUID() != q.DatasetGUID() || execution.quota.ResourceID() != q.ResourceID()) {
				http.Error(w, "quota incarnation changed", 409)
				return
			}
			execution.quota = q
			p := execution.parent
			respond(w, 200, nativeidentity.QuotaRecord{DatasetGUID: q.DatasetGUID(), QuotaKind: "quota", PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID, CreateStepClaimID: step.claim.ID, DomainID: q.DomainID(), PolicyDigest: q.PolicyDigest(), NativeName: q.Name(), ResourceID: q.ResourceID(), CreateOperationID: step.op.ID(), Backend: "zfs", Dataset: q.Dataset(), RequestedBytes: q.Bytes(), EnforcedBytes: q.Bytes(), InstanceState: "stopped"})
			return
		}
	}
	http.NotFound(w, r)
}
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (o *executionOwner) create(ctx context.Context, in executionRequest) (string, error) {
	prepared, e := Prepare(o.policy, in.Envelope, in.UserData)
	if e != nil {
		return "", e
	}
	// Consume both keys BEFORE any central exchange; never delete tombstones.
	o.mu.Lock()
	if len(o.permits) >= maxOwnerExecutions || o.permits[in.Envelope.PermitID] != nil || o.names[prepared.Name()] {
		o.mu.Unlock()
		return "", ErrControl
	}
	execution := &ownerExecution{prepared: prepared, userData: in.UserData}
	execution.mu.Lock()
	o.permits[in.Envelope.PermitID] = execution
	o.names[prepared.Name()] = true
	o.mu.Unlock()
	defer execution.mu.Unlock()
	parent, e := o.claims.consume(ctx, in.Envelope)
	if e != nil {
		return "", e
	}
	execution.parent = parent
	claim, e := o.claims.step(ctx, parent, admission.NativeCreateStopped)
	if e != nil {
		return "", e
	}
	step := o.installStep(execution, claim)
	if step == nil {
		return claim.ID, ErrControl
	}
	execution.create = step
	// Confirmed absence and CREATE run inside the single-owner surface lock so
	// no concurrent mutation on this owner can interleave between 404 and submit.
	var op nativeapi.Operation
	if e := o.withManagedSurface(ctx, func() error {
		if err := o.api.ObserveAbsent(ctx, prepared); err != nil {
			return err
		}
		if err := o.reserveCreateAttempt(ctx, parent, claim); err != nil {
			return err
		}
		created, err := o.api.CreateStopped(ctx, prepared)
		if err != nil {
			return err
		}
		op = created
		return nil
	}); e != nil {
		// If CreateStopped succeeded before the post-operation fence check
		// failed, preserve the original operation handle and ID under an
		// uncertain ("unknown") outcome so read-only reconciliation can
		// observe it without ever retrying CREATE.
		if op.Valid() {
			step.op = op
			step.accepted.OperationID = op.ID()
			step.current.OperationID = op.ID()
		}
		step.accepted.Outcome = "unknown"
		step.current.Outcome = "unknown"
		return claim.ID, ErrControl
	}
	step.op = op
	step.accepted.OperationID = op.ID()
	step.accepted.Outcome = "accepted"
	step.current = step.accepted
	return claim.ID, nil
}
func (o *executionOwner) installStep(execution *ownerExecution, claim admission.NativeOperationClaim) *ownerStep {
	p := execution.parent
	record := nativeidentity.OperationRecord{PermitID: claim.PermitID, EnvelopeDigest: claim.EnvelopeDigest, ParentClaimID: claim.ParentClaimID, Step: claim.Step, StepClaimID: claim.ID, DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest, NativeName: p.Envelope.NativeName, Outcome: "unknown"}
	step := &ownerStep{claim: claim, accepted: record, current: record}
	o.mu.Lock()
	if o.steps[claim.ID] != nil {
		o.mu.Unlock()
		return nil
	}
	o.steps[claim.ID] = execution
	o.mu.Unlock()
	return step
}
func (o *executionOwner) observe(ctx context.Context, execution *ownerExecution, step *ownerStep) error {
	if step.current.Outcome == "succeeded" || step.current.Outcome == "failed" {
		return nil
	}
	if step.current.Outcome != "accepted" && !(step.current.Outcome == "unknown" && step.op.Valid()) {
		return nil
	}
	var nextOp nativeapi.Operation
	var nextResourceID string
	var nextGuest nativeapi.GuestIncarnation
	var hasGuest bool
	var nextOutcome string
	err := o.withManagedSurface(ctx, func() error {
		op, e := o.api.ObserveOperation(ctx, step.op)
		if e != nil {
			return e
		}
		nextOp = op
		nextOutcome = op.Outcome()
		if op.Outcome() == "succeeded" {
			id, e := o.api.ObserveResource(ctx, execution.prepared, step.claim.Step == admission.NativeStart)
			if e != nil || (step.claim.Step == admission.NativeStart && id != execution.quota.ResourceID()) {
				return ErrControl
			}
			nextResourceID = id
			if step.claim.Step == admission.NativeStart {
				guest, err := o.api.ObserveGuestIncarnation(ctx, execution.prepared, id)
				if err != nil {
					return err
				}
				nextGuest = guest
				hasGuest = true
			}
		}
		return nil
	})
	if err != nil {
		if hasGuest {
			nextGuest.Close()
		}
		if nextOp.Valid() {
			step.op = nextOp
			if step.current.OperationID == "" {
				step.current.OperationID = nextOp.ID()
			}
		}
		if nextResourceID != "" && step.current.ResourceID == "" {
			step.current.ResourceID = nextResourceID
		}
		step.current.Outcome = "unknown"
		return ErrControl
	}
	if nextOp.Valid() {
		step.op = nextOp
		if step.current.OperationID == "" {
			step.current.OperationID = nextOp.ID()
		}
	}
	if nextResourceID != "" {
		step.current.ResourceID = nextResourceID
	}
	if hasGuest {
		execution.guest = nextGuest
		if o.counters != nil {
			o.counters.onGuestStarted(ctx, execution.parent, nextGuest, o.api)
		}
	}
	step.current.Outcome = nextOutcome
	return nil
}
func (o *executionOwner) start(ctx context.Context, permit string) (string, error) {
	if !permitID(permit) {
		return "", ErrControl
	}
	o.mu.Lock()
	execution := o.permits[permit]
	o.mu.Unlock()
	if execution == nil {
		return "", ErrControl
	}
	execution.mu.Lock()
	defer execution.mu.Unlock()
	if execution.startUsed {
		return "", ErrControl
	}
	execution.startUsed = true
	if execution.create == nil || execution.create.current.Outcome != "succeeded" || execution.bootstrapRecord.Outcome != "verified" || !execution.quota.Valid() {
		return "", ErrControl
	}
	if o.pools == nil {
		return "", ErrControl
	}
	var q nativeapi.StoppedQuota
	var lifetime nativeapi.DatasetLifetime
	var reclamation nativeapi.StorageReclamationTracker
	if e := o.withManagedSurface(ctx, func() error {
		verifiedQuota, err := o.api.VerifyStoppedQuota(ctx, execution.prepared, o.quota)
		if err != nil || verifiedQuota.ResourceID() != execution.quota.ResourceID() || verifiedQuota.DatasetGUID() != execution.quota.DatasetGUID() || verifiedQuota.Dataset() != execution.quota.Dataset() {
			return ErrControl
		}
		capturedLife, err := o.api.CaptureDatasetLifetime(ctx, execution.prepared, verifiedQuota, o.quota)
		if err != nil {
			return err
		}
		capturedRec, err := o.api.CaptureStorageReclamation(ctx, execution.prepared, verifiedQuota, o.quota, o.pools)
		if err != nil {
			return err
		}
		lifetime = capturedLife
		reclamation = capturedRec
		q = verifiedQuota
		return nil
	}); e != nil {
		return "", ErrControl
	}
	execution.datasetLife = lifetime
	execution.reclamation = reclamation
	execution.reclamationCaptured = true
	claim, e := o.claims.step(ctx, execution.parent, admission.NativeStart)
	if e != nil {
		return "", e
	}
	step := o.installStep(execution, claim)
	if step == nil {
		return claim.ID, ErrControl
	}
	execution.start = step
	var op nativeapi.Operation
	if e = o.withManagedSurface(ctx, func() error {
		reverified, err := o.api.VerifyStoppedQuota(ctx, execution.prepared, o.quota)
		if err != nil || reverified.ResourceID() != q.ResourceID() || reverified.DatasetGUID() != q.DatasetGUID() || reverified.Dataset() != q.Dataset() {
			return ErrControl
		}
		original := retirementCommitment("native-stopped-original/v1", execution.create.op.ID(), q.ResourceID(), q.Dataset(), q.DatasetGUID())
		if err := o.reserveExistingWriteAttempt(ctx, execution.parent, claim.Step, claim.ID, claim.RequestDigest, original); err != nil {
			return err
		}
		started, err := o.api.Start(ctx, execution.prepared, reverified)
		if err != nil {
			return err
		}
		q = reverified
		op = started
		return nil
	}); e != nil {
		if op.Valid() {
			step.op = op
			step.accepted.OperationID = op.ID()
			step.current.OperationID = op.ID()
		}
		if q.Valid() {
			step.accepted.ResourceID = q.ResourceID()
			step.current.ResourceID = q.ResourceID()
		}
		step.accepted.Outcome = "unknown"
		step.current.Outcome = "unknown"
		return claim.ID, ErrControl
	}
	step.op = op
	step.accepted.OperationID = op.ID()
	step.accepted.ResourceID = q.ResourceID()
	step.accepted.Outcome = "accepted"
	step.current = step.accepted
	return claim.ID, nil
}
