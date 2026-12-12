//go:build linux

package dirintake

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"golang.org/x/sys/unix"
)

const (
	BrokerStateUncommissioned = "uncommissioned"
	BrokerStateOpen           = "open"
	BrokerStateSealing        = "sealing"
	BrokerStateSealed         = "sealed"
	BrokerStateSettling       = "settling"
	BrokerStateSettled        = "settled"
	BrokerStateAmbiguousHeld  = "ambiguous_held"
	BrokerStateConflictHeld   = "conflict_held"

	// PinnedRunnerProtocolProfile is the reviewed stock actions/runner protocol
	// profile supported by this host-side mediating intake broker (v2.338.2).
	PinnedRunnerProtocolProfile = protectedboot.PinnedRunnerProtocolProfile

	maxBrokerStateBytes   = 131072
	maxUpstreamRespBytes  = 4 << 20
	maxBrokerRequestBytes = 4 << 20
)

// BrokerEnrollment immutably binds one host-side mediating intake broker to a
// single original guarded-dir allocation, numeric GitHub runner ID (static or
// bound once via stock CREATE commissioning before START), pinned runner
// release + archive digest + protocol profile, controlled workflow lane,
// continuous egress enforcement policy, and independent monotonic writeranchor head.
type BrokerEnrollment struct {
	Allocation             nativeidentity.DirAllocation        `json:"allocation"`
	Paths                  remotedisktelemetry.GuardedDirPaths `json:"paths"`
	RunnerID               int64                               `json:"runner_id"`
	RunnerName             string                              `json:"runner_name"`
	AllowDynamicCommission bool                                `json:"allow_dynamic_commission,omitempty"`
	ProxyURL               string                              `json:"proxy_url,omitempty"`
	RunnerRelease          string                              `json:"runner_release"`
	RunnerArch             string                              `json:"runner_arch"`
	RunnerArchiveSHA256    string                              `json:"runner_archive_sha256"`
	ProtocolProfile        string                              `json:"protocol_profile"`
	WorkflowLane           string                              `json:"workflow_lane"`
	RepositoryNumericID    int64                               `json:"repository_numeric_id,omitempty"`
	AllowedRepositoryIDs   []int64                             `json:"allowed_repository_ids,omitempty"`
	AllowedWorkflowIDs     []int64                             `json:"allowed_workflow_ids"`
	AllowedUpstreamHosts   []string                            `json:"allowed_upstream_hosts"`
	MediationCASHA256      string                              `json:"mediation_ca_sha256,omitempty"`
	NoDirectPathEgress     *MediatedEgressSpec                 `json:"no_direct_path_egress,omitempty"`
	RequireContinuity      bool                                `json:"require_continuity,omitempty"`
	RequireLocalSettlement bool                                `json:"require_local_settlement"`
	InitialHead            writeranchor.Head                   `json:"initial_head"`
}

// Validate checks BrokerEnrollment invariants and distinguishes arbitrary
// shared-CI workflow holds (ErrCredentialIsolationRequired) and unapproved
// runner releases (ErrUnapprovedRunnerRelease) from invalid config.
func (e BrokerEnrollment) Validate() error {
	if e.WorkflowLane == protectedboot.WorkflowLaneSharedCI {
		return protectedboot.ErrCredentialIsolationRequired
	}
	if e.WorkflowLane != protectedboot.WorkflowLaneControlledTest {
		return ErrIntakeConflict
	}
	if len(e.AllowedWorkflowIDs) == 0 || len(e.AllowedWorkflowIDs) > 32 {
		return ErrIntakeConflict
	}
	var prevWF int64
	for _, wf := range e.AllowedWorkflowIDs {
		if wf <= 0 || wf <= prevWF {
			return ErrIntakeConflict
		}
		prevWF = wf
	}
	if e.RepositoryNumericID < 0 {
		return ErrIntakeConflict
	}
	if len(e.AllowedRepositoryIDs) > 0 {
		if !validSortedPositiveIDs(e.AllowedRepositoryIDs, 64) {
			return ErrIntakeConflict
		}
		if e.RepositoryNumericID > 0 && !slices.Contains(e.AllowedRepositoryIDs, e.RepositoryNumericID) {
			return ErrIntakeConflict
		}
	}
	archive, err := protectedboot.ApprovedRunnerArchiveFor(e.RunnerRelease, e.RunnerArch)
	if err != nil {
		return err
	}
	if e.ProtocolProfile != protectedboot.PinnedRunnerProtocolProfile || e.RunnerArchiveSHA256 != archive.SHA256 {
		return protectedboot.ErrUnapprovedRunnerRelease
	}
	if !e.Allocation.Valid() || !e.Allocation.Staged() || e.Paths.Digest() == "" ||
		len(e.AllowedUpstreamHosts) == 0 ||
		e.InitialHead.Epoch == 0 || !validHex32(e.InitialHead.CheckpointSHA256) {
		return ErrIntakeConflict
	}
	if e.AllowDynamicCommission {
		if (e.RunnerID == 0) != (e.RunnerName == "") || e.RunnerID < 0 || len(e.RunnerName) > 128 {
			return ErrIntakeConflict
		}
		if e.MediationCASHA256 == "" || (e.ProxyURL == "" && e.NoDirectPathEgress == nil) {
			return ErrIntakeConflict
		}
	} else {
		if e.RunnerID <= 0 || e.RunnerName == "" || len(e.RunnerName) > 128 {
			return ErrIntakeConflict
		}
	}
	if e.ProxyURL != "" {
		u, err := url.Parse(e.ProxyURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return ErrIntakeConflict
		}
	}
	for _, host := range e.AllowedUpstreamHosts {
		if !protectedboot.AllowedControlPlaneHost(host) {
			return ErrIntakeConflict
		}
	}
	if e.MediationCASHA256 != "" && !validHex32(e.MediationCASHA256) {
		return ErrIntakeConflict
	}
	if e.NoDirectPathEgress != nil && !e.NoDirectPathEgress.Valid() {
		return ErrIntakeConflict
	}
	if e.RequireContinuity && e.NoDirectPathEgress == nil {
		return ErrIntakeConflict
	}
	return nil
}

func (e BrokerEnrollment) resolvedProxyURL() string {
	if e.ProxyURL != "" {
		return e.ProxyURL
	}
	if e.NoDirectPathEgress != nil {
		return "http://" + net.JoinHostPort(e.NoDirectPathEgress.HostTransitIP, strconv.Itoa(int(e.NoDirectPathEgress.BrokerPort)))
	}
	return ""
}

func (e BrokerEnrollment) Valid() bool {
	return e.Validate() == nil
}

func (e BrokerEnrollment) allowsHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.LastIndex(h, ":"); idx > 0 {
		h = h[:idx]
	}
	if !protectedboot.AllowedControlPlaneHost(h) {
		return false
	}
	for _, pattern := range e.AllowedUpstreamHosts {
		p := strings.ToLower(strings.TrimSpace(pattern))
		if p == h {
			return true
		}
		if strings.HasPrefix(p, "*.") && strings.HasSuffix(h, p[1:]) && len(h) > len(p[1:]) {
			return true
		}
	}
	return false
}

func (e BrokerEnrollment) allowsWorkflow(workflowID int64) bool {
	if workflowID <= 0 {
		return false
	}
	return slices.Contains(e.AllowedWorkflowIDs, workflowID)
}

func (e BrokerEnrollment) allowsRepository(repositoryID int64) bool {
	if e.RepositoryNumericID == 0 && len(e.AllowedRepositoryIDs) == 0 {
		return true
	}
	if repositoryID <= 0 {
		return false
	}
	if e.RepositoryNumericID > 0 && repositoryID != e.RepositoryNumericID {
		return false
	}
	if len(e.AllowedRepositoryIDs) > 0 && !slices.Contains(e.AllowedRepositoryIDs, repositoryID) {
		return false
	}
	return true
}

// InFlightIntake records an upstream intake call (session/poll/acquire) before
// forwarding to GitHub. If the process crashes with InFlight != nil, reopening
// permanently transitions the broker to BrokerStateAmbiguousHeld.
type InFlightIntake struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // "session", "poll_v2", "poll_v1", "acquire_v2"
	StartedAt time.Time `json:"started_at"`
}

// AcceptedAssignment records a job assignment durably observed on the mediated
// runner control-plane wire BEFORE the HTTP response is delivered to the runner.
// No credentials, tokens, or raw payload bodies are persisted.
type AcceptedAssignment struct {
	MessageID              string    `json:"message_id,omitempty"`
	RunnerRequestID        string    `json:"runner_request_id,omitempty"`
	PlanID                 string    `json:"plan_id,omitempty"`
	JobGUID                string    `json:"job_guid,omitempty"`
	RepositoryID           int64     `json:"repository_id,omitempty"`
	WorkflowID             int64     `json:"workflow_id,omitempty"`
	RunID                  int64     `json:"run_id,omitempty"`
	RunAttempt             int64     `json:"run_attempt,omitempty"`
	JobID                  int64     `json:"job_id,omitempty"`
	Acquired               bool      `json:"acquired"`
	BrokerCompleteObserved bool      `json:"broker_complete_observed"`
	CompletionCommitted    bool      `json:"completion_committed"`
	CompletionMatchKey     string    `json:"completion_match_key,omitempty"`
	ObservedAt             time.Time `json:"observed_at"`
	CompletedAt            time.Time `json:"completed_at,omitempty"`
}

// SettledRecord is the immutable terminal intake-closure record persisted once
// intake is sealed, every accepted assignment is accounted for and verified
// completed, local guest settlement corroborates exit, continuous egress
// enforcement is proven, and the independent writeranchor advances.
type SettledRecord struct {
	Target                admission.GuardedDirDrainTarget `json:"target"`
	LocalSettlementSHA256 string                          `json:"local_settlement_sha256,omitempty"`
	ContinuityDigest      string                          `json:"continuity_digest,omitempty"`
	Continuity            *ContinuityEvidence             `json:"continuity,omitempty"`
	AcceptedDigest        string                          `json:"accepted_digest"`
	CloseEpoch            string                          `json:"close_epoch"`
	FenceID               string                          `json:"fence_id"`
	ClosedAt              time.Time                       `json:"closed_at"`
	SettledHead           writeranchor.Head               `json:"settled_head"`
}

type brokerJournalState struct {
	Enrollment           BrokerEnrollment     `json:"enrollment"`
	State                string               `json:"state"`
	BoundRunnerID        int64                `json:"bound_runner_id,omitempty"`
	BoundRunnerName      string               `json:"bound_runner_name,omitempty"`
	Commissioned         *CommissionReceipt   `json:"commissioned,omitempty"`
	OpenedCount          uint64               `json:"opened_count,omitempty"`
	ContinuityOpening    *ContinuityEnvelope  `json:"continuity_opening,omitempty"`
	ContinuityBroken     bool                 `json:"continuity_broken,omitempty"`
	InFlight             *InFlightIntake      `json:"in_flight,omitempty"`
	Accepted             []AcceptedAssignment `json:"accepted,omitempty"`
	PendingSettlement    *SettledRecord       `json:"pending_settlement,omitempty"`
	PendingSettlementSig string               `json:"pending_settlement_sig,omitempty"`
	Settled              *SettledRecord       `json:"settled,omitempty"`
}

func cloneBrokerState(st brokerJournalState) brokerJournalState {
	cp := st
	if st.Commissioned != nil {
		c := *st.Commissioned
		cp.Commissioned = &c
	}
	if st.InFlight != nil {
		inf := *st.InFlight
		cp.InFlight = &inf
	}
	if len(st.Accepted) > 0 {
		cp.Accepted = make([]AcceptedAssignment, len(st.Accepted))
		copy(cp.Accepted, st.Accepted)
	}
	if st.PendingSettlement != nil {
		ps := *st.PendingSettlement
		cp.PendingSettlement = &ps
	}
	if st.Settled != nil {
		set := *st.Settled
		cp.Settled = &set
	}
	return cp
}

func boundRunnerFromState(st brokerJournalState) (int64, string) {
	if st.BoundRunnerID > 0 && st.BoundRunnerName != "" {
		return st.BoundRunnerID, st.BoundRunnerName
	}
	return st.Enrollment.RunnerID, st.Enrollment.RunnerName
}

func pendingSettlementCanonicalBytes(rec SettledRecord) ([]byte, error) {
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	return append([]byte("garm-dir-intake-pending-settlement/v1\x00"), raw...), nil
}

func signPendingSettlement(rec SettledRecord, signer ed25519.PrivateKey) (string, error) {
	if len(signer) != ed25519.PrivateKeySize {
		return "", ErrIntakeConflict
	}
	msg, err := pendingSettlementCanonicalBytes(rec)
	if err != nil {
		return "", ErrIntakeConflict
	}
	return hex.EncodeToString(ed25519.Sign(signer, msg)), nil
}

func verifySettlementRecord(rec *SettledRecord, initialHead writeranchor.Head, pin ContinuityPin, requireContinuity bool) error {
	if rec == nil || !validDrainTarget(rec.Target) ||
		!validHex32(rec.AcceptedDigest) || !validHex32(rec.CloseEpoch) ||
		!validHex32(rec.FenceID) || rec.ClosedAt.IsZero() {
		return ErrIntakeConflict
	}
	if err := verifySettlementContinuity(rec, pin, requireContinuity); err != nil {
		return err
	}
	// Recompute deterministic CloseEpoch, FenceID, and SettledHead to prevent any tampering.
	closeEpochSum := sha256.Sum256(append([]byte("garm-dir-intake-close-epoch/v1\x00"),
		[]byte(initialHead.CheckpointSHA256+"\x00"+rec.Target.Original.Digest()+"\x00"+rec.AcceptedDigest)...))
	if hex.EncodeToString(closeEpochSum[:]) != rec.CloseEpoch {
		return ErrIntakeConflict
	}
	wantFence, err := DeterministicFenceID(rec.Target, rec.CloseEpoch)
	if err != nil || wantFence != rec.FenceID {
		return ErrIntakeConflict
	}
	nextCheckpointSum := sha256.Sum256(append([]byte("garm-dir-intake-settled-head/v1\x00"),
		[]byte(initialHead.CheckpointSHA256+"\x00"+rec.FenceID+"\x00"+rec.AcceptedDigest+continuityCheckpointSuffix(rec.ContinuityDigest))...))
	wantHead := writeranchor.Head{
		Epoch:            initialHead.Epoch + 1,
		CheckpointSHA256: hex.EncodeToString(nextCheckpointSum[:]),
	}
	if rec.SettledHead != wantHead {
		return ErrIntakeConflict
	}
	return nil
}

func verifyPendingSettlement(rec SettledRecord, sigHex string, pub ed25519.PublicKey, initialHead writeranchor.Head, pin ContinuityPin, requireContinuity bool) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrIntakeConflict
	}
	if err := verifySettlementRecord(&rec, initialHead, pin, requireContinuity); err != nil {
		return err
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != sigHex {
		return ErrIntakeConflict
	}
	msg, err := pendingSettlementCanonicalBytes(rec)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		return ErrIntakeConflict
	}
	return nil
}

func verifySettlementContinuity(rec *SettledRecord, pin ContinuityPin, required bool) error {
	if rec == nil {
		return ErrIntakeConflict
	}
	if !required {
		return nil
	}
	target := rec.Target
	binding := BindContinuity(target.Original.PreStart.Allocation, target.RunnerID, target.Original.PreStart.NativeName)
	digest, err := pin.verifySettled(rec.Continuity, binding, rec.ClosedAt)
	if err != nil || digest != rec.ContinuityDigest {
		return ErrContinuityBroken
	}
	return nil
}

func continuityCheckpointSuffix(digest string) string {
	if digest == "" {
		return ""
	}
	return "\x00" + digest
}

// JobCompletionVerifier independently confirms via authenticated GitHub
// readback (never an unverified webhook or runner status read) that the exact
// target job/attempt on the original numeric runner ID has completed with no
// other active job for that numeric runner ID.
type JobCompletionVerifier func(ctx context.Context, target admission.GuardedDirDrainTarget) error

// BrokerConfig configures a live host-side mediating intake broker.
type BrokerConfig struct {
	Enrollment      BrokerEnrollment
	StateDir        string
	AnchorPath      string
	AnchorBinding   writeranchor.Binding
	PinnedHead      writeranchor.Head
	Signer          ed25519.PrivateKey
	MediationCA     *MediationCA
	Upstream        http.RoundTripper
	UpstreamBaseURL string // optional override for testing or fixed local upstream gateway
	VerifyJob       JobCompletionVerifier
	LocalObserver   LocalSettlementObserver
	Continuity      ContinuityProvider
	ContinuityPin   ContinuityPin
	SignatureWindow time.Duration

	// test-only persistence & crash-injection hooks; nil in production.
	writeState          func(*os.File, brokerJournalState) error
	afterPendingPersist func() error
	afterAnchorCommit   func() error
}

// Broker implements AuthorityBackend and BrokerCommissioner by mediating stock
// GitHub Actions JIT runner control-plane traffic (CreateSession, GetMessage,
// AcquireJob, CompleteJob) through a single serialized, durable, fail-closed boundary.
//
// Security boundary:
//   - Restricts HTTP CONNECT and HTTP mediation strictly to pinned GitHub
//     Actions runner control-plane hosts and allowlisted control-plane routes;
//     unrecognized requests are denied by default (403).
//   - Requires a narrowly scoped, Name-Constrained per-runner MediationCA for
//     HTTP CONNECT TLS termination (never a blind TCP proxy, never modifies
//     system/production TLS stores).
//   - Requires continuous host-side no-direct-path enforcement across the full
//     runner lifetime when RequireContinuity is enabled; any loss, recreation,
//     gap, or active broker restart permanently holds settlement.
//   - Seals intake durably BEFORE certifying settlement: any new intake request
//     after sealing is rejected locally (403) without contacting GitHub.
//   - Waits for at most one already-in-flight upstream intake call: if a
//     concurrent assignment races the seal, it is durably recorded and must
//     settle with exact identity before CloseAndSettle succeeds; if the
//     upstream call errors or crashes mid-flight, the broker permanently enters
//     BrokerStateAmbiguousHeld.
//   - Requires exact completion identity (no single-assignment fallback),
//     successful durable disk commit, independent authenticated GitHub
//     confirmation, protected guest terminal state corroboration, and crash-safe
//     two-phase settlement against the independent writeranchor before issuing
//     a receipt.
type Broker struct {
	cfg         BrokerConfig
	dir         *os.File
	anchor      *writeranchor.Store
	mediationCA *MediationCA
	upstream    http.RoundTripper
	writeState  func(*os.File, brokerJournalState) error

	mu           sync.Mutex
	state        brokerJournalState
	inFlightDone chan struct{}
	now          func() time.Time
}

// ProvisionBroker explicitly initializes a new durable broker state directory
// and its independent writeranchor store. Fails if state already exists.
func ProvisionBroker(ctx context.Context, stateDir, anchorPath string, binding writeranchor.Binding, enrollment BrokerEnrollment) (writeranchor.Head, error) {
	var zero writeranchor.Head
	if ctx == nil || ctx.Err() != nil {
		return zero, ErrIntakeConflict
	}
	if err := enrollment.Validate(); err != nil {
		return zero, err
	}
	if !filepath.IsAbs(stateDir) || filepath.Clean(stateDir) != stateDir || stateDir == "/" {
		return zero, ErrIntakeConflict
	}
	dir, err := openBrokerDir(stateDir)
	if err != nil {
		return zero, err
	}
	defer dir.Close()
	if _, err := readBrokerFile(dir, "state.json"); !errors.Is(err, os.ErrNotExist) {
		return zero, ErrIntakeConflict
	}
	if err := writeranchor.Initialize(ctx, anchorPath, binding, enrollment.InitialHead); err != nil {
		return zero, ErrIntakeConflict
	}
	initState := BrokerStateOpen
	if enrollment.AllowDynamicCommission && enrollment.RunnerID == 0 {
		initState = BrokerStateUncommissioned
	}
	initial := brokerJournalState{
		Enrollment:      enrollment,
		State:           initState,
		BoundRunnerID:   enrollment.RunnerID,
		BoundRunnerName: enrollment.RunnerName,
	}
	if err := writeBrokerState(dir, initial); err != nil {
		return zero, err
	}
	return enrollment.InitialHead, nil
}

// PreflightBroker performs a strictly read-only check of the provisioned broker
// state and its independent writeranchor store without mutating state.
func PreflightBroker(ctx context.Context, stateDir, anchorPath string, binding writeranchor.Binding, pinned writeranchor.Head) (string, writeranchor.Head, error) {
	if ctx == nil || ctx.Err() != nil {
		return "", writeranchor.Head{}, ErrIntakeAuthorityUnavailable
	}
	anchor, err := writeranchor.Open(ctx, anchorPath, binding, false)
	if err != nil {
		return "", writeranchor.Head{}, ErrIntakeAuthorityUnavailable
	}
	defer anchor.Close()
	pub, err := anchor.Published(ctx)
	if err != nil || (pinned.Epoch != 0 && pub != pinned) {
		return "", writeranchor.Head{}, ErrIntakeConflict
	}
	dir, err := openBrokerDir(stateDir)
	if err != nil {
		return "", writeranchor.Head{}, err
	}
	defer dir.Close()
	st, err := loadBrokerState(dir)
	if err != nil {
		return "", writeranchor.Head{}, err
	}
	if st.InFlight != nil || st.ContinuityBroken {
		return BrokerStateAmbiguousHeld, pub, ErrIntakeConflict
	}
	switch st.State {
	case BrokerStateSettled:
		if st.Settled == nil || st.Settled.SettledHead != pub {
			return st.State, pub, ErrIntakeConflict
		}
	case BrokerStateSettling:
		if st.PendingSettlement == nil || (pub != st.Enrollment.InitialHead && pub != st.PendingSettlement.SettledHead) {
			return st.State, pub, ErrIntakeConflict
		}
	default:
		if st.Enrollment.InitialHead != pub {
			return st.State, pub, ErrIntakeConflict
		}
	}
	return st.State, pub, nil
}

// OpenBroker opens an already-provisioned mediating intake broker.
//   - If a prior run crashed while an upstream intake request was in flight
//     (InFlight != nil), OpenBroker permanently locks BrokerStateAmbiguousHeld.
//   - If RequireContinuity is enabled and the broker restarts while active
//     (open/sealing/sealed after initial open), OpenBroker permanently latches
//     ContinuityBroken and BrokerStateAmbiguousHeld.
//   - If a prior run crashed during two-phase settlement (BrokerStateSettling),
//     OpenBroker verifies the authenticated PendingSettlement against the
//     independent writeranchor head and deterministically promotes to SETTLED
//     when the anchor already advanced, without resetting the anchor.
func OpenBroker(ctx context.Context, cfg BrokerConfig) (*Broker, error) {
	if ctx == nil || ctx.Err() != nil ||
		len(cfg.Signer) != ed25519.PrivateKeySize || cfg.VerifyJob == nil ||
		cfg.PinnedHead.Epoch == 0 || !validHex32(cfg.PinnedHead.CheckpointSHA256) {
		return nil, ErrIntakeAuthorityUnavailable
	}
	if err := cfg.Enrollment.Validate(); err != nil {
		return nil, err
	}
	if cfg.Enrollment.MediationCASHA256 != "" {
		if cfg.MediationCA == nil || cfg.MediationCA.SHA256() != cfg.Enrollment.MediationCASHA256 {
			return nil, ErrIntakeConflict
		}
	}
	brokerPub := cfg.Signer.Public().(ed25519.PublicKey)
	if cfg.Enrollment.RequireContinuity {
		if cfg.Continuity == nil || !cfg.ContinuityPin.Valid() || bytes.Equal(cfg.ContinuityPin.publicKey(), brokerPub) {
			return nil, ErrContinuityBroken
		}
	}
	if cfg.SignatureWindow <= 0 || cfg.SignatureWindow > maxFenceLifetime {
		cfg.SignatureWindow = 5 * time.Second
	}
	anchor, err := writeranchor.Open(ctx, cfg.AnchorPath, cfg.AnchorBinding, true)
	if err != nil {
		return nil, ErrIntakeAuthorityUnavailable
	}
	pub, err := anchor.Published(ctx)
	if err != nil || pub != cfg.PinnedHead {
		_ = anchor.Close()
		return nil, ErrIntakeConflict
	}
	dir, err := openBrokerDir(cfg.StateDir)
	if err != nil {
		_ = anchor.Close()
		return nil, err
	}
	st, err := loadBrokerState(dir)
	if err != nil || !enrollmentsEqual(st.Enrollment, cfg.Enrollment) {
		_ = dir.Close()
		_ = anchor.Close()
		return nil, ErrIntakeConflict
	}
	ws := cfg.writeState
	if ws == nil {
		ws = writeBrokerState
	}

	switch st.State {
	case BrokerStateSettled:
		if verifySettlementRecord(st.Settled, st.Enrollment.InitialHead, cfg.ContinuityPin, st.Enrollment.RequireContinuity) != nil || st.Settled.SettledHead != pub {
			_ = dir.Close()
			_ = anchor.Close()
			return nil, ErrIntakeConflict
		}
	case BrokerStateSettling:
		if st.PendingSettlement == nil ||
			verifyPendingSettlement(*st.PendingSettlement, st.PendingSettlementSig, brokerPub, st.Enrollment.InitialHead, cfg.ContinuityPin, st.Enrollment.RequireContinuity) != nil {
			_ = dir.Close()
			_ = anchor.Close()
			return nil, ErrIntakeConflict
		}
		if pub == st.PendingSettlement.SettledHead {
			// Crash occurred AFTER anchor.Commit (Epoch N+1) and BEFORE
			// state.json recorded SETTLED: deterministically reconcile!
			promoted := cloneBrokerState(st)
			promoted.State = BrokerStateSettled
			promoted.Settled = promoted.PendingSettlement
			promoted.PendingSettlement = nil
			promoted.PendingSettlementSig = ""
			promoted.InFlight = nil
			if err := ws(dir, promoted); err != nil {
				_ = dir.Close()
				_ = anchor.Close()
				return nil, ErrIntakeConflict
			}
			st = promoted
		} else if pub != st.Enrollment.InitialHead {
			_ = dir.Close()
			_ = anchor.Close()
			return nil, ErrIntakeConflict
		}
	default:
		if st.Enrollment.InitialHead != pub {
			_ = dir.Close()
			_ = anchor.Close()
			return nil, ErrIntakeConflict
		}
	}

	// Crash-recovery invariant: an unresolved in-flight upstream intake call
	// across process restart can never be assumed empty. Permanently hold.
	if st.InFlight != nil && st.State != BrokerStateSettled && st.State != BrokerStateSettling {
		next := cloneBrokerState(st)
		next.State = BrokerStateAmbiguousHeld
		next.InFlight = nil
		if err := ws(dir, next); err != nil {
			_ = dir.Close()
			_ = anchor.Close()
			return nil, ErrIntakeConflict
		}
		st = next
	}

	// Continuous enforcement invariant: when RequireContinuity is enabled, a
	// broker restart while active (open/sealing/sealed after initial open) or a
	// previously latched ContinuityBroken permanently holds certification.
	if st.Enrollment.RequireContinuity {
		if st.ContinuityBroken && st.State != BrokerStateSettled && st.State != BrokerStateSettling {
			if st.State != BrokerStateAmbiguousHeld {
				next := cloneBrokerState(st)
				next.State = BrokerStateAmbiguousHeld
				if err := ws(dir, next); err != nil {
					_ = dir.Close()
					_ = anchor.Close()
					return nil, ErrIntakeConflict
				}
				st = next
			}
		} else if st.State == BrokerStateOpen || st.State == BrokerStateSealing || st.State == BrokerStateSealed {
			if st.OpenedCount > 0 {
				next := cloneBrokerState(st)
				next.ContinuityBroken = true
				next.State = BrokerStateAmbiguousHeld
				if err := ws(dir, next); err != nil {
					_ = dir.Close()
					_ = anchor.Close()
					return nil, ErrIntakeConflict
				}
				st = next
			} else {
				rid, rname := boundRunnerFromState(st)
				binding := BindContinuity(st.Enrollment.Allocation, rid, rname)
				env, err := cfg.ContinuityPin.read(ctx, cfg.Continuity, binding, time.Time{})
				if err != nil {
					_ = dir.Close()
					_ = anchor.Close()
					return nil, ErrContinuityBroken
				}
				next := cloneBrokerState(st)
				next.OpenedCount = 1
				next.ContinuityOpening = &env
				if err := ws(dir, next); err != nil {
					_ = dir.Close()
					_ = anchor.Close()
					return nil, ErrIntakeConflict
				}
				st = next
			}
		}
	}

	up := cfg.Upstream
	if up == nil {
		up = &http.Transport{
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 5 * time.Second,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		}
	}
	return &Broker{
		cfg:         cfg,
		dir:         dir,
		anchor:      anchor,
		mediationCA: cfg.MediationCA,
		upstream:    up,
		writeState:  ws,
		state:       st,
		now:         func() time.Time { return time.Now().UTC() },
	}, nil
}

func enrollmentsEqual(a, b BrokerEnrollment) bool {
	ra, err1 := json.Marshal(a)
	rb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(ra, rb)
}

func (b *Broker) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var first error
	if b.dir != nil {
		first = b.dir.Close()
		b.dir = nil
	}
	if b.anchor != nil {
		if err := b.anchor.Close(); err != nil && first == nil {
			first = err
		}
		b.anchor = nil
	}
	return first
}

func (b *Broker) State() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state.State
}

func (b *Broker) AcceptedAssignments() []AcceptedAssignment {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]AcceptedAssignment, len(b.state.Accepted))
	copy(out, b.state.Accepted)
	return out
}

// persistLocked writes next durably to disk BEFORE updating in-memory b.state.
// If persistence fails, b.state is left unmodified so memory never claims
// a commit that did not reach durable storage.
func (b *Broker) persistLocked(next brokerJournalState) error {
	if err := b.writeState(b.dir, next); err != nil {
		return err
	}
	b.state = next
	return nil
}

// classifyRequest maps stock GitHub Actions runner HTTP requests strictly into
// allowlisted control-plane classes. Any unrecognized method/path returns
// "unknown" and is DENIED by default without contacting upstream.
func classifyRequest(method, path string, reqBody []byte) string {
	p := strings.ToLower(strings.TrimSuffix(path, "/"))
	switch {
	// --- Intake calls (serialized & sealed) ---
	// V2 BrokerHttpClient.CreateSessionAsync uses POST /session (singular);
	// V1 TaskAgentHttpClient uses POST /_apis/distributedtask/pools/{pool}/sessions.
	case method == http.MethodPost && (p == "/session" || strings.HasSuffix(p, "/session") || p == "/sessions" || (strings.Contains(p, "/_apis/distributedtask/pools/") && strings.HasSuffix(p, "/sessions"))):
		return "session"
	case method == http.MethodGet && (p == "/message" || strings.HasSuffix(p, "/message")):
		return "poll_v2"
	case method == http.MethodGet && strings.Contains(p, "/_apis/distributedtask/pools/") && strings.HasSuffix(p, "/messages"):
		return "poll_v1"
	case method == http.MethodPost && strings.HasSuffix(p, "/acquirejob"):
		return "acquire_v2"

	// --- Completion calls (exact identity + durable commit) ---
	case method == http.MethodPost && strings.HasSuffix(p, "/completejob"):
		return "complete_v2"
	case method == http.MethodPatch && strings.Contains(p, "/_apis/distributedtask/pools/") && strings.Contains(p, "/jobrequests/"):
		if v1PatchIsCompletion(reqBody) {
			return "complete_v1"
		}
		return "job_renew"

	// --- Allowlisted auxiliary runner lifecycle calls ---
	// V2 BrokerHttpClient.AcknowledgeRunnerRequestAsync uses POST /acknowledge.
	case method == http.MethodPost && (p == "/acknowledge" || strings.HasSuffix(p, "/acknowledge")):
		return "acknowledge_v2"
	case method == http.MethodPost && (p == "/_apis/oauth2/token" || p == "/token" || strings.HasSuffix(p, "/actions/runner-registration")):
		return "auth_token"
	case method == http.MethodGet && (strings.HasSuffix(p, "/_apis/connectiondata") || strings.HasSuffix(p, "/_apis/location")):
		return "connection_data"
	case method == http.MethodDelete && (p == "/session" || strings.HasSuffix(p, "/session") || strings.HasPrefix(p, "/sessions/") || (strings.Contains(p, "/_apis/distributedtask/pools/") && strings.Contains(p, "/sessions/"))):
		return "session_delete"
	case method == http.MethodDelete && (p == "/message" || strings.HasSuffix(p, "/message") || (strings.Contains(p, "/_apis/distributedtask/pools/") && strings.Contains(p, "/messages/"))):
		return "message_delete"
	case method == http.MethodPost && strings.HasSuffix(p, "/renewjob"):
		return "job_renew"
	case (method == http.MethodPost || method == http.MethodPatch) &&
		strings.Contains(p, "/_apis/distributedtask/hubs/") &&
		(strings.Contains(p, "/timelines") || strings.Contains(p, "/logs") || strings.Contains(p, "/steps")):
		return "job_telemetry"

	default:
		return "unknown"
	}
}

func v1PatchIsCompletion(body []byte) bool {
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return false
	}
	return extractJSONString(raw, "result", "finishTime", "finish_time") != ""
}

func isIntakeKind(kind string) bool {
	return kind == "session" || kind == "poll_v2" || kind == "poll_v1" || kind == "acquire_v2"
}

func isCompletionKind(kind string) bool {
	return kind == "complete_v2" || kind == "complete_v1"
}

// ProxyHandler returns the HTTP handler that mediates stock GitHub Actions
// runner control-plane traffic for this single original runner.
//
// Supports BOTH:
//   - HTTP CONNECT <control-plane-host>:443 with narrowly scoped per-runner
//     Name-Constrained TLS termination (how stock .NET Runner.Listener speaks
//     over HTTPS_PROXY + SSL_CERT_FILE), AND
//   - Direct mediated HTTP requests (for loopback/unit tests or reverse-proxy mode).
//
// Never acts as a general-purpose proxy: non-control-plane hosts, non-443
// CONNECT ports, IP literals, SNI mismatches, and unrecognized paths are denied
// by default with 403 Forbidden.
func (b *Broker) ProxyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			b.handleConnectTunnel(w, r)
			return
		}
		b.handleMediatedHTTP(w, r, "")
	})
}

func (b *Broker) handleConnectTunnel(w http.ResponseWriter, r *http.Request) {
	if b.mediationCA == nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || port != "443" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || net.ParseIP(host) != nil || !b.cfg.Enrollment.allowsHost(host) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	b.mu.Lock()
	st := b.state.State
	broken := b.state.ContinuityBroken
	b.mu.Unlock()
	if broken || st == BrokerStateUncommissioned || st == BrokerStateSettling || st == BrokerStateSettled || st == BrokerStateAmbiguousHeld || st == BrokerStateConflictHeld {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	leaf, err := b.mediationCA.MintLeaf(host)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	rawConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer rawConn.Close()

	if _, err := io.WriteString(rawConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != "" && !strings.EqualFold(hello.ServerName, host) {
				return nil, ErrIntakeConflict
			}
			return &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{*leaf},
			}, nil
		},
	}
	tlsConn := tls.Server(rawConn, tlsCfg)
	defer tlsConn.Close()

	_ = tlsConn.SetDeadline(time.Now().Add(75 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	br := bufio.NewReaderSize(tlsConn, 16384)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(70 * time.Second))
		innerReq, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if innerReq.Host != "" {
			reqHost := strings.ToLower(strings.TrimSpace(innerReq.Host))
			if h, _, splitErr := net.SplitHostPort(reqHost); splitErr == nil {
				reqHost = h
			}
			if reqHost != host {
				_ = innerReq.Body.Close()
				_, _ = io.WriteString(tlsConn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				return
			}
		}
		rec := httptest.NewRecorder()
		b.handleMediatedHTTP(rec, innerReq, host)
		_ = innerReq.Body.Close()

		resp := rec.Result()
		resp.Close = innerReq.Close
		_ = tlsConn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if err := resp.Write(tlsConn); err != nil {
			_ = resp.Body.Close()
			return
		}
		_ = resp.Body.Close()
		if innerReq.Close {
			return
		}
	}
}

func (b *Broker) handleMediatedHTTP(w http.ResponseWriter, r *http.Request, tunnelHost string) {
	targetURL, err := b.resolveUpstreamURL(r, tunnelHost)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	reqBody, err := io.ReadAll(io.LimitReader(r.Body, maxBrokerRequestBytes+1))
	if err != nil || len(reqBody) > maxBrokerRequestBytes {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	kind := classifyRequest(r.Method, targetURL.Path, reqBody)
	if kind == "unknown" {
		// Deny unrecognized control-plane requests by default without touching upstream!
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if isIntakeKind(kind) {
		b.handleIntakeRequest(w, r, targetURL, kind, reqBody)
		return
	}
	if isCompletionKind(kind) {
		b.handleCompletionRequest(w, r, targetURL, kind, reqBody)
		return
	}
	b.handleAuxiliaryControlPlaneRequest(w, r, targetURL, kind, reqBody)
}

func (b *Broker) resolveUpstreamURL(r *http.Request, tunnelHost string) (*url.URL, error) {
	host := tunnelHost
	if host == "" {
		host = r.Header.Get("X-Upstream-Host")
	}
	if host == "" {
		host = r.URL.Host
	}
	if host == "" {
		host = r.Host
	}
	if b.cfg.UpstreamBaseURL != "" {
		base, err := url.Parse(b.cfg.UpstreamBaseURL)
		if err != nil || base.Host == "" {
			return nil, ErrIntakeConflict
		}
		if host != "" && host != base.Host && !b.cfg.Enrollment.allowsHost(host) {
			return nil, ErrIntakeConflict
		}
		out := *base
		out.Path = r.URL.Path
		out.RawQuery = r.URL.RawQuery
		return &out, nil
	}
	if host == "" || !b.cfg.Enrollment.allowsHost(host) {
		return nil, ErrIntakeConflict
	}
	return &url.URL{
		Scheme:   "https",
		Host:     host,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
	}, nil
}

func (b *Broker) handleIntakeRequest(w http.ResponseWriter, r *http.Request, targetURL *url.URL, kind string, reqBody []byte) {
	// Extract requested jobMessageId / runner_request_id for acquire_v2 before taking the gate.
	var acquireMsgID string
	if kind == "acquire_v2" {
		var raw map[string]json.RawMessage
		if json.Unmarshal(reqBody, &raw) == nil {
			acquireMsgID = extractJSONString(raw, "jobMessageId", "runner_request_id", "runnerRequestId")
		}
	}
	// Enforce exact pinned runnerVersion query parameter on V2 broker poll.
	if kind == "poll_v2" {
		if qv := strings.TrimSpace(targetURL.Query().Get("runnerVersion")); qv != "" && qv != b.cfg.Enrollment.RunnerRelease {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	// If session creation body names an agentId or version, enforce exact
	// numeric RunnerID AND exact pinned RunnerRelease!
	b.mu.Lock()
	boundID, _ := boundRunnerFromState(b.state)
	b.mu.Unlock()
	if kind == "session" && len(reqBody) > 0 {
		var sess struct {
			Agent struct {
				ID      int64  `json:"id"`
				Version string `json:"version"`
			} `json:"agent"`
		}
		if json.Unmarshal(reqBody, &sess) == nil {
			if sess.Agent.ID != 0 && (boundID <= 0 || sess.Agent.ID != boundID) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if v := strings.TrimSpace(sess.Agent.Version); v != "" && v != b.cfg.Enrollment.RunnerRelease {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
	}

	b.mu.Lock()
	if b.state.ContinuityBroken {
		b.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	// Check whether this is the matching acquire_v2 for an already-notified
	// concurrent V2 job offer (e.g., an in-flight GET /message completed while
	// sealing). Any other intake call when state != open is rejected locally.
	matchingPendingAcquire := kind == "acquire_v2" &&
		(b.state.State == BrokerStateOpen || b.state.State == BrokerStateSealing || b.state.State == BrokerStateSealed) &&
		len(b.state.Accepted) == 1 && !b.state.Accepted[0].Acquired &&
		acquireMsgID != "" && (b.state.Accepted[0].RunnerRequestID == acquireMsgID || b.state.Accepted[0].MessageID == acquireMsgID)

	if b.state.State != BrokerStateOpen && !matchingPendingAcquire {
		// Intake is sealing, sealed, settled, or held: reject locally BEFORE touching GitHub!
		b.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if b.state.InFlight != nil {
		// Strictly serialize intake calls (at most one in-flight call at a time).
		b.mu.Unlock()
		w.WriteHeader(http.StatusConflict)
		return
	}
	// Ephemeral JIT runner: once one assignment is accepted, block any second poll
	// or unrelated acquire locally. Permit acquire_v2 ONLY for the already-notified
	// RunnerRequestID that has not yet been acquired.
	if len(b.state.Accepted) >= 1 && !matchingPendingAcquire {
		b.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	callID, err := randomChallenge()
	if err != nil {
		b.mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	next := cloneBrokerState(b.state)
	next.InFlight = &InFlightIntake{ID: callID, Kind: kind, StartedAt: b.now()}
	doneCh := make(chan struct{})
	if err := b.persistLocked(next); err != nil {
		close(doneCh)
		b.mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	b.inFlightDone = doneCh
	b.mu.Unlock()

	// Forward upstream using a bounded independent context so sealing does NOT
	// blindly sever an already-sent request on the wire.
	upCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	upReq, err := http.NewRequestWithContext(upCtx, r.Method, targetURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		b.markAmbiguousAndRelease(doneCh)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	copyHeaders(upReq.Header, r.Header)

	resp, err := b.upstream.RoundTrip(upReq)
	if err != nil {
		// Lost upstream reply / transport reset while intake call was in flight:
		// permanently hold as ambiguous!
		b.markAmbiguousAndRelease(doneCh)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamRespBytes+1))
	if readErr != nil || len(respBody) > maxUpstreamRespBytes {
		b.markAmbiguousAndRelease(doneCh)
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	b.mu.Lock()
	var persistErr error
	nextAfter := cloneBrokerState(b.state)
	switch {
	case resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusAccepted ||
		(kind == "acquire_v2" && resp.StatusCode == http.StatusConflict):
		// Upstream explicitly confirmed no new job was acquired on this call.
		// Note: an already-recorded poll_v2 offer is NEVER cleared on 409/204;
		// it remains held pending reconciliation.
		nextAfter.InFlight = nil
		persistErr = b.persistLocked(nextAfter)
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		if kind == "session" {
			nextAfter.InFlight = nil
			persistErr = b.persistLocked(nextAfter)
		} else {
			if err := b.applyUpstreamIntakeResponse(&nextAfter, kind, acquireMsgID, resp.Header, respBody); err != nil {
				amb := cloneBrokerState(b.state)
				amb.State = BrokerStateAmbiguousHeld
				amb.InFlight = nil
				if pErr := b.persistLocked(amb); pErr != nil {
					b.state.State = BrokerStateAmbiguousHeld
					b.state.InFlight = nil
				}
				persistErr = err
			} else {
				nextAfter.InFlight = nil
				persistErr = b.persistLocked(nextAfter)
			}
		}
	default:
		// Any unexpected status during an intake poll/acquire is ambiguous; fail closed!
		amb := cloneBrokerState(b.state)
		amb.State = BrokerStateAmbiguousHeld
		amb.InFlight = nil
		if pErr := b.persistLocked(amb); pErr != nil {
			b.state.State = BrokerStateAmbiguousHeld
			b.state.InFlight = nil
		}
		persistErr = ErrIntakeConflict
	}
	if persistErr != nil && b.state.State != BrokerStateAmbiguousHeld && b.state.State != BrokerStateConflictHeld {
		// Persistence failed while finalizing an upstream intake response ->
		// fail closed as ambiguous in memory too and do NOT forward to runner!
		b.state.State = BrokerStateAmbiguousHeld
		b.state.InFlight = nil
	}
	b.inFlightDone = nil
	close(doneCh)
	b.mu.Unlock()

	if persistErr != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (b *Broker) markAmbiguousAndRelease(doneCh chan struct{}) {
	b.mu.Lock()
	amb := cloneBrokerState(b.state)
	amb.State = BrokerStateAmbiguousHeld
	amb.InFlight = nil
	if b.persistLocked(amb) != nil {
		b.state.State = BrokerStateAmbiguousHeld
		b.state.InFlight = nil
	}
	b.inFlightDone = nil
	close(doneCh)
	b.mu.Unlock()
}

// applyUpstreamIntakeResponse parses a 2xx intake response from GitHub into
// next BEFORE it is persisted and BEFORE the response is delivered to the runner.
// Unknown or unparseable non-empty payloads fail closed into BrokerStateAmbiguousHeld.
func (b *Broker) applyUpstreamIntakeResponse(next *brokerJournalState, kind, acquireMsgID string, hdr http.Header, body []byte) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || string(trimmed) == "{}" || string(trimmed) == "null" {
		if kind == "acquire_v2" {
			return ErrIntakeConflict // 200 OK acquirejob must carry a job payload
		}
		return nil // empty poll response
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(trimmed, &raw) != nil {
		return ErrIntakeConflict
	}
	now := b.now()
	switch kind {
	case "poll_v2":
		msgType := strings.ToLower(extractJSONString(raw, "messageType", "message_type"))
		if msgType == "jobcancellation" || msgType == "brokermigration" || msgType == "runnerrefresh" {
			return nil
		}
		reqID := extractJSONString(raw, "runner_request_id", "runnerRequestId", "jobMessageId")
		msgID := extractJSONString(raw, "id", "jobMessageId")
		if innerStr := extractJSONString(raw, "body"); innerStr != "" {
			var inner map[string]json.RawMessage
			if json.Unmarshal([]byte(innerStr), &inner) == nil {
				if reqID == "" {
					reqID = extractJSONString(inner, "runner_request_id", "runnerRequestId", "jobMessageId")
				}
				if msgID == "" {
					msgID = extractJSONString(inner, "id", "jobMessageId")
				}
			}
		}
		if reqID == "" && msgID == "" {
			return ErrIntakeConflict
		}
		if reqID == "" {
			reqID = msgID
		}
		if msgID == "" {
			msgID = reqID
		}
		for i := range next.Accepted {
			if next.Accepted[i].RunnerRequestID == reqID || next.Accepted[i].MessageID == msgID {
				return nil
			}
		}
		next.Accepted = append(next.Accepted, AcceptedAssignment{
			MessageID:       msgID,
			RunnerRequestID: reqID,
			Acquired:        false,
			ObservedAt:      now,
		})
		return nil

	case "poll_v1":
		msgType := strings.ToLower(extractJSONString(raw, "messageType", "message_type"))
		if msgType == "jobcancellation" || msgType == "brokermigration" || msgType == "agentrefresh" {
			return nil
		}
		if msgType != "" && msgType != "pipelineagentjobrequest" && msgType != "runnerjobrequest" {
			return ErrIntakeConflict
		}
		a := extractAssignmentFields(raw, hdr)
		if (a.PlanID == "" && a.JobGUID == "" && a.RunnerRequestID == "") ||
			a.RepositoryID <= 0 || a.RunID <= 0 || a.RunAttempt <= 0 || a.JobID <= 0 {
			return ErrIntakeConflict
		}
		a.Acquired = true
		a.ObservedAt = now
		next.Accepted = append(next.Accepted, a)
		return nil

	case "acquire_v2":
		a := extractAssignmentFields(raw, hdr)
		if acquireMsgID != "" && a.MessageID == "" {
			a.MessageID = acquireMsgID
		}
		if acquireMsgID != "" && a.RunnerRequestID == "" {
			a.RunnerRequestID = acquireMsgID
		}
		if (a.PlanID == "" && a.JobGUID == "" && a.RunnerRequestID == "") ||
			a.RepositoryID <= 0 || a.RunID <= 0 || a.RunAttempt <= 0 || a.JobID <= 0 {
			return ErrIntakeConflict
		}
		a.Acquired = true
		a.ObservedAt = now
		for i := range next.Accepted {
			if (next.Accepted[i].RunnerRequestID != "" && (next.Accepted[i].RunnerRequestID == a.RunnerRequestID || next.Accepted[i].RunnerRequestID == acquireMsgID)) ||
				(next.Accepted[i].MessageID != "" && (next.Accepted[i].MessageID == a.MessageID || next.Accepted[i].MessageID == acquireMsgID)) {
				existing := &next.Accepted[i]
				if a.MessageID != "" && existing.MessageID == "" {
					existing.MessageID = a.MessageID
				}
				if a.PlanID != "" {
					existing.PlanID = a.PlanID
				}
				if a.JobGUID != "" {
					existing.JobGUID = a.JobGUID
				}
				if a.RepositoryID != 0 {
					existing.RepositoryID = a.RepositoryID
				}
				if a.WorkflowID != 0 {
					existing.WorkflowID = a.WorkflowID
				}
				if a.RunID != 0 {
					existing.RunID = a.RunID
				}
				if a.RunAttempt != 0 {
					existing.RunAttempt = a.RunAttempt
				}
				if a.JobID != 0 {
					existing.JobID = a.JobID
				}
				existing.Acquired = true
				return nil
			}
		}
		next.Accepted = append(next.Accepted, a)
		return nil
	}
	return ErrIntakeConflict
}

type completionIdentity struct {
	PlanID          string
	JobGUID         string
	RunnerRequestID string
	RunnerID        int64
	RepositoryID    int64
	WorkflowID      int64
	RunID           int64
	RunAttempt      int64
	JobID           int64
}

func extractCompletionIdentity(path string, reqBody []byte) completionIdentity {
	var c completionIdentity
	var body map[string]json.RawMessage
	if json.Unmarshal(reqBody, &body) == nil && body != nil {
		c.PlanID = extractJSONString(body, "planId", "plan_id")
		c.JobGUID = extractJSONString(body, "jobId", "job_id")
		c.RunnerRequestID = extractJSONString(body, "runner_request_id", "runnerRequestId", "jobMessageId", "requestId")
		c.RunnerID = extractJSONInt64(body, "runner_id", "runnerId", "agentId", "agent_id")
		c.RepositoryID = extractJSONInt64(body, "repository_id", "repositoryId")
		c.WorkflowID = extractJSONInt64(body, "workflow_id", "workflowId")
		c.RunID = extractJSONInt64(body, "run_id", "runId")
		c.RunAttempt = extractJSONInt64(body, "run_attempt", "runAttempt")
		c.JobID = extractJSONInt64(body, "github_job_id", "check_run_id")
		for _, nestedKey := range []string{"plan", "agent", "runner", "variables"} {
			for mk, mv := range body {
				if !strings.EqualFold(mk, nestedKey) {
					continue
				}
				var inner map[string]json.RawMessage
				if json.Unmarshal(mv, &inner) != nil || inner == nil {
					continue
				}
				if c.PlanID == "" {
					c.PlanID = extractJSONString(inner, "planId", "plan_id")
				}
				if c.JobGUID == "" {
					c.JobGUID = extractJSONString(inner, "jobId", "job_id")
				}
				if c.RunnerID == 0 && (nestedKey == "agent" || nestedKey == "runner") {
					c.RunnerID = extractJSONInt64(inner, "id", "runner_id", "agentId")
				}
				if c.RepositoryID == 0 {
					c.RepositoryID = extractJSONInt64(inner, "repository_id", "github.repository_id")
				}
				if c.WorkflowID == 0 {
					c.WorkflowID = extractJSONInt64(inner, "workflow_id", "github.workflow_id")
				}
				if c.RunID == 0 {
					c.RunID = extractJSONInt64(inner, "run_id", "github.run_id")
				}
				if c.RunAttempt == 0 {
					c.RunAttempt = extractJSONInt64(inner, "run_attempt", "github.run_attempt")
				}
				if c.JobID == 0 {
					c.JobID = extractJSONInt64(inner, "github_job_id", "check_run_id")
				}
			}
		}
	}
	// For V1 PATCH /_apis/distributedtask/pools/{pool}/jobrequests/{requestId}, extract path requestId if body omitted it.
	if c.RunnerRequestID == "" {
		lower := strings.ToLower(strings.TrimSuffix(path, "/"))
		if idx := strings.Index(lower, "/jobrequests/"); idx >= 0 {
			rest := strings.TrimPrefix(path[idx+len("/jobrequests/"):], "/")
			if slash := strings.Index(rest, "/"); slash >= 0 {
				rest = rest[:slash]
			}
			c.RunnerRequestID = strings.TrimSpace(rest)
		}
	}
	return c
}

// matchCompletionIdentity strictly verifies that a completion request matches
// the exact recorded AcceptedAssignment with ZERO single-assignment fallback.
// Returns (matchKey, conflict, ok).
func matchCompletionIdentity(a AcceptedAssignment, c completionIdentity) (string, bool, bool) {
	if !a.Acquired {
		return "", false, false
	}
	// Any conflicting explicit coordinate is a hard conflict!
	if c.PlanID != "" && a.PlanID != "" && c.PlanID != a.PlanID {
		return "", true, false
	}
	if c.JobGUID != "" && a.JobGUID != "" && c.JobGUID != a.JobGUID {
		return "", true, false
	}
	if c.RunnerRequestID != "" && a.RunnerRequestID != "" && c.RunnerRequestID != a.RunnerRequestID {
		return "", true, false
	}
	if c.RepositoryID != 0 && a.RepositoryID != 0 && c.RepositoryID != a.RepositoryID {
		return "", true, false
	}
	if c.WorkflowID != 0 && a.WorkflowID != 0 && c.WorkflowID != a.WorkflowID {
		return "", true, false
	}
	if c.RunID != 0 && a.RunID != 0 && c.RunID != a.RunID {
		return "", true, false
	}
	if c.RunAttempt != 0 && a.RunAttempt != 0 && c.RunAttempt != a.RunAttempt {
		return "", true, false
	}
	if c.JobID != 0 && a.JobID != 0 && c.JobID != a.JobID {
		return "", true, false
	}
	// Require at least one explicit positive correlation key match — NO fallback!
	switch {
	case c.PlanID != "" && a.PlanID != "" && c.PlanID == a.PlanID:
		return "plan_id:" + c.PlanID, false, true
	case c.JobGUID != "" && a.JobGUID != "" && c.JobGUID == a.JobGUID:
		return "job_guid:" + c.JobGUID, false, true
	case c.RunnerRequestID != "" && a.RunnerRequestID != "" && c.RunnerRequestID == a.RunnerRequestID:
		return "runner_request_id:" + c.RunnerRequestID, false, true
	default:
		return "", false, false
	}
}

func (b *Broker) handleCompletionRequest(w http.ResponseWriter, r *http.Request, targetURL *url.URL, kind string, reqBody []byte) {
	comp := extractCompletionIdentity(targetURL.Path, reqBody)

	b.mu.Lock()
	st := b.state.State
	boundID, _ := boundRunnerFromState(b.state)
	if b.state.ContinuityBroken || st == BrokerStateUncommissioned || st == BrokerStateSettling || st == BrokerStateSettled || st == BrokerStateAmbiguousHeld || st == BrokerStateConflictHeld {
		b.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if comp.RunnerID != 0 && (boundID <= 0 || comp.RunnerID != boundID) {
		conf := cloneBrokerState(b.state)
		conf.State = BrokerStateConflictHeld
		if b.persistLocked(conf) != nil {
			b.state.State = BrokerStateConflictHeld
		}
		b.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if len(b.state.Accepted) != 1 {
		b.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	matchKey, conflict, ok := matchCompletionIdentity(b.state.Accepted[0], comp)
	if conflict {
		conf := cloneBrokerState(b.state)
		conf.State = BrokerStateConflictHeld
		if b.persistLocked(conf) != nil {
			b.state.State = BrokerStateConflictHeld
		}
		b.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if !ok {
		// Missing or unmatched completion identity: reject without fallback!
		b.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	b.mu.Unlock()

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	copyHeaders(upReq.Header, r.Header)
	resp, err := b.upstream.RoundTrip(upReq)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamRespBytes+1))
	if err != nil || len(respBody) > maxUpstreamRespBytes {
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		b.mu.Lock()
		if len(b.state.Accepted) != 1 || b.state.State == BrokerStateConflictHeld || b.state.State == BrokerStateAmbiguousHeld {
			b.mu.Unlock()
			w.WriteHeader(http.StatusConflict)
			return
		}
		next := cloneBrokerState(b.state)
		next.Accepted[0].BrokerCompleteObserved = true
		next.Accepted[0].CompletionCommitted = true
		next.Accepted[0].CompletionMatchKey = matchKey
		next.Accepted[0].CompletedAt = b.now()
		if err := b.persistLocked(next); err != nil {
			// Durable commit failed: do NOT update in-memory state and fail closed!
			b.mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		b.mu.Unlock()
	}

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (b *Broker) handleAuxiliaryControlPlaneRequest(w http.ResponseWriter, r *http.Request, targetURL *url.URL, kind string, reqBody []byte) {
	if kind == "acknowledge_v2" {
		if qv := strings.TrimSpace(targetURL.Query().Get("runnerVersion")); qv != "" && qv != b.cfg.Enrollment.RunnerRelease {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	b.mu.Lock()
	st := b.state.State
	broken := b.state.ContinuityBroken
	hasAccepted := len(b.state.Accepted) == 1
	var only AcceptedAssignment
	if hasAccepted {
		only = b.state.Accepted[0]
	}
	b.mu.Unlock()
	if broken || st == BrokerStateUncommissioned || st == BrokerStateSettling || st == BrokerStateSettled || st == BrokerStateAmbiguousHeld || st == BrokerStateConflictHeld {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if kind == "acknowledge_v2" {
		// POST /acknowledge (v2.338.2 BrokerHttpClient.AcknowledgeRunnerRequestAsync)
		// MUST reference the exact already-accepted RunnerRequestID or MessageID!
		var raw map[string]json.RawMessage
		if !hasAccepted || json.Unmarshal(reqBody, &raw) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ackID := extractJSONString(raw, "runnerRequestId", "runner_request_id")
		if ackID == "" || (ackID != only.RunnerRequestID && ackID != only.MessageID) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	if (kind == "job_renew" || kind == "job_telemetry") && (!hasAccepted || !only.Acquired) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if kind == "job_renew" && strings.HasSuffix(strings.ToLower(strings.TrimSuffix(targetURL.Path, "/")), "/renewjob") {
		comp := extractCompletionIdentity(targetURL.Path, reqBody)
		if _, _, ok := matchCompletionIdentity(only, comp); !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	copyHeaders(upReq.Header, r.Header)
	resp, err := b.upstream.RoundTrip(upReq)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamRespBytes+1))
	if err != nil || len(respBody) > maxUpstreamRespBytes {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func extractJSONString(m map[string]json.RawMessage, keys ...string) string {
	for _, k := range keys {
		for mk, mv := range m {
			if strings.EqualFold(mk, k) {
				var s string
				if json.Unmarshal(mv, &s) == nil {
					return strings.TrimSpace(s)
				}
				var n int64
				if json.Unmarshal(mv, &n) == nil && n != 0 {
					return strconv.FormatInt(n, 10)
				}
			}
		}
	}
	return ""
}

func extractJSONInt64(m map[string]json.RawMessage, keys ...string) int64 {
	for _, k := range keys {
		for mk, mv := range m {
			if strings.EqualFold(mk, k) {
				if n := parseJSONInt64Value(mv); n > 0 {
					return n
				}
			}
		}
	}
	return 0
}

// parseJSONInt64Value parses a positive int64 from a JSON number, JSON string,
// or stock actions/runner .NET VariableValue object {"value":"123","isSecret":false}.
func parseJSONInt64Value(mv json.RawMessage) int64 {
	var n int64
	if json.Unmarshal(mv, &n) == nil && n > 0 {
		return n
	}
	var s string
	if json.Unmarshal(mv, &s) == nil {
		if parsed, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil && parsed > 0 {
			return parsed
		}
	}
	var varVal struct {
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(mv, &varVal) == nil && len(varVal.Value) > 0 {
		var vn int64
		if json.Unmarshal(varVal.Value, &vn) == nil && vn > 0 {
			return vn
		}
		var vs string
		if json.Unmarshal(varVal.Value, &vs) == nil {
			if parsed, err := strconv.ParseInt(strings.TrimSpace(vs), 10, 64); err == nil && parsed > 0 {
				return parsed
			}
		}
	}
	return 0
}

func extractAssignmentFields(raw map[string]json.RawMessage, hdr http.Header) AcceptedAssignment {
	var a AcceptedAssignment
	a.MessageID = extractJSONString(raw, "id", "jobMessageId")
	a.RunnerRequestID = extractJSONString(raw, "runner_request_id", "runnerRequestId", "jobMessageId", "requestId", "messageId")
	a.PlanID = strings.TrimSpace(hdr.Get("x-plan-id"))
	if a.PlanID == "" {
		a.PlanID = extractJSONString(raw, "planId", "plan_id")
	}
	a.JobGUID = extractJSONString(raw, "jobId", "job_id")
	a.RepositoryID = extractJSONInt64(raw, "repository_id", "repositoryId")
	a.WorkflowID = extractJSONInt64(raw, "workflow_id", "workflowId")
	a.RunID = extractJSONInt64(raw, "run_id", "runId")
	a.RunAttempt = extractJSONInt64(raw, "run_attempt", "runAttempt")
	a.JobID = extractJSONInt64(raw, "github_job_id", "check_run_id")

	for _, nestedKey := range []string{"plan", "variables", "body"} {
		for mk, mv := range raw {
			if !strings.EqualFold(mk, nestedKey) {
				continue
			}
			var inner map[string]json.RawMessage
			var asStr string
			if json.Unmarshal(mv, &asStr) == nil && asStr != "" {
				_ = json.Unmarshal([]byte(asStr), &inner)
			} else {
				_ = json.Unmarshal(mv, &inner)
			}
			if inner == nil {
				continue
			}
			if a.PlanID == "" {
				a.PlanID = extractJSONString(inner, "planId", "plan_id")
			}
			if a.JobGUID == "" {
				a.JobGUID = extractJSONString(inner, "jobId", "job_id")
			}
			if a.MessageID == "" {
				a.MessageID = extractJSONString(inner, "id", "jobMessageId")
			}
			if a.RunnerRequestID == "" {
				a.RunnerRequestID = extractJSONString(inner, "runner_request_id", "runnerRequestId", "jobMessageId", "requestId")
			}
			if a.RepositoryID == 0 {
				a.RepositoryID = extractJSONInt64(inner, "repository_id", "github.repository_id", "system.github.repository_id")
			}
			if a.WorkflowID == 0 {
				a.WorkflowID = extractJSONInt64(inner, "workflow_id", "github.workflow_id", "system.github.workflow_id")
			}
			if a.RunID == 0 {
				a.RunID = extractJSONInt64(inner, "run_id", "github.run_id", "system.github.run_id")
			}
			if a.RunAttempt == 0 {
				a.RunAttempt = extractJSONInt64(inner, "run_attempt", "github.run_attempt", "system.github.run_attempt")
			}
			if a.JobID == 0 {
				a.JobID = extractJSONInt64(inner, "check_run_id", "github_job_id", "github.check_run_id", "system.github.check_run_id")
			}
		}
	}
	// Also inspect stock actions/runner AgentJobRequestMessage.contextData.github.d
	// (DictionaryContextData serialized as [{"k":"run_id","v":{"t":0,"s":"50"}}, ...]).
	for mk, mv := range raw {
		if !strings.EqualFold(mk, "contextData") {
			continue
		}
		var ctxMap map[string]json.RawMessage
		if json.Unmarshal(mv, &ctxMap) != nil {
			continue
		}
		for ck, cv := range ctxMap {
			if !strings.EqualFold(ck, "github") {
				continue
			}
			var dict struct {
				D []struct {
					K string `json:"k"`
					V struct {
						S string `json:"s"`
						N int64  `json:"n"`
					} `json:"v"`
				} `json:"d"`
			}
			if json.Unmarshal(cv, &dict) != nil {
				continue
			}
			for _, item := range dict.D {
				val := item.V.N
				if val <= 0 && item.V.S != "" {
					if parsed, err := strconv.ParseInt(strings.TrimSpace(item.V.S), 10, 64); err == nil && parsed > 0 {
						val = parsed
					}
				}
				if val <= 0 {
					continue
				}
				switch strings.ToLower(item.K) {
				case "repository_id":
					if a.RepositoryID == 0 {
						a.RepositoryID = val
					}
				case "workflow_id":
					if a.WorkflowID == 0 {
						a.WorkflowID = val
					}
				case "run_id":
					if a.RunID == 0 {
						a.RunID = val
					}
				case "run_attempt":
					if a.RunAttempt == 0 {
						a.RunAttempt = val
					}
				case "check_run_id", "job_id":
					if a.JobID == 0 {
						a.JobID = val
					}
				}
			}
		}
	}
	return a
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Keep-Alive") ||
			strings.EqualFold(k, "Transfer-Encoding") || strings.EqualFold(k, "Proxy-Connection") ||
			strings.EqualFold(k, "Proxy-Authorization") || strings.EqualFold(k, "X-Upstream-Host") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func (b *Broker) targetMatchesEnrollment(target admission.GuardedDirDrainTarget) bool {
	b.mu.Lock()
	rid, rname := boundRunnerFromState(b.state)
	b.mu.Unlock()
	return validDrainTarget(target) &&
		rid > 0 && rname != "" &&
		target.Original.PreStart.Allocation == b.cfg.Enrollment.Allocation &&
		target.RunnerID == rid &&
		target.Original.PreStart.NativeName == rname &&
		b.cfg.Enrollment.allowsRepository(target.Job.Attempt.RepositoryID) &&
		b.cfg.Enrollment.allowsWorkflow(target.Job.Attempt.WorkflowID)
}

// Commission implements BrokerCommissioner. It binds an allocation-scoped
// broker BEFORE START to the exact authenticated numeric GitHub runner ID,
// runner name, owner generation, writer generation, and controlled workflow
// scope, returning an Ed25519-signed CommissionReceipt carrying the bound
// guest ControlPlaneMediation manifest and per-runner Name-Constrained CA PEM.
// Replaying the exact same CommissionRequest recovers a lost ACK idempotently;
// any conflicting runner or generation fails closed with ErrIntakeConflict.
func (b *Broker) Commission(ctx context.Context, req CommissionRequest) (CommissionReceipt, error) {
	if ctx == nil || ctx.Err() != nil {
		return CommissionReceipt{}, ErrIntakeAuthorityUnavailable
	}
	if !req.Valid() ||
		req.Allocation != b.cfg.Enrollment.Allocation ||
		req.RunnerRelease != b.cfg.Enrollment.RunnerRelease ||
		req.RunnerArch != b.cfg.Enrollment.RunnerArch ||
		req.WorkflowLane != b.cfg.Enrollment.WorkflowLane ||
		!slices.Equal(req.AllowedWorkflowIDs, b.cfg.Enrollment.AllowedWorkflowIDs) ||
		!b.cfg.Enrollment.allowsRepository(req.RepositoryNumericID) ||
		(len(b.cfg.Enrollment.AllowedRepositoryIDs) > 0 && !slices.Equal(req.AllowedRepositoryIDs, b.cfg.Enrollment.AllowedRepositoryIDs)) {
		return CommissionReceipt{}, ErrIntakeConflict
	}
	if b.mediationCA == nil {
		return CommissionReceipt{}, ErrIntakeConflict
	}
	proxyURL := b.cfg.Enrollment.resolvedProxyURL()
	if proxyURL == "" {
		return CommissionReceipt{}, ErrIntakeConflict
	}
	brokerPub := b.cfg.Signer.Public().(ed25519.PublicKey)

	b.mu.Lock()
	if b.state.Commissioned != nil {
		existing := *b.state.Commissioned
		b.mu.Unlock()
		if VerifyCommissionReceipt(existing, brokerPub, req) == nil {
			return existing, nil
		}
		return CommissionReceipt{}, ErrIntakeConflict
	}
	if b.state.ContinuityBroken ||
		b.state.State == BrokerStateAmbiguousHeld ||
		b.state.State == BrokerStateConflictHeld ||
		b.state.State == BrokerStateSettling ||
		b.state.State == BrokerStateSettled ||
		b.state.State == BrokerStateSealing ||
		b.state.State == BrokerStateSealed {
		b.mu.Unlock()
		return CommissionReceipt{}, ErrIntakeConflict
	}
	if b.state.State != BrokerStateUncommissioned {
		// Allow commissioning a statically bound open broker ONLY for the exact
		// same pre-bound runner before any assignment is accepted.
		rid, rname := boundRunnerFromState(b.state)
		if b.state.State != BrokerStateOpen || len(b.state.Accepted) > 0 || rid != req.RunnerID || rname != req.RunnerName {
			b.mu.Unlock()
			return CommissionReceipt{}, ErrIntakeConflict
		}
	}
	b.mu.Unlock()

	var opening *ContinuityEnvelope
	if b.cfg.Enrollment.RequireContinuity {
		binding := BindContinuity(b.cfg.Enrollment.Allocation, req.RunnerID, req.RunnerName)
		env, err := b.cfg.ContinuityPin.read(ctx, b.cfg.Continuity, binding, time.Time{})
		if err != nil {
			return CommissionReceipt{}, fmt.Errorf("%w: %w", ErrIntakeConflict, ErrContinuityBroken)
		}
		opening = &env
	}

	hosts := slices.Clone(b.cfg.Enrollment.AllowedUpstreamHosts)
	slices.Sort(hosts)
	mediation := protectedboot.ControlPlaneMediation{
		ProxyURL:            proxyURL,
		CAPath:              protectedboot.ControlPlaneCAPath,
		CASHA256:            b.mediationCA.SHA256(),
		CAPEM:               string(b.mediationCA.CertPEM()),
		ProtocolProfile:     b.cfg.Enrollment.ProtocolProfile,
		RunnerArch:          b.cfg.Enrollment.RunnerArch,
		RunnerArchiveSHA256: b.cfg.Enrollment.RunnerArchiveSHA256,
		WorkflowLane:        b.cfg.Enrollment.WorkflowLane,
		AllowedWorkflowIDs:  slices.Clone(b.cfg.Enrollment.AllowedWorkflowIDs),
		ControlPlaneHosts:   hosts,
		NoProxy:             "localhost,127.0.0.1",
	}
	if err := protectedboot.ValidateMediation(&mediation, b.cfg.Enrollment.RunnerRelease); err != nil {
		return CommissionReceipt{}, err
	}
	stmt := CommissionStatement{
		Version:          CommissionReceiptVersion,
		BrokerID:         deterministicBrokerID(brokerPub, b.cfg.Enrollment.Allocation.Digest(), b.cfg.AnchorBinding.Authority, b.cfg.AnchorBinding.Scope),
		AllocationSHA256: b.cfg.Enrollment.Allocation.Digest(),
		RequestKey:       req.RequestKey,
		RunnerID:         req.RunnerID,
		RunnerName:       req.RunnerName,
		OwnerIncarnation: req.OwnerIncarnation,
		OwnerScopeSHA256: req.OwnerScopeSHA256,
		WriterGeneration: req.WriterGeneration,
		Mediation:        mediation,
		CommissionedAt:   b.now(),
		Continuity:       opening,
	}
	rcpt, err := SignCommissionStatement(stmt, b.cfg.Signer)
	if err != nil {
		return CommissionReceipt{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state.Commissioned != nil {
		if VerifyCommissionReceipt(*b.state.Commissioned, brokerPub, req) == nil {
			return *b.state.Commissioned, nil
		}
		return CommissionReceipt{}, ErrIntakeConflict
	}
	if b.state.ContinuityBroken || (b.state.State != BrokerStateUncommissioned && b.state.State != BrokerStateOpen) {
		return CommissionReceipt{}, ErrIntakeConflict
	}
	next := cloneBrokerState(b.state)
	next.State = BrokerStateOpen
	next.BoundRunnerID = req.RunnerID
	next.BoundRunnerName = req.RunnerName
	next.Commissioned = &rcpt
	if next.OpenedCount == 0 {
		next.OpenedCount = 1
	}
	next.ContinuityOpening = opening
	if err := b.persistLocked(next); err != nil {
		return CommissionReceipt{}, ErrIntakeAuthorityUnavailable
	}
	return rcpt, nil
}

// ReadCommission implements BrokerCommissioner as a strictly read-only exact
// readback of an already-persisted commissioning receipt.
func (b *Broker) ReadCommission(ctx context.Context, req CommissionRequest) (CommissionReceipt, error) {
	if ctx == nil || ctx.Err() != nil {
		return CommissionReceipt{}, ErrIntakeAuthorityUnavailable
	}
	if !req.Valid() {
		return CommissionReceipt{}, ErrIntakeConflict
	}
	brokerPub := b.cfg.Signer.Public().(ed25519.PublicKey)
	b.mu.Lock()
	c := b.state.Commissioned
	b.mu.Unlock()
	if c == nil {
		return CommissionReceipt{}, ErrIntakePending
	}
	if VerifyCommissionReceipt(*c, brokerPub, req) != nil {
		return CommissionReceipt{}, ErrIntakeConflict
	}
	return *c, nil
}

// CloseAndSettle implements AuthorityBackend. It seals intake FIRST, drains any
// single already-in-flight intake call, ensures every accepted assignment is
// accounted for with exact runner+job completion identity and durable commit,
// independently confirms GitHub completion + local protectedinit corroboration,
// verifies unbroken continuous egress enforcement across the runner lifetime,
// persists an authenticated PendingSettlement BEFORE advancing the independent
// writeranchor (crash-recoverable two-phase commit), and signs DirIntakeFenceEnvelope.
// Lost acknowledgements recover by exact readback.
func (b *Broker) CloseAndSettle(ctx context.Context, req AuthorityRequest) (DirIntakeFenceEnvelope, error) {
	if ctx == nil || ctx.Err() != nil || !validHex32(req.Challenge) {
		return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
	}
	if !b.targetMatchesEnrollment(req.Target) {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}

	b.mu.Lock()
	// 1. Exact readback recovery if already durably settled.
	if b.state.State == BrokerStateSettled {
		settled := b.state.Settled
		b.mu.Unlock()
		return b.attestSettled(ctx, settled, req)
	}
	// 1b. Crash-recovery completion if a prior run persisted PendingSettlement
	// BEFORE crashing prior to anchor.Commit / SETTLED.
	if b.state.State == BrokerStateSettling {
		env, err := b.finishPendingSettlementLocked(ctx, req)
		b.mu.Unlock()
		return env, err
	}
	if b.state.ContinuityBroken || b.state.State == BrokerStateUncommissioned ||
		b.state.State == BrokerStateAmbiguousHeld || b.state.State == BrokerStateConflictHeld {
		b.mu.Unlock()
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	// 2. Seal intake durably BEFORE waiting or certifying settlement.
	if b.state.State == BrokerStateOpen {
		next := cloneBrokerState(b.state)
		next.State = BrokerStateSealing
		if err := b.persistLocked(next); err != nil {
			b.mu.Unlock()
			return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
		}
	}
	doneCh := b.inFlightDone
	b.mu.Unlock()

	// 3. Wait for any single already-in-flight upstream intake call to finish.
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-ctx.Done():
			return DirIntakeFenceEnvelope{}, ErrIntakePending
		}
	}

	// 4. Transition durably from SEALING -> SEALED once zero in-flight intake calls remain.
	b.mu.Lock()
	if b.state.ContinuityBroken || b.state.State == BrokerStateAmbiguousHeld || b.state.State == BrokerStateConflictHeld {
		b.mu.Unlock()
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	if b.state.InFlight != nil {
		b.mu.Unlock()
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}
	if b.state.State == BrokerStateSealing {
		next := cloneBrokerState(b.state)
		next.State = BrokerStateSealed
		if err := b.persistLocked(next); err != nil {
			b.mu.Unlock()
			return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
		}
	}
	accepted := make([]AcceptedAssignment, len(b.state.Accepted))
	copy(accepted, b.state.Accepted)
	rid, rname := boundRunnerFromState(b.state)
	opening := b.state.ContinuityOpening
	b.mu.Unlock()

	// 5. Account for EVERY accepted assignment (ephemeral JIT runner must have
	// exactly one accepted & acquired assignment with exact job identity and
	// durable completion commit matching req.Target).
	if len(accepted) == 0 {
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}
	if len(accepted) > 1 {
		b.markConflictHeld()
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	only := accepted[0]
	if !only.Acquired {
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}
	if !assignmentExactMatchTarget(only, req.Target) {
		b.markConflictHeld()
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	if !only.BrokerCompleteObserved || !only.CompletionCommitted || only.CompletionMatchKey == "" {
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}

	// 6. Independently verify authenticated GitHub job completion for exact
	// (RepositoryID, WorkflowID, RunID, Attempt, JobID) on numeric RunnerID.
	if err := b.cfg.VerifyJob(ctx, req.Target); err != nil {
		return DirIntakeFenceEnvelope{}, err
	}

	// 7. Corroborate protected guest terminal state (never sole proof).
	localSHA := req.LocalSettlementSHA256
	if b.cfg.Enrollment.RequireLocalSettlement {
		var obsSHA string
		var obsErr error
		if b.cfg.LocalObserver != nil {
			obsSHA, obsErr = b.cfg.LocalObserver(ctx, req.Target.Original.PreStart)
		} else {
			obsSHA, obsErr = ObserveLocalGuestSettlement(ctx, b.cfg.Enrollment.Paths, req.Target.Original.PreStart)
		}
		if obsErr != nil || !validHex32(obsSHA) {
			return DirIntakeFenceEnvelope{}, ErrIntakePending
		}
		if localSHA != "" && localSHA != obsSHA {
			return DirIntakeFenceEnvelope{}, ErrIntakeConflict
		}
		localSHA = obsSHA
	}

	// Read the exact independent interval before persisting settlement.
	closedAt := b.now()
	if closedAt.Before(req.Target.CompletedAt) {
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}
	var contDigest string
	var continuity *ContinuityEvidence
	if b.cfg.Enrollment.RequireContinuity {
		binding := BindContinuity(b.cfg.Enrollment.Allocation, rid, rname)
		env, err := b.cfg.ContinuityPin.read(ctx, b.cfg.Continuity, binding, closedAt)
		if err != nil || opening == nil {
			b.markContinuityBroken()
			return DirIntakeFenceEnvelope{}, fmt.Errorf("%w: %w", ErrIntakeConflict, ErrContinuityBroken)
		}
		continuity = &ContinuityEvidence{Opening: *opening, Closing: env}
		contDigest, err = b.cfg.ContinuityPin.verifySettled(continuity, binding, closedAt)
		if err != nil {
			b.markContinuityBroken()
			return DirIntakeFenceEnvelope{}, fmt.Errorf("%w: %w", ErrIntakeConflict, ErrContinuityBroken)
		}
	}

	// 8. Crash-recoverable two-phase settlement commit:
	//    Phase 1: Persist signed PendingSettlement (SETTLING) BEFORE touching anchor.
	//    Phase 2: Advance independent writeranchor.Store (Prepare + Commit).
	//    Phase 3: Persist immutable SETTLED state.
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state.State == BrokerStateSettled {
		return b.attestSettled(ctx, b.state.Settled, req)
	}
	if b.state.State == BrokerStateSettling {
		return b.finishPendingSettlementLocked(ctx, req)
	}
	if b.state.ContinuityBroken || b.state.State != BrokerStateSealed || b.state.InFlight != nil ||
		len(b.state.Accepted) != 1 || !b.state.Accepted[0].CompletionCommitted {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	accRaw, err := json.Marshal(b.state.Accepted)
	if err != nil {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	accSum := sha256.Sum256(append([]byte("garm-dir-intake-accepted/v1\x00"), accRaw...))
	accDigest := hex.EncodeToString(accSum[:])

	closeEpochSum := sha256.Sum256(append([]byte("garm-dir-intake-close-epoch/v1\x00"),
		[]byte(b.cfg.Enrollment.InitialHead.CheckpointSHA256+"\x00"+req.Target.Original.Digest()+"\x00"+accDigest)...))
	closeEpoch := hex.EncodeToString(closeEpochSum[:])
	fenceID, err := DeterministicFenceID(req.Target, closeEpoch)
	if err != nil {
		return DirIntakeFenceEnvelope{}, err
	}
	nextCheckpointSum := sha256.Sum256(append([]byte("garm-dir-intake-settled-head/v1\x00"),
		[]byte(b.cfg.Enrollment.InitialHead.CheckpointSHA256+"\x00"+fenceID+"\x00"+accDigest+continuityCheckpointSuffix(contDigest))...))
	nextHead := writeranchor.Head{
		Epoch:            b.cfg.Enrollment.InitialHead.Epoch + 1,
		CheckpointSHA256: hex.EncodeToString(nextCheckpointSum[:]),
	}
	pending := &SettledRecord{
		Target:                req.Target,
		LocalSettlementSHA256: localSHA,
		ContinuityDigest:      contDigest,
		Continuity:            continuity,
		AcceptedDigest:        accDigest,
		CloseEpoch:            closeEpoch,
		FenceID:               fenceID,
		ClosedAt:              closedAt,
		SettledHead:           nextHead,
	}
	pendingSig, err := signPendingSettlement(*pending, b.cfg.Signer)
	if err != nil {
		return DirIntakeFenceEnvelope{}, err
	}

	// Phase 1: Persist authenticated SETTLING intent BEFORE mutating writeranchor.
	settling := cloneBrokerState(b.state)
	settling.State = BrokerStateSettling
	settling.PendingSettlement = pending
	settling.PendingSettlementSig = pendingSig
	if err := b.persistLocked(settling); err != nil {
		return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
	}
	if b.cfg.afterPendingPersist != nil {
		if err := b.cfg.afterPendingPersist(); err != nil {
			return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
		}
	}
	// Phase 2 & 3: Deterministically advance writeranchor + commit SETTLED.
	return b.finishPendingSettlementLocked(ctx, req)
}

// finishPendingSettlementLocked deterministically completes a durable
// BrokerStateSettling record against the independent writeranchor without ever
// resetting the anchor or repeating intake/verification steps.
func (b *Broker) finishPendingSettlementLocked(ctx context.Context, req AuthorityRequest) (DirIntakeFenceEnvelope, error) {
	pending := b.state.PendingSettlement
	if pending == nil {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	brokerPub := b.cfg.Signer.Public().(ed25519.PublicKey)
	if verifyPendingSettlement(*pending, b.state.PendingSettlementSig, brokerPub, b.cfg.Enrollment.InitialHead, b.cfg.ContinuityPin, b.cfg.Enrollment.RequireContinuity) != nil {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	if pending.Target != req.Target {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	if req.LocalSettlementSHA256 != "" && pending.LocalSettlementSHA256 != req.LocalSettlementSHA256 {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	pub, err := b.anchor.Published(ctx)
	if err != nil {
		return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
	}
	switch pub {
	case b.cfg.Enrollment.InitialHead:
		adv := writeranchor.Advance{
			RequestID: pending.FenceID,
			Previous:  b.cfg.Enrollment.InitialHead,
			Next:      pending.SettledHead,
		}
		if err := b.anchor.Prepare(ctx, adv); err != nil {
			return DirIntakeFenceEnvelope{}, ErrIntakeConflict
		}
		if err := b.anchor.Commit(ctx, adv); err != nil {
			return DirIntakeFenceEnvelope{}, ErrIntakeConflict
		}
		if b.cfg.afterAnchorCommit != nil {
			if err := b.cfg.afterAnchorCommit(); err != nil {
				return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
			}
		}
	case pending.SettledHead:
		// Anchor already committed on a prior attempt before crash.
	default:
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	next := cloneBrokerState(b.state)
	next.State = BrokerStateSettled
	next.Settled = pending
	next.PendingSettlement = nil
	next.PendingSettlementSig = ""
	if err := b.persistLocked(next); err != nil {
		// Disk commit failed: in-memory state stays SETTLING (not SETTLED) so no
		// receipt is issued until durable state.json records SETTLED; next restart
		// or retry reconciles deterministically against the anchored head.
		return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
	}
	return b.signSettled(pending, req.Challenge)
}

func (b *Broker) markContinuityBroken() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state.State != BrokerStateSealed {
		return
	}
	next := cloneBrokerState(b.state)
	next.ContinuityBroken = true
	next.State = BrokerStateAmbiguousHeld
	if b.persistLocked(next) != nil {
		b.state.ContinuityBroken = true
		b.state.State = BrokerStateAmbiguousHeld
	}
}

// VerifyClosed implements AuthorityBackend as a strictly read-only exact
// readback against the durable SETTLED record and current writeranchor head.
func (b *Broker) VerifyClosed(ctx context.Context, req AuthorityRequest) (DirIntakeFenceEnvelope, error) {
	if ctx == nil || ctx.Err() != nil || !validHex32(req.Challenge) {
		return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
	}
	if !b.targetMatchesEnrollment(req.Target) {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	b.mu.Lock()
	state := b.state.State
	settled := b.state.Settled
	b.mu.Unlock()
	if state != BrokerStateSettled || settled == nil {
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}
	return b.attestSettled(ctx, settled, req)
}

func (b *Broker) attestSettled(ctx context.Context, settled *SettledRecord, req AuthorityRequest) (DirIntakeFenceEnvelope, error) {
	if settled == nil || settled.Target != req.Target {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	if req.LocalSettlementSHA256 != "" && settled.LocalSettlementSHA256 != req.LocalSettlementSHA256 {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	pub, err := b.anchor.Published(ctx)
	if err != nil || pub != settled.SettledHead {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	return b.signSettled(settled, req.Challenge)
}

func (b *Broker) signSettled(settled *SettledRecord, challenge string) (DirIntakeFenceEnvelope, error) {
	if err := verifySettlementRecord(settled, b.cfg.Enrollment.InitialHead, b.cfg.ContinuityPin, b.cfg.Enrollment.RequireContinuity); err != nil {
		return DirIntakeFenceEnvelope{}, err
	}
	now := b.now()
	if now.Before(settled.ClosedAt) {
		now = settled.ClosedAt
	}
	stmt := DirIntakeFenceStatement{
		Version:               DirIntakeFenceVersion,
		OriginalSHA256:        settled.Target.Original.Digest(),
		AllocationSHA256:      settled.Target.Original.PreStart.Allocation.Digest(),
		RunnerID:              settled.Target.RunnerID,
		RunnerName:            settled.Target.Original.PreStart.NativeName,
		Job:                   settled.Target.Job,
		CompletedAt:           settled.Target.CompletedAt,
		LocalSettlementSHA256: settled.LocalSettlementSHA256,
		FenceID:               settled.FenceID,
		ContinuityDigest:      settled.ContinuityDigest,
		Challenge:             challenge,
		ClosedAt:              settled.ClosedAt,
		ObservedAt:            now,
		ExpiresAt:             now.Add(b.cfg.SignatureWindow),
	}
	env, err := SignDirIntakeFence(stmt, b.cfg.Signer)
	env.Continuity = settled.Continuity
	return env, err
}

func (b *Broker) markConflictHeld() {
	b.mu.Lock()
	defer b.mu.Unlock()
	next := cloneBrokerState(b.state)
	next.State = BrokerStateConflictHeld
	if b.persistLocked(next) != nil {
		b.state.State = BrokerStateConflictHeld
	}
}

// assignmentExactMatchTarget requires exact non-zero match across all four
// GitHub job coordinates (no zero wildcards!) and optional workflow ID match.
func assignmentExactMatchTarget(a AcceptedAssignment, target admission.GuardedDirDrainTarget) bool {
	if a.RepositoryID <= 0 || a.RunID <= 0 || a.RunAttempt <= 0 || a.JobID <= 0 {
		return false
	}
	if a.RepositoryID != target.Job.Attempt.RepositoryID ||
		a.RunID != target.Job.Attempt.RunID ||
		a.RunAttempt != target.Job.Attempt.Attempt ||
		a.JobID != target.Job.JobID {
		return false
	}
	if a.WorkflowID != 0 && a.WorkflowID != target.Job.Attempt.WorkflowID {
		return false
	}
	return true
}

func openBrokerDir(path string) (*os.File, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, ErrIntakeAuthorityUnavailable
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != uint32(os.Geteuid()) {
		_ = unix.Close(fd)
		return nil, ErrIntakeAuthorityUnavailable
	}
	return os.NewFile(uintptr(fd), "dir-intake-broker"), nil
}

func readBrokerFile(dir *os.File, name string) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, ErrIntakeAuthorityUnavailable
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size <= 0 || st.Size > maxBrokerStateBytes {
		return nil, ErrIntakeConflict
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBrokerStateBytes+1))
	if err != nil || int64(len(raw)) != st.Size {
		return nil, ErrIntakeConflict
	}
	return raw, nil
}

func loadBrokerState(dir *os.File) (brokerJournalState, error) {
	var st brokerJournalState
	raw, err := readBrokerFile(dir, "state.json")
	if err != nil {
		return st, err
	}
	if json.Unmarshal(raw, &st) != nil || !st.Enrollment.Valid() {
		return brokerJournalState{}, ErrIntakeConflict
	}
	return st, nil
}

func writeBrokerState(dir *os.File, st brokerJournalState) error {
	return writeBrokerRecord(dir, "state.json", st, 0)
}

func writeBrokerRecord(dir *os.File, name string, record any, flags uint) error {
	raw, err := json.Marshal(record)
	if err != nil || len(raw) == 0 || len(raw) > maxBrokerStateBytes {
		return ErrIntakeConflict
	}
	dfd := int(dir.Fd())
	tmp := ".writing-" + rand.Text()
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return ErrIntakeAuthorityUnavailable
	}
	defer unix.Unlinkat(dfd, tmp, 0)
	f := os.NewFile(uintptr(fd), tmp)
	n, err := f.Write(raw)
	if err != nil || n != len(raw) || f.Sync() != nil {
		_ = f.Close()
		return ErrIntakeAuthorityUnavailable
	}
	if f.Close() != nil || unix.Renameat2(dfd, tmp, dfd, name, flags) != nil || dir.Sync() != nil {
		return ErrIntakeAuthorityUnavailable
	}
	return nil
}

var (
	_ AuthorityBackend   = (*Broker)(nil)
	_ BrokerCommissioner = (*Broker)(nil)
)
