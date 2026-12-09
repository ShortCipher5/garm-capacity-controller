//go:build linux

package dirintake

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"golang.org/x/sys/unix"
)

const (
	BrokerStateOpen          = "open"
	BrokerStateSealing       = "sealing"
	BrokerStateSealed        = "sealed"
	BrokerStateSettled       = "settled"
	BrokerStateAmbiguousHeld = "ambiguous_held"
	BrokerStateConflictHeld  = "conflict_held"

	maxBrokerStateBytes   = 65536
	maxUpstreamRespBytes  = 4 << 20
	maxBrokerRequestBytes = 4 << 20
)

// BrokerEnrollment immutably binds one host-side mediating intake broker to a
// single original guarded-dir allocation, numeric GitHub runner ID, and
// independent monotonic writeranchor head.
type BrokerEnrollment struct {
	Allocation             nativeidentity.DirAllocation        `json:"allocation"`
	Paths                  remotedisktelemetry.GuardedDirPaths `json:"paths"`
	RunnerID               int64                               `json:"runner_id"`
	RunnerName             string                              `json:"runner_name"`
	AllowedUpstreamHosts   []string                            `json:"allowed_upstream_hosts"`
	RequireLocalSettlement bool                                `json:"require_local_settlement"`
	InitialHead            writeranchor.Head                   `json:"initial_head"`
}

func (e BrokerEnrollment) Valid() bool {
	if !e.Allocation.Valid() || !e.Allocation.Staged() || e.Paths.Digest() == "" ||
		e.RunnerID <= 0 || e.RunnerName == "" || len(e.RunnerName) > 128 ||
		len(e.AllowedUpstreamHosts) == 0 ||
		e.InitialHead.Epoch == 0 || !validHex32(e.InitialHead.CheckpointSHA256) {
		return false
	}
	for _, host := range e.AllowedUpstreamHosts {
		h := strings.TrimSpace(strings.ToLower(host))
		if h == "" || strings.ContainsAny(h, "/:@ \t\r\n") {
			return false
		}
	}
	return true
}

func (e BrokerEnrollment) allowsHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.LastIndex(h, ":"); idx > 0 {
		h = h[:idx]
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
type AcceptedAssignment struct {
	RunnerRequestID        string    `json:"runner_request_id,omitempty"`
	PlanID                 string    `json:"plan_id,omitempty"`
	JobGUID                string    `json:"job_guid,omitempty"`
	RepositoryID           int64     `json:"repository_id,omitempty"`
	RunID                  int64     `json:"run_id,omitempty"`
	RunAttempt             int64     `json:"run_attempt,omitempty"`
	JobID                  int64     `json:"job_id,omitempty"`
	Acquired               bool      `json:"acquired"`
	BrokerCompleteObserved bool      `json:"broker_complete_observed"`
	ObservedAt             time.Time `json:"observed_at"`
	CompletedAt            time.Time `json:"completed_at,omitempty"`
}

// SettledRecord is the immutable terminal intake-closure record persisted once
// intake is sealed, every accepted assignment is accounted for and verified
// completed, local guest settlement corroborates exit, and the independent
// writeranchor advances.
type SettledRecord struct {
	Target                admission.GuardedDirDrainTarget `json:"target"`
	LocalSettlementSHA256 string                          `json:"local_settlement_sha256,omitempty"`
	AcceptedDigest        string                          `json:"accepted_digest"`
	CloseEpoch            string                          `json:"close_epoch"`
	FenceID               string                          `json:"fence_id"`
	ClosedAt              time.Time                       `json:"closed_at"`
	SettledHead           writeranchor.Head               `json:"settled_head"`
}

type brokerJournalState struct {
	Enrollment BrokerEnrollment     `json:"enrollment"`
	State      string               `json:"state"`
	InFlight   *InFlightIntake      `json:"in_flight,omitempty"`
	Accepted   []AcceptedAssignment `json:"accepted,omitempty"`
	Settled    *SettledRecord       `json:"settled,omitempty"`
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
	Upstream        http.RoundTripper
	UpstreamBaseURL string // optional override for testing or fixed local upstream gateway
	VerifyJob       JobCompletionVerifier
	LocalObserver   LocalSettlementObserver
	SignatureWindow time.Duration
}

// Broker implements AuthorityBackend by mediating stock GitHub Actions JIT
// runner intake traffic (CreateSession, GetMessage, AcquireJob, CompleteJob)
// through a single serialized, durable, fail-closed control-plane boundary.
//
// Security boundary:
//   - Requires exclusive mediated guest egress (firewall denies direct guest
//     TCP 443 to GitHub; guest routes Actions control-plane HTTPS through this
//     broker).
//   - Seals intake durably BEFORE certifying settlement: any new intake request
//     after sealing is rejected locally (403) without contacting GitHub.
//   - Waits for at most one already-in-flight upstream intake call: if a
//     concurrent assignment arrives, it is durably recorded and must settle
//     before CloseAndSettle succeeds; if the upstream call errors or times out,
//     the broker permanently enters BrokerStateAmbiguousHeld.
//   - Never certifies settlement from REST status, webhook, unregister response,
//     network cutoff, or guest terminal state alone.
type Broker struct {
	cfg      BrokerConfig
	dir      *os.File
	anchor   *writeranchor.Store
	upstream http.RoundTripper

	mu           sync.Mutex
	state        brokerJournalState
	inFlightDone chan struct{}
	now          func() time.Time
}

// ProvisionBroker explicitly initializes a new durable broker state directory
// and its independent writeranchor store. Fails if state already exists.
func ProvisionBroker(ctx context.Context, stateDir, anchorPath string, binding writeranchor.Binding, enrollment BrokerEnrollment) (writeranchor.Head, error) {
	var zero writeranchor.Head
	if ctx == nil || ctx.Err() != nil || !enrollment.Valid() ||
		!filepath.IsAbs(stateDir) || filepath.Clean(stateDir) != stateDir || stateDir == "/" {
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
	initial := brokerJournalState{
		Enrollment: enrollment,
		State:      BrokerStateOpen,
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
	if st.InFlight != nil {
		return BrokerStateAmbiguousHeld, pub, ErrIntakeConflict
	}
	if st.State == BrokerStateSettled && (st.Settled == nil || st.Settled.SettledHead != pub) {
		return st.State, pub, ErrIntakeConflict
	}
	if st.State != BrokerStateSettled && st.Enrollment.InitialHead != pub {
		return st.State, pub, ErrIntakeConflict
	}
	return st.State, pub, nil
}

// OpenBroker opens an already-provisioned mediating intake broker. If a prior
// run crashed while an upstream intake request was in flight (InFlight != nil),
// OpenBroker immediately and permanently locks the state to BrokerStateAmbiguousHeld.
func OpenBroker(ctx context.Context, cfg BrokerConfig) (*Broker, error) {
	if ctx == nil || ctx.Err() != nil || !cfg.Enrollment.Valid() ||
		len(cfg.Signer) != ed25519.PrivateKeySize || cfg.VerifyJob == nil ||
		cfg.PinnedHead.Epoch == 0 || !validHex32(cfg.PinnedHead.CheckpointSHA256) {
		return nil, ErrIntakeAuthorityUnavailable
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
	if st.State == BrokerStateSettled {
		if st.Settled == nil || st.Settled.SettledHead != pub {
			_ = dir.Close()
			_ = anchor.Close()
			return nil, ErrIntakeConflict
		}
	} else if st.Enrollment.InitialHead != pub {
		_ = dir.Close()
		_ = anchor.Close()
		return nil, ErrIntakeConflict
	}
	// Crash-recovery invariant: an unresolved in-flight upstream intake call
	// across process restart can never be assumed empty. Permanently hold.
	if st.InFlight != nil {
		st.State = BrokerStateAmbiguousHeld
		st.InFlight = nil
		if err := writeBrokerState(dir, st); err != nil {
			_ = dir.Close()
			_ = anchor.Close()
			return nil, ErrIntakeConflict
		}
	}
	up := cfg.Upstream
	if up == nil {
		up = &http.Transport{
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 5 * time.Second,
		}
	}
	return &Broker{
		cfg:      cfg,
		dir:      dir,
		anchor:   anchor,
		upstream: up,
		state:    st,
		now:      func() time.Time { return time.Now().UTC() },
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

// classifyRequest maps stock GitHub Actions runner HTTP requests into intake,
// completion, or auxiliary execution categories.
func classifyRequest(method, path string) string {
	p := strings.ToLower(strings.TrimSuffix(path, "/"))
	switch {
	case method == http.MethodPost && strings.HasSuffix(p, "/sessions"):
		return "session"
	case method == http.MethodGet && (p == "/message" || strings.HasSuffix(p, "/message")):
		return "poll_v2"
	case method == http.MethodGet && strings.Contains(p, "/_apis/distributedtask/pools/") && strings.HasSuffix(p, "/messages"):
		return "poll_v1"
	case method == http.MethodPost && strings.HasSuffix(p, "/acquirejob"):
		return "acquire_v2"
	case method == http.MethodPost && strings.HasSuffix(p, "/completejob"):
		return "complete"
	case method == http.MethodPatch && strings.Contains(p, "/_apis/distributedtask/pools/") && strings.Contains(p, "/jobrequests/"):
		return "complete"
	default:
		return "other"
	}
}

func isIntakeKind(kind string) bool {
	return kind == "session" || kind == "poll_v2" || kind == "poll_v1" || kind == "acquire_v2"
}

// ProxyHandler returns the HTTP handler that mediates stock GitHub Actions
// runner control-plane traffic for this single original runner.
func (b *Broker) ProxyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetURL, err := b.resolveUpstreamURL(r)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		reqBody, err := io.ReadAll(io.LimitReader(r.Body, maxBrokerRequestBytes+1))
		if err != nil || len(reqBody) > maxBrokerRequestBytes {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		kind := classifyRequest(r.Method, targetURL.Path)
		if isIntakeKind(kind) {
			b.handleIntakeRequest(w, r, targetURL, kind, reqBody)
			return
		}
		b.handleNonIntakeRequest(w, r, targetURL, kind, reqBody)
	})
}

func (b *Broker) resolveUpstreamURL(r *http.Request) (*url.URL, error) {
	if b.cfg.UpstreamBaseURL != "" {
		base, err := url.Parse(b.cfg.UpstreamBaseURL)
		if err != nil || base.Host == "" {
			return nil, ErrIntakeConflict
		}
		out := *base
		out.Path = r.URL.Path
		out.RawQuery = r.URL.RawQuery
		if r.Header.Get("X-Upstream-Host") != "" && !b.cfg.Enrollment.allowsHost(r.Header.Get("X-Upstream-Host")) {
			return nil, ErrIntakeConflict
		}
		return &out, nil
	}
	host := r.URL.Host
	if host == "" {
		host = r.Host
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
	// If session creation body names an agentId, enforce exact numeric RunnerID!
	if kind == "session" && len(reqBody) > 0 {
		var sess struct {
			Agent struct {
				ID int64 `json:"id"`
			} `json:"agent"`
		}
		if json.Unmarshal(reqBody, &sess) == nil && sess.Agent.ID != 0 && sess.Agent.ID != b.cfg.Enrollment.RunnerID {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}

	b.mu.Lock()
	// Check whether this is the matching acquire_v2 for an already-notified
	// concurrent V2 job offer (e.g., an in-flight GET /message completed while
	// sealing). Any other intake call when state != open is rejected locally.
	matchingPendingAcquire := kind == "acquire_v2" &&
		(b.state.State == BrokerStateOpen || b.state.State == BrokerStateSealing || b.state.State == BrokerStateSealed) &&
		len(b.state.Accepted) == 1 && !b.state.Accepted[0].Acquired &&
		acquireMsgID != "" && b.state.Accepted[0].RunnerRequestID == acquireMsgID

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
	b.state.InFlight = &InFlightIntake{ID: callID, Kind: kind, StartedAt: b.now()}
	doneCh := make(chan struct{})
	b.inFlightDone = doneCh
	if err := writeBrokerState(b.dir, b.state); err != nil {
		b.state.InFlight = nil
		b.inFlightDone = nil
		close(doneCh)
		b.mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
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
	switch {
	case resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusAccepted ||
		(kind == "acquire_v2" && resp.StatusCode == http.StatusConflict):
		// Upstream explicitly confirmed no job was assigned on this call.
		b.state.InFlight = nil
		persistErr = writeBrokerState(b.dir, b.state)
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		if kind == "session" {
			b.state.InFlight = nil
			persistErr = writeBrokerState(b.dir, b.state)
		} else {
			if err := b.recordUpstreamIntakeResponseLocked(kind, acquireMsgID, resp.Header, respBody); err != nil {
				b.state.State = BrokerStateAmbiguousHeld
				b.state.InFlight = nil
				_ = writeBrokerState(b.dir, b.state)
				persistErr = err
			} else {
				b.state.InFlight = nil
				persistErr = writeBrokerState(b.dir, b.state)
			}
		}
	default:
		// Any unexpected status during an intake poll/acquire is ambiguous; fail closed!
		b.state.State = BrokerStateAmbiguousHeld
		b.state.InFlight = nil
		_ = writeBrokerState(b.dir, b.state)
		persistErr = ErrIntakeConflict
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
	b.state.State = BrokerStateAmbiguousHeld
	b.state.InFlight = nil
	_ = writeBrokerState(b.dir, b.state)
	b.inFlightDone = nil
	close(doneCh)
	b.mu.Unlock()
}

// recordUpstreamIntakeResponseLocked parses a 2xx intake response from GitHub
// and durably records any job assignment BEFORE forwarding it to the runner.
// Unknown or unparseable non-empty payloads fail closed into BrokerStateAmbiguousHeld.
func (b *Broker) recordUpstreamIntakeResponseLocked(kind, acquireMsgID string, hdr http.Header, body []byte) error {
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
		// GitHub V2 BrokerMessageListener payload:
		// {"messageType":"RunnerJobRequest"|"PipelineAgentJobRequest"|..., "body": "..."} or direct {"runner_request_id":...}
		msgType := strings.ToLower(extractJSONString(raw, "messageType", "message_type"))
		if msgType == "jobcancellation" || msgType == "brokermigration" || msgType == "runnerrefresh" {
			return nil
		}
		reqID := extractJSONString(raw, "runner_request_id", "runnerRequestId", "jobMessageId")
		if reqID == "" {
			if innerStr := extractJSONString(raw, "body"); innerStr != "" {
				var inner map[string]json.RawMessage
				if json.Unmarshal([]byte(innerStr), &inner) == nil {
					reqID = extractJSONString(inner, "runner_request_id", "runnerRequestId", "jobMessageId")
				}
			}
		}
		if reqID == "" {
			// Unknown non-empty control-plane message: fail closed!
			return ErrIntakeConflict
		}
		// Deduplicate exact same runner_request_id; refuse conflicting second job.
		for i := range b.state.Accepted {
			if b.state.Accepted[i].RunnerRequestID == reqID {
				return nil
			}
		}
		b.state.Accepted = append(b.state.Accepted, AcceptedAssignment{
			RunnerRequestID: reqID,
			Acquired:        false,
			ObservedAt:      now,
		})
		return nil

	case "poll_v1":
		// V1 TaskAgentMessage: {"messageId": N, "messageType": "PipelineAgentJobRequest", "body": "..."}
		msgType := strings.ToLower(extractJSONString(raw, "messageType", "message_type"))
		if msgType == "jobcancellation" || msgType == "brokermigration" || msgType == "agentrefresh" {
			return nil
		}
		if msgType != "" && msgType != "pipelineagentjobrequest" && msgType != "runnerjobrequest" {
			return ErrIntakeConflict
		}
		a := extractAssignmentFields(raw, hdr)
		if a.PlanID == "" && a.JobGUID == "" && a.RunnerRequestID == "" && a.JobID == 0 {
			return ErrIntakeConflict
		}
		a.Acquired = true
		a.ObservedAt = now
		b.state.Accepted = append(b.state.Accepted, a)
		return nil

	case "acquire_v2":
		a := extractAssignmentFields(raw, hdr)
		if acquireMsgID != "" && a.RunnerRequestID == "" {
			a.RunnerRequestID = acquireMsgID
		}
		if a.PlanID == "" && a.JobGUID == "" && a.RunnerRequestID == "" && a.JobID == 0 {
			return ErrIntakeConflict
		}
		a.Acquired = true
		a.ObservedAt = now
		for i := range b.state.Accepted {
			if b.state.Accepted[i].RunnerRequestID != "" && b.state.Accepted[i].RunnerRequestID == a.RunnerRequestID {
				existing := &b.state.Accepted[i]
				if a.PlanID != "" {
					existing.PlanID = a.PlanID
				}
				if a.JobGUID != "" {
					existing.JobGUID = a.JobGUID
				}
				if a.RepositoryID != 0 {
					existing.RepositoryID = a.RepositoryID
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
		b.state.Accepted = append(b.state.Accepted, a)
		return nil
	}
	return ErrIntakeConflict
}

func (b *Broker) handleNonIntakeRequest(w http.ResponseWriter, r *http.Request, targetURL *url.URL, kind string, reqBody []byte) {
	b.mu.Lock()
	st := b.state.State
	b.mu.Unlock()
	if st == BrokerStateSettled || st == BrokerStateAmbiguousHeld || st == BrokerStateConflictHeld {
		w.WriteHeader(http.StatusForbidden)
		return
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
	if kind == "complete" && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var body map[string]json.RawMessage
		_ = json.Unmarshal(reqBody, &body)
		planID := extractJSONString(body, "planId", "plan_id")
		jobID := extractJSONString(body, "jobId", "job_id")
		b.mu.Lock()
		now := b.now()
		for i := range b.state.Accepted {
			a := &b.state.Accepted[i]
			if (planID != "" && a.PlanID == planID) || (jobID != "" && a.JobGUID == jobID) || len(b.state.Accepted) == 1 {
				a.BrokerCompleteObserved = true
				a.CompletedAt = now
			}
		}
		_ = writeBrokerState(b.dir, b.state)
		b.mu.Unlock()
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
			}
		}
	}
	return 0
}

func extractAssignmentFields(raw map[string]json.RawMessage, hdr http.Header) AcceptedAssignment {
	var a AcceptedAssignment
	a.RunnerRequestID = extractJSONString(raw, "runner_request_id", "runnerRequestId", "jobMessageId", "requestId", "messageId")
	a.PlanID = strings.TrimSpace(hdr.Get("x-plan-id"))
	if a.PlanID == "" {
		a.PlanID = extractJSONString(raw, "planId", "plan_id")
	}
	a.JobGUID = extractJSONString(raw, "jobId", "job_id")
	a.RepositoryID = extractJSONInt64(raw, "repository_id", "repositoryId")
	a.RunID = extractJSONInt64(raw, "run_id", "runId")
	a.RunAttempt = extractJSONInt64(raw, "run_attempt", "runAttempt")
	a.JobID = extractJSONInt64(raw, "github_job_id", "check_run_id")

	// Also inspect nested "plan", "variables", or stringified "body" objects.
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
			if a.RunnerRequestID == "" {
				a.RunnerRequestID = extractJSONString(inner, "runner_request_id", "runnerRequestId", "jobMessageId", "requestId")
			}
			if a.RepositoryID == 0 {
				a.RepositoryID = extractJSONInt64(inner, "repository_id", "github.repository_id")
			}
			if a.RunID == 0 {
				a.RunID = extractJSONInt64(inner, "run_id", "github.run_id")
			}
			if a.RunAttempt == 0 {
				a.RunAttempt = extractJSONInt64(inner, "run_attempt", "github.run_attempt")
			}
			if a.JobID == 0 {
				a.JobID = extractJSONInt64(inner, "check_run_id", "github_job_id")
			}
		}
	}
	return a
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Keep-Alive") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func (b *Broker) targetMatchesEnrollment(target admission.GuardedDirDrainTarget) bool {
	return validDrainTarget(target) &&
		target.Original.PreStart.Allocation == b.cfg.Enrollment.Allocation &&
		target.RunnerID == b.cfg.Enrollment.RunnerID &&
		target.Original.PreStart.NativeName == b.cfg.Enrollment.RunnerName
}

// CloseAndSettle implements AuthorityBackend. It seals intake FIRST, drains any
// single already-in-flight intake call, ensures every accepted assignment is
// accounted for and settled against authenticated GitHub completion + local
// protectedinit corroboration, advances the independent writeranchor, and signs
// DirIntakeFenceEnvelope. Lost acknowledgements recover by exact readback.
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
	if b.state.State == BrokerStateAmbiguousHeld || b.state.State == BrokerStateConflictHeld {
		b.mu.Unlock()
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	// 2. Seal intake durably BEFORE waiting or certifying settlement.
	if b.state.State == BrokerStateOpen {
		b.state.State = BrokerStateSealing
		if err := writeBrokerState(b.dir, b.state); err != nil {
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
	if b.state.State == BrokerStateAmbiguousHeld || b.state.State == BrokerStateConflictHeld {
		b.mu.Unlock()
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	if b.state.InFlight != nil {
		b.mu.Unlock()
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}
	if b.state.State == BrokerStateSealing {
		b.state.State = BrokerStateSealed
		if err := writeBrokerState(b.dir, b.state); err != nil {
			b.mu.Unlock()
			return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
		}
	}
	accepted := make([]AcceptedAssignment, len(b.state.Accepted))
	copy(accepted, b.state.Accepted)
	b.mu.Unlock()

	// 5. Account for EVERY accepted assignment (ephemeral JIT runner must have
	// exactly one accepted assignment matching req.Target).
	if len(accepted) == 0 {
		// No job assignment was ever observed across the mediated intake broker,
		// so a target claiming a job cannot be certified here!
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}
	if len(accepted) > 1 {
		b.markConflictHeld()
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	only := accepted[0]
	if !only.Acquired {
		// Notification arrived (e.g. concurrent poll_v2) but AcquireJob has not yet settled.
		return DirIntakeFenceEnvelope{}, ErrIntakePending
	}
	if !assignmentCompatibleWithTarget(only, req.Target) {
		b.markConflictHeld()
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	if !only.BrokerCompleteObserved {
		// Job is still in flight on the runner; wait until completion settles.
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

	// 8. Commit immutable SETTLED record + advance independent writeranchor.Store.
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state.State == BrokerStateSettled {
		return b.attestSettled(ctx, b.state.Settled, req)
	}
	if b.state.State != BrokerStateSealed || b.state.InFlight != nil || len(b.state.Accepted) != 1 {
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
	closedAt := b.now()
	if closedAt.Before(req.Target.CompletedAt) {
		closedAt = req.Target.CompletedAt
	}

	nextCheckpointSum := sha256.Sum256(append([]byte("garm-dir-intake-settled-head/v1\x00"),
		[]byte(b.cfg.Enrollment.InitialHead.CheckpointSHA256+"\x00"+fenceID+"\x00"+accDigest)...))
	nextHead := writeranchor.Head{
		Epoch:            b.cfg.Enrollment.InitialHead.Epoch + 1,
		CheckpointSHA256: hex.EncodeToString(nextCheckpointSum[:]),
	}
	adv := writeranchor.Advance{
		RequestID: fenceID,
		Previous:  b.cfg.Enrollment.InitialHead,
		Next:      nextHead,
	}
	if err := b.anchor.Prepare(ctx, adv); err != nil {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	if err := b.anchor.Commit(ctx, adv); err != nil {
		return DirIntakeFenceEnvelope{}, ErrIntakeConflict
	}
	settled := &SettledRecord{
		Target:                req.Target,
		LocalSettlementSHA256: localSHA,
		AcceptedDigest:        accDigest,
		CloseEpoch:            closeEpoch,
		FenceID:               fenceID,
		ClosedAt:              closedAt,
		SettledHead:           nextHead,
	}
	b.state.State = BrokerStateSettled
	b.state.Settled = settled
	if err := writeBrokerState(b.dir, b.state); err != nil {
		return DirIntakeFenceEnvelope{}, ErrIntakeAuthorityUnavailable
	}
	return b.signSettled(settled, req.Challenge)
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
		Challenge:             challenge,
		ClosedAt:              settled.ClosedAt,
		ObservedAt:            now,
		ExpiresAt:             now.Add(b.cfg.SignatureWindow),
	}
	return SignDirIntakeFence(stmt, b.cfg.Signer)
}

func (b *Broker) markConflictHeld() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.state.State = BrokerStateConflictHeld
	_ = writeBrokerState(b.dir, b.state)
}

func assignmentCompatibleWithTarget(a AcceptedAssignment, target admission.GuardedDirDrainTarget) bool {
	if a.RepositoryID != 0 && a.RepositoryID != target.Job.Attempt.RepositoryID {
		return false
	}
	if a.RunID != 0 && a.RunID != target.Job.Attempt.RunID {
		return false
	}
	if a.RunAttempt != 0 && a.RunAttempt != target.Job.Attempt.Attempt {
		return false
	}
	if a.JobID != 0 && a.JobID != target.Job.JobID {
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
	raw, err := json.Marshal(st)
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
	if f.Close() != nil || unix.Renameat(dfd, tmp, dfd, "state.json") != nil || dir.Sync() != nil {
		return ErrIntakeAuthorityUnavailable
	}
	return nil
}

var _ AuthorityBackend = (*Broker)(nil)
