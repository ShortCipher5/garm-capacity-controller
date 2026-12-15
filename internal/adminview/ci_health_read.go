package adminview

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
)

const (
	ciDisplayLifetime  = 2 * time.Minute
	maxCIResponseBytes = 1 << 20
)

type ciUsageResponse struct {
	partial      bool
	withResults  []byte
	withTimeline []byte
	expires      time.Time
	body         []byte
	current      func() bool
}

type ciTimingResponse struct {
	UsageExpiresAt *time.Time   `json:"usage_expires_at,omitempty"`
	State          string       `json:"state"`
	At             time.Time    `json:"observed_at"`
	Coverage       string       `json:"coverage"`
	View           ciTimingView `json:"timing"`
}

// CIHealthRepository is an exact identity from an independently authorized
// repository mapping. Authenticated dashboard readers have the existing owner-wide
// read role, not individual per-repository permissions.
type CIHealthRepository struct {
	Source       string
	RepositoryID int64
}

// CIHealthSnapshot is an optional view publisher for background collectors.
// Request handling serves bounded, pre-encoded data from memory only.
// A zero-value instance is not a configured source.
type CIHealthSnapshot struct {
	scopes       func() []ciViewScope
	dirCycle     func(cihealthsource.Cycle) bool
	readerActive func() bool
	clock        func() time.Time
	mu           sync.Mutex
	latest       time.Time
	checked      time.Time
	generation   *ciHealthGeneration
	body         []byte
	history      ciHistoryResponse
	recorded     ciUsageResponse
	usage        ciUsageResponse
	jobLinks     map[string]ciJobLinkTarget
	runLinks     map[string]ciRunLinkTarget
	stopped      bool
	workflows    map[cihealth.TrendScope]bool
}

type ciHealthGeneration struct{ reserved byte }

func approvedCIScopes(approved []CIHealthRepository) ([]ciViewScope, error) {
	if len(approved) == 0 || len(approved) > maxCIScopes {
		return nil, ErrConfiguration
	}
	scopes := make([]ciViewScope, 0, len(approved))
	seen := make(map[ciViewScope]bool, len(approved))
	for _, repo := range approved {
		scope := ciViewScope{repo.Source, repo.RepositoryID}
		if !ciHealthSourceLabel(scope.source) || scope.repository <= 0 || seen[scope] {
			return nil, ErrConfiguration
		}
		scopes = append(scopes, scope)
		seen[scope] = true
	}
	return scopes, nil
}

func NewCIHealthSnapshot(approved []CIHealthRepository) (*CIHealthSnapshot, error) {
	scopes, err := approvedCIScopes(approved)
	if err != nil {
		return nil, err
	}
	return &CIHealthSnapshot{scopes: func() []ciViewScope { return scopes }, clock: time.Now, generation: &ciHealthGeneration{}}, nil
}

func ciHealthSourceLabel(label string) bool {
	if len(label) == 0 || len(label) > 64 {
		return false
	}
	for _, c := range label {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// Publish replaces the visible subset supplied by a trusted publisher. It
// does not imply exhaustive GitHub history. On a failed collection the caller
// must Withdraw. A later publication cannot resurrect data at or before that
// withdrawal. The publisher must own the supplied facts until this returns.
func (s *CIHealthSnapshot) Publish(observedAt time.Time, facts []cihealth.AttemptFacts) error {
	return s.publishTiming(observedAt, facts, false, nil, nil)
}

// PublishTiming distinguishes local bounds from an ordinary observed subset.
// Neither mode establishes complete or atomic GitHub history.
func (s *CIHealthSnapshot) PublishTiming(observedAt time.Time, facts []cihealth.AttemptFacts, boundedPartial bool) error {
	return s.publishTiming(observedAt, facts, boundedPartial, nil, nil)
}

func (s *CIHealthSnapshot) publishTiming(observedAt time.Time, facts []cihealth.AttemptFacts, boundedPartial bool, selectJob ciJobLinkSelector, selectRun ciRunLinkSelector) error {
	return s.publishReaderTiming(observedAt, facts, boundedPartial, selectJob, selectRun, nil)
}

func (s *CIHealthSnapshot) publishReaderTiming(observedAt time.Time, facts []cihealth.AttemptFacts, boundedPartial bool, selectJob ciJobLinkSelector, selectRun ciRunLinkSelector, active func() bool) error {
	if s == nil || s.scopes == nil {
		return ErrConfiguration
	}
	at := observedAt.UTC()
	lease := s.begin(at)
	if lease == nil {
		return errCIProjection
	}
	scopes := s.scopes()
	if len(scopes) == 0 {
		return ErrConfiguration
	}
	view, err := projectCIHealthTiming(scopes, facts)
	if err != nil {
		return err
	}
	for _, f := range facts {
		if f.AsOf.UTC().After(at) {
			return errCIProjection
		}
	}
	jobLinks, err := attachCIJobHandles(&view, facts, selectJob)
	if err != nil {
		return err
	}
	runLinks, err := attachCIRunHandles(&view, facts, selectRun)
	if err != nil {
		return err
	}
	var workflows map[cihealth.TrendScope]bool
	if !boundedPartial {
		workflows = make(map[cihealth.TrendScope]bool, len(facts))
		for _, f := range facts {
			k := f.Key
			workflows[cihealth.TrendScope{Source: k.Source, RepositoryID: k.RepositoryID, WorkflowID: k.WorkflowID}] = true
		}
	}
	coverage := "observed_subset"
	if boundedPartial {
		coverage = "bounded_partial"
	}
	wire, err := json.Marshal(ciTimingResponse{State: "observed", At: at, Coverage: coverage, View: view})
	if err != nil || len(wire) > maxCIResponseBytes {
		return errCIProjection
	}
	return s.commitTiming(at, lease, wire, workflows, jobLinks, runLinks, active)
}

func (s *CIHealthSnapshot) begin(at time.Time) *ciHealthGeneration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validAtLocked(at) {
		return nil
	}
	return s.generation
}

func (s *CIHealthSnapshot) commit(at time.Time, lease *ciHealthGeneration, wire []byte, workflows map[cihealth.TrendScope]bool) error {
	return s.commitTiming(at, lease, wire, workflows, nil, nil, nil)
}

func (s *CIHealthSnapshot) commitTiming(at time.Time, lease *ciHealthGeneration, wire []byte, workflows map[cihealth.TrendScope]bool,
	jobLinks map[string]ciJobLinkTarget, runLinks map[string]ciRunLinkTarget, active func() bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validAtLocked(at) || lease != s.generation || s.dirCycle != nil && (active == nil || !active()) {
		return errCIProjection
	}
	s.latest, s.body, s.generation = at, wire, &ciHealthGeneration{}
	s.readerActive = active
	s.history = ciHistoryResponse{}
	s.recorded = ciUsageResponse{}
	s.usage = ciUsageResponse{}
	s.workflows, s.jobLinks, s.runLinks = workflows, jobLinks, runLinks
	return nil
}

func (s *CIHealthSnapshot) validAtLocked(at time.Time) bool {
	now, stable := s.wallLocked()
	return stable && !s.stopped && !at.IsZero() && at.After(s.latest) && !at.After(now) && now.Before(at.Add(ciDisplayLifetime))
}

// wallLocked samples the clock after acquiring the lock. An observed wall
// reversal clears the result and fences pending publication, preserving the
// largest time we have actually observed until the clock catches up.
func (s *CIHealthSnapshot) wallLocked() (time.Time, bool) {
	now := s.clock().UTC()
	if now.Before(s.checked) {
		s.fenceLocked()
		return now, false
	}
	s.checked = now
	return now, true
}

// Withdraw clears the current result and fences every in-flight publication.
func (s *CIHealthSnapshot) Withdraw() {
	if s == nil || s.clock == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.wallLocked()
	s.fenceLocked()
}

// Stop permanently fences publications before the owned CI reader closes.
// Do not call source close, history, or socket methods under the snapshot lock.
func (s *CIHealthSnapshot) Stop() {
	if s == nil || s.clock == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	s.fenceLocked()
}

func (s *CIHealthSnapshot) fenceLocked() {
	s.body, s.generation = nil, &ciHealthGeneration{}
	s.readerActive = nil
	s.history = ciHistoryResponse{}
	s.recorded = ciUsageResponse{}
	s.usage = ciUsageResponse{}
	s.workflows, s.jobLinks, s.runLinks = nil, nil, nil
	if s.checked.After(s.latest) {
		s.latest = s.checked
	}
}

func (s *CIHealthSnapshot) read() []byte { return s.timingResponse(false, false, false, false, false) }

func (s *CIHealthSnapshot) timingResponse(leasedUsage, leasedRetainedUsage, recordedResults, partialAssignments, timeline bool) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, stable := s.wallLocked()
	if s.readerActive != nil && !s.readerActive() {
		s.fenceLocked()
		return nil
	}
	if !stable || now.Before(s.latest) || !now.Before(s.latest.Add(ciDisplayLifetime)) {
		s.body = nil
		s.history = ciHistoryResponse{}
		s.usage = ciUsageResponse{}
		s.workflows, s.jobLinks, s.runLinks = nil, nil, nil
	}
	if s.recorded.body != nil {
		if len(s.body) > 0 && now.Before(s.recorded.expires) && s.recorded.current() {
			if s.recorded.partial && !partialAssignments {
				return s.body
			}
			if recordedResults && timeline && s.recorded.withTimeline != nil {
				return s.recorded.withTimeline
			}
			if recordedResults && s.recorded.withResults != nil {
				return s.recorded.withResults
			}
			return s.recorded.body
		}
		s.recorded = ciUsageResponse{}
	}
	if leasedUsage && s.usage.current != nil && (!now.Before(s.usage.expires) || !s.usage.current()) {
		s.usage = ciUsageResponse{}
		s.history.withUsage = nil
	}
	if s.history.body != nil {
		if now.Before(s.history.expires) && s.history.source.Current() {
			body := s.history.body
			if leasedUsage && s.usage.body != nil && s.history.withUsage != nil {
				body = s.history.withUsage
			}
			const field = `,"retained_usage":`
			if extra := s.history.retainedUsage; leasedRetainedUsage && len(extra) > 0 &&
				now.Before(s.history.retainedUsageExpiry) && len(body)+len(field)+len(extra) <= maxCIResponseBytes &&
				s.history.source.RetainedUsageCurrent() {
				out := make([]byte, 0, len(body)+len(field)+len(extra))
				out = append(out, body[:len(body)-1]...)
				out = append(out, field...)
				out = append(out, extra...)
				return append(out, '}')
			}
			return body
		}
		s.history = ciHistoryResponse{}
	}
	if leasedUsage && s.usage.body != nil {
		return s.usage.body
	}
	return s.body
}

// SetCIHealthSnapshot is a one-time explicit startup attachment. This adds no
// route without a configured source and does not initiate I/O or poll GitHub.
func (h *Handler) SetCIHealthSnapshot(s *CIHealthSnapshot) error {
	if s == nil || s.scopes == nil || !h.ciHealth.CompareAndSwap(nil, s) {
		return ErrConfiguration
	}
	return nil
}

func (h *Handler) serveCIHealth(w http.ResponseWriter, r *http.Request, source *CIHealthSnapshot) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !adminAuthenticated(r, h.tokenHash) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if handles := r.Header.Values(ciJobHandleHeader); len(handles) != 0 {
		serveCIJobLink(w, r, source, handles)
		return
	}
	if handles := r.Header.Values(ciRunHandleHeader); len(handles) != 0 {
		serveCIRunLink(w, r, source, handles)
		return
	}
	// Older clients reject new top-level keys. Opt-in changes only the
	// representation for the already authenticated owner GET.
	local := sameOrigin(r)
	requested := func(header string) bool {
		versions := r.Header.Values(header)
		return local && len(versions) == 1 && versions[0] == "leased-v1"
	}
	body := source.timingResponse(requested("X-GARM-CI-Usage"), requested("X-GARM-CI-Retained-Usage"), requested("X-GARM-CI-Recorded-Results"), requested("X-GARM-CI-Partial-Assignments"), requested("X-GARM-CI-Timeline"))
	if body == nil {
		_, _ = w.Write([]byte("{\"state\":\"unavailable\",\"timing\":{\"attempts\":[]}}\n"))
		return
	}
	_, _ = w.Write(body)
}
