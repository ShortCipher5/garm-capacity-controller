package cihealthreport

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

const (
	publicationStoreFormat     = "garm-test-report-publications-v1"
	publicationStoreMaxBytes   = 8 << 20
	publicationStoreMaxRecords = 4096
	publicationStoreMaxScopes  = 64
)

// PublicationFileStore is a single-writer local snapshot store for retained
// test report publications. It is the offline reference implementation of
// Store: atomic rename publication, fail-closed open, idempotent saves,
// cross-attempt reuse rejection and retention purges by the shared history
// window. Long-lived multi-writer durability belongs to the Plan 05 history
// lifecycle; this store never invents a second authority.
type PublicationFileStore struct {
	mu     sync.Mutex
	path   string
	now    func() time.Time
	state  publicationStoreState
	closed bool
}

type publicationStoreState struct {
	Format       string              `json:"format"`
	Publications []StoredPublication `json:"publications"`
}

// UnmarshalJSON preserves the v1 snapshot field layout but requires a
// uniquely present numeric Retry in a retained report. A missing or null field
// must not be promoted to evidence of an initial execution on restart.
func (r *StoredReport) UnmarshalJSON(raw []byte) error {
	// encoding/json would accept a lone case alias for Retry. Scan only
	// object keys at this level; nested keys and text must not count. The
	// caller bounds the snapshot, and RawMessage reuses its scratch buffer.
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return ErrReportStore
	}
	seen := false
	var scratch json.RawMessage
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		if err != nil || !ok || d.Decode(&scratch) != nil {
			return ErrReportStore
		}
		if strings.EqualFold(key, "Retry") {
			if key != "Retry" || seen || bytes.Equal(bytes.TrimSpace(scratch), []byte("null")) {
				return ErrReportStore
			}
			seen = true
		}
	}
	if !seen {
		return ErrReportStore
	}
	// Use the native field types (including uint16), retaining the store's
	// unknown-field refusal inside nested reports and case observations.
	type reportFields StoredReport
	var fields reportFields
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&fields); err != nil {
		return ErrReportStore
	}
	*r = StoredReport(fields)
	return nil
}

// OpenPublicationStore opens (or initializes) one private local snapshot
// file. An existing unreadable or foreign file is refused, never truncated
// or rewritten: a damaged store is an operator decision, not silent loss.
func OpenPublicationStore(path string) (*PublicationFileStore, error) {
	return openPublicationStore(path, time.Now)
}

func openPublicationStore(path string, now func() time.Time) (*PublicationFileStore, error) {
	if path == "" || now == nil {
		return nil, ErrReportStore
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, ErrReportStore
	}
	s := &PublicationFileStore{path: absolute, now: now, state: publicationStoreState{Format: publicationStoreFormat, Publications: []StoredPublication{}}}
	info, err := os.Lstat(absolute)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := s.persist(); err != nil {
			return nil, err
		}
	case err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > publicationStoreMaxBytes:
		return nil, ErrReportStore
	default:
		raw, err := openBoundedPublicationSnapshot(absolute, info)
		if err != nil {
			return nil, ErrReportStore
		}
		var state publicationStoreState
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&state) != nil || d.Decode(new(any)) != io.EOF ||
			state.Format != publicationStoreFormat || !s.adopt(state) {
			return nil, ErrReportStore
		}
	}
	s.purge()
	return s, nil
}

func openBoundedPublicationSnapshot(path string, expected os.FileInfo) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrReportStore
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		info.Size() > publicationStoreMaxBytes || !os.SameFile(expected, info) {
		return nil, ErrReportStore
	}
	return readBoundedPublicationSnapshot(f)
}

func readBoundedPublicationSnapshot(r io.Reader) ([]byte, error) {
	// The extra byte distinguishes a file exactly at the bound from a file
	// that grew after stat without reading or allocating for the full file.
	raw, err := io.ReadAll(io.LimitReader(r, publicationStoreMaxBytes+1))
	if err != nil || len(raw) > publicationStoreMaxBytes {
		return nil, ErrReportStore
	}
	return raw, nil
}

func validRetentionScope(scope cihealth.HistoryScope) bool {
	return sourceAtom(scope.Source) && scope.RepositoryID > 0 && scope.WorkflowID > 0
}

func validAttemptKey(attempt cihealth.AttemptKey) bool {
	return sourceAtom(attempt.Source) && attempt.RepositoryID > 0 && attempt.WorkflowID > 0 && attempt.RunID > 0 && attempt.Attempt > 0
}

// adopt sanity-checks every retained record before it becomes readable.
func (s *PublicationFileStore) adopt(state publicationStoreState) bool {
	if len(state.Publications) > publicationStoreMaxRecords {
		return false
	}
	seen := make(map[cihealth.AttemptKey]bool, len(state.Publications))
	scopes := make(map[cihealth.HistoryScope]bool)
	type artifactKey struct {
		source   string
		repo, id int64
	}
	claimed := make(map[artifactKey]bool)
	for _, pub := range state.Publications {
		if !validStoredPublication(pub) || seen[pub.Attempt] {
			return false
		}
		claim := func(id int64) bool {
			key := artifactKey{pub.Attempt.Source, pub.Attempt.RepositoryID, id}
			if claimed[key] {
				return false
			}
			claimed[key] = true
			return true
		}
		for _, report := range pub.Reports {
			if !claim(report.ArtifactID) {
				return false
			}
		}
		for _, metadata := range pub.Metadata {
			if !claim(metadata.ArtifactID) {
				return false
			}
		}
		seen[pub.Attempt] = true
		scopes[pub.Scope] = true
		if len(scopes) > publicationStoreMaxScopes {
			return false
		}
	}
	s.state = state
	if s.state.Publications == nil {
		s.state.Publications = []StoredPublication{}
	}
	return true
}

// Validate count limits before summing, then ensure the stored timing
// statistics are compatible with a bounded nearest-rank sample.
func validStoredSummary(r StoredReport) bool {
	t := r.Totals
	if t.Cases < 0 || t.Cases > MaxCases || t.Passed < 0 || t.Passed > t.Cases ||
		t.Failed < 0 || t.Failed > t.Cases || t.Errors < 0 || t.Errors > t.Cases ||
		t.Skipped < 0 || t.Skipped > t.Cases ||
		t.Passed+t.Failed+t.Errors+t.Skipped != t.Cases ||
		r.Timed < 0 || r.Timed > t.Cases || r.P95 < 0 || r.P95 > MaxDuration {
		return false
	}
	if r.Timed == 0 {
		return r.TotalTimedDuration == 0 && r.Mean == 0 && r.P95 == 0
	}
	count := time.Duration(r.Timed)
	rank := (95*count + 99) / 100
	return r.TotalTimedDuration >= (count-rank+1)*r.P95 &&
		r.TotalTimedDuration <= rank*r.P95+(count-rank)*MaxDuration &&
		r.Mean == r.TotalTimedDuration/count
}

func validStoredPublication(pub StoredPublication) bool {
	if !validRetentionScope(pub.Scope) || pub.Scope != (cihealth.HistoryScope{Source: pub.Attempt.Source, RepositoryID: pub.Attempt.RepositoryID, WorkflowID: pub.Attempt.WorkflowID}) ||
		!validAttemptKey(pub.Attempt) || pub.ReceivedAt.IsZero() {
		return false
	}
	if len(pub.Reports)+len(pub.Metadata) == 0 || len(pub.Reports)+len(pub.Metadata) > cihealth.MaxRetainedAttemptReports {
		return false
	}
	artifacts := make(map[int64]bool, len(pub.Reports)+len(pub.Metadata))
	slots := make(map[manifestSlot]bool, len(pub.Reports))
	for _, report := range pub.Reports {
		// Match ingestion: each reviewed slot has one artifact in this attempt.
		slot := manifestSlot{shard: report.Shard, retry: report.Retry}
		if report.ArtifactID <= 0 || report.JobID <= 0 || !sourceAtom(report.Shard) || slots[slot] ||
			report.ArchiveSHA256 == ([sha256.Size]byte{}) || report.EntrySHA256 == ([sha256.Size]byte{}) || artifacts[report.ArtifactID] ||
			!validStoredSummary(report) || len(report.Cases) > report.Totals.Cases {
			return false
		}
		occurrences := make(map[int]bool, len(report.Cases))
		var observed Totals
		var observedCount int
		var observedDuration time.Duration
		for _, c := range report.Cases {
			if c.CaseID <= 0 || c.Occurrence <= 0 || c.Occurrence > report.Totals.Cases ||
				occurrences[c.Occurrence] || c.Duration < 0 || c.Duration > MaxDuration || !c.Timed && c.Duration != 0 {
				return false
			}
			switch c.Outcome {
			case Pass, Failure, Error, Skipped:
			default:
				return false
			}
			occurrences[c.Occurrence] = true
			observed.addCase(c.Outcome)
			if c.Timed {
				observedCount++
				observedDuration += c.Duration
			}
		}
		t := report.Totals
		if observed.Passed > t.Passed || observed.Failed > t.Failed || observed.Errors > t.Errors || observed.Skipped > t.Skipped ||
			observedCount > report.Timed || observed.Cases-observedCount > t.Cases-report.Timed ||
			observedDuration > report.TotalTimedDuration || report.TotalTimedDuration-observedDuration > time.Duration(report.Timed-observedCount)*MaxDuration {
			return false
		}
		artifacts[report.ArtifactID] = true
		slots[slot] = true
	}
	for _, metadata := range pub.Metadata {
		if metadata.ArtifactID <= 0 || metadata.ArchiveSHA256 == ([sha256.Size]byte{}) || artifacts[metadata.ArtifactID] {
			return false
		}
		artifacts[metadata.ArtifactID] = true
	}
	return true
}

// SavePublication retains one publication idempotently. Re-saving the
// identical publication returns the existing record; a conflicting claim for
// the same attempt, or evidence already retained for a different attempt,
// refuses the save. Retention is purged by the shared history window.
func (s *PublicationFileStore) SavePublication(ctx context.Context, pub Publication) (SaveResult, error) {
	fail := func() (SaveResult, error) { return SaveResult{}, ErrReportStore }
	if ctx == nil || ctx.Err() != nil {
		return fail()
	}
	stored := StoredPublication{
		Scope: pub.Scope, Attempt: pub.Attempt, ReceivedAt: s.now().UTC(),
		Reports: cloneStoredReports(pub.Reports), Metadata: slices.Clone(pub.Metadata),
	}
	if !validStoredPublication(stored) {
		return fail()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fail()
	}
	s.purge()
	for _, prior := range s.state.Publications {
		if prior.Attempt != stored.Attempt {
			continue
		}
		if prior.Scope != stored.Scope || !reflect.DeepEqual(prior.Reports, stored.Reports) || !reflect.DeepEqual(prior.Metadata, stored.Metadata) {
			return fail() // A changed claim for one exact attempt is a conflict.
		}
		return SaveResult{Record: cloneStoredPublication(prior), Created: false}, nil
	}
	if s.reusedAcrossAttempts(stored) || len(s.state.Publications) >= publicationStoreMaxRecords || s.wouldExceedScopes(stored.Scope) {
		return fail()
	}
	next := publicationStoreState{Format: publicationStoreFormat, Publications: append(slices.Clone(s.state.Publications), stored)}
	if err := s.persistState(next); err != nil {
		return fail()
	}
	s.state = next
	return SaveResult{Record: cloneStoredPublication(stored), Created: true}, nil
}

func (s *PublicationFileStore) reusedAcrossAttempts(stored StoredPublication) bool {
	for _, prior := range s.state.Publications {
		if prior.Attempt == stored.Attempt || prior.Attempt.Source != stored.Attempt.Source || prior.Attempt.RepositoryID != stored.Attempt.RepositoryID {
			continue
		}
		claimed := make(map[int64]bool, len(prior.Reports)+len(prior.Metadata))
		for _, report := range prior.Reports {
			claimed[report.ArtifactID] = true
		}
		for _, metadata := range prior.Metadata {
			claimed[metadata.ArtifactID] = true
		}
		for _, report := range stored.Reports {
			if claimed[report.ArtifactID] {
				return true
			}
		}
		for _, metadata := range stored.Metadata {
			if claimed[metadata.ArtifactID] {
				return true
			}
		}
	}
	return false
}

func (s *PublicationFileStore) wouldExceedScopes(scope cihealth.HistoryScope) bool {
	seen := map[cihealth.HistoryScope]bool{scope: true}
	for _, pub := range s.state.Publications {
		seen[pub.Scope] = true
	}
	return len(seen) > publicationStoreMaxScopes
}

// LoadPublication returns the retained record for one exact attempt. Records
// at or past the retention cutoff are excluded even on an idle store: no
// save or restart is required for retention to take effect.
func (s *PublicationFileStore) LoadPublication(_ context.Context, attempt cihealth.AttemptKey) (StoredPublication, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !validAttemptKey(attempt) {
		return StoredPublication{}, false, ErrReportStore
	}
	for _, pub := range s.state.Publications {
		if pub.Attempt == attempt && !s.expired(pub.ReceivedAt) {
			return cloneStoredPublication(pub), true, nil
		}
	}
	return StoredPublication{}, false, nil
}

// LoadScopePublications returns the in-window publications for one exact
// retention scope, ordered by attempt identity for deterministic reads.
// Expired records are excluded here too, without requiring a save or restart.
func (s *PublicationFileStore) LoadScopePublications(_ context.Context, scope cihealth.HistoryScope) ([]StoredPublication, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !validRetentionScope(scope) {
		return nil, false, ErrReportStore
	}
	out := make([]StoredPublication, 0, len(s.state.Publications))
	for _, pub := range s.state.Publications {
		if pub.Scope != scope || s.expired(pub.ReceivedAt) {
			continue
		}
		out = append(out, cloneStoredPublication(pub))
	}
	slices.SortFunc(out, func(a, b StoredPublication) int {
		return cmp.Or(
			cmp.Compare(a.Attempt.RunID, b.Attempt.RunID),
			cmp.Compare(a.Attempt.Attempt, b.Attempt.Attempt),
		)
	})
	return out, true, nil
}

func cloneStoredPublication(pub StoredPublication) StoredPublication {
	pub.Reports = cloneStoredReports(pub.Reports)
	pub.Metadata = slices.Clone(pub.Metadata)
	return pub
}

// cloneStoredReports copies report rows and their per-case slices so callers
// cannot mutate retained state through shared backing arrays.
func cloneStoredReports(in []StoredReport) []StoredReport {
	out := slices.Clone(in)
	for i := range out {
		out[i].Cases = slices.Clone(out[i].Cases)
	}
	return out
}

// Close releases the store. It is idempotent and never writes on close.
func (s *PublicationFileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

// expired reports whether a record is at or past the shared retention
// cutoff. A record exactly at the cutoff is expired: retention must not
// depend on when the next save or restart happens to fall.
func (s *PublicationFileStore) expired(received time.Time) bool {
	return !received.After(s.now().UTC().Add(-cihealth.HistoryRetentionWindow))
}

// purge drops publications past the shared retention window. Retention is
// scoped: purging one repository never touches another's records. Reads
// enforce the same cutoff independently, so an idle store never serves an
// expired record even between purges.
func (s *PublicationFileStore) purge() {
	kept := s.state.Publications[:0]
	for _, pub := range s.state.Publications {
		if !s.expired(pub.ReceivedAt) {
			kept = append(kept, pub)
		}
	}
	for i := len(kept); i < len(s.state.Publications); i++ {
		s.state.Publications[i] = StoredPublication{}
	}
	s.state.Publications = kept
	if s.state.Publications == nil {
		s.state.Publications = []StoredPublication{}
	}
}

func (s *PublicationFileStore) persist() error {
	return s.persistState(s.state)
}

func (s *PublicationFileStore) persistState(state publicationStoreState) error {
	raw, err := json.Marshal(state)
	if err != nil || len(raw) > publicationStoreMaxBytes {
		return ErrReportStore
	}
	dir := filepath.Dir(s.path)
	temp, err := os.CreateTemp(dir, ".test-report-publications-*.stage")
	if err != nil {
		return ErrReportStore
	}
	defer os.Remove(temp.Name())
	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return ErrReportStore
	}
	if _, err := temp.Write(raw); err != nil {
		temp.Close()
		return ErrReportStore
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return ErrReportStore
	}
	if err := temp.Close(); err != nil {
		return ErrReportStore
	}
	if err := os.Rename(temp.Name(), s.path); err != nil {
		return ErrReportStore
	}
	d, err := os.Open(dir)
	if err != nil {
		return ErrReportStore
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return ErrReportStore
	}
	return nil
}
