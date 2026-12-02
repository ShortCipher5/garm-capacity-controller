//go:build linux

package admission

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/neutralcapture"
)

// neutralAttemptQuery is an advisory GET locator derived from the durable
// protected registration and its exact job history, never from the seal.
type neutralAttemptQuery struct {
	garmRepo string
	query    demandrepair.ExactJobCompletionQuery
}

type neutralAttemptFacts struct {
	Completion    CompletedRunnerFacts
	PayloadDigest string
	Capture       neutralcapture.Request
}

// neutralAttemptCapture associates one retained owner seal with one exact,
// freshly authenticated GitHub job. It does not attest sample coverage,
// exclusive worker tenure, safe release, or any publication authority.
type neutralAttemptCapture struct {
	read func() (neutralAttemptFacts, bool)
}

func (p neutralAttemptCapture) facts() (neutralAttemptFacts, bool) {
	if p.read == nil {
		return neutralAttemptFacts{}, false
	}
	return p.read()
}

// pendingNeutralAttemptQuery derives the exact immutable run-attempt and
// numeric runner GET parameters. The trusted caller must supply the enrolled
// CI Health source and perform ReadExactJobCompletion OUTSIDE SQLite.
func (s *SQLiteStore) pendingNeutralAttemptQuery(ctx context.Context, permit string, source *demandrepair.CIHealthSource) (neutralAttemptQuery, error) {
	var q neutralAttemptQuery
	if s == nil || ctx == nil || ctx.Err() != nil || permit == "" || source == nil {
		return q, errNeutralPermit
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		v, err := readNeutralAttemptSubject(tx, permit, source)
		q = v.locator
		return err
	})
	if err != nil || ctx.Err() != nil {
		return neutralAttemptQuery{}, errNeutralPermit
	}
	return q, nil
}

type neutralAttemptSubject struct {
	locator  neutralAttemptQuery
	capture  pendingNeutralCapture
	want     neutralCaptureExpectation
	terminal demandrepair.JobLifecycle
}

func readNeutralAttemptSubject(tx *sql.Tx, permit string, source *demandrepair.CIHealthSource) (neutralAttemptSubject, error) {
	var none neutralAttemptSubject
	pending, err := neutralCaptureRead(tx, permit)
	if err != nil {
		return none, errNeutralPermit
	}
	want, _, err := neutralExpected(tx, permit)
	if err != nil {
		return none, errNeutralPermit
	}
	active, err := nativeJobRecord(tx, permit, "in_progress")
	if err != nil {
		return none, errNeutralPermit
	}
	terminal, err := nativeJobRecord(tx, permit, "completed")
	if err != nil {
		return none, errNeutralPermit
	}
	locator, ok := neutralAttemptLocator(want, active.Observation, terminal.Observation, source)
	if !ok {
		return none, errNeutralPermit
	}
	return neutralAttemptSubject{locator: locator, capture: pending, want: want, terminal: terminal.Observation}, nil
}

func neutralAttemptLocator(want neutralCaptureExpectation, active, terminal demandrepair.JobLifecycle, source *demandrepair.CIHealthSource) (neutralAttemptQuery, bool) {
	if source == nil || active.Status != "in_progress" || terminal.Status != "completed" ||
		!sameJob(active, terminal) || active.ExactJob == nil || terminal.ExactJob == nil ||
		*active.ExactJob != *terminal.ExactJob || terminal.CompletedAt == nil ||
		!terminal.CompletedAt.After(terminal.StartedAt) || active.ObservedAt.Before(active.StartedAt) ||
		!active.ObservedAt.Before(*terminal.CompletedAt) || !terminal.CompletedAt.Before(want.Stop.ClaimedAt) ||
		terminal.RunnerID != want.Launch.Facts.RunnerAgentID || terminal.RunnerName != want.Envelope.NativeName ||
		terminal.ExactJob.Attempt.Source != source.SourceID() || !neutralAttemptRepositoryMatches(source.Repositories(), terminal) {
		return neutralAttemptQuery{}, false
	}
	return neutralAttemptQuery{garmRepo: terminal.Repository.GarmID, query: demandrepair.ExactJobCompletionQuery{
		Job: *terminal.ExactJob, RunnerID: terminal.RunnerID, RunnerName: terminal.RunnerName,
	}}, true
}

func neutralAttemptRepositoryMatches(repos []demandrepair.CIRepository, terminal demandrepair.JobLifecycle) bool {
	if terminal.ExactJob == nil {
		return false
	}
	for _, repo := range repos {
		if repo.Repository == terminal.Repository && repo.GitHubID == terminal.ExactJob.Attempt.RepositoryID {
			return true
		}
	}
	return false
}

func exactNeutralAttemptMatch(subject neutralAttemptSubject, exact demandrepair.ExactJobCompletionFacts) bool {
	return exact.Job == subject.locator.query.Job && exact.RunnerID == subject.locator.query.RunnerID &&
		matchCompletedRunnerIdentity(subject.terminal, exact) && !exact.ObservedAt.Before(exact.CompletedAt)
}

// bindPendingNeutralAttempt makes no network call and takes no user-supplied
// run, job, cgroup or timing claim. Unknown or legacy job history stays
// unavailable. Job and sample clocks/coverage must still be qualified by
// a later advisory reducer; the seal is not evidence that each point fell
// inside the job.
func (s *SQLiteStore) bindPendingNeutralAttempt(ctx context.Context, permit string, source *demandrepair.CIHealthSource, receipt demandrepair.ExactJobCompletion) (neutralAttemptCapture, error) {
	var none neutralAttemptCapture
	if s == nil || ctx == nil || ctx.Err() != nil || permit == "" || source == nil {
		return none, errNeutralPermit
	}
	verified, ok := receipt.Facts(source)
	if !ok {
		return none, errNeutralPermit
	}
	var subject neutralAttemptSubject
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		subject, err = readNeutralAttemptSubject(tx, permit, source)
		if err != nil || !exactNeutralAttemptMatch(subject, verified) {
			return errNeutralPermit
		}
		if _, ok := decodeBoundNeutralAttempt(subject); !ok {
			return errNeutralPermit
		}
		return nil
	})
	if err != nil {
		return none, errNeutralPermit
	}
	out := neutralAttemptCapture{read: func() (neutralAttemptFacts, bool) {
		now, ok := receipt.Facts(source)
		if !ok || now != verified || ctx.Err() != nil || s.closed.Load() || s.poisoned.Load() {
			return neutralAttemptFacts{}, false
		}
		// A fresh decode returns a copy, including the per-point counters; a
		// consumer cannot change a prior observation or a later caller's facts.
		capture, ok := decodeBoundNeutralAttempt(subject)
		if !ok {
			return neutralAttemptFacts{}, false
		}
		want := subject.want
		return neutralAttemptFacts{
			Completion: CompletedRunnerFacts{
				Job: verified.Job, RunnerID: verified.RunnerID, ResourceID: want.Launch.Facts.ResourceID,
				StockSourceID: want.StockSourceIdentity, StockInstanceUUID: want.StockInstanceID, StockPoolUUID: want.StockPoolID,
				StartedAt: verified.StartedAt, CompletedAt: verified.CompletedAt,
			},
			PayloadDigest: subject.capture.Digest, Capture: capture,
		}, true
	}}
	if _, ok := out.facts(); !ok {
		return none, errNeutralPermit
	}
	return out, nil
}

func decodeBoundNeutralAttempt(subject neutralAttemptSubject) (neutralcapture.Request, bool) {
	// The typed admission adapter checked peer proof, validity windows and
	// contents before atomically recording these exact bytes. Do not add an
	// alternative ingestion path or try to re-create TLS proof on readback.
	var r neutralcapture.Request
	if json.Unmarshal(subject.capture.Payload, &r) != nil || r.Version != neutralcapture.Version ||
		r.Scope != neutralWireExpectation(subject.want).Scope || len(r.Points) < 2 {
		return neutralcapture.Request{}, false
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, subject.capture.Payload) {
		return neutralcapture.Request{}, false
	}
	for _, p := range r.Points {
		if p.Device != subject.want.Launch.Facts.CgroupDevice || p.Inode != subject.want.Launch.Facts.CgroupInode || p.Inode == 0 {
			return neutralcapture.Request{}, false
		}
	}
	return r, true
}
