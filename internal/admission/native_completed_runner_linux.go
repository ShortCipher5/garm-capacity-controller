package admission

import (
	"context"
	"database/sql"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

// CompletedRunnerFacts is an advisory join of durable registration and fresh
// completion. It never proves exclusive tenure, process epoch or retirement.
type CompletedRunnerFacts struct {
	Job                                cihealth.JobKey
	RunnerID                           int64
	ResourceID                         string
	StockSourceID                      string
	StockInstanceUUID                  string
	StockPoolUUID                      string
	StartedAt, CompletedAt, ObservedAt time.Time
}

// CompletedRunnerObservation is a short-lived projection issued only after
// checking the original persisted payload and exact completed job row.
type CompletedRunnerObservation struct {
	facts   CompletedRunnerFacts
	current func() bool
}

func (o CompletedRunnerObservation) Facts() (CompletedRunnerFacts, bool) {
	if o.current == nil || !o.current() {
		return CompletedRunnerFacts{}, false
	}
	return o.facts, true
}

// ObserveCompletedRunner needs no current GARM row, guest, or source network
// read. The caller supplies a fresh, opaque GitHub completion receipt; a saved
// completion alone cannot revive eligibility after the ephemeral guest stops.
// originalResourceID must come from the separately authenticated original
// allocation. This method cannot select an original incarnation.
func (s *SQLiteStore) ObserveCompletedRunner(ctx context.Context, permit, originalResourceID string,
	source *demandrepair.CIHealthSource, receipt demandrepair.ExactJobCompletion) (CompletedRunnerObservation, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || source == nil || permit == "" || originalResourceID == "" {
		return CompletedRunnerObservation{}, ErrNativeJob
	}
	f, ok := receipt.Facts(source)
	if !ok {
		return CompletedRunnerObservation{}, ErrNativeJob
	}
	var facts CompletedRunnerFacts
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		r, err := nativeJobRecord(tx, permit, "completed")
		if err != nil {
			return err
		}
		b, err := nativeRunnerBinding(tx, permit)
		if err != nil {
			return err
		}
		if b.ResourceID != originalResourceID || !matchCompletedRunnerIdentity(r.Observation, f) ||
			b.Runner.RunnerID != f.RunnerID {
			return ErrNativeJob
		}
		var enrolled bool
		for _, repo := range source.Repositories() {
			if repo.Repository == r.Observation.Repository && repo.GitHubID == f.Job.Attempt.RepositoryID {
				enrolled = true
				break
			}
		}
		if !enrolled || source.SourceID() != f.Job.Attempt.Source {
			return ErrNativeJob
		}
		facts = CompletedRunnerFacts{
			Job: f.Job, RunnerID: f.RunnerID, ResourceID: b.ResourceID,
			StockSourceID: b.StockSourceIdentity, StockInstanceUUID: b.Instance.ID, StockPoolUUID: b.Instance.Pool,
			StartedAt: f.StartedAt, CompletedAt: f.CompletedAt, ObservedAt: f.ObservedAt,
		}
		return nil
	})
	current := func() bool {
		g, ok := receipt.Facts(source)
		return ctx.Err() == nil && ok && g == f
	}
	if err != nil || !current() {
		return CompletedRunnerObservation{}, ErrNativeJob
	}
	return CompletedRunnerObservation{facts: facts, current: current}, nil
}

func matchCompletedRunnerIdentity(job demandrepair.JobLifecycle, exact demandrepair.ExactJobCompletionFacts) bool {
	return job.ExactJob != nil && *job.ExactJob == exact.Job && job.RunnerID == exact.RunnerID &&
		job.CompletedAt != nil && job.StartedAt.Equal(exact.StartedAt) && job.CompletedAt.Equal(exact.CompletedAt) &&
		job.Status == "completed" && job.Conclusion == exact.Conclusion
}
