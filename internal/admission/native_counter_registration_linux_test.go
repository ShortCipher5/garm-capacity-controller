package admission

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

func TestCounterRegistrationPositiveConflictIrreversible(t *testing.T) {
	start := time.Now().Add(-time.Second).UTC()
	state := &counterRegistrationState{ctx: context.Background(), store: &SQLiteStore{}, githubRepo: 2, runner: 7, boundAt: start.Add(-time.Second)}
	f := demandrepair.CIRunnerAssignmentFacts{SourceID: "source", RepositoryID: 2, RunnerID: 7, RunID: 12, WorkflowID: 5, Attempt: 1, JobID: 8, StartedAt: start, ObservedAt: time.Now().UTC()}
	first, ok := state.observe(f)
	if !ok || !first.AttachedAt.After(first.StartedAt) || first.ObservedAt != f.ObservedAt {
		t.Fatal("active observation changed clock", first)
	}
	other := f
	other.RunnerID++
	if _, ok := state.observe(other); ok {
		t.Fatal("foreign runner accepted")
	}
	if _, ok := state.observe(f); !ok {
		t.Fatal("foreign runner poisoned original")
	}
	conflict := f
	conflict.JobID++
	var wg sync.WaitGroup
	for _, v := range []demandrepair.CIRunnerAssignmentFacts{conflict, f} {
		wg.Add(1)
		go func() { defer wg.Done(); state.observe(v) }()
	}
	wg.Wait()
	if _, ok := state.observe(f); ok {
		t.Fatal("revoked conflicting assignment revived")
	}
}
func TestCounterRegistrationRefusesLostEpoch(t *testing.T) {
	start := time.Now().UTC()
	f := demandrepair.CIRunnerAssignmentFacts{SourceID: "source", RepositoryID: 2, RunnerID: 7, RunID: 12, WorkflowID: 5, Attempt: 1, JobID: 8, StartedAt: start, ObservedAt: start}
	for _, tc := range []string{"closed", "poisoned", "canceled", "revoked-copy", "pre-registration", "completed"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := &counterRegistrationState{ctx: ctx, store: &SQLiteStore{}, githubRepo: 2, runner: 7, boundAt: start}
			r := NativeCounterRegistration{s}
			switch tc {
			case "closed":
				s.store.closed.Store(true)
			case "poisoned":
				s.store.poisoned.Store(true)
			case "canceled":
				cancel()
			case "revoked-copy":
				copy := r
				copy.Revoke()
			case "pre-registration":
				s.boundAt = start.Add(time.Nanosecond)
			case "completed":
				s.completed = true
			}
			if _, ok := s.observe(f); ok {
				t.Fatal("stale assignment accepted")
			}
		})
	}
	var zero NativeCounterRegistration
	zero.Revoke()
	if _, ok := zero.BindActive(demandrepair.ActiveRunnerAssignment{}); ok {
		t.Fatal("zero registration accepted")
	}
}
