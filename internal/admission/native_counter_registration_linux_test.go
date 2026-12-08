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
	first, ok := observeCounterFixture(state, f)
	if !ok || !first.AttachedAt.After(first.StartedAt) || first.ObservedAt != f.ObservedAt {
		t.Fatal("active observation changed clock", first)
	}
	other := f
	other.RunnerID++
	if _, ok := observeCounterFixture(state, other); ok {
		t.Fatal("foreign runner accepted")
	}
	if _, ok := observeCounterFixture(state, f); !ok {
		t.Fatal("foreign runner poisoned original")
	}
	conflict := f
	conflict.JobID++
	var wg sync.WaitGroup
	for _, v := range []demandrepair.CIRunnerAssignmentFacts{conflict, f} {
		wg.Add(1)
		go func() { defer wg.Done(); observeCounterFixture(state, v) }()
	}
	wg.Wait()
	if _, ok := observeCounterFixture(state, f); ok {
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
			if _, ok := observeCounterFixture(s, f); ok {
				t.Fatal("stale assignment accepted")
			}
		})
	}
	var zero NativeCounterRegistration
	zero.Revoke()
	if zero.Current() {
		t.Fatal("zero registration reported current")
	}
	if _, ok := zero.Facts(); ok {
		t.Fatal("zero registration returned facts")
	}
	if _, ok := zero.BindActive(demandrepair.ActiveRunnerAssignment{}); ok {
		t.Fatal("zero registration accepted")
	}
}

func TestCounterRegistrationCurrentAndFactsRespectCustody(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now().UTC().Truncate(time.Second)
	s := &counterRegistrationState{
		ctx: ctx, store: &SQLiteStore{},
		permit: "permit-1", resource: "11111111-1111-4111-8111-111111111111",
		repository: "22222222-2222-4222-8222-222222222222", stockSource: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		row: "33333333-3333-4333-8333-333333333333", pool: "44444444-4444-4444-8444-444444444444",
		githubSource: "gh-source", domainID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		policyDigest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		controllerID: "55555555-5555-4555-8555-555555555555", providerName: "native-provider",
		ownershipFingerprint: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		instanceName:         "runner-one", githubRepo: 99, runner: 42,
		boundAt: now, runnerObservedAt: now.Add(-time.Second),
	}
	r := NativeCounterRegistration{s}
	if !r.Current() {
		t.Fatal("live registration reported not current")
	}
	facts, ok := r.Facts()
	if !ok || facts.PermitID != "permit-1" || facts.ResourceID != s.resource ||
		facts.DomainID != s.domainID || facts.PolicyDigest != s.policyDigest ||
		facts.InstanceName != "runner-one" || facts.Row.AgentID != 42 ||
		facts.Enrolled.GitHubSource != "gh-source" || facts.Enrolled.GitHubRepositoryID != 99 ||
		facts.Enrolled.OwnershipFingerprint != s.ownershipFingerprint ||
		facts.Row.OwnershipFingerprint != s.ownershipFingerprint || !facts.BoundAt.Equal(now) {
		t.Fatalf("unexpected registration facts: %+v ok=%v", facts, ok)
	}
	r.Revoke()
	if r.Current() {
		t.Fatal("revoked registration still current")
	}
	if _, ok := r.Facts(); ok {
		t.Fatal("revoked registration still exposed facts")
	}
}

func observeCounterFixture(s *counterRegistrationState, f demandrepair.CIRunnerAssignmentFacts) (ActiveCounterAssignmentFacts, bool) {
	return s.observe(func() (demandrepair.CIRunnerAssignmentFacts, bool) { return f, true })
}

// Deadline expiry can precede timer-driven cancellation. The fixture
// explicitly separates those to test the strict check without sleeping.
type counterRegistrationDeadlineTestContext struct {
	context.Context
	due time.Time
}

func (c *counterRegistrationDeadlineTestContext) Deadline() (time.Time, bool) {
	return c.due, true
}

func TestCounterRegistrationUnsealsOnlyWhileOwnerLifetimeIsCurrent(t *testing.T) {
	now := time.Now()
	f := demandrepair.CIRunnerAssignmentFacts{SourceID: "source", RepositoryID: 2, RunnerID: 7, RunID: 12, WorkflowID: 5, Attempt: 1, JobID: 8, StartedAt: now.Add(-time.Second).UTC(), ObservedAt: now.UTC()}
	for _, phase := range []string{"before-unseal", "during-unseal"} {
		t.Run(phase, func(t *testing.T) {
			ctx := &counterRegistrationDeadlineTestContext{Context: t.Context(), due: now.Add(time.Hour)}
			if phase == "before-unseal" {
				ctx.due = now
			}
			s := &counterRegistrationState{ctx: ctx, store: &SQLiteStore{}, githubRepo: 2, runner: 7, boundAt: f.StartedAt}
			calls := 0
			got, ok := s.observe(func() (demandrepair.CIRunnerAssignmentFacts, bool) {
				if s.mu.TryLock() {
					s.mu.Unlock()
					t.Fatal("unsealed receipt before entering the serialized transition")
				}
				calls++
				ctx.due = now
				return f, true
			})
			wantCalls := 0
			if phase == "during-unseal" {
				wantCalls = 1
			}
			if ctx.Err() != nil || ok || got != (ActiveCounterAssignmentFacts{}) || calls != wantCalls ||
				s.job.JobID != 0 || !s.attachedAt.IsZero() || s.revoked {
				t.Fatalf("expired local owner admitted or changed an assignment: calls=%d accepted=%v", calls, ok)
			}
		})
	}
}
