package garmmanagement

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fixtureRepositoryGroup = "83000000-0000-4000-8000-000000000004"

type repositoryActivationFixture struct {
	db                         *sql.DB
	authority                  string
	lose, unavailable, relapse bool
	wrongScope, omitGuard      bool
	forgeReceipt               bool
	takes, sends, lookups      int
}

func activationProof(v string) string { return strings.Repeat(v, 64) }

func newRepositoryActivationFixture(t *testing.T, path string) *repositoryActivationFixture {
	t.Helper()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`
CREATE TABLE original_effect (scope TEXT PRIMARY KEY, revision TEXT NOT NULL, enabled INTEGER NOT NULL);
CREATE TABLE original_receipt (operation TEXT PRIMARY KEY, payload BLOB NOT NULL);
INSERT INTO original_effect VALUES(?, ?, 0)`, poolID, activationProof("a")); err != nil {
		t.Fatal(err)
	}
	return &repositoryActivationFixture{db: db, authority: activationProof("b")}
}

func (f *repositoryActivationFixture) identity() string { return f.authority }

func (f *repositoryActivationFixture) withActivation(ctx context.Context, s repositoryActivationSubject, use func(repositoryActivationPermit, repositoryActivationSend, func() bool) error) error {
	f.takes++
	if f.unavailable {
		return errRepositoryActivationUnavailable
	}
	if f.wrongScope {
		s.Pool = nextID
	}
	permit := repositoryActivationPermit{
		Subject: s, AdmissionLedger: activationProof("1"), MembershipReceipt: activationProof("2"),
		AdmissionRevision: activationProof("3"), AdmissionRoute: activationProof("4"), InstalledWriter: f.authority,
		WriterEpoch: activationProof("c"), ExpectedSourceRevision: activationProof("a"),
	}
	return use(permit, f.enableOnce, func() bool { return ctx.Err() == nil && !f.relapse })
}

func (f *repositoryActivationFixture) enableOnce(ctx context.Context, p repositoryActivationPlan, digest string, allow func() bool) (repositoryActivationReceipt, error) {
	f.sends++
	if !f.omitGuard && !allow() {
		return repositoryActivationReceipt{}, errRepositoryActivationUnavailable
	}
	s := p.Permit.Subject
	r := repositoryActivationReceipt{Protocol: p.Protocol, OperationID: p.OperationID, PlanHash: digest,
		InstalledWriter: p.Permit.InstalledWriter, WriterEpoch: p.Permit.WriterEpoch, PriorRevision: p.Permit.ExpectedSourceRevision}
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		return repositoryActivationReceipt{}, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE original_effect SET enabled=1, revision=? WHERE scope=? AND revision=? AND enabled=0", activationProof("f"), s.Pool, r.PriorRevision)
	if err != nil {
		return repositoryActivationReceipt{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return repositoryActivationReceipt{}, err
	}
	if n == 1 {
		r.CommittedRevision = activationProof("f")
		r.Outcome = "enabled"
	} else {
		r.Outcome = "rejected_no_effect"
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO original_receipt (operation,payload) VALUES(?,?)", p.OperationID, encoded(r)); err != nil {
		return repositoryActivationReceipt{}, err
	}
	if err = tx.Commit(); err != nil {
		return repositoryActivationReceipt{}, err
	}
	if f.lose {
		return repositoryActivationReceipt{}, errors.New("disposable original acknowledgement lost")
	}
	return r, nil
}

func (f *repositoryActivationFixture) lookupOriginal(ctx context.Context, p repositoryActivationPlan, _ string, allow func() bool) (repositoryActivationReceipt, error) {
	f.lookups++
	if !allow() {
		return repositoryActivationReceipt{}, errRepositoryActivationUnavailable
	}
	var raw []byte
	var r repositoryActivationReceipt
	err := f.db.QueryRowContext(ctx, "SELECT payload FROM original_receipt WHERE operation=?", p.OperationID).Scan(&raw)
	if err != nil {
		return repositoryActivationReceipt{}, err
	}
	if err = json.Unmarshal(raw, &r); err != nil {
		return repositoryActivationReceipt{}, err
	}
	if f.forgeReceipt {
		r.PlanHash = activationProof("5")
	}
	return r, nil
}

func configuredActivationTestFixture(t *testing.T) (*RepositoryPreactivationReviewer, *Journal, *activationFixtureReads, string) {
	t.Helper()
	ctx := t.Context()
	m, j, c, stock, path := stageSetup(t)
	github, scope, writer, calls, _ := originFixture(t, j, c)
	scope.ForgeEndpoint = "disposable-forge"
	writer.scope = scope
	writer.created.ForgeEndpoint = scope.ForgeEndpoint
	writer.readback.ForgeEndpoint = scope.ForgeEndpoint
	if _, err := m.registerRepositoryOrigin(ctx, scope, github, writer); err != nil {
		t.Fatal(err)
	}
	stage := DisabledPoolStageScope{RequestID: requestID, RepositoryID: repoID, PoolID: poolID, ForgeEndpoint: scope.ForgeEndpoint}
	if _, err := m.CreateDisabledPool(ctx, stage.RequestID, stage.RepositoryID, stageExpected(t, c), nativeStageSpec(), "prior isolated stage"); err != nil {
		t.Fatal(err)
	}
	r, err := NewRepositoryPreactivationReviewer(m, scope.key(), stage, github)
	if err != nil {
		t.Fatal(err)
	}
	return r, j, &activationFixtureReads{
		githubReads: func() int32 { return calls.Load() }, poolReads: func() int { return stock.gets },
	}, path
}

type activationFixtureReads struct {
	githubReads func() int32
	poolReads   func() int
}

func TestConfiguredRepositoryActivationNeverReplaysWriteAndRecoversOriginalReceipt(t *testing.T) {
	ctx := t.Context()
	r, j, reads, path := configuredActivationTestFixture(t)
	m := r.manager
	w := newRepositoryActivationFixture(t, filepath.Join(t.TempDir(), "source.db"))
	w.lose = true
	if _, err := r.activateConfiguredRepositoryPool(ctx, fixtureRepositoryGroup, w); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	status, err := m.Status(ctx)
	if err != nil || !status.WriteBlocked || len(status.Pending) != 1 || status.Pending[0].State != "unknown" || m.CanResolvePoolIntent(status.Pending[0]) ||
		!RequiresOriginalRepositoryActivationReceipt(status.Pending[0]) || w.sends != 1 {
		t.Fatalf("missing durable hold %+v %v", status, err)
	}
	beforeGit, beforePool := reads.githubReads(), reads.poolReads()
	if _, err = m.ReconcilePending(ctx); !errors.Is(err, ErrBlocked) {
		t.Fatal("generic current-state reconcile crossed activation lane", err)
	}
	if _, err = r.activateConfiguredRepositoryPool(ctx, fixtureRepositoryGroup, w); !errors.Is(err, ErrBlocked) {
		t.Fatal("same exact write got another attempt", err)
	}
	if beforeGit != reads.githubReads() || beforePool != reads.poolReads() || w.sends != 1 {
		t.Fatal("blocked path did source work")
	}
	lineage := j.Lineage()
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenJournal(path, lineage)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	other, err := New(m.remote, reopened)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := NewRepositoryPreactivationReviewer(other, r.originRequestID, r.stage, r.github)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = recovery.recoverConfiguredRepositoryPool(ctx, nextID, w); !errors.Is(err, ErrBlocked) || w.lookups != 0 {
		t.Fatal("wrong group crossed receipt boundary", err)
	}
	w.forgeReceipt = true
	if _, err = recovery.recoverConfiguredRepositoryPool(ctx, fixtureRepositoryGroup, w); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal("forged result resolved original intent", err)
	}
	w.forgeReceipt = false
	got, err := recovery.recoverConfiguredRepositoryPool(ctx, fixtureRepositoryGroup, w)
	if err != nil || got.Outcome != "enabled" || w.lookups != 2 || w.sends != 1 || reads.githubReads() != beforeGit || reads.poolReads() != beforePool {
		t.Fatalf("original receipt not recovered without replay: %+v %v", got, err)
	}
	status, err = other.Status(ctx)
	if err != nil || status.WriteBlocked || len(status.Pending) != 0 {
		t.Fatalf("valid original receipt did not resolve hold: %+v %v", status, err)
	}
}

func TestConfiguredRepositoryActivationRefusesMissingBoundaryAndMalformedSourceSemantics(t *testing.T) {
	for _, mode := range []string{"no-authority", "unqualified", "wrong-scope", "lease-gone", "expired-before-timer", "missing-guard", "positive", "atomic-no-effect"} {
		t.Run(mode, func(t *testing.T) {
			r, _, reads, _ := configuredActivationTestFixture(t)
			w := newRepositoryActivationFixture(t, filepath.Join(t.TempDir(), "source.db"))
			var authority repositoryActivationAuthority = w
			beforeGit, beforePool := reads.githubReads(), reads.poolReads()
			ctx := t.Context()
			switch mode {
			case "no-authority":
				authority = nil
			case "unqualified":
				w.unavailable = true
			case "wrong-scope":
				w.wrongScope = true
			case "lease-gone":
				w.relapse = true
			case "expired-before-timer":
				ctx = deadlineBeforeTimerFixture{Context: ctx, deadline: time.Now().Add(-time.Millisecond)}
			case "missing-guard":
				w.omitGuard = true
			case "atomic-no-effect":
				if _, err := w.db.Exec("UPDATE original_effect SET revision=?", activationProof("e")); err != nil {
					t.Fatal(err)
				}
			}
			got, err := r.activateConfiguredRepositoryPool(ctx, fixtureRepositoryGroup, authority)
			status, statusErr := r.manager.Status(t.Context())
			if statusErr != nil {
				t.Fatal(statusErr)
			}
			switch mode {
			case "positive", "atomic-no-effect":
				want := "enabled"
				if mode == "atomic-no-effect" {
					want = "rejected_no_effect"
				}
				if err != nil || got.Outcome != want || w.sends != 1 || status.WriteBlocked {
					t.Fatalf("expected original %s receipt, got %+v %v", want, got, err)
				}
			case "missing-guard":
				if !errors.Is(err, ErrOutcomeUnknown) || !status.WriteBlocked || w.sends != 1 {
					t.Fatal("unguarded fixture response settled", err)
				}
			default:
				if !errors.Is(err, errRepositoryActivationUnavailable) || status.WriteBlocked || w.sends != 0 {
					t.Fatal("unqualified adapter crossed dispatch or left a hold", err)
				}
				if (mode == "no-authority" || mode == "expired-before-timer") && (reads.githubReads() != beforeGit || reads.poolReads() != beforePool || w.takes != 0) {
					t.Fatal("default-off activation performed any lookup")
				}
			}
		})
	}
}
