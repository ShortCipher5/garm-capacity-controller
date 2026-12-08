package garmmanagement

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// This deliberately exposes no mutation method to the recovery coordinator.
type registrationRecoveryReadOnlyFixture struct{ inner *registrationWriterFixture }

func (r registrationRecoveryReadOnlyFixture) qualifiedScope() (registrationOriginScope, bool) {
	return r.inner.qualifiedScope()
}
func (r registrationRecoveryReadOnlyFixture) readExact(ctx context.Context, id string) (registrationOriginRow, error) {
	return r.inner.readExact(ctx, id)
}

func TestOriginalRegistrationRecoveryReadsOnlyPersistedAcknowledgedUUIDAcrossReopen(t *testing.T) {
	ctx := t.Context()
	m, j, remote, path := setup(t)
	source, scope, writer, calls, _ := originFixture(t, j, remote)
	writer.readErr = errors.New("original exact readback unavailable")
	if _, err := m.registerRepositoryOrigin(ctx, scope, source, writer); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	status := requireRegistrationOriginRecovery(t, m, registrationOriginNeedsProof)
	if len(status.Pending) != 1 || status.Pending[0].State != "unknown" {
		t.Fatal("fixture did not leave durable acknowledged hold")
	}
	lineage := j.Lineage()
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	opened, err := OpenJournal(path, lineage)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	fresh, err := New(remote, opened)
	if err != nil {
		t.Fatal(err)
	}
	writer.readErr = nil
	beforeGit, beforeExact := calls.Load(), writer.reads
	writer.onRead = func(id string) {
		if id != repoID {
			t.Error("recovery did not use exact original acknowledged UUID")
		}
		if pending, err := opened.Pending(ctx); err != nil || len(pending) != 1 || pending[0].State != "unknown" {
			t.Error("recovery changed the hold before independent verification", pending, err)
		}
	}
	qualified := registrationRecoveryReadOnlyFixture{writer}
	got, err := fresh.recoverAcknowledgedRepositoryRegistration(ctx, scope, source, qualified)
	if err != nil || !got.MatchingReadbackObserved || got.AcknowledgedGARMUUID != repoID || got.RequestID != scope.key() ||
		writer.creates != 1 || writer.reads != beforeExact+1 || calls.Load() != beforeGit+2 || remote.reads != 0 || remote.writes != 0 {
		t.Fatalf("recovery was not one exact positive readback: %+v %v", got, err)
	}
	events, err := opened.Audit(ctx, 0, 20)
	if err != nil || len(events) != 4 || events[0].Kind != "intent_committed" || events[1].Kind != registrationOriginAckEvent ||
		events[2].Kind != "unknown" || events[3].Kind != "confirmed" {
		t.Fatalf("recovery lost the original uncertainty history: %+v %v", events, err)
	}
	current, err := fresh.Status(ctx)
	if err != nil || current.WriteBlocked || len(current.Pending) != 0 {
		t.Fatalf("exact verified acknowledgement did not resolve the hold: %+v %v", current, err)
	}
	replayed, err := fresh.recoverAcknowledgedRepositoryRegistration(ctx, scope, source, qualified)
	if err != nil || replayed != got || calls.Load() != beforeGit+2 || writer.reads != beforeExact+1 || writer.creates != 1 {
		t.Fatal("a lost local response required new source activity", replayed, err)
	}
}

func TestOriginalRegistrationRecoveryRefusesMissingOrChangedEvidence(t *testing.T) {
	for _, mode := range []string{"lost-ack", "missing-ack-audit", "different-row", "scope-loss", "identity-moved",
		"late-audit-conflict", "journal-path-changed", "expired-before-timer", "incomplete-history"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			m, j, remote, path := setup(t)
			source, scope, writer, calls, moved := originFixture(t, j, remote)
			writer.readErr = errors.New("defer original matching readback")
			if mode == "lost-ack" {
				writer.createErr = errors.New("original acknowledgement lost")
			}
			if _, err := m.registerRepositoryOrigin(ctx, scope, source, writer); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatal(err)
			}
			writer.readErr = nil
			var queryErr error
			restorePath := func() {}
			defer func() { restorePath() }()
			switch mode {
			case "missing-ack-audit":
				_, queryErr = j.db.ExecContext(ctx, "DELETE FROM audit WHERE request_id=? AND kind=?", scope.key(), registrationOriginAckEvent)
			case "different-row":
				writer.readback.UUID = nextID
			case "scope-loss":
				writer.qualified = false
			case "identity-moved":
				moved.Store(calls.Load() + 2)
			case "late-audit-conflict":
				writer.onRead = func(string) {
					if _, err := j.db.ExecContext(ctx, "DELETE FROM audit WHERE request_id=? AND kind=?", scope.key(), registrationOriginAckEvent); err != nil {
						t.Error(err)
					}
				}
			case "journal-path-changed":
				writer.onRead = func(string) {
					if err := os.Rename(path, path+".displaced"); err != nil {
						t.Error(err)
						return
					}
					restorePath = func() { _ = os.Remove(path); _ = os.Rename(path+".displaced", path) }
					if err := os.WriteFile(path, []byte("ordinary replacement"), 0600); err != nil {
						t.Error(err)
					}
				}
			case "expired-before-timer":
				ctx = deadlineBeforeTimerFixture{Context: ctx, deadline: time.Now().Add(-time.Millisecond)}
			case "incomplete-history":
				_, queryErr = j.db.Exec(`WITH RECURSIVE nums(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM nums WHERE i<?)
INSERT INTO audit (request_id,kind,recorded_at) SELECT ?,'fixture-other-event',? FROM nums`, registrationOriginRecoveryAuditLimit, scope.key(), timestamp())
			}
			if queryErr != nil {
				t.Fatal(queryErr)
			}
			beforeGit, beforeExact := calls.Load(), writer.reads
			got, err := m.recoverAcknowledgedRepositoryRegistration(ctx, scope, source, registrationRecoveryReadOnlyFixture{writer})
			if (!errors.Is(err, ErrBlocked) && !errors.Is(err, errRegistrationOriginUnavailable)) || got != (registrationOriginRecord{}) ||
				writer.creates != 1 || remote.reads != 0 || remote.writes != 0 {
				t.Fatalf("missing authority or original evidence bypassed hold %s: %+v %v", mode, got, err)
			}
			switch mode {
			case "lost-ack", "missing-ack-audit", "scope-loss", "expired-before-timer", "incomplete-history":
				if calls.Load() != beforeGit || writer.reads != beforeExact {
					t.Fatal("bad local evidence crossed an upstream read boundary")
				}
			case "journal-path-changed":
				if calls.Load() != beforeGit+1 || writer.reads != beforeExact+1 {
					t.Fatal("path replacement did not stop trailing source read")
				}
				restorePath()
				restorePath = func() {}
			}
			status, err := m.Status(t.Context())
			if err != nil || !status.WriteBlocked || len(status.Pending) != 1 || status.Pending[0].State != "unknown" {
				t.Fatalf("incomplete recovery changed global write hold: %+v %v", status, err)
			}
		})
	}
}

// A fixture interruption after the original ACK was committed but before any
// matching readback returned leaves the actual coordinator's pending row.
func TestOriginalRegistrationRecoveryResumesPendingAcknowledgedOperation(t *testing.T) {
	ctx := t.Context()
	m, j, remote, path := setup(t)
	source, scope, writer, calls, _ := originFixture(t, j, remote)
	stopped := errors.New("fixture stopped after original ACK")
	writer.onRead = func(string) { panic(stopped) }
	func() {
		defer func() {
			if recovered := recover(); recovered != stopped {
				t.Fatalf("fixture missed the post-ACK interruption point: %v", recovered)
			}
		}()
		_, _ = m.registerRepositoryOrigin(ctx, scope, source, writer)
	}()
	status := requireRegistrationOriginRecovery(t, m, registrationOriginNeedsProof)
	if len(status.Pending) != 1 || status.Pending[0].State != "pending" {
		t.Fatal("fixture did not retain acknowledged pending state")
	}
	reopened, err := OpenJournal(path, j.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	other, err := New(remote, reopened)
	if err != nil {
		t.Fatal(err)
	}
	writer.onRead = nil
	before, reads := calls.Load(), writer.reads
	got, err := other.recoverAcknowledgedRepositoryRegistration(ctx, scope, source, registrationRecoveryReadOnlyFixture{writer})
	if err != nil || got.AcknowledgedGARMUUID != repoID || !got.MatchingReadbackObserved ||
		writer.creates != 1 || writer.reads != reads+1 || calls.Load() != before+2 {
		t.Fatalf("bad recovery of interrupted acknowledged operation: %+v %v", got, err)
	}
}
