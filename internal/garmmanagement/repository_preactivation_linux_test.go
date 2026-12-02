package garmmanagement

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestRepositoryPreactivationLinksOnlyOriginalReceiptAndFreshExactStage(t *testing.T) {
	for _, mode := range []string{
		"exact", "missing-origin", "unknown-origin", "different-origin-uuid", "stage-before-origin", "cross-github-source", "cross-repository-locator",
		"disabled-settings-drift", "github-changed-after-stage", "origin-receipt-changed-during-read",
		"expired-inherited-deadline", "deadline-during-stage", "journal-replaced-during-stage",
	} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			m, j, c, stock, path := stageSetup(t)
			github, scope, writer, calls, switched := originFixture(t, j, c)
			scope.ForgeEndpoint = "disposable-forge"
			writer.scope = scope
			writer.created.ForgeEndpoint = scope.ForgeEndpoint
			writer.readback.ForgeEndpoint = scope.ForgeEndpoint
			stageScope := DisabledPoolStageScope{RequestID: requestID, RepositoryID: repoID, PoolID: poolID, ForgeEndpoint: scope.ForgeEndpoint}
			stage := func() {
				t.Helper()
				record, err := m.CreateDisabledPool(ctx, stageScope.RequestID, stageScope.RepositoryID, stageExpected(t, c), nativeStageSpec(), "prior isolated stage")
				if err != nil || record.PoolID != stageScope.PoolID {
					t.Fatal("fixture has no genuine stage receipt", err)
				}
			}
			stageFirst := mode == "stage-before-origin" || mode == "unknown-origin"
			if stageFirst {
				stage()
			}
			if mode != "missing-origin" {
				if mode == "different-origin-uuid" {
					writer.created.UUID, writer.readback.UUID = nextID, nextID
				}
				if mode == "unknown-origin" {
					writer.createErr = errors.New("fixture original acknowledgement unknown")
				}
				_, err := m.registerRepositoryOrigin(ctx, scope, github, writer)
				if (mode == "unknown-origin" && !errors.Is(err, ErrOutcomeUnknown)) || (mode != "unknown-origin" && err != nil) {
					t.Fatal("invalid original registration fixture", err)
				}
			}
			if !stageFirst {
				stage()
			}
			if mode == "cross-github-source" {
				github, _, _, calls, _ = originFixture(t, j, c)
			}
			if mode == "cross-repository-locator" {
				github, _, _, calls, _ = originFixture(t, j, c, nextID)
				if _, err := NewRepositoryPreactivationReviewer(m, scope.key(), stageScope, github); err == nil {
					t.Fatal("configured GitHub locator did not match selected GARM repository")
				}
			}
			startGitHub, startStage, startPosts := calls.Load(), stock.gets, stock.posts
			startCreates, startOriginReadback := writer.creates, writer.reads
			if mode == "exact" {
				if _, err := c.ObserveDisabledRepoPoolBeforeSource(ctx, repoID, poolID, nativeStageSpec(), func() bool { return false }); err == nil || stock.gets != startStage {
					t.Fatal("exact transport ignored trusted local refusal")
				}
				checks := 0
				if _, err := github.ReviewBeforeSource(ctx, func() bool { checks++; return checks == 1 }); err == nil ||
					checks != 2 || calls.Load() != startGitHub {
					t.Fatal("exact GitHub read ignored refusal after token resolution")
				}
			}
			if mode == "disabled-settings-drift" {
				stock.observationEdit = func(row map[string]any) { row["enabled"] = true }
			}
			if mode == "github-changed-after-stage" {
				switched.Store(startGitHub + 2)
			}
			if mode == "origin-receipt-changed-during-read" {
				stock.beforeGet = func() {
					if _, err := j.db.ExecContext(ctx, "DELETE FROM audit WHERE request_id=? AND kind=?", scope.key(), registrationOriginAckEvent); err != nil {
						t.Error(err)
					}
				}
			}
			reviewCtx := ctx
			restore := func() {}
			var finishedStageWait chan struct{}
			if mode == "expired-inherited-deadline" {
				reviewCtx = deadlineBeforeTimerFixture{Context: ctx, deadline: time.Now().Add(-time.Millisecond)}
			}
			if mode == "deadline-during-stage" {
				timed, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				reviewCtx = timed
				finishedStageWait = make(chan struct{})
				stock.beforeGet = func() {
					<-timed.Done()
					close(finishedStageWait)
				}
			}
			if mode == "journal-replaced-during-stage" {
				displaced := path + ".displaced"
				stock.beforeGet = func() {
					if err := os.Rename(path, displaced); err != nil {
						t.Error(err)
						return
					}
					if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
						t.Error(err)
					}
				}
				restore = func() {
					if _, err := os.Stat(displaced); err == nil {
						_ = os.Remove(path)
						if err := os.Rename(displaced, path); err != nil {
							t.Error(err)
						}
					}
				}
				defer restore()
			}
			before, err := j.Audit(ctx, 0, 30)
			if err != nil {
				t.Fatal(err)
			}
			got, err := m.reviewRepositoryPreactivation(reviewCtx, scope, stageScope, github)
			restore()
			if finishedStageWait != nil {
				select {
				case <-finishedStageWait:
				case <-time.After(time.Second):
					t.Fatal("fixture did not reach the delayed exact GARM read")
				}
			}
			if mode == "exact" {
				if err != nil || got.OriginRequestID != scope.key() || got.Pool.RequestID != stageScope.RequestID ||
					got.Pool.RepositoryID != stageScope.RepositoryID || got.Pool.PoolID != stageScope.PoolID ||
					got.Pool.ForgeEndpointName != stageScope.ForgeEndpoint || got.Pool.Enabled || got.GitHubBeforeAt.IsZero() ||
					got.Pool.ObservedAt.Before(got.GitHubBeforeAt) || got.GitHubAfterAt.Before(got.Pool.ObservedAt) ||
					time.Since(got.GitHubBeforeAt) > 5*time.Second || calls.Load()-startGitHub != 2 || stock.gets-startStage != 1 {
					t.Fatalf("wrong preactivation observation: %+v %v", got, err)
				}
			} else if !errors.Is(err, errRepositoryPreactivationUnavailable) || got != (repositoryPreactivationObservation{}) {
				t.Fatalf("wrong evidence must yield no observation: %+v %v", got, err)
			}
			switch mode {
			case "missing-origin", "unknown-origin", "different-origin-uuid", "stage-before-origin", "cross-github-source", "cross-repository-locator", "expired-inherited-deadline":
				if calls.Load() != startGitHub || stock.gets != startStage {
					t.Fatal("invalid local evidence/scope crossed a source boundary")
				}
			case "deadline-during-stage", "journal-replaced-during-stage":
				if calls.Load()-startGitHub != 1 || stock.gets-startStage != 1 {
					t.Fatal("deadline or replacement failed to stop remaining source reads")
				}
			}
			after, auditErr := j.Audit(ctx, 0, 30)
			want := len(before)
			if mode == "origin-receipt-changed-during-read" {
				want--
			}
			if auditErr != nil || len(after) != want || stock.posts != startPosts || writer.creates != startCreates || writer.reads != startOriginReadback {
				t.Fatal("observation changed the journal or attempted a writer operation", auditErr)
			}
		})
	}
}

// Deadline has passed while the timer has not delivered Done or changed Err.
type deadlineBeforeTimerFixture struct {
	context.Context
	deadline time.Time
}

func (d deadlineBeforeTimerFixture) Deadline() (time.Time, bool) { return d.deadline, true }

func TestConfiguredRepositoryPreactivationReadsCanonicalAcknowledgementOnly(t *testing.T) {
	for _, mode := range []string{"exact", "unknown", "wrong-ticket", "expired", "contradictory-history", "missing-stage-ack", "too-much-history", "while-writer-holds-wal"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			m, j, c, stock, _ := stageSetup(t)
			github, scope, writer, calls, _ := originFixture(t, j, c)
			scope.ForgeEndpoint = "disposable-forge"
			writer.scope = scope
			writer.created.ForgeEndpoint = scope.ForgeEndpoint
			writer.readback.ForgeEndpoint = scope.ForgeEndpoint
			stageScope := DisabledPoolStageScope{RequestID: requestID, RepositoryID: repoID, PoolID: poolID, ForgeEndpoint: scope.ForgeEndpoint}
			if mode == "unknown" {
				writer.createErr = errors.New("fixture original response lost")
			}
			_, err := m.registerRepositoryOrigin(ctx, scope, github, writer)
			if (mode == "unknown" && !errors.Is(err, ErrOutcomeUnknown)) || (mode != "unknown" && err != nil) {
				t.Fatal(err)
			}
			if mode != "unknown" {
				if _, err := m.CreateDisabledPool(ctx, stageScope.RequestID, stageScope.RepositoryID, stageExpected(t, c), nativeStageSpec(), "prior isolated stage"); err != nil {
					t.Fatal(err)
				}
			}
			id := scope.key()
			if mode == "wrong-ticket" {
				id = nextID
			}
			if mode == "expired" {
				ctx = deadlineBeforeTimerFixture{Context: ctx, deadline: time.Now().Add(-time.Millisecond)}
			}
			if mode == "contradictory-history" {
				if _, err := j.db.Exec("DELETE FROM audit WHERE request_id=? AND kind=?", id, registrationOriginAckEvent); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "missing-stage-ack" {
				if _, err := j.db.Exec("DELETE FROM audit WHERE request_id=? AND kind='disabled_pool_uuid_received'", stageScope.RequestID); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "too-much-history" {
				if _, err := j.db.Exec(`WITH RECURSIVE nums(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM nums WHERE i<?)
INSERT INTO audit (request_id,kind,recorded_at) SELECT ?,'fixture',? FROM nums`, repositoryPreactivationAuditLimit, id, timestamp()); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "while-writer-holds-wal" {
				tx, err := j.db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				// The read must use only the committed snapshot and must not
				// request the writer's connection or an IMMEDIATE lock.
				if _, err := tx.ExecContext(ctx, "DELETE FROM audit WHERE request_id=? AND kind=?", id, registrationOriginAckEvent); err != nil {
					t.Fatal(err)
				}
			}
			checker, err := NewRepositoryPreactivationReviewer(m, id, stageScope, github)
			if err != nil {
				t.Fatal(err)
			}
			lastGitHub, lastGet, lastPost, lastCreates := calls.Load(), stock.gets, stock.posts, writer.creates
			result, err := checker.Review(ctx)
			if mode == "exact" || mode == "while-writer-holds-wal" {
				if err != nil || !result.RegistrationAcknowledged || !result.PoolDisabled || result.ActivationAllowed || result.PoolObservedAt.IsZero() ||
					calls.Load()-lastGitHub != 2 || stock.gets-lastGet != 1 {
					t.Fatalf("wrong fixed review: %+v %v", result, err)
				}
			} else if !errors.Is(err, errRepositoryPreactivationUnavailable) || result != (RepositoryPreactivationReview{}) ||
				calls.Load() != lastGitHub || stock.gets != lastGet {
				t.Fatalf("insufficient local provenance contacted a source or returned a fact: %+v %v", result, err)
			}
			if stock.posts != lastPost || writer.creates != lastCreates {
				t.Fatal("diagnostic invoked a write")
			}
		})
	}
}
