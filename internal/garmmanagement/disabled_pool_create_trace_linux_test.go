package garmmanagement

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

func TestInspectDisabledPoolCreatePendingCaptureWithoutWriterGate(t *testing.T) {
	m, _, c, upstream, _ := stageSetup(t)
	expected := stageExpected(t, c)
	inReadback := make(chan struct{})
	release := make(chan struct{})
	outcome := make(chan error, 1)
	upstream.getStatus = 503
	upstream.beforeGet = func() {
		close(inReadback)
		<-release
	}
	var unblocked sync.Once
	resume := func() { unblocked.Do(func() { close(release) }) }
	defer resume()
	go func() {
		_, err := m.CreateDisabledPool(t.Context(), requestID, repoID, expected, nativeStageSpec(), "fixture pauses readback")
		outcome <- err
	}()
	select {
	case <-inReadback:
	case err := <-outcome:
		t.Fatal("fixture returned before the exact readback", err)
	case <-time.After(time.Second):
		t.Fatal("fixture did not hold readback")
	}
	if trace := m.InspectPendingDisabledPoolCreate(t.Context(), requestID, repoID); trace != DisabledPoolCreateTracePostValidated {
		t.Fatal("original validated POST was not durably visible before the GET returned", trace)
	}
	resume()
	select {
	case err := <-outcome:
		if !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatal("fixture did not leave the operation held after the refused readback", err)
		}
	case <-time.After(time.Second):
		t.Fatal("fixture did not finish")
	}
}

func TestInspectDisabledPoolCreateCanonicalTraceAndBoundary(t *testing.T) {
	for _, mode := range []string{"legacy-setting-observation", "legacy-no-post-evidence", "duplicate-post-evidence", "wrong-post-evidence",
		"late-post-evidence", "wrong-target", "expired", "old-inode", "forged-capture", "duplicate-capture", "large-history", "while-writer-holds-wal"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			m, j, c, upstream, path := stageSetup(t)
			upstream.getStatus = 500
			if _, err := m.CreateDisabledPool(ctx, requestID, repoID, stageExpected(t, c), nativeStageSpec(), "interrupted creation"); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatal("fixture failed to retain original ambiguity", err)
			}
			priorCalls := upstream.gets + upstream.posts + upstream.reads
			want := DisabledPoolCreateTraceUnverified
			target := repoID
			var inspectAfter func()
			switch mode {
			case "legacy-setting-observation":
				if err := j.observe(ctx, requestID, "observed_other", []byte("{}")); err != nil {
					t.Fatal(err)
				}
				want = DisabledPoolCreateTracePostValidated
			case "legacy-no-post-evidence":
				if _, err := j.db.Exec("DELETE FROM audit WHERE request_id=? AND kind=?", requestID, disabledPoolCreateValidatedPostEvent); err != nil {
					t.Fatal(err)
				}
				want = DisabledPoolCreateTraceCaptured
			case "duplicate-post-evidence":
				if _, err := j.db.Exec("INSERT INTO audit (request_id,kind,recorded_at,observation_json) SELECT request_id,kind,recorded_at,observation_json FROM audit WHERE request_id=? AND kind=?", requestID, disabledPoolCreateValidatedPostEvent); err != nil {
					t.Fatal(err)
				}
			case "wrong-post-evidence":
				if _, err := j.db.Exec("UPDATE audit SET observation_json=? WHERE request_id=? AND kind=?", []byte("{}"), requestID, disabledPoolCreateValidatedPostEvent); err != nil {
					t.Fatal(err)
				}
			case "late-post-evidence":
				if _, err := j.db.Exec("UPDATE audit SET sequence=sequence+10 WHERE request_id=? AND kind=?", requestID, disabledPoolCreateValidatedPostEvent); err != nil {
					t.Fatal(err)
				}
			case "wrong-target":
				target = nextID
			case "expired":
				ctx = deadlineBeforeTimerFixture{Context: ctx, deadline: time.Now().Add(-time.Millisecond)}
			case "old-inode":
				if err := os.Rename(path, path+".displaced"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("different disposable journal inode"), 0600); err != nil {
					t.Fatal(err)
				}
				defer func() {
					_ = os.Remove(path)
					if err := os.Rename(path+".displaced", path); err != nil {
						t.Fatal(err)
					}
				}()
			case "forged-capture":
				if _, err := j.db.Exec("UPDATE audit SET observation_json=? WHERE request_id=? AND kind=?", []byte("{}"), requestID, disabledPoolCreateCaptureEvent); err != nil {
					t.Fatal(err)
				}
			case "duplicate-capture":
				if _, err := j.db.Exec("INSERT INTO audit (request_id,kind,recorded_at,observation_json) SELECT request_id,kind,recorded_at,observation_json FROM audit WHERE request_id=? AND kind=?", requestID, disabledPoolCreateCaptureEvent); err != nil {
					t.Fatal(err)
				}
			case "large-history":
				if _, err := j.db.Exec(`WITH RECURSIVE nums(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM nums WHERE i<?)
 INSERT INTO audit (request_id,kind,recorded_at) SELECT ?,'observed_other',? FROM nums`,
					disabledPoolCreateTraceAuditLimit, requestID, timestamp()); err != nil {
					t.Fatal(err)
				}
			case "while-writer-holds-wal":
				tx, err := j.db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if _, err := tx.ExecContext(ctx, "DELETE FROM audit WHERE request_id=? AND kind=?", requestID, disabledPoolCreateCaptureEvent); err != nil {
					t.Fatal(err)
				}
				want = DisabledPoolCreateTracePostValidated
				inspectAfter = func() {
					if err := tx.Commit(); err != nil {
						t.Fatal(err)
					}
					if other := m.InspectPendingDisabledPoolCreate(ctx, requestID, repoID); other != DisabledPoolCreateTraceUnverified {
						t.Fatal("trace accepted missing committed original record", other)
					}
				}
			}
			if got := m.InspectPendingDisabledPoolCreate(ctx, requestID, target); got != want {
				t.Fatalf("wrong local refusal-only trace: got %s, want %s", got, want)
			}
			if inspectAfter != nil {
				inspectAfter()
			}
			if upstream.gets+upstream.posts+upstream.reads != priorCalls {
				t.Fatal("local trace contacted a source")
			}
		})
	}
}

func TestGenericRepositoryReconcileRefusesNoncanonicalBalancerIntent(t *testing.T) {
	before := encoded(garmapi.ManagedRepository{ID: repoID, Owner: "example", Name: "app", Balancer: "roundrobin", Fingerprint: fingerprint})
	desired := func(edit func(*garmapi.ManagedRepository)) string {
		v := garmapi.ManagedRepository{ID: repoID, Owner: "example", Name: "app", Balancer: "pack", Fingerprint: fingerprint}
		edit(&v)
		return string(encoded(v))
	}
	for _, tt := range []struct{ name, desired string }{
		{"ambiguous discriminator", `{"operation":"create_disabled_pool","operation":"foreign"}`},
		{"aliased discriminator", `{"Operation":null}`},
		{"foreign protocol", `{"protocol":"stock-disabled-repository-pool-v1"}`},
		{"malformed JSON", `{"operation":"create_disabled_pool"`},
		{"empty object", `{}`},
		{"spec without discriminator", `{"spec":{}}`},
		{"null", `null`},
		{"changed owner", desired(func(v *garmapi.ManagedRepository) { v.Owner = "other-owner" })},
		{"changed name", desired(func(v *garmapi.ManagedRepository) { v.Name = "other-repository" })},
		{"changed exact UUID", desired(func(v *garmapi.ManagedRepository) { v.ID = nextID })},
		{"changed fingerprint", desired(func(v *garmapi.ManagedRepository) { v.Fingerprint = "" })},
		{"unrecognized balancer", desired(func(v *garmapi.ManagedRepository) { v.Balancer = "other" })},
		{"canonical-looking with extra field", string(before[:len(before)-1]) + `,"spec":{}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			m, j, _, upstream, _ := stageSetup(t)
			if _, err := j.begin(ctx, Intent{RequestID: requestID, Target: repoID, Kind: "repository", Reason: "fixture", Before: before, Desired: []byte(tt.desired)}, fingerprint, fingerprint); err != nil {
				t.Fatal(err)
			}
			initial, err := j.Audit(ctx, 0, 100)
			if err != nil || len(initial) != 1 {
				t.Fatal("fixture has no exact original audit", err)
			}
			if observed, err := m.ReconcilePending(ctx); observed != nil || !errors.Is(err, ErrBlocked) || upstream.gets+upstream.posts+upstream.reads != 0 {
				t.Fatal("noncanonical intent reached generic source", err)
			}
			final, err := j.Audit(ctx, 0, 100)
			if err != nil || len(final) != 1 || final[0].Kind != "intent_committed" {
				t.Fatal("noncanonical intent appended misleading audit", err)
			}
		})
	}
}
