//go:build linux

package admission

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOfflineProtectedStockDispatchCommitsOriginalBeforeResponse(t *testing.T) {
	for _, mode := range []string{"success", "caller-gone", "commit-failed", "journal-drift"} {
		t.Run(mode, func(t *testing.T) {
			nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, nil, nativeJobRetirementFollowUp{
				dispatchOriginalOnly: func(t *testing.T, s *SQLiteStore, plan ExecutionPlan, host HostBinding,
					authority StockProviderAuthority, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					var permit DispatchPermit
					var immutableSQL string
					calls := 0
					run := func(ctx context.Context, p DispatchPermit) (DispatchReceipt, error) {
						calls++
						permit = p
						result, err := execute(ctx, p)
						if mode == "caller-gone" {
							cancel()
						}
						if mode == "journal-drift" {
							if err != nil || result.State != "confirmed" || result.OperationID != nativeStartOp {
								t.Fatalf("fixture did not observe successful original START before drift: %+v %v", result, err)
							}
							if _, err := s.db.Exec("DROP TRIGGER offline_stock_create_handle_immutable"); err != nil {
								t.Fatal(err)
							}
						}
						return result, err
					}
					attempt := func(ctx context.Context) (StockCreateHandleRecord, error) {
						return s.ExecuteOfflineProtectedStockDispatch(ctx, plan, host, authority, stockDigest(), run)
					}
					if empty, err := attempt(ctx); !errors.Is(err, ErrStockCreateHandle) || empty.Handle.String() != "" || calls != 0 {
						t.Fatalf("unprepared journal claimed or dispatched: %+v %v, calls=%d", empty, err, calls)
					}
					if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
						t.Fatal(err)
					}
					if mode == "journal-drift" {
						if err := s.db.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name='offline_stock_create_handle_immutable'").Scan(&immutableSQL); err != nil {
							t.Fatal(err)
						}
					}
					if mode == "commit-failed" {
						if _, err := s.db.Exec(`CREATE TRIGGER fail_protected_stock_publish BEFORE INSERT ON audit
WHEN NEW.kind='offline_stock_dispatch_confirmed_with_handle' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
							t.Fatal(err)
						}
					}
					created, err := attempt(ctx)
					if calls != 1 {
						t.Fatalf("expected one protected callback, got %d", calls)
					}
					switch mode {
					case "success":
						if err != nil || created.PermitID != permit.ID() || created.Handle.String() == "" {
							t.Fatalf("missing exact first result: %+v %v", created, err)
						}
						prior, err := s.LookupStockCreateHandle(t.Context(), authority, created.Handle)
						if err != nil || prior != created {
							t.Fatalf("response did not have its exact durable handle: %+v %v", prior, err)
						}
						assertOfflineOriginalConfirmationRows(t, s, permit, "confirmed", 1, 1, 1)
					case "caller-gone":
						if !errors.Is(err, ErrDispatchUnknown) || created.Handle.String() != "" {
							t.Fatalf("a canceled caller received a first result: %+v %v", created, err)
						}
						assertOfflineOriginalConfirmationRows(t, s, permit, "confirmed", 1, 1, 1)
					case "commit-failed", "journal-drift":
						if !errors.Is(err, ErrDispatchUnknown) || created.Handle.String() != "" {
							t.Fatalf("uncommitted result escaped: %+v %v", created, err)
						}
						assertOfflineOriginalConfirmationRows(t, s, permit, "intent", 0, 0, 0)
					}
					if mode == "journal-drift" {
						// Repairing the disposable catalog never authorizes a
						// second callback for the already charged original.
						if _, err := s.db.Exec(immutableSQL); err != nil {
							t.Fatal(err)
						}
					}
					if repeat, err := attempt(t.Context()); !errors.Is(err, ErrDispatchClaimed) || repeat.Handle.String() != "" || calls != 1 {
						t.Fatalf("an original claim replayed the callback or result: %+v %v, calls=%d", repeat, err, calls)
					}
					if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
						t.Fatal("first result or replay changed the retained charge")
					}
				},
			})
		})
	}
}

func TestOfflineProtectedStockCreateRecovery(t *testing.T) {
	for _, mode := range []string{"committed", "lost-ack", "commit-failed"} {
		t.Run(mode, func(t *testing.T) {
			nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, nil, nativeJobRetirementFollowUp{
				dispatchOriginalOnly: func(t *testing.T, s *SQLiteStore, plan ExecutionPlan, host HostBinding,
					authority StockProviderAuthority, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
						t.Fatal(err)
					}
					calls := 0
					run := func(ctx context.Context, p DispatchPermit) (DispatchReceipt, error) {
						calls++
						receipt, err := execute(ctx, p)
						if mode == "lost-ack" {
							// The caller disconnects after the protected native
							// sequence succeeded but before any answer arrived.
							cancel()
						}
						if mode == "commit-failed" {
							if _, terr := s.db.Exec(`CREATE TRIGGER fail_recovery_publish BEFORE INSERT ON audit
WHEN NEW.kind='offline_stock_dispatch_confirmed_with_handle' BEGIN SELECT RAISE(ABORT,'fixture'); END`); terr != nil {
								t.Fatal(terr)
							}
						}
						return receipt, err
					}
					// No binding exists before the original dispatch commits.
					if empty, err := s.RecoverOfflineProtectedStockCreate(ctx, plan, host, authority, stockDigest()); !errors.Is(err, ErrStockCreateHandle) || empty.Handle.String() != "" {
						t.Fatalf("recovery preceded the original binding: %+v %v", empty, err)
					}
					created, err := s.ExecuteOfflineProtectedStockDispatch(ctx, plan, host, authority, stockDigest(), run)
					if calls != 1 {
						t.Fatalf("expected one protected callback, got %d", calls)
					}
					committed := mode != "commit-failed"
					if committed && (err != nil) != (mode == "lost-ack") {
						t.Fatalf("unexpected dispatch outcome: %+v %v", created, err)
					}
					if !committed && !errors.Is(err, ErrDispatchUnknown) {
						t.Fatalf("failed commit reported a result: %+v %v", created, err)
					}
					// A replayed dispatch never reruns the callback; the denial
					// itself is audited before the read-only span below.
					if repeat, err := s.ExecuteOfflineProtectedStockDispatch(t.Context(), plan, host, authority, stockDigest(), run); !errors.Is(err, ErrDispatchClaimed) || repeat.Handle.String() != "" || calls != 1 {
						t.Fatalf("recovery replayed the callback or result: %+v %v, calls=%d", repeat, err, calls)
					}
					// The same name admitted again is the same reservation, never
					// a second charge or a replacement binding.
					readmitted, err := s.AdmitStockProviderPlacement(t.Context(), PlacementRequest{Key: plan.Request.Key, Pool: plan.Request.Pool, Resources: plan.Request.Resources, Execution: plan.Execution, Hosts: []string{plan.Request.Host}, Strategy: "first_fit"}, authority, stockDigest())
					if err != nil || !readmitted.Replay || readmitted.Request != plan.Request {
						t.Fatalf("same-name re-admission was not the original reservation: %+v %v", readmitted, err)
					}
					var maxAudit int64
					if err := s.db.QueryRow("SELECT COALESCE(MAX(sequence),0) FROM audit").Scan(&maxAudit); err != nil {
						t.Fatal(err)
					}
					// Every recovery below arrives on a fresh request context,
					// exactly like a retry after a lost acknowledgment.
					recoverOn := func(store *SQLiteStore, auth StockProviderAuthority, digest string) (StockCreateHandleRecord, error) {
						return store.RecoverOfflineProtectedStockCreate(t.Context(), plan, host, auth, digest)
					}
					recovered, err := recoverOn(s, authority, stockDigest())
					if !committed {
						// A failed commit keeps the reservation charged and
						// yields no usable handle, however often recovery runs.
						if !errors.Is(err, ErrStockCreateHandle) || recovered.Handle.String() != "" {
							t.Fatalf("uncommitted original recovered a handle: %+v %v", recovered, err)
						}
					} else {
						if err != nil || recovered.Handle.String() == "" || recovered.ResourceID != nativeResource ||
							recovered.StartOperationID != nativeStartOp || recovered.CreateOperationID != nativeCreateOp ||
							recovered.StockInstanceID != "33333333-3333-4333-8333-333333333333" || recovered.Authority != authority {
							t.Fatalf("recovery did not return the original binding: %+v %v", recovered, err)
						}
						if mode == "committed" && recovered != created {
							t.Fatalf("recovery disagreed with the committed first result: %+v %+v", recovered, created)
						}
						if lookup, err := s.LookupStockCreateHandle(t.Context(), authority, recovered.Handle); err != nil || lookup != recovered {
							t.Fatalf("recovered handle has no exact durable record: %+v %v", lookup, err)
						}
					}
					// Wrong scope, digest or controller never resolve the original.
					foreign := authority
					foreign.ClientFingerprint = strings.Repeat("0", 64)
					if got, err := recoverOn(s, foreign, stockDigest()); !errors.Is(err, ErrStockCreateHandle) || got.Handle.String() != "" {
						t.Fatalf("foreign client leaf recovered the original: %+v %v", got, err)
					}
					if got, err := recoverOn(s, authority, strings.Repeat("0", 64)); !errors.Is(err, ErrStockCreateHandle) || got.Handle.String() != "" {
						t.Fatalf("different command digest recovered the original: %+v %v", got, err)
					}
					foreign.Controller = "other"
					if got, err := recoverOn(s, foreign, stockDigest()); !errors.Is(err, ErrStockProviderOrigin) || got.Handle.String() != "" {
						t.Fatalf("foreign controller recovered the original: %+v %v", got, err)
					}
					// Recovery is read-only and survives a restart unchanged.
					reopened, err := OpenSQLite(s.path, Config{})
					if err != nil {
						t.Fatal(err)
					}
					defer reopened.Close()
					again, err := recoverOn(reopened, authority, stockDigest())
					if committed {
						if err != nil || again != recovered {
							t.Fatalf("restart changed the recovered original: %+v %v", again, err)
						}
					} else if !errors.Is(err, ErrStockCreateHandle) || again.Handle.String() != "" {
						t.Fatalf("restart recovered an uncommitted original: %+v %v", again, err)
					}
					var after int64
					if err := s.db.QueryRow("SELECT COALESCE(MAX(sequence),0) FROM audit").Scan(&after); err != nil || after != maxAudit {
						t.Fatalf("recovery mutated the ledger: %d -> %d, %v", maxAudit, after, err)
					}
					if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
						t.Fatal("recovery changed the retained charge")
					}
				},
			})
		})
	}
}

func TestClassifyOfflineProtectedStockCreateDurableAttempts(t *testing.T) {
	ctx := context.Background()
	t.Run("absent and legacy", func(t *testing.T) {
		s := placementFixture(t)
		if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
			t.Fatal(err)
		}
		plan, _ := stockPlan(t, s, "classify-absent")
		key := plan.Request.Key
		if attempt, record, err := s.ClassifyOfflineProtectedStockCreate(ctx, key, stockAuthority(), stockDigest()); err != nil || attempt != OfflineStockCreateAbsent || record.Handle.String() != "" {
			t.Fatalf("charged but unclaimed reservation is not a first attempt: %v %+v %v", attempt, record, err)
		}
		missing := strings.Repeat("9", 64)
		if attempt, _, err := s.ClassifyOfflineProtectedStockCreate(ctx, missing, stockAuthority(), stockDigest()); err != nil || attempt != OfflineStockCreateAbsent {
			t.Fatalf("unknown key is not absent: %v %v", attempt, err)
		}
		// A reservation without its plan is legacy drift, never a first attempt.
		if _, err := s.db.Exec(`INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at,accounting_version)
VALUES(?,?,?,?,?,?,?,? ,?,27)`, strings.Repeat("8", 64), "app", "a", 1000, 1024, 0, 1, "creating", s.now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
		if attempt, _, err := s.ClassifyOfflineProtectedStockCreate(ctx, strings.Repeat("8", 64), stockAuthority(), stockDigest()); err != nil || attempt != OfflineStockCreateConflicting {
			t.Fatalf("legacy reservation without plan classified as first attempt: %v %v", attempt, err)
		}
		if attempt, _, err := s.ClassifyOfflineProtectedStockCreate(ctx, key, stockAuthority(), strings.Repeat("0", 64)); err != nil || attempt != OfflineStockCreateConflicting {
			t.Fatalf("different command digest classified as first attempt: %v %v", attempt, err)
		}
		foreign := stockAuthority()
		foreign.ClientFingerprint = strings.Repeat("0", 64)
		if attempt, _, err := s.ClassifyOfflineProtectedStockCreate(ctx, key, foreign, stockDigest()); err != nil || attempt != OfflineStockCreateConflicting {
			t.Fatalf("foreign leaf classified as first attempt: %v %v", attempt, err)
		}
		if attempt, _, err := s.ClassifyOfflineProtectedStockCreate(ctx, "not-a-key", stockAuthority(), stockDigest()); !errors.Is(err, ErrStockCreateHandle) || attempt != OfflineStockCreateConflicting {
			t.Fatalf("malformed key accepted: %v %v", attempt, err)
		}
		// A cancelled identity is a permanent tombstone, never a first attempt.
		if _, err := s.CancelUndispatched(ctx, plan.Request); err != nil {
			t.Fatal(err)
		}
		if attempt, _, err := s.ClassifyOfflineProtectedStockCreate(ctx, key, stockAuthority(), stockDigest()); err != nil || attempt != OfflineStockCreateConflicting {
			t.Fatalf("cancelled identity classified as first attempt: %v %v", attempt, err)
		}
	})
	t.Run("ordinary confirmed history without binding conflicts", func(t *testing.T) {
		s := placementFixture(t)
		if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
			t.Fatal(err)
		}
		plan, binding := stockPlan(t, s, "classify-ordinary")
		receipt := DispatchReceipt{State: "confirmed", OperationID: "11111111-1111-4111-8111-111111111111", ResourceID: "runner-ordinary"}
		if _, err := s.ExecuteStockProviderDispatch(ctx, plan, binding, stockAuthority(), stockDigest(), func(context.Context, DispatchPermit) (DispatchReceipt, error) {
			return receipt, nil
		}); err != nil {
			t.Fatal(err)
		}
		if attempt, record, err := s.ClassifyOfflineProtectedStockCreate(ctx, plan.Request.Key, stockAuthority(), stockDigest()); err != nil || attempt != OfflineStockCreateConflicting || record.Handle.String() != "" {
			t.Fatalf("confirmed history without a binding became usable: %v %+v %v", attempt, record, err)
		}
	})
	t.Run("unresolved and committed", func(t *testing.T) {
		for _, mode := range []string{"unknown", "commit-failed", "committed"} {
			t.Run(mode, func(t *testing.T) {
				nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, nil, nativeJobRetirementFollowUp{
					dispatchOriginalOnly: func(t *testing.T, s *SQLiteStore, plan ExecutionPlan, host HostBinding,
						authority StockProviderAuthority, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) {
						ctx := context.Background()
						if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
							t.Fatal(err)
						}
						run := execute
						if mode != "committed" {
							run = func(ctx context.Context, p DispatchPermit) (DispatchReceipt, error) {
								receipt, err := execute(ctx, p)
								if mode == "unknown" {
									return receipt, errors.New("lost acknowledgment")
								}
								if _, terr := s.db.Exec(`CREATE TRIGGER fail_classify_publish BEFORE INSERT ON audit
WHEN NEW.kind='offline_stock_dispatch_confirmed_with_handle' BEGIN SELECT RAISE(ABORT,'fixture'); END`); terr != nil {
									t.Fatal(terr)
								}
								return receipt, err
							}
						}
						created, dispatchErr := s.ExecuteOfflineProtectedStockDispatch(ctx, plan, host, authority, stockDigest(), run)
						classify := func() (OfflineStockCreateAttempt, StockCreateHandleRecord) {
							attempt, record, err := s.ClassifyOfflineProtectedStockCreate(ctx, plan.Request.Key, authority, stockDigest())
							if err != nil {
								t.Fatal(err)
							}
							return attempt, record
						}
						switch mode {
						case "unknown":
							if dispatchErr == nil {
								t.Fatal("lost acknowledgment reported success")
							}
							if attempt, record := classify(); attempt != OfflineStockCreateUnresolved || record.Handle.String() != "" {
								t.Fatalf("unresolved attempt misclassified: %v %+v", attempt, record)
							}
						case "commit-failed":
							if !errors.Is(dispatchErr, ErrDispatchUnknown) {
								t.Fatal("failed commit reported success", dispatchErr)
							}
							if attempt, record := classify(); attempt != OfflineStockCreateUnresolved || record.Handle.String() != "" {
								t.Fatalf("uncommitted attempt misclassified: %v %+v", attempt, record)
							}
						case "committed":
							if dispatchErr != nil || created.Handle.String() == "" {
								t.Fatal("protected dispatch failed", dispatchErr)
							}
							attempt, record := classify()
							if attempt != OfflineStockCreateCommitted || record != created {
								t.Fatalf("committed attempt misclassified: %v %+v", attempt, record)
							}
							if attempt, _, err := s.ClassifyOfflineProtectedStockCreate(ctx, plan.Request.Key, authority, strings.Repeat("0", 64)); err != nil || attempt != OfflineStockCreateConflicting {
								t.Fatalf("conflicting digest on committed attempt: %v", attempt)
							}
						}
						if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
							t.Fatal("classification changed the retained charge")
						}
					},
				})
			})
		}
	})
}

func TestClassifyOfflineProtectedStockCreateRequiresCurrentJournal(t *testing.T) {
	ctx := context.Background()
	s := placementFixture(t)
	plan, _ := stockPlan(t, s, "classify-catalog")
	fresh := strings.Repeat("9", 64)
	classify := func(want OfflineStockCreateAttempt, wantErr error) {
		t.Helper()
		for _, key := range []string{fresh, plan.Request.Key} {
			attempt, record, err := s.ClassifyOfflineProtectedStockCreate(ctx, key, stockAuthority(), stockDigest())
			if attempt != want || record.Handle.String() != "" || !errors.Is(err, wantErr) {
				t.Fatalf("classification for %s: attempt %v, nonempty handle %v, error %v", key, attempt, record.Handle.String() != "", err)
			}
		}
	}
	classify(OfflineStockCreateConflicting, ErrStockCreateHandle)
	if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
		t.Fatal(err)
	}
	classify(OfflineStockCreateAbsent, nil)

	// A previously ready facade cannot keep classifying requests as new
	// after the journal's immutable receipt protection has been lost.
	if _, err := s.db.Exec("DROP TRIGGER offline_stock_identity_receipt_immutable"); err != nil {
		t.Fatal(err)
	}
	classify(OfflineStockCreateConflicting, ErrStockCreateHandle)
	if got := sqliteSnapshot(t, s).Allocated.Global.Runners; got != 1 {
		t.Fatalf("catalog loss changed the existing charge: %d", got)
	}
}
