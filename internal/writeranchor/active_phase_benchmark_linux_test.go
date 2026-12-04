//go:build linux

package writeranchor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// BenchmarkActivePhaseHistoryContention measures the real Reserve calls,
// including history verification inside BEGIN IMMEDIATE. It does not start
// any service or read production history. Each sample uses a fresh private
// non-TMPFS database and generated keys.
//
//	go test ./internal/writeranchor -run '^$' -bench '^BenchmarkActivePhaseHistoryContention$' -benchtime=1x -count=5
//
// The deep 100k case additionally requires GARM_BENCH_ACTIVE_PHASE_100K=1.
// Use non-TMPFS TMPDIR with room for the synthetic rollback journal. An
// explicit one-iteration command keeps setup, meaningful history depth and
// the exactly two concurrent contenders constant between samples.
func BenchmarkActivePhaseHistoryContention(b *testing.B) {
	for _, tc := range []struct {
		rows      int
		prepare   time.Duration
		optInDeep bool
	}{
		{1_000, 15 * time.Second, false},
		{10_000, 25 * time.Second, false},
		{100_000, 60 * time.Second, true},
	} {
		b.Run(fmt.Sprintf("history_%d", tc.rows), func(b *testing.B) {
			if tc.optInDeep && os.Getenv("GARM_BENCH_ACTIVE_PHASE_100K") != "1" {
				b.Skip("deep synthetic case requires GARM_BENCH_ACTIVE_PHASE_100K=1")
			}
			if b.N != 1 {
				b.Skip("this fixed contention scenario requires -benchtime=1x")
			}
			setup, stopSetup := context.WithTimeout(b.Context(), tc.prepare)
			defer stopSetup()
			binding, key, historyHead, left, right := seedActivePhaseBenchmark(b, setup, tc.rows)
			stopSetup()

			// Exactly two different original intents, competing at the exact
			// same published predecessor through independently opened DB handles.
			stores := [2]*ActivePhaseStore{left, right}
			var intents [2]ActivePhaseIntent
			var sigs [2][]byte
			for i := range intents {
				item := tc.rows + i + 1
				intents[i] = ActivePhaseIntent{
					OperationID: activePhaseBenchDigest("request", item), Kind: PhaseLedgerTransition,
					CommandSHA256: activePhaseBenchDigest("command", item), Previous: historyHead,
				}
				msg, err := ActivePhaseReservationMessage(binding, intents[i])
				if err != nil {
					b.Fatal(err)
				}
				sigs[i] = ed25519.Sign(key, msg[:])
			}

			type attempt struct {
				who     int
				receipt ActivePhaseReceipt
				err     error
				elapsed time.Duration
			}
			ctx, cancel := context.WithTimeout(b.Context(), 6*time.Second)
			defer cancel()
			ready, start, completed := make(chan struct{}, 2), make(chan struct{}), make(chan attempt, 2)
			for i := range stores {
				go func(i int) {
					ready <- struct{}{}
					select {
					case <-ctx.Done():
						completed <- attempt{who: i, err: ctx.Err()}
						return
					case <-start:
					}
					at := time.Now()
					receipt, err := stores[i].Reserve(ctx, intents[i], sigs[i])
					completed <- attempt{i, receipt, err, time.Since(at)}
				}(i)
			}
			<-ready
			<-ready
			b.ReportAllocs()
			b.ResetTimer()
			close(start)
			var pair [2]attempt
			for i := range pair {
				select {
				case pair[i] = <-completed:
				case <-ctx.Done():
					b.StopTimer()
					b.Fatal("competing reserve exceeded fixed sample deadline")
				}
			}
			b.StopTimer()
			// This measures competing release, not proof the goroutines
			// necessarily overlapped at SQLite's lock on a given scheduler.
			win, lose := pair[0], pair[1]
			if win.err != nil && lose.err == nil {
				win, lose = lose, win
			}
			if win.err != nil || !win.receipt.Held || win.receipt.Intent != intents[win.who] ||
				(!errors.Is(lose.err, ErrHeld) && !errors.Is(lose.err, ErrUnavailable)) || lose.receipt != (ActivePhaseReceipt{}) {
				b.Fatalf("not exactly one original hold: winner error=%v, contender error=%v", win.err, lose.err)
			}
			// The unavailable sentinel can reflect the store's bounded lock
			// wait, but the public error does not identify SQLite busy alone.
			if _, err := stores[lose.who].Published(ctx); !errors.Is(err, ErrHeld) {
				b.Fatalf("other connection did not observe the winning durable hold: %v", err)
			}
			receipt, err := stores[lose.who].Original(ctx, intents[win.who].OperationID)
			if err != nil || receipt == nil || *receipt != win.receipt {
				b.Fatalf("winning original receipt unavailable to other connection: %v", err)
			}
			b.ReportMetric(float64(tc.rows), "history-rows")
			b.ReportMetric(float64(win.elapsed)/float64(time.Millisecond), "winner-ms")
			b.ReportMetric(float64(lose.elapsed)/float64(time.Millisecond), "contender-ms")
			unavailable := 0.0
			if errors.Is(lose.err, ErrUnavailable) {
				unavailable = 1
			}
			b.ReportMetric(unavailable, "unavailable/op")
		})
	}
}

func activePhaseBenchDigest(label string, index int) string {
	var ordinal [8]byte
	binary.BigEndian.PutUint64(ordinal[:], uint64(index))
	sum := sha256.Sum256(append([]byte("garm-test-only-active-phase-bench/"+label+"\x00"), ordinal[:]...))
	return hex.EncodeToString(sum[:])
}

func seedActivePhaseBenchmark(b *testing.B, ctx context.Context, depth int) (ActivePhaseBinding, ed25519.PrivateKey, Head, *ActivePhaseStore, *ActivePhaseStore) {
	b.Helper()
	dir := b.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		b.Fatal(err)
	}
	if !activePhaseWritableFS(dir) || !localFS(dir) {
		b.Skip("no supported non-TMPFS benchmark scratch; choose a private TMPDIR on a supported filesystem")
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		b.Fatal(err)
	}
	head := Head{Epoch: 1, CheckpointSHA256: activePhaseBenchDigest("checkpoint", 0)}
	binding := ActivePhaseBinding{
		Custodian: Binding{
			Authority: activePhaseBenchDigest("custodian", 0),
			Scope:     activePhaseBenchDigest("scope", 0),
			Lineage:   activePhaseBenchDigest("lineage", 0),
		},
		WriterGeneration: 1, WriterPublicKey: [ed25519.PublicKeySize]byte(pub), GenesisSHA256: head.CheckpointSHA256,
	}
	path := filepath.Join(dir, "synthetic-history.db")
	if err := InitializeActivePhases(ctx, path, binding, head); err != nil {
		b.Fatal(err)
	}
	first, err := OpenActivePhases(ctx, path, binding, true)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = first.Close() })

	// Seeding with public Reserve+Complete would revalidate the growing
	// history on every row and turn setup O(n²). Only this synthetic fixture
	// uses one transaction and the exact live schema/constraints. Every
	// reservation/completion is fully signed, and its head is linked to the
	// immediately preceding checkpoint. Production methods are unchanged.
	tx, err := first.base.db.BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Rollback()
	reserve, err := tx.PrepareContext(ctx, "INSERT INTO active_phases VALUES(?,?,?,?,?,?,NULL,NULL)")
	if err != nil {
		b.Fatal(err)
	}
	defer reserve.Close()
	complete, err := tx.PrepareContext(ctx, "UPDATE active_phases SET next_digest=?,completion_signature=? WHERE operation_id=? AND next_digest IS NULL")
	if err != nil {
		b.Fatal(err)
	}
	defer complete.Close()
	advance, err := tx.PrepareContext(ctx, "UPDATE phase_head SET epoch=?,digest=? WHERE id=1 AND epoch=? AND digest=?")
	if err != nil {
		b.Fatal(err)
	}
	defer advance.Close()
	for i := 1; i <= depth; i++ {
		if ctx.Err() != nil {
			b.Fatal("signed history seed exceeded its setup deadline")
		}
		p := ActivePhaseIntent{activePhaseBenchDigest("request", i), PhaseLedgerTransition, activePhaseBenchDigest("command", i), head}
		next := Head{Epoch: head.Epoch + 1, CheckpointSHA256: activePhaseBenchDigest("checkpoint", i)}
		r, rErr := ActivePhaseReservationMessage(binding, p)
		c, cErr := ActivePhaseCompletionMessage(binding, ActivePhaseCompletion{p, next})
		if rErr != nil || cErr != nil {
			b.Fatal("invalid synthetic phase or checkpoint")
		}
		checkBenchPhaseSQL(b, reserve.ExecContext, ctx, next.Epoch, p.OperationID, p.Kind,
			p.CommandSHA256, head.CheckpointSHA256, ed25519.Sign(key, r[:]))
		checkBenchPhaseSQL(b, complete.ExecContext, ctx, next.CheckpointSHA256, ed25519.Sign(key, c[:]), p.OperationID)
		checkBenchPhaseSQL(b, advance.ExecContext, ctx, next.Epoch, next.CheckpointSHA256, head.Epoch, head.CheckpointSHA256)
		head = next
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	second, err := OpenActivePhases(ctx, path, binding, true)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = second.Close() })
	if got, err := second.Published(ctx); got != head || err != nil {
		b.Fatalf("independent opener refused seeded history: %v", err)
	}
	for _, site := range []int{1, depth / 2} {
		got, err := second.Original(ctx, activePhaseBenchDigest("request", site))
		if err != nil || got == nil || got.Held || got.Next != (Head{Epoch: uint64(site + 1), CheckpointSHA256: activePhaseBenchDigest("checkpoint", site)}) {
			b.Fatalf("signed historical receipt at %d refused: %v", site, err)
		}
	}
	return binding, key, head, first, second
}

func checkBenchPhaseSQL(b *testing.B, exec func(context.Context, ...any) (sql.Result, error), ctx context.Context, args ...any) {
	b.Helper()
	result, err := exec(ctx, args...)
	if err != nil || !one(result) {
		b.Fatalf("synthetic seed did not change exactly one row: %v", err)
	}
}
