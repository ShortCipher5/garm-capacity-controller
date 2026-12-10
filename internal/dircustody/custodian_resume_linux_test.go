package dircustody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// retirementIntent computes the exact durable intent record and checkpoint
// predictions the custodian persists during retire, so tests can seed a
// journal at a precise crash boundary.
func retirementIntent(e Enrollment, req RetireRequest) (record terminalRecord, raw []byte, digest string, spend writeranchor.RetirementSpend) {
	record = terminalRecord{Original: req.Original, DeleteClaim: req.DeleteClaim, DeleteID: req.DeleteID,
		ProcessRecord: processTerminalRecord(req), PathDigest: e.Paths.Digest()}
	raw = canonical(record)
	digest = commitment("garm-dir-storage-intent/v1", record)
	a := e.Allocation
	spend = writeranchor.RetirementSpend{ExpectedHead: e.InitialHead, Generation: a.OwnerIncarnation,
		Allocation: commitment("garm-dir-storage-attempt/v1", [2]string{a.RequestKey, "withdraw"}), Incarnation: digest}
	return record, raw, digest, spend
}

func processTerminalRecord(req RetireRequest) string {
	var envelope nativeidentity.DirProcessRetirementEnvelope
	if json.Unmarshal(req.Process, &envelope) != nil {
		return ""
	}
	return envelope.Statement.TerminalRecord
}

func seedRecord(t *testing.T, dir, name string, raw []byte) {
	t.Helper()
	f, err := lockDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := writeRecord(f, name, raw); err != nil {
		t.Fatalf("seed %s: %v", name, err)
	}
}

func TestDirCustodianRetirementResumesAcrossPhaseBoundaries(t *testing.T) {
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{41}, ed25519.SeedSize))
	enforcer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	keeper := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, ed25519.SeedSize))
	openWith := func(e Enrollment, dir string, pins *testAnchor, withdraw func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error) *Custodian {
		t.Helper()
		c, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper, withdraw)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	t.Run("crash_after_intent_before_checkpoint_spend", func(t *testing.T) {
		e, original := testEnrollment()
		dir := makeExt4TempDir(t)
		if err := Provision(dir, e); err != nil {
			t.Fatal(err)
		}
		pins := &testAnchor{head: e.InitialHead}
		req := testRequest(e, original, owner, enforcer)
		_, intentRaw, _, _ := retirementIntent(e, req)
		seedRecord(t, dir, "intent.json", intentRaw)

		withdrawCalls := 0
		c := openWith(e, dir, pins, func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error {
			withdrawCalls++
			return nil
		})
		if err := c.retire(t.Context(), req); err != nil {
			t.Fatalf("resume after pre-spend crash: %v", err)
		}
		if pins.calls != 2 || withdrawCalls != 1 {
			t.Fatalf("spends=%d withdraws=%d, want exactly 2/1 (withdraw + terminal publish)", pins.calls, withdrawCalls)
		}
		read := RetainedReceiptRequest{original, strings.Repeat("9", 64), req.DeleteClaim, req.DeleteID}
		if _, err := c.receipt(t.Context(), read); err != nil {
			t.Fatalf("receipt after resumed retirement: %v", err)
		}
	})

	t.Run("crash_after_checkpoint_spend_before_withdraw", func(t *testing.T) {
		e, original := testEnrollment()
		dir := makeExt4TempDir(t)
		if err := Provision(dir, e); err != nil {
			t.Fatal(err)
		}
		pins := &testAnchor{head: e.InitialHead}
		req := testRequest(e, original, owner, enforcer)
		_, intentRaw, _, spend := retirementIntent(e, req)
		seedRecord(t, dir, "intent.json", intentRaw)
		// The anchor head committed the withdraw spend before the crash.
		pins.head = pins.PredictSpend(spend)

		withdrawCalls := 0
		c := openWith(e, dir, pins, func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error {
			withdrawCalls++
			return nil
		})
		if err := c.retire(t.Context(), req); err != nil {
			t.Fatalf("resume after post-spend crash: %v", err)
		}
		if pins.calls != 1 {
			t.Fatalf("resume spends = %d, want 1 (only the terminal publish; the committed withdraw checkpoint is never re-spent)", pins.calls)
		}
		if withdrawCalls != 1 {
			t.Fatalf("withdraw calls = %d, want 1", withdrawCalls)
		}
	})

	t.Run("withdrawn_marker_skips_destructive_chain_and_rebuilds_terminal", func(t *testing.T) {
		e, original := testEnrollment()
		dir := makeExt4TempDir(t)
		if err := Provision(dir, e); err != nil {
			t.Fatal(err)
		}
		pins := &testAnchor{head: e.InitialHead}
		req := testRequest(e, original, owner, enforcer)
		_, intentRaw, digest, spend := retirementIntent(e, req)
		seedRecord(t, dir, "intent.json", intentRaw)
		head := pins.PredictSpend(spend)
		pins.head = head
		// The physical chain completed and the marker was persisted, but the
		// process crashed before terminal.json was written.
		seedRecord(t, dir, "withdrawn.json", canonical(WithdrawnRecord{Intent: digest, PhysicalHead: head, CompletedAt: time.Now().UTC().Round(0)}))

		c := openWith(e, dir, pins, func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error {
			t.Fatal("destructive chain must not re-run when the withdrawn marker is present")
			return nil
		})
		if err := c.retire(t.Context(), req); err != nil {
			t.Fatalf("resume at terminal phase: %v", err)
		}
		if pins.calls != 1 {
			t.Fatalf("terminal publish spends = %d, want 1", pins.calls)
		}
		read := RetainedReceiptRequest{original, strings.Repeat("9", 64), req.DeleteClaim, req.DeleteID}
		reply, err := c.receipt(t.Context(), read)
		if err != nil {
			t.Fatalf("receipt after marker-resumed retirement: %v", err)
		}
		if reply.Statement.TerminalRecord == "" {
			t.Fatal("receipt missing terminal record")
		}
	})

	t.Run("status_reports_resumable_phase_not_ambiguity", func(t *testing.T) {
		e, original := testEnrollment()
		dir := makeExt4TempDir(t)
		if err := Provision(dir, e); err != nil {
			t.Fatal(err)
		}
		pins := &testAnchor{head: e.InitialHead}
		req := testRequest(e, original, owner, enforcer)
		_, intentRaw, _, spend := retirementIntent(e, req)
		seedRecord(t, dir, "intent.json", intentRaw)

		c := openWith(e, dir, pins, nil)
		st, err := c.Status(t.Context())
		if err != nil || st.State != "retiring_checkpoint_pending" {
			t.Fatalf("pre-spend crash state = %+v err=%v", st, err)
		}
		pins.head = pins.PredictSpend(spend)
		st, err = c.Status(t.Context())
		if err != nil || st.State != "retiring_withdraw_pending" {
			t.Fatalf("post-spend crash state = %+v err=%v", st, err)
		}
	})
}

func TestDirCustodianRetirementRejectsReplacementReplay(t *testing.T) {
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{51}, ed25519.SeedSize))
	enforcer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{52}, ed25519.SeedSize))
	keeper := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{53}, ed25519.SeedSize))
	e, original := testEnrollment()
	dir := makeExt4TempDir(t)
	if err := Provision(dir, e); err != nil {
		t.Fatal(err)
	}
	pins := &testAnchor{head: e.InitialHead}
	withdrawCalls := 0
	openC := func() *Custodian {
		t.Helper()
		c, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper,
			func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error {
				withdrawCalls++
				return nil
			})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := openC()
	req := testRequest(e, original, owner, enforcer)
	if err := c.retire(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if withdrawCalls != 1 {
		t.Fatalf("withdraw calls = %d, want 1", withdrawCalls)
	}

	// A replacement allocation (different disk generation) must not replay
	// the retired operation or mint a second release.
	replacement := original
	replacement.PreStart.Allocation.DiskSequence++
	replayReq := testRequest(e, replacement, owner, enforcer)
	if err := openC().retire(t.Context(), replayReq); !errors.Is(err, ErrHeld) {
		t.Fatalf("replacement allocation replay must hold, got %v", err)
	}
	if withdrawCalls != 1 || pins.calls != 2 {
		t.Fatalf("replay mutated state: withdraws=%d spends=%d", withdrawCalls, pins.calls)
	}

	// The same original with a different delete identity is a different
	// operation: the immutable intent is never overwritten.
	otherReq := testRequest(e, original, owner, enforcer)
	otherReq.DeleteID = "aaaaaaa7-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	if err := openC().retire(t.Context(), otherReq); !errors.Is(err, ErrHeld) {
		t.Fatalf("foreign delete identity must hold, got %v", err)
	}
	st, err := openC().Status(t.Context())
	if err != nil || st.State != "retired_published" {
		t.Fatalf("original retirement must remain published: %+v err=%v", st, err)
	}
	if _, err := openC().receipt(t.Context(), RetainedReceiptRequest{original, strings.Repeat("7", 64), req.DeleteClaim, req.DeleteID}); err != nil {
		t.Fatalf("original receipt must survive replay attempts: %v", err)
	}
}

func TestDirCustodianProvisionRejectsResumedJournals(t *testing.T) {
	e, _ := testEnrollment()
	dir := makeExt4TempDir(t)
	if err := Provision(dir, e); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"intent.json", "withdrawn.json", "withdraw-hold.json", "terminal.json"} {
		seedRecord(t, dir, name, canonical(map[string]string{"seed": name}))
		if err := Provision(dir, e); !errors.Is(err, ErrHeld) {
			t.Fatalf("Provision must refuse a journal carrying %s, got %v", name, err)
		}
		f, err := lockDirectory(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(dir + "/" + name); err != nil {
			f.Close()
			t.Fatal(err)
		}
		f.Close()
	}
}
