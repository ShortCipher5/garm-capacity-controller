//go:build linux

package laneprovision

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeLedger struct {
	cap      int
	inflight int
	reserved []string
	released []string
}

func (f *fakeLedger) occupy(lane string) bool {
	for _, r := range f.reserved {
		if r == lane {
			return true
		}
	}
	return false
}

type fakeEffects struct {
	ledger       *fakeLedger
	fail         map[string]error
	calls        map[string]int
	eligible     bool
	hostEligible map[string]bool
	paused       bool
	pauseReason  string
	allocated    []string // allocation ids, to prove no replacement occupies held charges
}

func newFakeEffects() *fakeEffects {
	return &fakeEffects{ledger: &fakeLedger{cap: 1}, fail: map[string]error{}, calls: map[string]int{}, eligible: true}
}

func (f *fakeEffects) record(phase, lane string) json.RawMessage {
	raw, _ := json.Marshal(map[string]string{"phase": phase, "lane": lane})
	return raw
}

func (f *fakeEffects) attempt(phase string) error {
	f.calls[phase]++
	return f.inject(phase)
}

func (f *fakeEffects) inject(phase string) error {
	if err, ok := f.fail[phase]; ok {
		return err
	}
	return nil
}

func (f *fakeEffects) SelectDemand(context.Context, LaneKey) (DemandItem, error) {
	return DemandItem{}, nil
}
func (f *fakeEffects) Reserve(_ context.Context, key LaneKey, laneID string, _ DemandItem) (json.RawMessage, error) {
	if err := f.attempt("reserving"); err != nil {
		return nil, err
	}
	if f.ledger.inflight >= f.ledger.cap && !f.ledger.occupy(laneID) {
		return nil, HoldError{Class: "shared_cap_occupied", Err: ErrHeld}
	}
	if !f.ledger.occupy(laneID) {
		f.ledger.inflight++
		f.ledger.reserved = append(f.ledger.reserved, laneID)
	}
	return f.record("reserving", laneID), nil
}

func (f *fakeEffects) Release(_ context.Context, key LaneKey, laneID string) error {
	for i, r := range f.ledger.reserved {
		if r == laneID {
			f.ledger.reserved = append(f.ledger.reserved[:i], f.ledger.reserved[i+1:]...)
			f.ledger.inflight--
			f.ledger.released = append(f.ledger.released, laneID)
			return nil
		}
	}
	return nil
}

func (f *fakeEffects) Allocate(_ context.Context, key LaneKey, _ json.RawMessage) (json.RawMessage, error) {
	if err := f.attempt("allocating"); err != nil {
		return nil, err
	}
	id := key.id()
	f.allocated = append(f.allocated, id)
	return f.record("allocating", id), nil
}

func (f *fakeEffects) EnrollGeneration(_ context.Context, key LaneKey, _ json.RawMessage) (json.RawMessage, error) {
	if err := f.attempt("enrolling"); err != nil {
		return nil, err
	}
	return f.record("enrolling", key.id()), nil
}

func (f *fakeEffects) AttachRoute(_ context.Context, key LaneKey, _, _ json.RawMessage) (json.RawMessage, error) {
	if err := f.attempt("attaching"); err != nil {
		return nil, err
	}
	return f.record("attaching", key.id()), nil
}

func (f *fakeEffects) CommissionBroker(_ context.Context, key LaneKey, _ json.RawMessage) (json.RawMessage, error) {
	if err := f.attempt("commissioning"); err != nil {
		return nil, err
	}
	return f.record("commissioning", key.id()), nil
}

func (f *fakeEffects) Eligible(_ context.Context, key LaneKey) error {
	if !f.eligible {
		return ErrIneligible
	}
	if f.hostEligible != nil && !f.hostEligible[key.Host] {
		return ErrIneligible
	}
	return nil
}

func (f *fakeEffects) Paused(_ context.Context) (bool, string, error) {
	return f.paused, f.pauseReason, nil
}

func laneRoot(t *testing.T) string {
	t.Helper()
	base, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(base, ".lane-test-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(abs, 0o700); err != nil {
		t.Fatal(err)
	}
	return abs
}

func hostKey(host string) LaneKey {
	return LaneKey{Controller: "controller", GroupID: "22222222-2222-4222-8222-222222222222", Host: host}
}

func nextKey(t *testing.T, p *Provisioner, host string) LaneKey {
	t.Helper()
	epoch, err := p.NextEpoch(hostKey(host))
	if err != nil {
		t.Fatalf("next epoch for %s: %v", host, err)
	}
	key := hostKey(host)
	key.Epoch = epoch
	return key
}

func TestLaneThreeConsecutiveTurnoversOneSharedCap(t *testing.T) {
	root := laneRoot(t)
	fx := newFakeEffects()
	p, err := NewProvisioner(root, fx, 3)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i, host := range []string{"host-a", "host-b", "host-a"} {
		key := nextKey(t, p, host)
		st, err := p.Drive(ctx, key)
		if err != nil || st.Phase != "ready" {
			t.Fatalf("lane %d (%s): phase=%s err=%v", i, host, st.Phase, err)
		}
		if fx.ledger.inflight != 1 {
			t.Fatalf("lane %d: in-flight = %d, want 1 charged", i, fx.ledger.inflight)
		}
		// The lane runs; release seals it and frees the cap for the next one.
		if err := p.Seal(ctx, key); err != nil {
			t.Fatalf("lane %d seal: %v", i, err)
		}
		if fx.ledger.inflight != 0 {
			t.Fatalf("lane %d: cap not freed after seal", i)
		}
		if len(fx.ledger.released) != i+1 {
			t.Fatalf("lane %d: releases = %d, want exactly one per lane", i, len(fx.ledger.released))
		}
	}
	// Each lane staged its own exact allocation; none reused another's.
	seen := map[string]bool{}
	for _, id := range fx.allocated {
		if seen[id] {
			t.Fatal("a replacement reused an allocation identity")
		}
		seen[id] = true
	}
	if len(fx.allocated) != 3 {
		t.Fatalf("allocations = %d, want 3", len(fx.allocated))
	}
}

func TestLaneConcurrentDemandSharesOneCap(t *testing.T) {
	root := laneRoot(t)
	fx := newFakeEffects()
	p, err := NewProvisioner(root, fx, 3)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	keyA := nextKey(t, p, "host-a")
	if _, err := p.Drive(ctx, keyA); err != nil {
		t.Fatal(err)
	}
	// Concurrent demand on another enrolled host waits on the same cap.
	keyB := nextKey(t, p, "host-b")
	st, err := p.Drive(ctx, keyB)
	if !errors.Is(err, ErrHeld) || st.HoldReason != "shared_cap_occupied" {
		t.Fatalf("concurrent lane: phase=%s reason=%q err=%v", st.Phase, st.HoldReason, err)
	}
	// No replacement allocation was staged for the waiting lane.
	if fx.calls["allocating"] != 1 {
		t.Fatalf("allocations = %d, want 1 (waiting lane must not stage)", fx.calls["allocating"])
	}
	if fx.ledger.inflight != 1 {
		t.Fatalf("in-flight = %d, want 1", fx.ledger.inflight)
	}
	// After the first lane seals, the waiting lane resumes to ready.
	if err := p.Seal(ctx, keyA); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Drive(ctx, keyB); err != nil {
		t.Fatalf("waiting lane after release: %v", err)
	}
}

func TestLaneHoldsWithoutReplacementOnAmbiguity(t *testing.T) {
	root := laneRoot(t)
	fx := newFakeEffects()
	p, err := NewProvisioner(root, fx, 3)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	key := nextKey(t, p, "host-a")
	fx.fail["allocating"] = HoldError{Class: "storage_busy", Err: ErrHeld}
	st, err := p.Drive(ctx, key)
	if !errors.Is(err, ErrHeld) || st.HoldReason != "storage_busy" {
		t.Fatalf("phase=%s reason=%q err=%v", st.Phase, st.HoldReason, err)
	}
	// Re-drive after the busy clears: the SAME lane resumes (no replacement).
	delete(fx.fail, "allocating")
	if _, err := p.Drive(ctx, key); err != nil {
		t.Fatalf("resume after clear: %v", err)
	}
	if len(fx.allocated) != 1 {
		t.Fatalf("allocations = %d, want exactly 1 (no replacement)", len(fx.allocated))
	}
	if fx.ledger.inflight != 1 {
		t.Fatalf("in-flight = %d, want the held lane still charged", fx.ledger.inflight)
	}
}

func TestLanePauseDrainAndIneligibility(t *testing.T) {
	root := laneRoot(t)
	fx := newFakeEffects()
	p, err := NewProvisioner(root, fx, 3)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	fx.paused = true
	fx.pauseReason = "drain"
	st, err := p.Drive(ctx, nextKey(t, p, "host-a"))
	if !errors.Is(err, ErrHeld) || st.HoldReason != "drain" {
		t.Fatalf("paused lane: phase=%s reason=%q err=%v", st.Phase, st.HoldReason, err)
	}
	if fx.calls["reserving"] != 0 {
		t.Fatal("paused lane mutated the ledger")
	}
	fx.paused = false
	fx.eligible = false
	if _, err := p.Drive(ctx, st.Key); !errors.Is(err, ErrHeld) {
		t.Fatal(err)
	}
	reason, err := p.HoldReason(hostKey("host-a"))
	if err != nil || reason != "ineligible" {
		t.Fatalf("reason = %q err=%v", reason, err)
	}
}

func TestLaneRetryBudgetExhaustsAndSurfaces(t *testing.T) {
	root := laneRoot(t)
	fx := newFakeEffects()
	p, err := NewProvisioner(root, fx, 2)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	fx.fail["commissioning"] = HoldError{Class: "authority_unavailable", Err: ErrHeld}
	key := nextKey(t, p, "host-a")
	for i := 0; i < 3; i++ {
		st, err := p.Drive(ctx, key)
		if i < 2 {
			if !errors.Is(err, ErrHeld) || st.HoldReason != "authority_unavailable" {
				t.Fatalf("attempt %d: reason=%q err=%v", i, st.HoldReason, err)
			}
			continue
		}
		if !errors.Is(err, ErrHeld) || st.HoldReason != "retry_budget_exhausted" {
			t.Fatalf("attempt %d: reason=%q err=%v", i, st.HoldReason, err)
		}
	}
	if fx.calls["commissioning"] != 2 {
		t.Fatalf("commission attempts = %d, want bounded at 2", fx.calls["commissioning"])
	}
	if fx.ledger.inflight != 1 {
		t.Fatal("retry-exhausted lane lost its charge")
	}
}

func TestLaneRestartResumeAtDurableBoundaries(t *testing.T) {
	root := laneRoot(t)
	ctx := context.Background()
	// Simulate restart at every phase boundary: a fresh provisioner over the
	// same root must continue from durable records, never re-run a recorded
	// phase.
	for _, cut := range []string{"reserving", "allocating", "enrolling", "attaching", "commissioning"} {
		fx2 := newFakeEffects()
		sub, err := os.MkdirTemp(root, "cut-"+cut+"-")
		if err != nil {
			t.Fatal(err)
		}
		subAbs, _ := filepath.Abs(sub)
		_ = os.Chmod(subAbs, 0o700)
		p2, err := NewProvisioner(subAbs, fx2, 3)
		if err != nil {
			t.Fatal(err)
		}
		fx2.fail[cut] = HoldError{Class: "injected_restart", Err: ErrHeld}
		key := hostKey("host-a")
		key.Epoch = 1
		if _, err := p2.Drive(ctx, key); !errors.Is(err, ErrHeld) {
			t.Fatalf("cut %s first drive: %v", cut, err)
		}
		delete(fx2.fail, cut)
		st, err := p2.Drive(ctx, key)
		if err != nil || st.Phase != "ready" {
			t.Fatalf("cut %s resume: phase=%s err=%v", cut, st.Phase, err)
		}
		// Phases that completed before the cut ran exactly once: their durable
		// records, not the effects, drive the resume. The cut phase itself may
		// legitimately re-run once (its failure left no record).
		for _, phase := range []string{"reserving", "allocating", "enrolling", "attaching", "commissioning"} {
			if phase == cut {
				continue
			}
			if fx2.calls[phase] != 1 {
				t.Fatalf("cut %s: recorded phase %s ran %d times, want 1", cut, phase, fx2.calls[phase])
			}
		}
		// Re-driving a ready lane is a pure read: no effect re-runs.
		if _, err := p2.Drive(ctx, key); err != nil {
			t.Fatalf("ready re-drive: %v", err)
		}
		for _, phase := range []string{"reserving", "allocating", "enrolling", "attaching", "commissioning"} {
			if phase == cut {
				continue
			}
			if fx2.calls[phase] != 1 {
				t.Fatalf("cut %s: ready re-drive re-ran %s (%d times)", cut, phase, fx2.calls[phase])
			}
		}
	}
}

// twoHostWorld models the production topology: two enrolled hosts, two
// approved repos, one shared cap-1 group. The provisioner is the only
// staging mechanism: no replacement lane exists before demand admits it.
type queuedJob struct {
	id   string
	repo string
}

func TestLaneProvisionCrossHostAcceptance(t *testing.T) {
	t.Run("three_jobs_two_repos_a_ineligible_then_b_starts", func(t *testing.T) {
		root := laneRoot(t)
		fx := newFakeEffects()
		fx.hostEligible = map[string]bool{"host-a": true, "host-b": true}
		p, err := NewProvisioner(root, fx, 3)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		jobs := []queuedJob{{"job-1", "repo-a"}, {"job-2", "repo-b"}, {"job-3", "repo-a"}}
		ranOn := map[string]string{}
		for i, job := range jobs {
			host := "host-a"
			if i > 0 {
				// After A's verified release, A becomes ineligible for new
				// allocations: the next queued job must start on B under the
				// same cap-one ledger, with no replacement pre-staged.
				fx.hostEligible["host-a"] = false
				host = "host-b"
			}
			key := nextKey(t, p, host)
			st, err := p.Drive(ctx, key)
			if err != nil || st.Phase != "ready" {
				t.Fatalf("job %s: phase=%s err=%v", job.id, st.Phase, err)
			}
			// Duplicate delivery of the same admission must not re-run any
			// effect or stage a second allocation.
			before := fx.calls["allocating"]
			if _, err := p.Drive(ctx, key); err != nil {
				t.Fatal(err)
			}
			if fx.calls["allocating"] != before {
				t.Fatal("duplicate delivery re-staged the lane")
			}
			ranOn[job.id] = host
			if err := p.Seal(ctx, key); err != nil {
				t.Fatalf("job %s release: %v", job.id, err)
			}
			if fx.ledger.inflight != 0 {
				t.Fatalf("job %s: shared cap not freed after verified release", job.id)
			}
		}
		if ranOn["job-1"] != "host-a" || ranOn["job-2"] != "host-b" || ranOn["job-3"] != "host-b" {
			t.Fatalf("unexpected placement: %v", ranOn)
		}
		if len(fx.allocated) != 3 {
			t.Fatalf("allocations = %d, want one exact lane per job, none pre-staged", len(fx.allocated))
		}
		seen := map[string]bool{}
		for _, id := range fx.allocated {
			if seen[id] {
				t.Fatal("allocation identity reused across lanes")
			}
			seen[id] = true
		}
	})

	t.Run("ambiguous_retirement_keeps_b_pending_even_when_eligible", func(t *testing.T) {
		root := laneRoot(t)
		fx := newFakeEffects()
		fx.hostEligible = map[string]bool{"host-a": true, "host-b": true}
		p, err := NewProvisioner(root, fx, 3)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		keyA := nextKey(t, p, "host-a")
		if _, err := p.Drive(ctx, keyA); err != nil {
			t.Fatal(err)
		}
		// A's original turns ambiguous on the writer side: no verified
		// release exists, so A's shared-slot charge stays held (the lane is
		// never sealed and the reservation is never released).
		st, err := p.Drive(ctx, nextKey(t, p, "host-b"))
		if !errors.Is(err, ErrHeld) || st.HoldReason != "shared_cap_occupied" {
			t.Fatalf("B must stay pending: phase=%s reason=%q err=%v", st.Phase, st.HoldReason, err)
		}
		if fx.calls["allocating"] != 1 {
			t.Fatalf("B staged %d allocations while A's charge is held", fx.calls["allocating"]-1)
		}
	})

	t.Run("pause_drain_stops_new_lanes_without_dropping_charges", func(t *testing.T) {
		root := laneRoot(t)
		fx := newFakeEffects()
		fx.hostEligible = map[string]bool{"host-a": true, "host-b": true}
		p, err := NewProvisioner(root, fx, 3)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		keyA := nextKey(t, p, "host-a")
		if _, err := p.Drive(ctx, keyA); err != nil {
			t.Fatal(err)
		}
		// Operator drain: new lanes hold; the occupied charge stays intact.
		fx.paused = true
		fx.pauseReason = "drain"
		keyB := nextKey(t, p, "host-b")
		st, err := p.Drive(ctx, keyB)
		if !errors.Is(err, ErrHeld) || st.HoldReason != "drain" {
			t.Fatalf("drain: phase=%s reason=%q err=%v", st.Phase, st.HoldReason, err)
		}
		if fx.ledger.inflight != 1 {
			t.Fatal("drain dropped the occupied charge")
		}
		fx.paused = false
		if _, err := p.Drive(ctx, keyB); !errors.Is(err, ErrHeld) || fx.calls["allocating"] != 1 {
			t.Fatalf("B must wait for A's release: err=%v allocations=%d", err, fx.calls["allocating"])
		}
	})
}

func TestLaneKeyValidation(t *testing.T) {
	if (LaneKey{}).valid() {
		t.Fatal("empty key valid")
	}
	if strings.ContainsRune(hostKey("h").id(), '\x00') {
		t.Fatal("id contains NUL")
	}
}

func TestStaleSealCannotReleaseSuccessor(t *testing.T) {
	p, err := NewProvisioner(laneRoot(t), newFakeEffects(), 3)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	first := nextKey(t, p, "host-a")
	if _, err = p.Drive(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err = p.Seal(ctx, first); err != nil {
		t.Fatal(err)
	}
	next := nextKey(t, p, "host-a")
	if _, err = p.Drive(ctx, next); err != nil {
		t.Fatal(err)
	}
	if err = p.Seal(ctx, first); !errors.Is(err, ErrHeld) {
		t.Fatalf("stale seal %v", err)
	}
	if _, err = p.Drive(ctx, first); !errors.Is(err, ErrHeld) {
		t.Fatalf("stale drive %v", err)
	}
	st, err := p.LaneStatus(next)
	if err != nil || st.Key != next || !st.terminalReady() {
		t.Fatalf("successor: %+v %v", st, err)
	}
}

func TestInconsistentCheckpointHoldsWithoutEffects(t *testing.T) {
	for name, corrupt := range map[string]func(*LaneState){
		"version": func(s *LaneState) { s.Version++ },
		"phase":   func(s *LaneState) { s.Phase = "future" },
		"hold":    func(s *LaneState) { s.Phase = "held"; s.HoldReason = "paused" },
		"receipt": func(s *LaneState) { delete(s.Records, "commissioning") },
		"key":     func(s *LaneState) { s.Key.Pool = "other" },
		"intent":  func(s *LaneState) { delete(s.Attempts, "allocating") },
	} {
		t.Run(name, func(t *testing.T) {
			fx := newFakeEffects()
			p, err := NewProvisioner(laneRoot(t), fx, 3)
			if err != nil {
				t.Fatal(err)
			}
			k := nextKey(t, p, "host")
			st, err := p.Drive(t.Context(), k)
			if err != nil {
				t.Fatal(err)
			}
			clear(fx.calls)
			corrupt(&st)
			raw, err := json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(p.laneDir(k), laneFile)
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = p.Drive(t.Context(), k); !errors.Is(err, ErrHeld) {
				t.Fatal(err)
			}
			if err = p.Seal(t.Context(), k); !errors.Is(err, ErrHeld) {
				t.Fatal(err)
			}
			if after, e := os.ReadFile(path); e != nil || string(after) != string(raw) || fx.ledger.inflight != 1 || len(fx.calls) != 0 {
				t.Fatal("invalid checkpoint changed")
			}
		})
	}
}
