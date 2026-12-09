//go:build linux

package dirintake

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEgressContinuityWitnessDetectsLossRecreationAndNeverErasesGap(t *testing.T) {
	target := testDrainTarget()
	spec := MediatedEgressSpec{
		TableName:      "garm_dir_egress_cont",
		GuestInterface: "veth_dir_a",
		GuestIP:        "10.200.1.2",
		HostTransitIP:  "10.200.1.1",
		BrokerPort:     9448,
	}
	nftV1, err := makeNFTJSONWithHandles(spec, 10)
	if err != nil {
		t.Fatal(err)
	}
	// Exact same rules, but flushed and recreated (fresh kernel handles starting at 100)!
	nftRecreated, err := makeNFTJSONWithHandles(spec, 100)
	if err != nil {
		t.Fatal(err)
	}

	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	pub := signer.Public().(ed25519.PublicKey)

	t.Run("loss_then_restoration_permanently_holds", func(t *testing.T) {
		var mode atomic.Int32 // 0=healthy v1, 1=dropped/missing, 2=restored v1
		curTime := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)
		w, err := NewEgressContinuityWitness(ContinuityWitnessConfig{
			Allocation: target.Original.PreStart.Allocation,
			RunnerID:   target.RunnerID,
			RunnerName: target.Original.PreStart.NativeName,
			Spec:       spec,
			Signer:     signer,
			MaxGap:     2 * time.Second,
			Now:        func() time.Time { return curTime },
			Reader: func(context.Context, string) ([]byte, error) {
				if mode.Load() == 1 {
					return nil, errors.New("table missing")
				}
				return nftV1, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		// Initial healthy check -> succeeds & attests!
		if err := w.Check(t.Context()); err != nil {
			t.Fatalf("initial healthy check failed: %v", err)
		}
		curTime = curTime.Add(500 * time.Millisecond)
		env, err := w.Attest(t.Context(), strings.Repeat("a", 64), curTime)
		if err != nil {
			t.Fatalf("healthy Attest failed: %v", err)
		}
		if _, err := VerifyContinuityEnvelope(env, pub, w.Binding(), strings.Repeat("a", 64), curTime.Add(-500*time.Millisecond), curTime, curTime); err != nil {
			t.Fatalf("VerifyContinuityEnvelope rejected valid proof: %v", err)
		}

		// Inject firewall loss!
		mode.Store(1)
		curTime = curTime.Add(500 * time.Millisecond)
		if err := w.Check(t.Context()); !errors.Is(err, ErrContinuityBroken) {
			t.Fatalf("firewall loss did not fail closed: %v", err)
		}

		// Restore healthy nftables afterward -> later healthy snapshot MUST NOT erase the past gap!
		mode.Store(0)
		curTime = curTime.Add(500 * time.Millisecond)
		if err := w.Check(t.Context()); !errors.Is(err, ErrContinuityBroken) {
			t.Fatalf("later healthy snapshot cleared past firewall gap!")
		}
		if _, err := w.Attest(t.Context(), strings.Repeat("b", 64), curTime); !errors.Is(err, ErrContinuityBroken) {
			t.Fatalf("Attest succeeded after past gap was restored: %v", err)
		}
	})

	t.Run("flush_and_reload_handle_change_permanently_holds", func(t *testing.T) {
		var recreated atomic.Bool
		curTime := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)
		w, err := NewEgressContinuityWitness(ContinuityWitnessConfig{
			Allocation: target.Original.PreStart.Allocation,
			RunnerID:   target.RunnerID,
			RunnerName: target.Original.PreStart.NativeName,
			Spec:       spec,
			Signer:     signer,
			MaxGap:     2 * time.Second,
			Now:        func() time.Time { return curTime },
			Reader: func(context.Context, string) ([]byte, error) {
				if recreated.Load() {
					return nftRecreated, nil
				}
				return nftV1, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
		recreated.Store(true)
		curTime = curTime.Add(500 * time.Millisecond)
		if err := w.Check(t.Context()); !errors.Is(err, ErrContinuityBroken) {
			t.Fatalf("table flush+reload (changed kernel handles) was not detected: %v", err)
		}
		gap, reason := w.GapDetected()
		if !gap || reason != "nftables_table_or_rule_handles_recreated" {
			t.Fatalf("unexpected gap reason: gap=%v reason=%q", gap, reason)
		}
	})

	t.Run("verification_gap_exceeding_max_gap_permanently_holds", func(t *testing.T) {
		curTime := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)
		w, err := NewEgressContinuityWitness(ContinuityWitnessConfig{
			Allocation: target.Original.PreStart.Allocation,
			RunnerID:   target.RunnerID,
			RunnerName: target.Original.PreStart.NativeName,
			Spec:       spec,
			Signer:     signer,
			MaxGap:     2 * time.Second,
			Now:        func() time.Time { return curTime },
			Reader:     func(context.Context, string) ([]byte, error) { return nftV1, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
		// Advance clock past MaxGap (e.g., monitor stall/pause for 3s) -> MUST latch gap!
		curTime = curTime.Add(3 * time.Second)
		if err := w.Check(t.Context()); !errors.Is(err, ErrContinuityBroken) {
			t.Fatalf("stale verification gap did not latch broken continuity: %v", err)
		}
	})
}
