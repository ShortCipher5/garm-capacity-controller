//go:build linux

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
)

func TestWriterPressureProofKeepsHeldAndUnprovenSeparate(t *testing.T) {
	now := time.Now().UTC()
	window, err := admission.CaptureTier1PressureWindow()
	if err != nil {
		t.Fatal(err)
	}
	window, err = window.MarkReceipt()
	if err != nil {
		t.Fatal(err)
	}
	cfg := writerPressureAdmissionConfig{Host: "host-a", Epoch: 2, Roster: strings.Repeat("9", 64)}
	advice := observerview.PressureAdvice{
		Host: cfg.Host, Epoch: cfg.Epoch, Roster: cfg.Roster,
		State: pressurehold.PolicyStatus{Available: true, Revision: 0, Status: "not_blocked_by_pressure", Observed: now.Add(-29 * time.Second)},
		Placement: observerview.PressurePlacementAuthority{WriterLineage: strings.Repeat("c", 64),
			WriterGeneration: 5, DomainBinding: 7, PoolRevisions: map[string]int64{"pool": 9}},
	}
	p := writerPlacementProof(cfg, advice, "pool", now.Add(-time.Second), now, window)
	if p == nil || p.Held || !p.Expires.Equal(now.Add(time.Second)) || p.PoolRevision != 9 {
		t.Fatalf("wrong exact clearance: %+v", p)
	}
	if p := writerPlacementProof(cfg, advice, "wrong-pool", now, now, window); p != nil {
		t.Fatal("unrelated pool received clearance")
	}
	if p := writerPlacementProof(cfg, advice, "pool", now, now.Add(2*time.Second), window); p != nil {
		t.Fatal("expired observation received clearance")
	}
	advice.State.Held, advice.State.Revision = true, 1
	if p := writerPlacementProof(cfg, advice, "pool", now, now, window); p == nil || !p.Held {
		t.Fatalf("current hold disappeared because evidence was transitioning: %+v", p)
	}
	advice.Epoch++
	if p := writerPlacementProof(cfg, advice, "pool", now, now, window); p != nil {
		t.Fatal("replacement epoch yielded proof")
	}
}
