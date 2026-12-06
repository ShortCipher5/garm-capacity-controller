//go:build linux

package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestPressureAdvisorySnapshotRefusesForeignStaleAndAmbiguousViews(t *testing.T) {
	cfg := allocatorPressureAdvisoryConfig{Host: "alpha", Epoch: 7, Roster: strings.Repeat("a", 64)}
	now := time.Now()
	clear := observerview.PressureAdvice{Host: cfg.Host, Epoch: cfg.Epoch, Roster: cfg.Roster,
		State: pressurehold.PolicyStatus{Status: "not_blocked_by_pressure", Available: true, Revision: 2, Observed: now}}
	if s, err := cfg.snapshot(clear, now); err != nil || len(s.Hosts) != 1 || s.Hosts[0].Held {
		t.Fatalf("current clear view refused: %+v %v", s, err)
	}
	for _, edit := range []func(*observerview.PressureAdvice){
		func(a *observerview.PressureAdvice) { a.State.Available = false },
		func(a *observerview.PressureAdvice) { a.State.Observed = now.Add(-31 * time.Second) },
		func(a *observerview.PressureAdvice) { a.Roster = strings.Repeat("b", 64) },
		func(a *observerview.PressureAdvice) { a.Epoch-- },
		func(a *observerview.PressureAdvice) { a.State.Revision = 1 },
	} {
		bad := clear
		edit(&bad)
		if _, err := cfg.snapshot(bad, now); err == nil {
			t.Fatal("invalid pressure proof authorized a proposal")
		}
	}
	held := clear
	held.State.Held, held.State.Revision = true, 1
	held.State.Status = "healthy_recovery_requires_operator"
	if s, err := cfg.snapshot(held, now.Add(time.Hour)); err != nil || !s.Hosts[0].Held {
		t.Fatalf("old measurement cleared previously committed hold: %+v %v", s, err)
	}
}

func TestActivePressurePlacementRequiresOriginalWriterAndRoute(t *testing.T) {
	const host, pool = "alpha", "pool-a"
	cfg := allocatorPressureAdvisoryConfig{Host: host, Epoch: 7, Roster: strings.Repeat("a", 64)}
	now, lineage := time.Now(), strings.Repeat("b", 64)
	auth := admission.StockProviderAuthority{PoolID: pool, ProviderName: "provider"}
	grants := []admission.BrokerGrantSpec{{Authority: auth, Host: host, HostBindingSequence: 8}}
	state := tier1writer.PlanningStateResponse{Generation: 3, State: admission.BrokerGrantState{PoolProfiles: map[string]admission.BrokerPoolProfile{
		pool: {Sequence: 10, Pool: pool, Authority: auth, Domains: []admission.BrokerProfileDomain{{Sequence: 9, HostBindingSequence: 8, Host: host}}},
	}}}
	view := observerview.PressureAdvice{Host: host, Epoch: cfg.Epoch, Roster: cfg.Roster,
		State:     pressurehold.PolicyStatus{Status: "not_blocked_by_pressure", Available: true, Observed: now},
		Placement: observerview.PressurePlacementAuthority{WriterLineage: lineage, WriterGeneration: 3, DomainBinding: 9, PoolRevisions: map[string]int64{pool: 10}}}
	if deadline, err := cfg.activePlacementDeadline(view, lineage, state, grants, now); err != nil || !deadline.Equal(now.Add(maxAllocatorPressureAge)) {
		t.Fatalf("original clear placement was refused: %v, %v", deadline, err)
	}
	for name, mutate := range map[string]func(*observerview.PressureAdvice){
		"restored generation": func(v *observerview.PressureAdvice) { v.Placement.WriterGeneration-- },
		"foreign writer":      func(v *observerview.PressureAdvice) { v.Placement.WriterLineage = strings.Repeat("f", 64) },
		"replaced owner":      func(v *observerview.PressureAdvice) { v.Placement.DomainBinding++ },
		"uncovered pool":      func(v *observerview.PressureAdvice) { v.Placement.PoolRevisions = map[string]int64{"pool-b": 11} },
		"stale clearance":     func(v *observerview.PressureAdvice) { v.State.Observed = now.Add(-maxAllocatorPressureAge) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := view
			mutate(&bad)
			if _, err := cfg.activePlacementDeadline(bad, lineage, state, grants, now); !errors.Is(err, brokerinput.ErrPlacementPressureUnavailable) {
				t.Fatalf("untrusted pressure clearance accepted: %v", err)
			}
		})
	}
	view.State = pressurehold.PolicyStatus{Status: "healthy_recovery_requires_operator", Available: true, Held: true, Revision: 1}
	if _, err := cfg.activePlacementDeadline(view, lineage, state, grants, now); !errors.Is(err, brokerinput.ErrPlacementPressureHeld) {
		t.Fatalf("held site did not veto placement: %v", err)
	}
}
