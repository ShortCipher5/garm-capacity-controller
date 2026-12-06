//go:build linux

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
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
