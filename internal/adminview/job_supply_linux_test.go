package adminview

import (
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

func TestIdleScopeBeforeColdPlacement(t *testing.T) {
	zero, one := int64(0), int64(1)
	eligible := true
	idle := observations.Candidate{RegisteredIdle: &one, Busy: &zero, Creating: &zero, Idle: &zero, Prepared: &one}
	cold := observations.Candidate{RegisteredIdle: &zero, Busy: &one, Creating: &zero, Eligible: &eligible}
	if reason, _ := supplyReason(idle, "held", true); reason != "Workflow route unavailable" {
		t.Fatal(reason)
	}
	if reason, _ := supplyReason(idle, "held", false); reason != "Scope does not permit placement" {
		t.Fatal(reason)
	}
	if _, reason := supplyReason(idle, "placements_enabled", false); reason != "eligibility failure" {
		t.Fatal(reason)
	}
	if _, reason := supplyReason(cold, "placements_enabled", false); reason != "cold demand" {
		t.Fatal(reason)
	}
}

func TestSupplyWindowsNeedFreshRecovery(t *testing.T) {
	now := time.Unix(1700000000, 0)
	zero, one := int64(0), int64(1)
	delay := observations.Candidate{Pool: "a", RegisteredIdle: &zero, Busy: &one, Creating: &one}
	match := observations.Candidate{Pool: "a", RegisteredIdle: &one, Busy: &zero, Creating: &zero, Reasons: []string{"Matched existing idle supply"}}
	gap := observations.Candidate{Pool: "a"}
	event := func(c observations.Candidate, age int) observations.Event {
		at := now.Add(-time.Duration(age) * time.Second)
		until := at.Add(10 * time.Second)
		return observations.Event{Source: "stock-lane-planner", Confidence: "controller", ObservedAt: at, Decision: &observations.Decision{PolicyRevision: "1", SnapshotAt: &at, SnapshotValidUntil: &until, Candidates: []observations.Candidate{c}}}
	}
	events := []observations.Event{event(delay, 22), event(delay, 40), event(match, 12), event(gap, 4)}
	describe := func(c observations.Candidate) *jobSupply {
		return explainJobSupply(c, "placements_enabled", false, events, "1", now)
	}
	if s := describe(gap); s.Matched != 0 || !strings.Contains(s.Window, "Sustained provisioning delay") || !strings.Contains(s.Window, "data gap") {
		t.Fatalf("%+v", s)
	}
	events = append(events, event(match, 1))
	if s := describe(match); s.Matched != 1 || s.Window != "Fresh match" {
		t.Fatalf("%+v", s)
	}
	if s := explainJobSupply(match, "held", false, events, "1", now); s.Matched != 0 || !strings.Contains(s.Window, "Sustained provisioning delay") {
		t.Fatalf("held scope cleared warning: %+v", s)
	}
	if s := explainJobSupply(match, "placements_enabled", false, nil, "1", now); s.Matched != 0 || s.Window != "Data gap" {
		t.Fatalf("unsubstantiated match: %+v", s)
	}
	newer := []observations.Event{event(delay, 0), event(match, 1)}
	if s := explainJobSupply(match, "placements_enabled", false, newer, "1", now); s.Matched != 0 || s.Window != "Data gap" {
		t.Fatalf("older match overrode current evidence: %+v", s)
	}
	events = append(events, event(delay, 1))
	if s := describe(match); s.Matched != 0 || s.Window != "Sustained provisioning delay · data gap, refresh required" {
		t.Fatalf("%+v", s)
	}
}
