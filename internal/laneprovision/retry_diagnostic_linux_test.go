//go:build linux

package laneprovision

import (
	"errors"
	"testing"
)

func TestRetryDiagnosticSurvivesRestartWithoutReset(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	cfg := prodTestConfig(root, "host-a")
	demand := &fakeDemand{queued: []DemandItem{{GroupID: "88888888-8888-4888-8888-888888888888", RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001}}}
	fx := newFakeEffects()
	fx.fail["commissioning"] = HoldError{Class: "authority_unavailable", Err: errors.New("unclassified transport detail")}
	for attempt := 1; attempt <= 4; attempt++ {
		p, err := NewProvisioner(root, fx, 2)
		if err != nil {
			t.Fatal(err)
		}
		report, err := p.DriveDemand(ctx, cfg, demand)
		if err != nil || report.Ready != nil {
			t.Fatalf("unexpected drive %+v %v", report, err)
		}
		if attempt <= 2 {
			if len(report.Exhausted) != 0 || report.Holds["host-a"] != "authority_unavailable" {
				t.Fatal(report)
			}
			continue
		}
		if len(report.Exhausted) != 1 || report.Holds["host-a"] != "retry_budget_exhausted" {
			t.Fatal(report)
		}
		key := cfg.Hosts[0].key(cfg.Controller, demand.queued[0].GroupID)
		key.Epoch = 1
		if report.Exhausted[0] != (RetryDiagnostic{LaneID: key.id(), Host: "host-a", Epoch: 1, Phase: "commissioning", Attempts: 2, Failure: "authority_unavailable"}) {
			t.Fatal(report.Exhausted)
		}
		if fx.calls["commissioning"] != 2 || fx.ledger.inflight != 1 {
			t.Fatal("diagnostic changed retry or charge")
		}
	}
}

func TestSuccessorWaitPreservesPriorUncertainAttempt(t *testing.T) {
	root := t.TempDir()
	cfg := prodTestConfig(root, "host-a")
	key := cfg.Hosts[0].key(cfg.Controller, "88888888-8888-4888-8888-888888888888")
	key.Epoch = 1
	fx := newFakeEffects()
	fx.fail["reserving"] = errors.New("lost reply")
	for i := range 5 {
		p, err := NewProvisioner(root, fx, 2)
		if err != nil {
			t.Fatal(err)
		}
		st, err := p.Drive(t.Context(), key)
		if !errors.Is(err, ErrHeld) || st.Demand == nil || st.Attempts["reserving"] != 1 || i > 0 && st.HoldReason != SuccessorAdmissionRequired {
			t.Fatalf("prior operation was displaced: %+v %v", st, err)
		}
		fx.fail["reserving"] = HoldError{Class: SuccessorAdmissionRequired, Err: ErrHeld}
	}
}
