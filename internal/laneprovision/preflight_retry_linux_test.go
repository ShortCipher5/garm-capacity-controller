//go:build linux

package laneprovision

import (
	"context"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type interruptedPlanReader struct {
	*fakeLaneWriter
	failAt string
}

func (r *interruptedPlanReader) ReadPlanningState(ctx context.Context) (tier1writer.PlanningStateResponse, error) {
	if r.failAt == "reserving" || r.failAt == "attaching" && len(r.reserved) > 0 {
		return tier1writer.PlanningStateResponse{}, errors.New("planning read interrupted")
	}
	return r.fakeLaneWriter.ReadPlanningState(ctx)
}

func TestInterruptedPlanningReadDoesNotExhaustOriginal(t *testing.T) {
	for _, phase := range []string{"reserving", "attaching"} {
		t.Run(phase, func(t *testing.T) {
			root := t.TempDir()
			cfg := prodTestConfig(root, "host-a")
			w := &interruptedPlanReader{&fakeLaneWriter{charges: map[string]string{}, reserved: map[string]admission.DirLaneReservation{}, superseded: map[string]string{}}, phase}
			alloc := &fakeAllocator{}
			d := &fakeDemand{queued: []DemandItem{{GroupID: "88888888-8888-4888-8888-888888888888", RepositoryNumericID: 101, WorkflowDefinitionID: 9001, WorkflowJobID: 7001}}}
			key := cfg.Hosts[0].key(cfg.Controller, d.queued[0].GroupID)
			key.Epoch = 1
			drive := func() LaneState {
				fx, err := NewProductionEffects(cfg, w, d, alloc.run, nil)
				if err != nil {
					t.Fatal(err)
				}
				p, err := NewProvisioner(root, fx, 2)
				if err != nil {
					t.Fatal(err)
				}
				st, err := p.Drive(t.Context(), key)
				if err != nil && !errors.Is(err, ErrHeld) {
					t.Fatal(err)
				}
				return st
			}
			for range 4 {
				st := drive()
				if st.HoldPhase != phase || st.Attempts[phase] != 0 || st.HoldReason != "authority_unavailable" {
					t.Fatalf("preflight spent attempt: %+v", st)
				}
				if phase == "attaching" && (len(w.reserved) != 1 || alloc.calls != 1 || w.attachCalls != 0) {
					t.Fatal("changed original")
				}
			}
			// Fresh selection is only allowed when there was no reserve attempt.
			d.queued[0].WorkflowJobID = 7002
			w.failAt = ""
			st := drive()
			want := int64(7001)
			if phase == "reserving" {
				want = 7002
			}
			if st.Phase != "ready" || len(w.reserved) != 1 || w.reserved[key.id()].WorkflowJobID != want || alloc.calls != 1 || w.attachCalls != 1 {
				t.Fatalf("lost identity: %+v", st)
			}
		})
	}
}
