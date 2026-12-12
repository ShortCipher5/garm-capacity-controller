//go:build linux

package tier1writer_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type changeJobBeforeReserve struct {
	*tier1writer.Client
	x           *tier1writer.UnattendedFixture
	t           *testing.T
	locked      bool
	first, next tier1writer.GuardedDirLaneReserveRequest
}

func (w *changeJobBeforeReserve) ReserveDirLane(ctx context.Context, req tier1writer.GuardedDirLaneReserveRequest) (tier1writer.GuardedDirLaneReserveResponse, error) {
	if w.first.OperationID == "" {
		w.first = req
		h := w.x.Hosts[0]
		// A failed independent parent lookup must not authorize replanning.
		w.x.SetQueuedRunMetadata(0, 91, w.x.Hosts[1].Numeric, h.Workflow)
		if _, err := w.Client.ReserveDirLane(ctx, req); err == nil || errors.Is(err, admission.ErrBrokerConflict) {
			w.t.Fatalf("uncertain evidence cleared original: %v", err)
		}
		if w.locked {
			w.x.QueueLocked(0, 91, h.Spec.RepositoryID)
		} else {
			w.x.Queue(0, 92)
		}
		out, err := w.Client.ReserveDirLane(ctx, req)
		if !errors.Is(err, admission.ErrBrokerConflict) {
			w.t.Fatalf("stale award held: %v", err)
		}
		state, err2 := w.Client.ReadPlanningState(ctx)
		if err2 != nil || state.State.Sequence <= req.PlanningSequence || len(state.LaneWork) != 0 || state.State.Allocated.Global.Runners != 0 {
			w.t.Fatalf("failed to fence unclaimed plan: %v", err2)
		}
		w.x.Queue(0, 91)
		w.x.SetQueuedRunMetadata(0, 91, h.Numeric, h.Workflow)
		if _, retryErr := w.Client.ReserveDirLane(ctx, req); !errors.Is(retryErr, admission.ErrBrokerConflict) {
			w.t.Fatalf("delayed request was not fenced: %v", retryErr)
		}
		w.x.Queue(0, 92)
		return out, err
	}
	w.next = req
	if req.OperationID != w.first.OperationID || req.Reservation.WorkflowJobID != 92 || req.PlanningSequence <= w.first.PlanningSequence {
		w.t.Fatal("expected new plan on same uncharged epoch")
	}
	if _, err := w.Client.ReserveDirLane(ctx, req); err != nil {
		w.t.Fatal(err)
	}
	return tier1writer.GuardedDirLaneReserveResponse{}, errors.New("fixture lost committed reply")
}

func TestBirthReplansOnlyAfterDurableUnclaimedFence(t *testing.T) {
	for _, locked := range []bool{false, true} {
		t.Run(map[bool]string{true: "locked", false: "departed"}[locked], func(t *testing.T) {
			x := tier1writer.NewBirthUnattendedFixture(t, func(c, g, h string) string {
				return (laneprovision.LaneKey{Controller: c, GroupID: g, Host: h, Epoch: 1}).AllocationID()
			})
			h := x.Hosts[0]
			w := &changeJobBeforeReserve{Client: h.Client, x: x, t: t, locked: locked}
			d := openUnattendedDaemon(t, x, h, t.TempDir(), w)
			if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
				t.Fatal(err)
			}
			x.Queue(0, 91)
			report := d.drive(t)
			if report.Ready != nil || w.next.OperationID == "" || h.AllocationCount() != 0 {
				t.Fatalf("wrong replan %+v", report)
			}
			x.Restart()
			x.Queue(0, 93)
			if _, err := h.Client.ReserveDirLane(t.Context(), w.first); err == nil || errors.Is(err, admission.ErrBrokerConflict) {
				t.Fatalf("altered request bypassed committed identity: %v", err)
			}
			got, err := h.Client.ReserveDirLane(t.Context(), w.next)
			if err != nil || !got.Replayed || got.Reservation.WorkflowJobID != 92 {
				t.Fatalf("lost committed replay %+v %v", got, err)
			}
			state, err := h.Client.ReadPlanningState(t.Context())
			if err != nil || len(state.LaneWork) != 1 || state.State.Allocated.Global.Runners != 1 || state.LaneWork[0].WorkflowJobID != 92 {
				t.Fatalf("lost original charge after restart %+v %v", state.LaneWork, err)
			}
		})
	}
}
