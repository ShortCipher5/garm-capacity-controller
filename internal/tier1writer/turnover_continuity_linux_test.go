//go:build linux

package tier1writer_test

import (
	"maps"
	"os"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestTurnoverWithoutChangingAdmission(t *testing.T) {
	for _, mode := range []string{"full", "prospective"} {
		t.Run(mode, func(t *testing.T) { runContinuity(t, mode) })
	}
}

func TestTurnoverAfterSeparateApproval(t *testing.T) { runContinuity(t, "approved") }

func runContinuity(t *testing.T, mode string) {
	t.Helper()
	x := tier1writer.NewBirthUnattendedFixture(t, func(controller, group, host string) string {
		return (laneprovision.LaneKey{Controller: controller, GroupID: group, Host: host, Epoch: 1}).AllocationID()
	})
	// Model two separately supplied writer configurations. Neither the
	// controller nor successful retirement produces the full policy.
	rollout := x.Hosts[0].Template.Rollout
	full := maps.Clone(rollout.AdmittedHosts)
	if mode != "full" {
		for host, adm := range full {
			adm.Eligible, adm.Commissioned, adm.ProspectiveBirth = false, false, true
			rollout.AdmittedHosts[host] = adm
		}
		x.Restart()
	}
	originals := 3
	ctx := t.Context()
	roots := []string{t.TempDir(), t.TempDir()}
	var daemons [2]unattendedDaemon
	open := func() {
		for i, h := range x.Hosts {
			daemons[i] = openUnattendedDaemon(t, x, h, roots[i])
		}
	}
	open()
	for _, d := range daemons {
		if err := os.WriteFile(d.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	rows := func() []admission.DirLaneReservation {
		t.Helper()
		rs, err := x.Server.Store().ReadDirLaneReservations(ctx, x.Group)
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	if len(rows()) != 0 || len(x.Server.GuardedDirRoutes()) != 0 {
		t.Fatal("expected zero initial lanes")
	}
	for i, idx := range []int{0, 1, 0} {
		// Exercise the writer's actual post-barrier stock and physical readers.
		if err := expansionReconciler(t, x).Refresh(ctx); err != nil {
			t.Fatalf("epoch index %d inventory: %v", i, err)
		}
		job := int64(91 + i)
		h := x.Hosts[idx]
		wantStage := "full_policy"
		if mode != "full" {
			wantStage = "initial_only"
			if i == 2 {
				wantStage = "successor_approval"
			}
		}
		if got := x.Server.DirRolloutStages(ctx)[h.Spec.Host]; got != wantStage {
			t.Fatalf("job %d rollout %q, expected %q", job, got, wantStage)
		}
		if i == 1 && mode == "approved" {
			// A2 is older than B1 but lacks full authority. It must neither
			// monopolize the only slot nor disappear from the wait report.
			x.QueueBoth(93, job)
		} else {
			x.Queue(idx, job)
		}
		if daemons[1-idx].drive(t).Ready != nil {
			t.Fatal("foreign poll claimed queued job")
		}
		n := h.AllocationCount()
		r := daemons[idx].drive(t)
		if i == 2 && mode != "full" {
			if r.Ready != nil || h.AllocationCount() != n || len(rows()) != i {
				t.Fatalf("unexpected prospective reservation at job %d: %+v", job, r)
			}
			t.Logf("job %d withheld before reservation, repeated poll after restart follows: %+v", job, r)
			x.Restart()
			open()
			if daemons[idx].drive(t).Ready != nil || h.AllocationCount() != n || len(rows()) != i {
				t.Fatal("restart manufactured host eligibility")
			}
			for range 10 {
				last := daemons[idx].drive(t)
				if last.Ready != nil || h.AllocationCount() != n || len(rows()) != i ||
					len(last.Exhausted) != 0 || last.Holds[h.Spec.Host] != laneprovision.SuccessorAdmissionRequired {
					t.Fatalf("expected repeatable approval hold: %+v", last)
				}
			}
			if mode == "prospective" {
				originals = 2
				break
			}
			// Apply the separately supplied fixture decision for A only.
			rollout.AdmittedHosts[h.Spec.Host] = full[h.Spec.Host]
			x.Restart()
			open()
			if err := expansionReconciler(t, x).Refresh(ctx); err != nil {
				t.Fatal(err)
			}
			stages := x.Server.DirRolloutStages(ctx)
			if stages[h.Spec.Host] != "full_policy" || stages[x.Hosts[1].Spec.Host] != "successor_approval" {
				t.Fatal("approval leaked to other host", stages)
			}
			r = daemons[idx].drive(t)
		}
		if r.Ready == nil || r.Ready.Host != h.Spec.Host || h.AllocationCount() != n+1 {
			t.Fatalf("job %d never reached attached state: %+v", job, r)
		}
		key := *r.Ready
		check := func(want string) {
			t.Helper()
			rs := rows()
			if len(rs) != i+1 {
				t.Fatalf("job %d has %d reservations", job, len(rs))
			}
			for _, prior := range rs[:i] {
				if prior.State != "released" {
					t.Fatal("overlapping originals", prior)
				}
			}
			last := rs[i]
			if last.State != want || last.WorkflowJobID != job || last.WorkflowDefinitionID != h.Workflow || last.RepositoryNumericID != h.Numeric || last.Pool != h.Spec.GARMPoolID || last.Host != h.Spec.Host || last.RequestKey != key.AllocationID() || last.Epoch != key.Epoch {
				t.Fatalf("original correlation failure: %+v", last)
			}
			if a := h.ActiveAllocation(); a == nil || a.RequestKey != last.RequestKey || a.RepositoryID != h.Spec.RepositoryID {
				t.Fatal("allocation mismatch")
			}
		}
		check("reserved")
		if i == 0 {
			x.Restart()
			open()
			check("reserved")
		}
		issueQueuedLaneGrant(t, x)
		name := []string{"runner-original", "runner-successor", "runner-third"}[i]
		id := []int64{123, 456, 789}[i]
		_, retire := x.StartJob(idx, job, name, id)
		if x.PhysicalStarts(idx) != 1 || h.RunningOriginal() == nil || h.RunningOriginal().PreStart.Allocation.RequestKey != key.AllocationID() {
			t.Fatal("original launch missing or repeated")
		}
		check("consumed")
		retire(false)
		check("consumed")
		// A late queue observation and a competing job cannot release the
		// original while the independent terminal storage receipt is missing.
		if i < 2 {
			if idx == 0 {
				x.QueueBoth(job, job+1)
			} else {
				x.QueueBoth(job+1, job)
			}
			if daemons[1-idx].drive(t).Ready != nil {
				t.Fatal("successor started before storage evidence")
			}
			check("consumed")
		}
		receipt := retire(true)
		if retire(true).Receipt != receipt.Receipt {
			t.Fatal("release replay changed the receipt")
		}
		check("released")
		x.Queue(idx, 0)
		daemons[idx].drive(t)
		if st, err := daemons[idx].p.LaneStatus(key); err != nil || !st.Sealed {
			t.Fatalf("journal missing release %+v %v", st, err)
		}
		t.Logf("job %d host %d epoch %d released and sealed", job, idx, key.Epoch)
	}
	state, err := x.Server.Store().ReadBrokerGrantState(ctx)
	if err != nil || state.Allocated.Global.Runners != 0 || len(rows()) != originals {
		t.Fatal("unbalanced final state", err, state.Allocated.Global)
	}
}
