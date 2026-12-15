//go:build linux

package tier1writer_test

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// The exact same fixture runs before and after the optional prospective
// host contract is introduced. Neither case changes a host after startup.
func TestTurnoverWithoutChangingAdmission(t *testing.T) {
	for _, mode := range []string{"full", "prospective"} {
		t.Run(mode, func(t *testing.T) {
			x := tier1writer.NewBirthUnattendedFixture(t, func(controller, group, host string) string {
				return (laneprovision.LaneKey{Controller: controller, GroupID: group, Host: host, Epoch: 1}).AllocationID()
			})
			originals := 3
			if mode == "prospective" {
				originals = 0
				for _, h := range x.Hosts {
					adm := h.Template.Rollout.AdmittedHosts[h.Spec.Host]
					if err := json.Unmarshal([]byte(`{"eligible":false,"commissioned":false,"prospective_birth":true}`), &adm); err != nil {
						t.Fatal(err)
					}
					h.Template.Rollout.AdmittedHosts[h.Spec.Host] = adm
					// A binary without this contract must fail closed before reservation.
					if _, ok := any(h.Template.Rollout).(interface {
						AuthorizeProspectiveBirth(string, int64, []int64) error
					}); ok {
						originals = 2
					}
				}
				x.Restart()
			}
			runContinuity(t, x, originals)
		})
	}
}

func runContinuity(t *testing.T, x *tier1writer.UnattendedFixture, originals int) {
	t.Helper()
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
		if i > 0 {
			// The lane selector requires observations newer than one minute.
			// Simulate the installed observation loop between sealed jobs,
			// including on slow race builds. Never refresh over a held charge.
			store := x.Server.Store()
			barrier, err := store.BeginReconciliation(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows() {
				if r.State != "released" {
					t.Fatalf("inventory before release: %s", r.State)
				}
			}
			var inventory admission.InventorySnapshot
			for _, host := range x.Hosts {
				if host.AllocationCount() > 0 && !host.Retired() {
					t.Fatal("unretired fixture host")
				}
				inventory.Hosts = append(inventory.Hosts, admission.HostObservation{Host: host.Spec.Host, ObservedAt: time.Now().UTC(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true})
			}
			if err := store.CompleteReconciliation(ctx, barrier, inventory); err != nil {
				t.Fatal(err)
			}
		}
		job := int64(91 + i)
		h := x.Hosts[idx]
		x.Queue(idx, job)
		if daemons[1-idx].drive(t).Ready != nil {
			t.Fatal("foreign poll claimed queued job")
		}
		n := h.AllocationCount()
		r := daemons[idx].drive(t)
		if i == originals {
			if r.Ready != nil || h.AllocationCount() != n || len(rows()) != i {
				t.Fatalf("unexpected prospective reservation at job %d: %+v", job, r)
			}
			t.Logf("job %d withheld before reservation, repeated poll after restart follows: %+v", job, r)
			x.Restart()
			open()
			if daemons[idx].drive(t).Ready != nil || h.AllocationCount() != n || len(rows()) != i {
				t.Fatal("restart manufactured host eligibility")
			}
			// A policy refusal is intentionally generic on this wire. Avoid
			// classifying it as a proven absence or clearing the journal.
			var last laneprovision.DriveReport
			for range 8 {
				last = daemons[idx].drive(t)
				if last.Ready != nil || h.AllocationCount() != n || len(rows()) != i {
					t.Fatal("repeated poll changed eligibility or charge")
				}
			}
			if len(last.Exhausted) != 1 || last.Exhausted[0].Phase != "reserving" || last.Exhausted[0].Failure != "lane_reserve_refused" {
				t.Fatalf("lost reason at retry limit: %+v", last)
			}
			t.Logf("job %d still held, last effect %+v", job, last.Exhausted[0])
			break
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
