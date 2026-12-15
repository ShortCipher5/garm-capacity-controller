//go:build linux

package tier1writer_test

import (
	"os"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// A cancellation can first appear as loss of the queued job. That negative
// observation is deliberately weaker than any positive terminal receipt.
func TestTurnoverInterruptedDemand(t *testing.T) {
	for _, boundary := range []string{"unreserved", "reserve-reply-lost", "attach-reply-lost", "granted", "commission-blocked", "create-reply-lost", "retiring"} {
		t.Run(boundary, func(t *testing.T) {
			x := tier1writer.NewUnattendedFixture(t)
			a, b := x.Hosts[0], x.Hosts[1]
			roots := []string{t.TempDir(), t.TempDir()}
			d := openUnattendedDaemon(t, x, a, roots[0])
			other := openUnattendedDaemon(t, x, b, roots[1])
			for _, daemon := range []unattendedDaemon{d, other} {
				if err := os.WriteFile(daemon.cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			x.Queue(0, 91)
			var retire func(bool) tier1writer.GatewayDeleteResponse
			switch boundary {
			case "unreserved":
			case "reserve-reply-lost":
				fail := &loseCommittedReserve{Client: a.Client}
				d = openUnattendedDaemon(t, x, a, roots[0], fail)
				if d.drive(t).Ready != nil || !fail.dropped || a.AllocationCount() != 0 {
					t.Fatal("did not interrupt original reservation")
				}
			case "attach-reply-lost":
				fail := &loseCommittedAttach{Client: a.Client}
				d = openUnattendedDaemon(t, x, a, roots[0], fail)
				if d.drive(t).Ready != nil || !fail.dropped || a.AllocationCount() != 1 {
					t.Fatal("did not interrupt original staging")
				}
			default:
				if d.drive(t).Ready == nil {
					t.Fatal("no ready route")
				}
				issueQueuedLaneGrant(t, x)
				if boundary == "commission-blocked" {
					a.HoldCommission(true)
					if err := x.ProbeOriginalStockCreate(0); err == nil || x.PhysicalStarts(0) != 0 {
						t.Fatal("missing broker receipt allowed a launch")
					}
				}
				if boundary == "create-reply-lost" {
					if err := x.ProbeOriginalStockCreate(0); err == nil || x.PhysicalStarts(0) != 1 {
						t.Fatal("missing ambiguous start")
					}
				}
				if boundary == "retiring" {
					_, retire = x.StartJob(0, 91, "runner-original", 123)
					retire(false)
				}
			}
			// Queue withdrawal and a writer restart must never create a replacement
			// under a different request while the original still owns the group.
			x.Queue(1, 92)
			x.Restart()
			other = openUnattendedDaemon(t, x, b, roots[1])
			report := other.drive(t)
			rows, err := x.Server.Store().ReadDirLaneReservations(t.Context(), x.Group)
			if err != nil || len(rows) != 1 {
				t.Fatalf("expected one original %+v %v", rows, err)
			}
			if boundary == "unreserved" {
				if report.Ready == nil || rows[0].WorkflowJobID != 92 || a.AllocationCount() != 0 {
					t.Fatal("withdrawn before reservation still blocked B")
				}
				return
			}
			if report.Ready != nil || rows[0].WorkflowJobID != 91 || rows[0].State == "released" || b.AllocationCount() != 0 {
				t.Fatalf("withdrawal displaced A %+v %+v", report, rows)
			}
			state, err := x.Server.Store().ReadBrokerGrantState(t.Context())
			if err != nil || state.Allocated.Global.Runners != 1 {
				t.Fatalf("missing original charge %+v %v", state.Allocated, err)
			}
			if boundary == "create-reply-lost" {
				if err := x.TryStockCreate(0, "runner-original"); err == nil || x.PhysicalStarts(0) != 1 {
					t.Fatal("restart and CREATE replay dispatched another original")
				}
			}
			t.Logf("A %s, B deferred, charged %+v", rows[0].State, state.Allocated.Global)
			if retire != nil {
				retire(true)
				if other.drive(t).Ready == nil || b.AllocationCount() != 1 {
					t.Fatal("B failed to progress after positive release")
				}
			}
		})
	}
}

func TestTurnoverMixedHostLoss(t *testing.T) {
	x := tier1writer.NewUnattendedFixture(t, admission.Profile{Name: "heavy", CPUMillis: 3000, RAMMiB: 4096, DiskMiB: 8192})
	var d [2]unattendedDaemon
	roots := []string{t.TempDir(), t.TempDir()}
	for i, h := range x.Hosts {
		d[i] = openUnattendedDaemon(t, x, h, roots[i])
		if err := os.WriteFile(d[i].cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want admission.Resources) {
		t.Helper()
		state, err := x.Server.Store().ReadBrokerGrantState(t.Context())
		if err != nil || state.Allocated.Global != want {
			t.Fatalf("want %+v, got %+v: %v", want, state.Allocated.Global, err)
		}
	}
	heavy := admission.Resources{CPU: 3000, RAM: 4096, Disk: 8192, Runners: 1}
	x.Queue(1, 92)
	if d[1].drive(t).Ready == nil {
		t.Fatal("no heavy slot")
	}
	issueQueuedLaneGrant(t, x)
	_, finishB := x.StartJob(1, 92, "runner-successor", 456)
	finishB(false)
	x.Restart()
	check(heavy)
	x.Queue(0, 91)
	d[0] = openUnattendedDaemon(t, x, x.Hosts[0], roots[0])
	if d[0].drive(t).Ready == nil {
		t.Fatal("independent small slot unavailable")
	}
	issueQueuedLaneGrant(t, x)
	check(admission.Resources{CPU: 4000, RAM: 5120, Disk: 12288, Runners: 2})
	_, finishA := x.StartJob(0, 91, "runner-original", 123)
	finishA(true)
	check(heavy)
	finishB(true)
	check(admission.Resources{})
}
