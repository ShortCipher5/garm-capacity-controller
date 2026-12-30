package tier1writer_test

import (
	"os"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Compare the same demand against two separately activated synthetic writers.
// Only host B's custody service changes availability during retirement.
func TestMixedTurnoverCustodyOutage(t *testing.T) {
	for _, lost := range []bool{false, true} {
		name := "reference"
		if lost {
			name = "custody-loss"
		}
		t.Run(name, func(t *testing.T) {
			x := tier1writer.NewUnattendedFixture(t, admission.Profile{Name: "heavy", CPUMillis: 3000, RAMMiB: 4096, DiskMiB: 8192})
			ctx := t.Context()
			roots := []string{t.TempDir(), t.TempDir()}
			d := make([]unattendedDaemon, 2)
			reopen := func() {
				for i, h := range x.Hosts {
					d[i] = openUnattendedDaemon(t, x, h, roots[i])
				}
			}
			reopen()
			for i := range d {
				if err := os.WriteFile(d[i].cfg.Hosts[0].OnboardedMarker, []byte("commissioned"), 0600); err != nil {
					t.Fatal(err)
				}
				x.Queue(i, int64(91+i))
				if d[i].drive(t).Ready == nil {
					t.Fatalf("slot %d unavailable", i)
				}
				issueQueuedLaneGrant(t, x)
			}
			_, retireB := x.StartJob(1, 92, "runner-successor", 456)
			_, retireA := x.StartJob(0, 91, "runner-original", 123)
			small := admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
			heavy := admission.Resources{CPU: 3000, RAM: 4096, Disk: 8192, Runners: 1}
			zero := admission.Resources{}
			check := func(a, b admission.Resources) {
				t.Helper()
				s, err := x.Server.Store().ReadBrokerGrantState(ctx)
				want := admission.Resources{CPU: a.CPU + b.CPU, RAM: a.RAM + b.RAM, Disk: a.Disk + b.Disk, Runners: a.Runners + b.Runners}
				if err != nil || s.Allocated.Global != want || s.Allocated.Hosts[x.Hosts[0].Spec.Host] != a || s.Allocated.Hosts[x.Hosts[1].Spec.Host] != b {
					t.Fatalf("wanted A=%+v B=%+v, ledger %+v: %v", a, b, s.Allocated, err)
				}
				t.Logf("charged A=%+v B=%+v total=%+v", a, b, want)
			}
			check(small, heavy)
			retireB(false)
			h := x.Hosts[1]
			original, err := h.Template.Lease.Status(ctx)
			if err != nil || original.AllocationSHA256 == "" {
				t.Fatalf("missing original custody status %v", err)
			}
			start := time.Now()
			h.LoseObservations(lost)
			if _, err := h.Template.Lease.Status(ctx); (err != nil) != lost {
				t.Fatalf("unexpected custody status %v", err)
			}
			held := zero
			if lost {
				held = heavy
				retireB(false)
				t.Log("92 held pending original host storage evidence")
			} else {
				retireB(true)
			}
			check(small, held)
			// Job 93 cannot take A while its original charge remains.
			x.Queue(0, 93)
			if d[0].drive(t).Ready != nil || x.Hosts[0].AllocationCount() != 1 {
				t.Fatal("93 displaced 91")
			}
			t.Log("93 blocked by 91")
			retireA(true)
			check(zero, held)
			x.Queue(0, 0)
			d[0].drive(t)
			x.Restart()
			reopen()
			check(zero, held)
			x.Queue(0, 93)
			if d[0].drive(t).Ready == nil {
				t.Fatal("independently funded 93 unavailable")
			}
			issueQueuedLaneGrant(t, x)
			check(small, held)
			_, retireNext := x.StartJob(0, 93, "runner-third", 789)
			retireNext(true)
			check(zero, held)
			h.LoseObservations(false)
			if lost {
				if status, err := h.Template.Lease.Status(ctx); err != nil || status.Host != h.Spec.Host || status.AllocationSHA256 != original.AllocationSHA256 {
					t.Fatalf("fresh custody status unavailable %v", err)
				}
				check(zero, heavy)
				retireB(true)
			}
			check(zero, zero)
			rows, err := x.Server.Store().ReadDirLaneReservations(ctx, x.Group)
			if err != nil || len(rows) != 3 {
				t.Fatalf("original rows %+v %v", rows, err)
			}
			expected := map[int64]string{91: x.Hosts[0].Spec.Host, 92: h.Spec.Host, 93: x.Hosts[0].Spec.Host}
			for _, row := range rows {
				if row.State != "released" || row.Host == "" || row.Host != expected[row.WorkflowJobID] {
					t.Fatalf("mismatched original %+v", row)
				}
				delete(expected, row.WorkflowJobID)
			}
			t.Logf("completed 91, 92, 93. Reconciled all originals after %s of fixture time", time.Since(start))
		})
	}
}
