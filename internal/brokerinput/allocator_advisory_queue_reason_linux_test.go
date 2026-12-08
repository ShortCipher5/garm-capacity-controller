package brokerinput

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
)

func TestAllocatorSeparatesInflightDeferralFromUnmetQueue(t *testing.T) {
	in, _ := allocatorFixture(t)
	p := in.Snapshot.Pools[pool]
	// One unresolved start is charged; it uses the entire shared budget,
	// but can defer only one of the observed queued jobs.
	in.Snapshot.Global = p.Size
	in.Snapshot.Charges = append(in.Snapshot.Charges, capacitybroker.Charge{
		ID: "held-creating", Host: "host", Pool: pool, Resources: p.Size,
	})
	p.PendingWarm, p.Inflight = 1, 1
	in.Snapshot.Pools[pool] = p
	allocatorQueueJob(&in, repo, pool, 2, in.Options.Now)

	for _, tc := range []struct {
		name                string
		observed            int
		deferred, remaining int64
		why                 string
	}{
		{"another job is capacity blocked", 2, 1, 1, allocatorDecisionBlockedGlobal},
		{"only the deferred job remains", 1, 1, 0, allocatorDecisionDeferredInflight},
		{"no queued jobs observed", 0, 0, 0, allocatorDecisionQuiet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sample := in
			sample.Observation.Jobs = in.Observation.Jobs[:tc.observed]
			proposal, err := PlanAllocatorProposal(sample)
			if err != nil {
				t.Fatal(err)
			}
			if len(proposal.Awards) != 0 || proposal.Held.Global.Runners != 1 {
				t.Fatalf("queue observations changed held capacity: %+v", proposal)
			}
			got := allocatorDecision(proposal, pool)
			if got.DeferredByInflight != tc.deferred || got.RemainingQueued != tc.remaining ||
				got.ChargedRunners != 1 || got.Reason != tc.why {
				t.Fatalf("wrong queue explanation: %+v", got)
			}
		})
	}
}
