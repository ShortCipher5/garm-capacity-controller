//go:build linux

package tier1writer_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestPreparationEligibilityRequiresVerifiedQueuedParent(t *testing.T) {
	ctx := t.Context()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	x := tier1writer.NewPreparedBirthFixture(t, hex.EncodeToString(pub))
	h := x.Hosts[0]
	pool := h.Spec.GARMPoolID
	view, err := x.Allocator.ReadPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const job = 91
	x.Queue(0, job)
	check := func(c *tier1writer.Client, g uint64, want, known bool) {
		t.Helper()
		match, err := c.ReadDirPreparationEligibility(ctx, g, pool, job)
		if match != want || (err == nil) != known {
			t.Fatalf("eligible=%v err=%v expected eligible=%v known=%v", match, err, want, known)
		}
	}
	check(h.Client, view.Generation, false, false)
	check(x.Allocator, view.Generation+1, false, false)
	check(x.Allocator, view.Generation, true, true)
	x.SetQueuedRunMetadata(0, job, h.Numeric, h.Workflow+500)
	check(x.Allocator, view.Generation, false, true)
	x.SetQueuedRunMetadata(0, job, x.Hosts[1].Numeric, h.Workflow)
	check(x.Allocator, view.Generation, false, false)
	x.QueueLocked(0, job, h.Spec.RepositoryID)
	check(x.Allocator, view.Generation, false, false)
	x.Queue(0, job+1)
	check(x.Allocator, view.Generation, false, false)
}
