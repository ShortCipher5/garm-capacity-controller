//go:build linux

package jobcounters

import (
	"context"
	"os"
	"testing"
	"time"
)

type delayedProbeDeadline struct {
	context.Context
	cutoff time.Time
}

func (d delayedProbeDeadline) Deadline() (time.Time, bool) { return d.cutoff, true }

func TestFreshProbeRejectsDelayedDeadlineAndEmptyProducer(t *testing.T) {
	base := time.Now()
	for _, d := range []time.Time{base, base.Round(0)} {
		ctx := delayedProbeDeadline{t.Context(), d}
		if ctx.Err() != nil || !freshProbeActive(ctx, base.Add(-time.Nanosecond)) ||
			freshProbeActive(ctx, base) || freshProbeActive(ctx, base.Add(time.Nanosecond)) {
			t.Fatal("context timer extended standalone measurement")
		}
	}
	var p Producer
	ctx := delayedProbeDeadline{t.Context(), base.Add(-time.Second)}
	if s, e := p.FreshProbeScope(ctx); e == nil || s != (FreshScope{}) {
		t.Fatal("unqualified scope")
	}
	if s, e := p.ReadFreshProbe(ctx, p.freshScope()); e == nil || s != (FreshCounters{}) {
		t.Fatal("unqualified measurement")
	}
	dir, e := os.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	d := producerDossier(t, dir, 123, "fixture-boot", 10)
	stubEpoch(t, "fixture-boot", 10)
	if p, e := Open(t.Context(), d); e == nil || p != nil {
		t.Fatal("ordinary directory qualified")
	}
}

func TestFreshProbeUsesExistingRealCgroupFixture(t *testing.T) {
	if !cgroupTestsRequired() {
		t.Skip("only on an explicitly enabled disposable real-cgroup fixture")
	}
	dir, pid := testCgroup(t, []string{"sleep", "20"})
	d := realDossier(t, dir, pid)
	current := true
	d.Current = func() bool { return current }
	p, e := Open(t.Context(), d)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Revoke()
	scope, e := p.FreshProbeScope(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	wrong := scope
	wrong.RunnerID++
	if _, e := p.ReadFreshProbe(t.Context(), wrong); e == nil {
		t.Fatal("wrong runner accepted")
	}
	before := p.through
	v, e := p.ReadFreshProbe(t.Context(), scope)
	if e != nil || v.CPU == nil || v.RAM == nil || len(p.session.points) != 0 || p.through != before {
		t.Fatalf("missing fresh read or mutated history: %+v %v", v, e)
	}
	current = false
	if s, e := p.ReadFreshProbe(t.Context(), scope); e == nil || s != (FreshCounters{}) {
		t.Fatal("revoked scope sampled")
	}
	current = true
	if s, e := p.ReadFreshProbe(t.Context(), scope); e == nil || s != (FreshCounters{}) {
		t.Fatal("revoked scope revived")
	}
}
