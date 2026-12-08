//go:build linux

package jobcounters

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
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

func TestFreshCustodyRequiresOriginalMonotonicClockAndStrictCutoff(t *testing.T) {
	begin := time.Now()
	expiry := begin.Add(cihealth.MaxJobResourceWindow)
	p := Producer{freshOpenedAt: begin}
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{begin.Add(-time.Nanosecond), false},
		{begin, true},
		{expiry.Add(-time.Nanosecond), true},
		{expiry, false},
		{expiry.Add(time.Nanosecond), false},
		{begin.Round(0), false},
	} {
		if got := p.freshCustodyActive(t.Context(), tc.at); got != tc.want {
			t.Fatalf("unexpected custody result at %v: %v", tc.at, got)
		}
	}
	for _, lost := range []time.Time{{}, begin.Round(0), begin.UTC()} {
		p.freshOpenedAt = lost
		if p.freshCustodyActive(t.Context(), begin) {
			t.Fatal("unproven owner clock accepted")
		}
	}
	p.freshOpenedAt = begin
	ctx := delayedProbeDeadline{t.Context(), begin.Add(time.Nanosecond)}
	if ctx.Err() != nil || p.freshCustodyActive(ctx, begin.Add(time.Nanosecond)) {
		t.Fatal("monotonic owner lease masked the actual caller cutoff")
	}
}

func TestFreshProbeRefusesExpiredOwnerBeforeConsultingOtherwiseCurrentWallLease(t *testing.T) {
	// This existing local test directory is only a sentinel. Expired
	// custody must fail before any ledger callback or cgroup read.
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()

	now := time.Now()
	d := producerDossier(t, dir, 123, "fixture-boot", 10)
	g := lease{job: d.Job, runnerID: d.RunnerAgentID, origin: "original", scope: "scope", epoch: "epoch",
		dev: 1, ino: 1, notBefore: now.UTC().Add(-time.Second), expires: now.UTC().Add(time.Second)}
	consulted := false
	session := &captureSession{initial: g, current: func() (attestation, bool) {
		consulted = true
		return attestation{g, g.notBefore}, true
	}}
	// Verify that the independent legacy wall lease would still accept
	// after this simulated disagreement, so a default/invalid grant
	// cannot make the new regression vacuous.
	if _, ok := session.proof(now); !ok || !consulted {
		t.Fatal("expected current wall-only lease in the control")
	}
	consulted = false
	p := &Producer{cgroup: dir, job: g.job, agent: g.runnerID, lease: g, session: session,
		freshOpenedAt: now.Add(-cihealth.MaxJobResourceWindow)}
	if got, e := p.FreshProbeScope(t.Context()); e == nil || got != (FreshScope{}) {
		t.Fatal("promoted a scope after original monotonic custody expired")
	}
	if got, e := p.ReadFreshProbe(t.Context(), p.freshScope()); e == nil || got != (FreshCounters{}) {
		t.Fatal("promoted a measurement after original monotonic custody expired")
	}
	if consulted {
		t.Fatal("expired local custody reached owner re-attestation")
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
