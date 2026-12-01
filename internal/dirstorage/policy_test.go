package dirstorage

import (
	"errors"
	"math"
	"testing"
	"time"
)

func TestBoundedDirAdmission(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	binding := Binding{Host: "fixture-a", Sequence: 7, MountIdentity: "fixture-mount"}
	for _, tc := range []struct {
		name   string
		adjust func(*Policy, *Observation, *Charged, *uint64)
		want   error
	}{
		{"exact envelope", nil, nil},
		{"default remains disabled", func(p *Policy, _ *Observation, _ *Charged, _ *uint64) { p.Mode = "" }, ErrUnqualified},
		{"not ZFS", func(p *Policy, _ *Observation, _ *Charged, _ *uint64) { p.Mode = "zfs" }, ErrUnqualified},
		{"zero floor invalid", func(p *Policy, _ *Observation, _ *Charged, _ *uint64) { p.FloorBytes = 0 }, ErrUnqualified},
		{"zero concurrency invalid", func(p *Policy, _ *Observation, _ *Charged, _ *uint64) { p.MaxConcurrent = 0 }, ErrUnqualified},
		{"long validity invalid", func(p *Policy, _ *Observation, _ *Charged, _ *uint64) { p.MaxObservationAge = 6 * time.Minute }, ErrUnqualified},
		{"no time", func(_ *Policy, o *Observation, _ *Charged, _ *uint64) { o.ObservedAt = time.Time{} }, ErrUnqualified},
		{"stale", func(_ *Policy, o *Observation, _ *Charged, _ *uint64) {
			o.ObservedAt = now.Add(-time.Minute - time.Nanosecond)
		}, ErrUnqualified},
		{"future", func(_ *Policy, o *Observation, _ *Charged, _ *uint64) { o.ObservedAt = now.Add(time.Nanosecond) }, ErrUnqualified},
		{"max age boundary", func(_ *Policy, o *Observation, _ *Charged, _ *uint64) { o.ObservedAt = now.Add(-time.Minute) }, nil},
		{"wrong mount", func(_ *Policy, o *Observation, _ *Charged, _ *uint64) { o.Binding.MountIdentity = "other" }, ErrUnqualified},
		{"old enrollment", func(_ *Policy, o *Observation, _ *Charged, _ *uint64) { o.Binding.Sequence-- }, ErrUnqualified},
		{"cross-host", func(_ *Policy, _ *Observation, c *Charged, _ *uint64) { c.Binding.Host = "fixture-b" }, ErrUnqualified},
		{"uncharged runner", func(_ *Policy, _ *Observation, c *Charged, _ *uint64) { c.PlanningBytes = 0 }, ErrUnqualified},
		{"zero demand", func(_ *Policy, _ *Observation, _ *Charged, n *uint64) { *n = 0 }, ErrUnqualified},
		{"retained runner consumes final slot", func(p *Policy, _ *Observation, _ *Charged, _ *uint64) { p.MaxConcurrent = 1 }, ErrConcurrency},
		{"below floor", func(_ *Policy, o *Observation, _ *Charged, _ *uint64) { o.AvailableBytes = 99 }, ErrHeadroom},
		{"held charge and demand consume headroom", func(_ *Policy, o *Observation, _ *Charged, _ *uint64) { o.AvailableBytes = 499 }, ErrHeadroom},
		{"no arithmetic wrap", func(_ *Policy, o *Observation, c *Charged, n *uint64) {
			o.AvailableBytes, c.PlanningBytes, *n = math.MaxUint64, math.MaxUint64-1, math.MaxUint64
		}, ErrHeadroom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Policy{ModeBoundedDir, binding, 100, 2, time.Minute}
			o := &Observation{binding, now, 500}
			c := &Charged{binding, 1, 200}
			n := uint64(200)
			if tc.adjust != nil {
				tc.adjust(&p, o, c, &n)
			}
			if err := Authorize(now, p, o, c, n); !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			if err := Authorize(now, p, nil, c, n); !errors.Is(err, ErrUnqualified) {
				t.Fatalf("missing measurement must fail closed: %v", err)
			}
			if err := Authorize(now, p, o, nil, n); !errors.Is(err, ErrUnqualified) {
				t.Fatalf("missing ledger charge must fail closed: %v", err)
			}
		})
	}
}
