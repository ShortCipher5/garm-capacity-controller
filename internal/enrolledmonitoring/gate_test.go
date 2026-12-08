package enrolledmonitoring

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type currentFunc func(context.Context, string) (Review, error)

func (f currentFunc) Current(ctx context.Context, host string) (Review, error) {
	return f(ctx, host)
}

type sampleFunc func(context.Context) (Sample[int], error)

func (f sampleFunc) ReadEnrolledSample(ctx context.Context) (Sample[int], error) { return f(ctx) }

func bindingFixture(at time.Time) (OptIn, Review, Sample[int]) {
	hash := func(s string) string { return strings.Repeat(s, 64) }
	e := Enrollment{"host", "review", hash("a"), "connection", 4, hash("b"), hash("c"), hash("d"), hash("1")}
	o := Observer{"garm-inventory", "fixed-bound-headroom", hash("e"), hash("f"), "10293847-1234-5678-9abc-def012345678"}
	return OptIn{true, e, o}, Review{true, e, o, 1, at.Add(-time.Second), at.Add(-time.Second)}, Sample[int]{o, at, 23}
}

func TestRequiresSeparateExplicitOptIn(t *testing.T) {
	o, r, s := bindingFixture(time.Now())
	a := currentFunc(func(context.Context, string) (Review, error) { t.Fatal("unexpected review"); return r, nil })
	p := sampleFunc(func(context.Context) (Sample[int], error) { t.Fatal("unexpected sample"); return s, nil })
	for _, change := range []func(*OptIn){
		func(o *OptIn) { o.Enabled = false },
		func(o *OptIn) { o.Observer.Role = "root" },
		func(o *OptIn) { o.Observer.Mode = "" },
		func(o *OptIn) { o.Observer.BootID = "" },
		func(o *OptIn) { o.Observer.ClientSPKISHA256 = o.Enrollment.DaemonSPKISHA256 },
		func(o *OptIn) { o.Observer.ClientSPKISHA256 = o.Observer.ServerSPKISHA256 },
		func(o *OptIn) { o.Observer.ClientSPKISHA256 = o.Enrollment.IncusClientSPKISHA256 },
		func(o *OptIn) { o.Enrollment.ConnectionRevision = 0 },
	} {
		bad := o
		change(&bad)
		if g, err := New[int](bad, a, p); g != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatal("unchecked configuration accepted")
		}
	}
}

func TestFreshEnrollmentAndObserverLeaseBracketsRead(t *testing.T) {
	now := time.Now()
	o, expected, reading := bindingFixture(now)
	for _, tc := range []struct {
		name          string
		before, after func(*Review)
		output        func(*Sample[int])
		sourceErr     bool
		cancelAfter   bool
		reads         int
	}{
		{name: "current", reads: 1},
		{name: "old origin alone", before: func(r *Review) { r.ObserverAt = time.Time{} }},
		{name: "expired exactly at boundary", before: func(r *Review) { r.IncusAt = now.Add(-freshness) }},
		{name: "future observer", before: func(r *Review) { r.ObserverAt = now.Add(time.Nanosecond) }},
		{name: "revoked before start", before: func(r *Review) { r.Allowed = false }},
		{name: "Incus client signer changed", before: func(r *Review) { r.Enrollment.IncusClientSPKISHA256 = strings.Repeat("2", 64) }},
		{name: "connection revision changed", before: func(r *Review) { r.Enrollment.ConnectionRevision++ }},
		{name: "observer server key changed", before: func(r *Review) { r.Observer.ServerSPKISHA256 = strings.Repeat("a", 64) }},
		{name: "observer credential changed", before: func(r *Review) { r.Observer.ClientSPKISHA256 = strings.Repeat("a", 64) }},
		{name: "observer boot changed", output: func(s *Sample[int]) { s.Observer.BootID = "10293847-1234-5678-9abc-def012345679" }, reads: 1},
		{name: "cached sample refused", output: func(s *Sample[int]) { s.ObservedAt = now.Add(-time.Nanosecond) }, reads: 1},
		{name: "changed epoch in flight", after: func(r *Review) { r.Generation++ }, reads: 1},
		{name: "revoked in flight", after: func(r *Review) { r.Allowed = false }, reads: 1},
		{name: "older review in flight", after: func(r *Review) { r.ObserverAt = r.ObserverAt.Add(-time.Second) }, reads: 1},
		{name: "transport refused", sourceErr: true, reads: 1},
		{name: "caller canceled after sample", cancelAfter: true, reads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			before, after, sample := expected, expected, reading
			if tc.before != nil {
				tc.before(&before)
			}
			if tc.after != nil {
				tc.after(&after)
			}
			if tc.output != nil {
				tc.output(&sample)
			}
			reviews, reads := 0, 0
			a := currentFunc(func(_ context.Context, host string) (Review, error) {
				if host != o.Enrollment.HostID {
					t.Fatal("unexpected scope")
				}
				reviews++
				if reviews == 1 {
					return before, nil
				}
				return after, nil
			})
			f := sampleFunc(func(ctx context.Context) (Sample[int], error) {
				reads++
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("read missing lease deadline")
				}
				if tc.cancelAfter {
					cancel()
				}
				if tc.sourceErr {
					return sample, errors.New("private")
				}
				return sample, nil
			})
			g, err := New[int](o, a, f)
			if err != nil {
				t.Fatal(err)
			}
			g.clock = func() time.Time { return now }
			got, err := g.Read(ctx)
			if tc.name == "current" {
				if err != nil || got != reading || reviews != 2 {
					t.Fatalf("current sample rejected: %v", err)
				}
			} else if !errors.Is(err, ErrUnavailable) || got != (Sample[int]{}) {
				t.Fatalf("invalid sample became visible: %v", err)
			}
			if reads != tc.reads {
				t.Fatalf("sampler calls=%d, want %d", reads, tc.reads)
			}
		})
	}
}

type lateContext struct {
	context.Context
	deadline time.Time
}

func (c lateContext) Deadline() (time.Time, bool) { return c.deadline, true }

// An inherited timer can report a strict elapsed deadline before Err is set.
func TestElapsedInheritedDeadlineCannotReachFirstReview(t *testing.T) {
	at := time.Now()
	o, _, _ := bindingFixture(at)
	a := currentFunc(func(context.Context, string) (Review, error) {
		t.Fatal("elapsed deadline reached authority")
		return Review{}, nil
	})
	p := sampleFunc(func(context.Context) (Sample[int], error) {
		t.Fatal("elapsed deadline reached sampler")
		return Sample[int]{}, nil
	})
	g, err := New[int](o, a, p)
	if err != nil {
		t.Fatal(err)
	}
	g.clock = func() time.Time { return at }
	if _, err := g.Read(lateContext{context.Background(), at}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("elapsed deadline was not rejected")
	}
}

func TestBindsSampleToActualReadStartAndChecksSecondReviewDeadline(t *testing.T) {
	for _, expired := range []bool{false, true} {
		at := time.Now()
		o, review, reading := bindingFixture(at)
		reviews, samples := 0, 0
		a := currentFunc(func(context.Context, string) (Review, error) { reviews++; return review, nil })
		p := sampleFunc(func(context.Context) (Sample[int], error) {
			samples++
			if expired {
				reading.ObservedAt = at.Add(2 * time.Millisecond)
			} else {
				reading.ObservedAt = at.Add(time.Millisecond)
			}
			return reading, nil
		})
		g, err := New[int](o, a, p)
		if err != nil {
			t.Fatal(err)
		}
		now := []time.Time{at, at.Add(time.Millisecond), at.Add(2 * time.Millisecond), at.Add(3 * time.Millisecond), at.Add(5 * time.Second)}
		i := -1
		g.clock = func() time.Time { i++; return now[i] }
		if _, err := g.Read(lateContext{context.Background(), at.Add(5 * time.Second)}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expired=%v: candidate passed", expired)
		}
		if reviews != 1 || samples != 1 {
			t.Fatalf("expired=%v: calls=%d/%d, want 1/1", expired, reviews, samples)
		}
	}
}
