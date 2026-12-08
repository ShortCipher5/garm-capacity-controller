package jobcounters

import (
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestCustodyDeliverExactWindow(t *testing.T) {
	now := time.Now()
	g := lease{
		job: cihealth.JobKey{Attempt: cihealth.AttemptKey{
			Source: "source", RepositoryID: 1, WorkflowID: 2, RunID: 3, Attempt: 4,
		}, JobID: 5},
		runnerID:  6,
		origin:    "original",
		scope:     "enrolled-row",
		epoch:     "boot-and-start",
		dev:       1,
		ino:       2,
		notBefore: now.Add(-time.Minute),
		expires:   now.Add(time.Minute),
	}
	live := true
	through := now.Add(-time.Second)
	s := captureSession{initial: g, current: func() (attestation, bool) {
		return attestation{g, through}, live
	}}
	read := func(d string) (Point, error) {
		p := Point{Before: time.Now(), CgroupDev: 1, CgroupIno: 2, Device: d}
		p.After = time.Now()
		through = p.After
		zero := uint64(0)
		p.CPUNanos = &zero
		return p, nil
	}
	if err := s.record(t.Context(), read); err != nil {
		t.Fatal(err)
	}
	first := s.points[0]
	x := execution{job: g.job, runnerID: g.runnerID, start: first.Before, end: first.After, expires: g.expires}
	if !x.end.After(x.start) {
		x.start = x.start.Add(-time.Nanosecond)
	}
	exact := func() (execution, bool) { return x, true }
	if err := s.deliver(t.Context(), exact, func(p []Point, current func() bool) error {
		if len(p) != 1 || !current() || p[0].MemoryBytes != nil || *p[0].CPUNanos != 0 {
			t.Fatal("exact observation lost")
		}
		*p[0].CPUNanos = 7
		live = false
		if current() {
			t.Fatal("published after revocation")
		}
		return ErrUnverified
	}); err == nil || *first.CPUNanos != 0 {
		t.Fatal("revocation or consumer isolation failed")
	}
	live = true
	if !s.revoked {
		t.Fatal("observed revocation must survive re-enrollment")
	}
}

func TestCustodyRefusesDriftOrWrongExecution(t *testing.T) {
	now := time.Now()
	g := lease{
		job: cihealth.JobKey{Attempt: cihealth.AttemptKey{
			Source: "source", RepositoryID: 1, WorkflowID: 2, RunID: 3, Attempt: 4,
		}, JobID: 5},
		runnerID:  6,
		origin:    "original",
		scope:     "enrolled-row",
		epoch:     "boot-and-start",
		dev:       1,
		ino:       2,
		notBefore: now.Add(-time.Minute),
		expires:   now.Add(time.Minute),
	}
	begin, end := now.Add(-time.Second*2), now.Add(-time.Second)
	s := captureSession{
		initial: g,
		current: func() (attestation, bool) { return attestation{g, now}, true },
		points:  []Point{{Before: begin, After: end}},
	}
	for _, change := range []func(*execution){
		func(x *execution) { x.job.Attempt.Attempt++ },
		func(x *execution) { x.runnerID++ },
		func(x *execution) { x.end = now.Add(time.Second) },
		func(x *execution) { x.start = begin.Add(time.Nanosecond) },
		func(x *execution) { x.expires = now },
	} {
		x := execution{job: g.job, runnerID: g.runnerID, start: begin, end: end, expires: g.expires}
		change(&x)
		if err := s.deliver(t.Context(), func() (execution, bool) {
			return x, true
		}, func([]Point, func() bool) error {
			t.Fatal("wrong execution reached consumer")
			return nil
		}); err == nil {
			t.Fatal("wrong execution allowed")
		}
	}
	if err := s.record(t.Context(), func(string) (Point, error) {
		g.epoch = "replaced"
		return Point{}, nil
	}); err == nil || !s.revoked {
		t.Fatal("process epoch drift was not latched")
	}
}
