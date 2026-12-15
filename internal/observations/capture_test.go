package observations

import (
	"errors"
	"testing"
	"time"
)

func TestCaptureExpiryLeaseConflictAndMonitorProjection(t *testing.T) {
	_, a := archiveFixture(t, 25)
	now := time.Now().UTC().Add(-time.Minute)
	e := evidence("q", "queued", now)
	n := 0
	if _, err := a.Capture(t.Context(), []Event{e}, func() bool { n++; return n == 1 }); !errors.Is(err, ErrArchive) {
		t.Fatal("lease loss", err)
	}
	current := func() bool { return true }
	if n, err := a.Capture(t.Context(), []Event{e, evidence("old", "queued", now.Add(-30*24*time.Hour))}, current); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	e.ObservedAt = now.Add(time.Second)
	if n, err := a.Capture(t.Context(), []Event{e}, current); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if _, err := a.Import(t.Context(), []Event{e}); !errors.Is(err, ErrConflict) {
		t.Fatal("operator import changed", err)
	}
	e.Workflow = "changed"
	if _, err := a.Capture(t.Context(), []Event{e}, current); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	for _, kind := range []string{"cancelled", "superseded", "unserved", "queue_observed"} {
		bad := evidence(kind, kind, now)
		bad.JobID = ""
		if _, err := a.Import(t.Context(), []Event{bad}); !errors.Is(err, ErrInvalid) {
			t.Fatal(kind, err)
		}
	}
	ordinary := evidence("ordinary", "sample", now)
	v := int64(512)
	ordinary.Sample = &Sample{MemoryBytes: &v}
	temp := evidence("temp", "sample", now)
	temp.Sample = &Sample{TempBytes: &v}
	terminal := evidence("release", "released", now)
	if _, err := a.Import(t.Context(), []Event{ordinary, temp, terminal}); err != nil {
		t.Fatal(err)
	}
	got, err := a.Query(t.Context(), Filter{IncidentWindow: true, Until: now.Add(time.Minute)})
	if err != nil || len(got.Events) != 2 || got.Events[1].EventID != "temp" {
		t.Fatal(got, err)
	}
}
