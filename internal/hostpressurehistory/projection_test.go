package hostpressurehistory

import (
	"errors"
	"testing"
	"time"
)

func TestRecentProjectionBoundsAndDiscontinuities(t *testing.T) {
	h, _ := New(2, 4)
	r := &Recorder{history: h, scope: Scope{"host", "first"}}
	other := Scope{"host", "second"}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, x := range []struct {
		scope  Scope
		boot   string
		offset time.Duration
	}{
		{r.scope, "first-boot", 0}, {r.scope, "first-boot", time.Minute}, {r.scope, "second-boot", time.Hour},
		{other, "second-boot", 2 * time.Hour},
	} {
		if err := h.Record(x.scope, Observation{BootID: x.boot, ObservedAt: start.Add(x.offset), MemoryAvailableBytes: Measurement{true, 0}}); err != nil {
			t.Fatal(err)
		}
	}
	points, err := r.RecentProjection(start, 4, time.Minute)
	if err != nil || len(points) != 3 {
		t.Fatalf("%v %v", points, err)
	}
	if points[0].HasPredecessor || !points[1].HasPredecessor || points[1].ReceiptGap || points[1].BootChanged || !points[2].ReceiptGap || !points[2].BootChanged ||
		points[2].MemoryAvailableBytes != (Measurement{true, 0}) || points[2].IOFullAvg10Hundredths.Available {
		t.Fatalf("%+v", points)
	}
	clipped, err := r.RecentProjection(start, 1, time.Minute)
	if err != nil || len(clipped) != 1 || clipped[0].HasPredecessor || clipped[0].BootChanged || clipped[0].ReceiptGap {
		t.Fatalf("%v %v", clipped, err)
	}
	empty, err := r.RecentProjection(start.Add(2*time.Hour), 4, time.Minute)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("%v %v", empty, err)
	}
	if _, err := r.RecentProjection(start, 4, 0); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}
