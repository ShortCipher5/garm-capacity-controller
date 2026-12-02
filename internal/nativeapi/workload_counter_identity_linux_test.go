//go:build linux

package nativeapi

import (
	"context"
	"testing"
	"time"
)

func TestCounterOriginalCreationTimestamp(t *testing.T) {
	got := nativeCounterCreatedAt("2026-12-01T19:12:47.025+08:00")
	want := time.Date(2026, 12, 1, 11, 12, 47, 25000000, time.UTC)
	if got != want {
		t.Fatalf("creation timestamp = %s, want %s", got, want)
	}
	for _, unproven := range []string{"", "2026-12-01T11:12:47", "0001-01-01T00:00:00Z", "2026-12-01"} {
		if !nativeCounterCreatedAt(unproven).IsZero() {
			t.Fatalf("unproven creation date accepted: %s", unproven)
		}
	}
}

func TestCounterWorkloadRefusesAbsentOriginalGuest(t *testing.T) {
	var c Client
	w, err := c.ObserveWorkloadCounterIdentity(context.Background(), Prepared{}, GuestIncarnation{})
	if err == nil || w.Current() || w.ResourceID() != "" {
		t.Fatal("opaque original guest missing but counter custody available")
	}
	if pid, f, err := w.OpenWorkload(); err == nil || pid != 0 || f != nil {
		t.Fatal("unproven workload descriptor opened")
	}
}
