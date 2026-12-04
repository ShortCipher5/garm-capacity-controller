//go:build linux

package nativeapi

import (
	"testing"
	"time"
)

func TestRetirementSamplesCurrent(t *testing.T) {
	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	second := time.Second
	at := func(offset time.Duration) time.Time { return base.Add(offset) }
	for _, tc := range []struct {
		name                                    string
		start, now, storage, namespace, absence time.Time
		ok                                      bool
	}{
		{"in order", base, at(4 * second), at(second), at(2 * second), at(3 * second), true},
		{"exact deadline", base, at(5 * second), base, at(2 * second), at(5 * second), true},
		{"equal stamps", base, base, base, base, base, true},
		{"after exact deadline", base, at(5*second + 1), base, at(second), at(2 * second), false},
		{"rollback", base, at(-second), base, base, base, false},
		{"sample before start", base, at(4 * second), at(-1), at(second), at(2 * second), false},
		{"reverse sample order", base, at(4 * second), at(2 * second), at(second), at(3 * second), false},
		{"future sample", base, at(4 * second), base, at(second), at(5 * second), false},
		{"missing sample", base, at(4 * second), time.Time{}, at(second), at(2 * second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := retirementSamplesCurrent(tc.start, tc.now, tc.storage, tc.namespace, tc.absence)
			if got != tc.ok {
				t.Fatalf("fresh = %v, want %v", got, tc.ok)
			}
		})
	}
}
