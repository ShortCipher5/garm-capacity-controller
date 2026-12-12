package adminview

import (
	"slices"
	"testing"
	"time"
)

func TestRecentDirSizingCohorts(t *testing.T) {
	at := time.Now().UTC()
	seen := make(map[dirSizingCohortKey]time.Time)
	var recent dirSizingCohortKey
	for i := 1; i <= maxDirSizingCohorts+1; i++ {
		recent = dirSizingCohortKey{profile: "small", revision: int64(i)}
		seen[recent] = at
	}
	seen[recent] = at.Add(time.Nanosecond)
	got := recentDirSizingCohorts(seen)
	if len(got) != maxDirSizingCohorts || got[0] != recent || got[1].revision != 1 ||
		got[len(got)-1].revision != maxDirSizingCohorts-1 || !slices.Equal(got, recentDirSizingCohorts(seen)) {
		t.Fatalf("unstable or stale cohort selection: %v", got)
	}
}
