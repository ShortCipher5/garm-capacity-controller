//go:build linux

package jobcounters

import (
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestNativeOwnerLongWindowKeepsOpeningAndIgnoresDelayedPoints(t *testing.T) {
	r := provisionalPointRing{capacity: cihealth.NativeOwnerCounterRingCapacity}
	base := time.Now()
	start := base.UTC()
	jobIntervals := int((cihealth.MaxJobResourceWindow - time.Minute) / cihealth.NativeOwnerCounterCadence)
	end := start.Add(time.Duration(jobIntervals) * cihealth.NativeOwnerCounterCadence)
	var key provisionalKernelKey
	for i := -4; i <= jobIntervals+4; i++ {
		var point provisionalRingPoint
		key, point = provisionalRingFixture(base.Add(time.Duration(i)*cihealth.NativeOwnerCounterCadence), uint64(i+4), 128)
		if err := r.append(key, point); err != nil {
			t.Fatalf("synthetic point %d: %v", i, err)
		}
	}
	if len(r.points) > cihealth.NativeOwnerCounterRingCapacity || cap(r.points) > cihealth.NativeOwnerCounterRingCapacity {
		t.Fatal("native ring exceeded declared allocation")
	}
	snap, err := r.snapshotForPromotion(key)
	if err != nil {
		t.Fatal(err)
	}
	opening, window, err := selectProvisionalBracketBounded(snap, start, end, cihealth.NativeOwnerCounterPointLimit)
	if err != nil || len(window) != jobIntervals || opening.point.After.After(start) || window[len(window)-1].After.After(end) {
		t.Fatalf("near-24h delayed snapshot did not retain exact points: %d, %v", len(window), err)
	}
	// Enforce a tight limit equal to just the pre-end samples. The retained
	// post-end observations cannot spend even one slot in that bound.
	_, tight, err := selectProvisionalBracketBounded(snap, start, end, len(window))
	if err != nil || len(tight) != len(window) {
		t.Fatalf("delayed observations counted against point bound: %d, %v", len(tight), err)
	}
	_, _, err = selectProvisionalBracketBounded(snap, start, end, len(window)-1)
	if err == nil {
		t.Fatal("oversized in-window series silently truncated")
	}
}
