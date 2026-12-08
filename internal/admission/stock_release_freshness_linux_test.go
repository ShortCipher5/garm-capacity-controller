//go:build linux

package admission

import (
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeretained"
)

func TestStockReleaseObservationsFreshAtWrite(t *testing.T) {
	const maxAge = 3 * time.Second
	start := time.Unix(1_800_000_000, 0).UTC()
	expires := start.Add(time.Second)
	observed := expires.Add(-maxAge)
	d := nativeretained.Descriptor{
		IssuedAt:            observed,
		NamespaceObservedAt: observed,
		InstanceObservedAt:  observed,
		StorageObservedAt:   observed,
	}

	if !stockReleaseObservationsFresh(d, start, start, maxAge) {
		t.Fatal("observations must be fresh before the remaining transaction reads")
	}
	if !stockReleaseObservationsFresh(d, start, expires, maxAge) {
		t.Fatal("age equal to the configured horizon must retain existing behavior")
	}
	if stockReleaseObservationsFresh(d, start, expires.Add(time.Nanosecond), maxAge) {
		t.Fatal("fresh verification time must not mask expired storage evidence at the write")
	}
	d.StorageObservedAt = time.Time{}
	if stockReleaseObservationsFresh(d, start, start, maxAge) {
		t.Fatal("missing storage evidence is not fresh")
	}
	d.StorageObservedAt = start
	if stockReleaseObservationsFresh(d, start.Add(time.Nanosecond), start, maxAge) {
		t.Fatal("future verification time is not fresh")
	}
}
