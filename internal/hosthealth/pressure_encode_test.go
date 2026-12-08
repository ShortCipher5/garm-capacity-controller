package hosthealth

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func TestEncodePressureSnapshotV1ExactFixtureRoundTrip(t *testing.T) {
	fixture := testPressureInputs()
	snapshot, err := ObservePressure(context.Background(), "fixture-only", fixture.inputs(t))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodePressureSnapshotV1(snapshot)
	want := `{"version":1,"boot_id":"00112233-4455-6677-8899-aabbccddeeff",` +
		`"memory_total_bytes":"4194304","memory_available_bytes":"0","slab_unreclaimable_bytes":"2048",` +
		`"memory_full":{"avg10_hundredths":0,"avg60_hundredths":0,"avg300_hundredths":0,"total_us":"0"},` +
		`"io_full":{"avg10_hundredths":50,"avg60_hundredths":0,"avg300_hundredths":0,"total_us":"70"},` +
		`"swap":{"in_pages":"8","out_pages":"0","elapsed_ns":"2000000000"}}` + "\n"
	if err != nil || string(raw) != want {
		t.Fatalf("unexpected canonical record: %q, %v", raw, err)
	}
	v, err := DecodeHostPressureV1(raw)
	if err != nil || v.BootID != snapshot.BootID ||
		v.MemoryTotalBytes == nil || *v.MemoryTotalBytes != 4194304 ||
		v.MemoryAvailableBytes == nil || *v.MemoryAvailableBytes != 0 ||
		v.SlabUnreclaimableBytes == nil || *v.SlabUnreclaimableBytes != 2048 ||
		v.MemoryFull == nil || *v.MemoryFull != (PressureFullWireV1{}) ||
		v.IOFull == nil || *v.IOFull != (PressureFullWireV1{Avg10Hundredths: 50, TotalMicros: 70}) ||
		v.Swap == nil || *v.Swap != (SwapWindowWireV1{InPages: 8, ElapsedNanos: 2_000_000_000}) {
		t.Fatalf("round trip changed values: %+v, %v", v, err)
	}
}

func TestEncodePressureSnapshotV1NullAndExactPageBounds(t *testing.T) {
	snapshot := PressureSnapshot{BootID: snapshotBoot[:36], Swap: &SwapPageInterval{
		Elapsed: 5 * time.Second, PagesIn: math.MaxUint64, PagesOut: 0,
		PagesInPerSecond: math.NaN(), PagesOutPerSecond: math.Inf(1),
	}}
	raw, err := EncodePressureSnapshotV1(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	v, err := DecodeHostPressureV1(raw)
	if err != nil || v.MemoryTotalBytes != nil || v.MemoryAvailableBytes != nil ||
		v.SlabUnreclaimableBytes != nil || v.MemoryFull != nil || v.IOFull != nil ||
		v.Swap == nil || *v.Swap != (SwapWindowWireV1{InPages: math.MaxUint64, ElapsedNanos: 5_000_000_000}) {
		t.Fatalf("null, zero or exact pages lost: %+v, %v", v, err)
	}
}

func TestEncodePressureSnapshotV1RejectsInvalidSnapshotWithoutBytes(t *testing.T) {
	validBoot := snapshotBoot[:36]
	zero, one, two := uint64(0), uint64(1), uint64(2)
	for name, snapshot := range map[string]PressureSnapshot{
		"empty metrics":       {BootID: validBoot},
		"zero boot":           {BootID: "00000000-0000-0000-0000-000000000000", MemoryAvailableBytes: &zero},
		"long boot":           {BootID: strings.Repeat("0", MaxHostPressureWireBytes), MemoryAvailableBytes: &zero},
		"zero total":          {BootID: validBoot, MemoryTotalBytes: &zero},
		"inconsistent memory": {BootID: validBoot, MemoryTotalBytes: &one, MemoryAvailableBytes: &two},
		"out of range PSI":    {BootID: validBoot, IOFull: &StallWindow{Avg10Hundredths: 10001}},
		"negative swap":       {BootID: validBoot, Swap: &SwapPageInterval{Elapsed: -time.Second}},
		"short swap":          {BootID: validBoot, Swap: &SwapPageInterval{Elapsed: time.Second - 1}},
		"long swap":           {BootID: validBoot, Swap: &SwapPageInterval{Elapsed: 5*time.Second + 1}},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := EncodePressureSnapshotV1(snapshot)
			if !errors.Is(err, ErrHostPressureWire) || raw != nil {
				t.Fatalf("invalid snapshot emitted bytes %q, %v", raw, err)
			}
		})
	}
}
