//go:build linux

package nativecontrol

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestCounterWindowDiskValidationAndBound(t *testing.T) {
	start := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	req := CounterWindowRequest{
		Version: counterWindowVersion, Nonce: strings.Repeat("a", 64), DomainID: strings.Repeat("b", 64),
		PolicyDigest: strings.Repeat("c", 64), PermitID: strings.Repeat("d", 64), ResourceID: "55555555-5555-4555-8555-555555555555",
		StartedAt: start, EndedAt: start.Add(6 * time.Second),
	}
	u64 := func(v uint64) *uint64 { return &v }
	valid := func() CounterWindowResponse {
		return CounterWindowResponse{
			Request: req, OwnerEpoch: strings.Repeat("e", 64), DiskDevice: "7:9",
			Runtime: cihealth.StockRunnerIncarnation{
				PeerFingerprint: strings.Repeat("3", 64), Member: "m", Project: "p", InstanceName: "i",
				UUID: req.ResourceID, Generation: "g", BootID: "77777777-7777-4777-8777-777777777777",
				ProcessStartTicks: 42, StartedAt: start.Add(-time.Minute),
			},
			InstanceCreatedAt:    start.Add(-2 * time.Minute),
			AllocationObservedAt: start.Add(-time.Minute),
			OpeningObservedAt:    start.Add(-time.Second),
			ClosingObservedAt:    start.Add(6 * time.Second),
			Points: []CounterWindowPoint{
				{Before: start, After: start.Add(time.Second), DiskReadBytes: u64(10), DiskWriteBytes: u64(20), DiskUsedBytes: u64(1000)},
				{Before: start.Add(3 * time.Second), After: start.Add(4 * time.Second), DiskReadBytes: u64(15), DiskWriteBytes: u64(20), DiskUsedBytes: u64(0)},
			},
		}
	}
	if r := valid(); !validCounterWindowResponse(r, req, start.Add(10*time.Second)) {
		t.Fatal("valid disk window refused")
	}
	for name, bend := range map[string]func(*CounterWindowResponse){
		"missing used gauge":  func(r *CounterWindowResponse) { r.Points[0].DiskUsedBytes = nil },
		"unbound disk points": func(r *CounterWindowResponse) { r.DiskDevice = "" },
		"read reset":          func(r *CounterWindowResponse) { r.Points[1].DiskReadBytes = u64(9) },
		"write reset":         func(r *CounterWindowResponse) { r.Points[1].DiskWriteBytes = u64(19) },
		"path instead of dev": func(r *CounterWindowResponse) { r.DiskDevice = "/dev/loop9" },
		"leading zero device": func(r *CounterWindowResponse) { r.DiskDevice = "07:9" },
	} {
		t.Run(name, func(t *testing.T) {
			r := valid()
			bend(&r)
			if validCounterWindowResponse(r, req, start.Add(10*time.Second)) {
				t.Fatal("invalid disk window accepted")
			}
		})
	}

	max := valid()
	max.Request.EndedAt = start.Add(cihealth.MaxJobResourceWindow)
	max.ClosingObservedAt = max.Request.EndedAt
	v := uint64(math.MaxUint64)
	max.Points = make([]CounterWindowPoint, 0, counterWindowMaxPoints)
	for i := range counterWindowMaxPoints {
		at := start.Add(time.Duration(i) * cihealth.NativeOwnerCounterCadence)
		max.Points = append(max.Points, CounterWindowPoint{
			Before: at, After: at.Add(time.Millisecond), CPUNanos: &v, MemoryBytes: &v,
			DiskReadBytes: &v, DiskWriteBytes: &v, DiskUsedBytes: &v,
		})
	}
	encoded, err := json.Marshal(max)
	if err != nil || len(encoded) > counterWindowReplyBound {
		t.Fatalf("maximum disk counter series exceeds transport bound: %d > %d (%v)", len(encoded), counterWindowReplyBound, err)
	}
}
