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

func TestNativeCounterMaximumJSONEncodingFitsBound(t *testing.T) {
	if counterWindowMaxPoints != cihealth.NativeOwnerCounterPointLimit || counterWindowMaxPoints > cihealth.MaxJobResourceSamples {
		t.Fatal("transport and reducer bounds disagree")
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 987654321, time.UTC)
	value := uint64(math.MaxUint64)
	reply := CounterWindowResponse{
		OwnerEpoch: strings.Repeat("e", 64),
		Request: CounterWindowRequest{Version: counterWindowVersion, Nonce: strings.Repeat("a", 64), DomainID: strings.Repeat("b", 64),
			PolicyDigest: strings.Repeat("c", 64), PermitID: strings.Repeat("d", 64), ResourceID: strings.Repeat("f", 64),
			StartedAt: start, EndedAt: start.Add(cihealth.MaxJobResourceWindow)},
		Points: make([]CounterWindowPoint, 0, counterWindowMaxPoints),
	}
	for i := range counterWindowMaxPoints {
		at := start.Add(time.Duration(i) * cihealth.NativeOwnerCounterCadence)
		reply.Points = append(reply.Points, CounterWindowPoint{Before: at.Add(-time.Millisecond), After: at, CPUNanos: &value, MemoryBytes: &value})
	}
	encoded, err := json.Marshal(reply)
	// Leave room for the bounded request envelope and runtime metadata; both
	// server encode and client read still independently enforce the byte cap.
	if err != nil || len(encoded)+2*counterWindowReqBound > counterWindowReplyBound {
		t.Fatalf("full native sample series exceeds reply budget: %d, %v", len(encoded), err)
	}
}
