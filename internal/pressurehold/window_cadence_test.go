package pressurehold

import (
	"testing"
	"time"
)

func TestReviewedSamplerReceiptCadenceBoundaries(t *testing.T) {
	id, receipts, _ := pressureWindowFixture()
	start := receipts[0].ObservedAt
	receipts[1].ObservedAt = start.Add(35 * time.Second)
	for i := range receipts {
		receipts[i].MemoryFull = 0
	}

	for _, tc := range []struct {
		name      string
		last, age time.Duration
		want      WindowBand
	}{
		{"slow normal", 70 * time.Second, 0, WindowSustainedLow},
		{"inclusive gap", 80 * time.Second, 0, WindowSustainedLow},
		{"one ns over gap", 80*time.Second + time.Nanosecond, 0, WindowUnknown},
		{"inclusive age", 70 * time.Second, 30 * time.Second, WindowSustainedLow},
		{"one ns over age", 70 * time.Second, 30*time.Second + time.Nanosecond, WindowUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receipts[2].ObservedAt = start.Add(tc.last)
			d := EvaluatePressureWindow(id, receipts, receipts[2].ObservedAt.Add(tc.age))
			wantEvidence := tc.want == WindowSustainedLow
			if d.Band() != tc.want || (d.evidence != "") != wantEvidence {
				t.Fatalf("band=%v, evidence present=%v; want band=%v, evidence present=%v", d.Band(), d.evidence != "", tc.want, wantEvidence)
			}
		})
	}
}
