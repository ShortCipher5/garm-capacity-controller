//go:build linux

package admission

import (
	"errors"
	"testing"
	"time"
)

func TestTier1PressureReceiptClampsBoottimeToSignedSampleExpiry(t *testing.T) {
	boot := int64(time.Minute)
	wall := time.Now().UTC()
	window, err := captureTier1PressureWindow(func() (int64, error) { return boot, nil })
	if err != nil {
		t.Fatal(err)
	}
	boot += int64(time.Second)
	window, err = window.MarkReceipt()
	if err != nil {
		t.Fatal(err)
	}
	receiptBoot := boot
	// Local validation/copying may be delayed after the paired reading.
	boot += int64(50 * time.Millisecond)
	got := wall.Add(time.Second)
	observed := got.Add(-30*time.Second + 200*time.Millisecond)
	expires := observed.Add(30 * time.Second)
	clamped, err := window.LimitRemaining(expires.Sub(got))
	if err != nil || clamped.expires != receiptBoot+int64(200*time.Millisecond) {
		t.Fatalf("near-expiry sample did not cap boot clock deadline: %d, %v", clamped.expires, err)
	}
	proof := []*Tier1PlacementPressure{{Observed: observed, Issued: got, Expires: expires, Window: clamped}}
	boot = receiptBoot + int64(199*time.Millisecond)
	if err := checkTier1PlacementPressureFresh(got.Add(100*time.Millisecond), proof); err != nil {
		t.Fatalf("unexpired sample refused: %v", err)
	}
	// Real time reaches expiry while a backward wall adjustment leaves the
	// wall time apparently frozen above Issued and strictly before Expires.
	boot += int64(time.Millisecond)
	if err := checkTier1PlacementPressureFresh(got.Add(100*time.Millisecond), proof); !errors.Is(err, ErrTier1PlacementPressureUnavailable) {
		t.Fatalf("backward wall clock revived expired signed observation: %v", err)
	}
	if _, err := clamped.LimitRemaining(time.Second); !errors.Is(err, ErrTier1PlacementPressureUnavailable) {
		t.Fatalf("expired boot window was extended by a new cap: %v", err)
	}
}
