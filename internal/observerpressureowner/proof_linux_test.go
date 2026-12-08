//go:build linux

package observerpressureowner

import (
	"context"
	"encoding/binary"
	"os"
	"testing"
	"time"
)

func testProofPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	return r, w
}

func testProofFrame(t *testing.T, writer *os.File, duration time.Duration) {
	t.Helper()
	now, err := proofClock()
	if err != nil {
		t.Fatal(err)
	}
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], uint64(now+duration.Nanoseconds()))
	if _, err := writer.Write(raw[:]); err != nil {
		t.Fatal(err)
	}
}

func TestFreshProofExpiresWithPipeStillOpen(t *testing.T) {
	r, w := testProofPipe(t)
	testProofFrame(t, w, 750*time.Millisecond)
	authority, stop, err := watchProof(context.Background(), r, time.Now().Add(time.Minute))
	if err != nil || !ProofFresh(authority) {
		t.Fatal("fresh proof refused", err)
	}
	defer stop()
	select {
	case <-authority.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("open pipe substituted for fresh canonical proof")
	}
	if ProofFresh(authority) {
		t.Fatal("expired proof remained current")
	}
}

func TestProofRefusesExpiredInitialFrameAndWithdrawsOnEOF(t *testing.T) {
	r, w := testProofPipe(t)
	testProofFrame(t, w, -time.Second)
	if authority, _, err := watchProof(context.Background(), r, time.Now().Add(time.Minute)); err == nil || authority != nil {
		t.Fatal("expired queued proof admitted")
	}
	r, w = testProofPipe(t)
	testProofFrame(t, w, time.Second)
	authority, stop, err := watchProof(context.Background(), r, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	_ = w.Close()
	select {
	case <-authority.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("proof pipe withdrawal did not cancel")
	}
}
