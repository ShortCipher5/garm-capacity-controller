//go:build linux

package nativeapi

import (
	"context"
	"testing"
	"time"
)

func TestRetirementEvidenceCannotBeMintedFromEmptyHandles(t *testing.T) {
	var c *Client
	if _, e := c.ObserveRetirementEvidence(context.Background(), Prepared{}, RetirementOperation{}, GuestIncarnation{}, StorageReclamationTracker{}); e == nil {
		t.Fatal("nil accepted")
	}
	c = &Client{}
	if _, e := c.ObserveRetirementEvidence(context.Background(), Prepared{}, RetirementOperation{}, GuestIncarnation{}, StorageReclamationTracker{}); e == nil {
		t.Fatal("unconfined accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := c.ObserveRetirementEvidence(ctx, Prepared{}, RetirementOperation{}, GuestIncarnation{}, StorageReclamationTracker{}); e == nil {
		t.Fatal("cancel accepted")
	}
}
func TestRetirementEvidenceFreshnessCannotReplaceActualProofs(t *testing.T) {
	for _, at := range []time.Time{{}, time.Now(), time.Now().Add(-6 * time.Second), time.Now().Add(time.Second)} {
		v := RetirementEvidence{began: at}
		if v.Fresh() || !v.ObservedAt().IsZero() || v.Namespace().Terminated() || v.Storage().Accounting().Fresh() || v.Deletion().Valid() {
			t.Fatal("timestamp supplied missing proof")
		}
	}
}

func TestSameRetirementStorageIdentityNeedsExactOriginalAndAccountingRoot(t *testing.T) {
	original := [8]string{"pool/exclusive/runner", "42", "pool/exclusive/runner", "42", "pool/exclusive", "99", "pool/exclusive", "99"}
	check := func(v [8]string) bool {
		return sameRetirementStorageIdentity(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7])
	}
	if !check(original) {
		t.Fatal("exact retained dataset identity rejected")
	}
	for i := range original {
		for _, value := range []string{"", "other"} {
			wrong := original
			wrong[i] = value
			if check(wrong) {
				t.Fatalf("accepted missing or substituted identity field %d", i)
			}
		}
	}
}
