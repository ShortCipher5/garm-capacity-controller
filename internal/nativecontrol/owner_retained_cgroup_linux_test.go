//go:build linux

package nativecontrol

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestObserveRetainedCgroupOriginalRefusesUnqualifiedOwner(t *testing.T) {
	for _, o := range []*executionOwner{nil, {retirementSteps: map[string]*ownerExecution{strings.Repeat("a", 64): {}}}} {
		got, err := o.observeRetainedCgroupOriginal(t.Context(), ownerEpochScope{}, strings.Repeat("b", 64), [32]byte{1}, strings.Repeat("a", 64))
		if !errors.Is(err, ErrControl) || got.original.Valid() || got.proof.Fresh() {
			t.Fatalf("retained map entry without an enrolled active owner gave evidence: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	o := &executionOwner{}
	if _, err := o.observeRetainedCgroupOriginal(ctx, ownerEpochScope{}, "", [32]byte{}, ""); !errors.Is(err, ErrControl) {
		t.Fatalf("cancelled request unexpectedly allowed: %v", err)
	}
}
