//go:build linux

package nativeapi

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCgroupBoundRetirementCannotBeMintedWithoutHeldEvidence(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, input := range []struct {
		c   *Client
		ctx context.Context
	}{
		{nil, context.Background()},
		{&Client{}, context.Background()},
		{&Client{}, nil},
		{&Client{}, ctx},
	} {
		got, err := input.c.ObserveCgroupBoundRetirementEvidence(input.ctx, Prepared{}, RetirementOperation{}, GuestIncarnation{}, StorageReclamationTracker{})
		if !errors.Is(err, ErrNative) || got.Fresh() || got.Retirement().Fresh() {
			t.Fatalf("incomplete evidence accepted: %v", err)
		}
	}
	incomplete := CgroupBoundRetirementEvidence{
		began:      time.Now(),
		first:      GuestCgroupRemovalObservation{domain: "same", policy: "same", name: "same", resource: "82d35b69-53ac-4e1c-8853-5843734e683b"},
		last:       GuestCgroupRemovalObservation{domain: "same", policy: "same", name: "same", resource: "82d35b69-53ac-4e1c-8853-5843734e683b"},
		retirement: RetirementEvidence{began: time.Now()},
	}
	if incomplete.Fresh() || !incomplete.Retirement().ObservedAt().IsZero() {
		t.Fatal("matching identifiers and wall timestamps substituted for held proof")
	}
}

func TestCgroupRetirementReadUsesAbsoluteInheritedDeadline(t *testing.T) {
	began := time.Now()
	deadline := began.Add(time.Hour).UTC() // Deliberately no monotonic reading.
	parent, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	inherited := began.Add(time.Second).UTC()
	cutoff := effectiveCgroupRetirementCutoff(deadlineOnlyCgroupTestContext{parent, inherited}, began)
	if !cutoff.Equal(inherited) || cutoff == inherited {
		t.Fatal("earlier inherited deadline was not projected onto the local clock")
	}
	ctx := deadlineOnlyCgroupTestContext{parent, inherited}
	if ctx.Err() != nil || !activeCgroupRetirementRead(ctx, began, cutoff) ||
		activeCgroupRetirementRead(ctx, cutoff, cutoff) ||
		activeCgroupRetirementRead(ctx, cutoff.Add(time.Nanosecond), cutoff) ||
		activeCgroupRetirementRead(ctx, cutoff, began.Add(5*time.Second)) ||
		activeCgroupRetirementRead(parent, cutoff, cutoff) {
		t.Fatal("active context or later deadline overrode an elapsed cutoff")
	}
	if later := effectiveCgroupRetirementCutoff(parent, began); !later.Equal(began.Add(5 * time.Second)) {
		t.Fatal("later parent widened local cutoff")
	}
}

type deadlineOnlyCgroupTestContext struct {
	context.Context
	deadline time.Time
}

func (c deadlineOnlyCgroupTestContext) Deadline() (time.Time, bool) { return c.deadline, true }
