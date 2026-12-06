//go:build linux

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

func TestReconstructOriginalPhysicalIdentity(t *testing.T) {
	d := func(s string) string { return strings.Repeat(s, 64) }
	p := nativeidentity.PhysicalIdentityRecord{
		PermitID: d("1"), EnvelopeDigest: d("2"), ParentClaimID: d("3"),
		DomainID: d("4"), PolicyDigest: d("5"), OwnerIncarnation: d("6"), OwnerScopeSHA256: d("7"),
		NativeName: "runner-fixture", CreateStepClaimID: d("8"), StartStepClaimID: d("9"),
		CreateOperationID: "11111111-1111-4111-8111-111111111111",
		StartOperationID:  "22222222-2222-4222-8222-222222222222",
		ResourceID:        "33333333-3333-4333-8333-333333333333",
		Generation:        "44444444-4444-4444-8444-444444444444",
		StorageBackend:    "zfs", Dataset: "fixture/runner", DatasetGUID: "12",
		PIDNamespaceInode: 21, CgroupInode: 22,
	}
	handle, err := stockhandle.New()
	if err != nil {
		t.Fatal(err)
	}
	r := admission.GuardedStockCreateRecord{
		Intent: admission.GuardedStockCreateIntent{
			RequestKey: "req", PermitID: p.PermitID, Host: "host", HostBindingSequence: 2,
			DomainID: p.DomainID, DomainBindingSequence: 3, NativeName: p.NativeName,
			OwnerIncarnation: p.OwnerIncarnation, OwnerScopeSHA256: p.OwnerScopeSHA256,
			StockSourceIdentity: "source", StockInstanceID: "instance", RunnerID: 5, EnvelopeDigest: p.EnvelopeDigest,
		},
		Physical: admission.GuardedStockPhysicalBinding{
			Handle: handle, RequestKey: "req", PermitID: p.PermitID, Host: "host", HostBindingSequence: 2,
			DomainID: p.DomainID, DomainBindingSequence: 3, PolicyDigest: p.PolicyDigest, NativeName: p.NativeName,
			OwnerIncarnation: p.OwnerIncarnation, OwnerScopeSHA256: p.OwnerScopeSHA256,
			StockSourceIdentity: "source", StockInstanceID: "instance", RunnerID: 5,
			CreateStepClaimID: p.CreateStepClaimID, CreateOperationID: p.CreateOperationID,
			StartStepClaimID: p.StartStepClaimID, StartOperationID: p.StartOperationID,
			ResourceID: p.ResourceID, Generation: p.Generation, StorageBackend: p.StorageBackend,
			Dataset: p.Dataset, DatasetGUID: p.DatasetGUID, PIDNamespaceInode: p.PIDNamespaceInode, CgroupInode: p.CgroupInode,
		},
		Handle: admission.StockCreateHandleRecord{
			Handle: handle, RequestKey: "req", PermitID: p.PermitID, NativeName: p.NativeName,
			StockSourceIdentity: "source", StockInstanceID: "instance", ResourceID: p.ResourceID,
			CreateOperationID: p.CreateOperationID, StartOperationID: p.StartOperationID,
		},
	}
	r.Identity.Record = p.IdentityRecord()
	if got, err := reconstructOriginalPhysicalIdentity(r); err != nil || got != p {
		t.Fatalf("original retained evidence did not round trip: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*admission.GuardedStockCreateRecord)
	}{
		{"replacement owner", func(v *admission.GuardedStockCreateRecord) { v.Physical.OwnerIncarnation = d("a") }},
		{"different host enrollment", func(v *admission.GuardedStockCreateRecord) { v.Physical.HostBindingSequence++ }},
		{"different start claim", func(v *admission.GuardedStockCreateRecord) { v.Physical.StartStepClaimID = d("a") }},
		{"different original envelope", func(v *admission.GuardedStockCreateRecord) { v.Intent.EnvelopeDigest = d("a") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := r
			tc.edit(&v)
			if _, err := reconstructOriginalPhysicalIdentity(v); !errors.Is(err, errOriginalPhysicalIdentityMismatch) {
				t.Fatalf("expected mismatch, got %v", err)
			}
		})
	}
}
