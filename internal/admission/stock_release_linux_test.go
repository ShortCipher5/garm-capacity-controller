//go:build linux

package admission

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeretained"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// The exact original runner's slot is released once, only after the complete
// canonical retirement chain and the verified retained diagnostics agree on
// the original incarnation and storage. Retries, restart and foreign scopes
// can never double-credit capacity.
func TestReleaseOriginalStockRunnerFreesExactSlotOnce(t *testing.T) {
	var handle stockhandle.Handle
	var released Release
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, func(t *testing.T, s *SQLiteStore, authority StockProviderAuthority, permit DispatchPermit) {
		issued, err := s.RecordStockCreateHandle(context.Background(), authority, permit)
		if err != nil || issued.Handle.String() == "" {
			t.Fatalf("fixture failed to issue the original handle: %v", err)
		}
		handle = issued.Handle
	}, nativeJobRetirementFollowUp{
		outcome: "succeeded",
		afterRetirement: func(t *testing.T, f nativeFixture, s *SQLiteStore, authority StockProviderAuthority, permit string) {
			ctx := context.Background()
			intent, _, err := s.LookupNativeRetirement(ctx, permit)
			if err != nil {
				t.Fatal(err)
			}
			deleted, err := s.LookupNativeRetirementClaim(ctx, permit, NativeRetireDelete)
			if err != nil {
				t.Fatal(err)
			}
			deleteReceipt, err := s.LookupNativeRetirementReceipt(ctx, deleted.ID, "succeeded")
			if err != nil {
				t.Fatal(err)
			}
			ownerDescriptor, err := nativeidentity.Observe(ctx, f.evidenceConfig)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			descriptor := nativeretained.Descriptor{Version: nativeretained.Version, IssuedAt: now, Owner: ownerDescriptor.Record(), Delete: deleteReceipt.Record, Qualification: "retained_observations_only", NamespaceInode: 42, NamespaceTerminated: true, NamespaceObservedAt: now, InstanceAbsent: true, InstanceObservedAt: now, StorageObservedAt: now, RootGUID: "101", RootQuotaBytes: 4096, RootUsedBytes: 1024, RootAvailableBytes: 3072, PoolGUID: "102", PoolLoadGUID: "103", PoolAllocatedBytes: 1024, PoolFreeBytes: 3072, PoolSizeBytes: 4096}
			serve := func(d nativeretained.Descriptor) {
				f.setEvidence("/v1/native/retirement-operations/"+deleted.ID+"/evidence", d)
			}
			observeDiagnostics := func() nativeretained.Observation {
				observation, err := nativeretained.Observe(ctx, nativeretained.Configuration{Endpoint: f.evidenceConfig.Endpoint, TLS: f.evidenceConfig.TLS, Expected: ownerDescriptor.Record(), Delete: deleteReceipt.Record})
				if err != nil {
					t.Fatal(err)
				}
				return observation
			}
			serve(descriptor)
			diagnostics := observeDiagnostics()
			// A same-name replacement or storage mismatch in the retained
			// diagnostics never becomes an observation at all.
			replacement := descriptor
			replacement.Delete.ResourceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			serve(replacement)
			if _, err := nativeretained.Observe(ctx, nativeretained.Configuration{Endpoint: f.evidenceConfig.Endpoint, TLS: f.evidenceConfig.TLS, Expected: ownerDescriptor.Record(), Delete: deleteReceipt.Record}); err == nil {
				t.Fatal("replacement diagnostics observed")
			}
			serve(descriptor)
			// Foreign scope and unknown handles never release.
			foreign := authority
			foreign.ClientFingerprint = strings.Repeat("0", 64)
			if _, err := s.ReleaseOriginalStockRunner(ctx, foreign, handle, diagnostics); !errors.Is(err, ErrStockRelease) {
				t.Fatal("foreign scope released the slot", err)
			}
			unknown, err := stockhandle.New()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.ReleaseOriginalStockRunner(ctx, authority, unknown, diagnostics); !errors.Is(err, ErrStockRelease) {
				t.Fatal("unknown handle released the slot", err)
			}
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
				t.Fatal("refused releases changed the charge")
			}
			// The exact release frees the slot exactly once.
			release, err := s.ReleaseOriginalStockRunner(ctx, authority, handle, diagnostics)
			if err != nil || release.Request.Key != intent.RequestKey || release.AbsenceDigest == "" {
				t.Fatalf("exact release failed: %+v %v", release, err)
			}
			released = release
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 0 {
				t.Fatal("release did not free the exact slot")
			}
			// A retry with fresh diagnostics never double-credits; the
			// tombstone is the only answer and lookup returns it unchanged.
			if _, err := s.ReleaseOriginalStockRunner(ctx, authority, handle, observeDiagnostics()); !errors.Is(err, ErrDenied) {
				t.Fatal("duplicate release accepted", err)
			}
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 0 {
				t.Fatal("duplicate release changed accounting")
			}
			tombstone, err := s.LookupRelease(ctx, intent.RequestKey)
			if err != nil || tombstone != release {
				t.Fatalf("tombstone mismatch: %+v %v", tombstone, err)
			}
		},
		afterReopen: func(t *testing.T, reopened *SQLiteStore) {
			tombstone, err := reopened.LookupRelease(context.Background(), released.Request.Key)
			if err != nil || tombstone != released {
				t.Fatalf("restart lost the release tombstone: %+v %v", tombstone, err)
			}
			if sqliteSnapshot(t, reopened).Allocated.Global.Runners != 0 {
				t.Fatal("restart restored the released charge")
			}
		},
	})
}

// An incomplete retirement never releases: an ambiguous DELETE keeps the
// exact charge with no tombstone.
func TestReleaseOriginalStockRunnerRefusesUnresolvedRetirement(t *testing.T) {
	var handle stockhandle.Handle
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, func(t *testing.T, s *SQLiteStore, authority StockProviderAuthority, permit DispatchPermit) {
		issued, err := s.RecordStockCreateHandle(context.Background(), authority, permit)
		if err != nil || issued.Handle.String() == "" {
			t.Fatalf("fixture failed to issue the original handle: %v", err)
		}
		handle = issued.Handle
	}, nativeJobRetirementFollowUp{
		outcome: "unknown",
		afterRetirement: func(t *testing.T, f nativeFixture, s *SQLiteStore, authority StockProviderAuthority, permit string) {
			ctx := context.Background()
			deleted, err := s.LookupNativeRetirementClaim(ctx, permit, NativeRetireDelete)
			if err != nil {
				t.Fatal(err)
			}
			deleteReceipt, err := s.LookupNativeRetirementReceipt(ctx, deleted.ID, "unknown")
			if err != nil {
				t.Fatal(err)
			}
			ownerDescriptor, err := nativeidentity.Observe(ctx, f.evidenceConfig)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			descriptor := nativeretained.Descriptor{Version: nativeretained.Version, IssuedAt: now, Owner: ownerDescriptor.Record(), Delete: deleteReceipt.Record, Qualification: "retained_observations_only", NamespaceInode: 42, NamespaceTerminated: true, NamespaceObservedAt: now, InstanceAbsent: true, InstanceObservedAt: now, StorageObservedAt: now, RootGUID: "101", RootQuotaBytes: 4096, RootUsedBytes: 1024, RootAvailableBytes: 3072, PoolGUID: "102", PoolLoadGUID: "103", PoolAllocatedBytes: 1024, PoolFreeBytes: 3072, PoolSizeBytes: 4096}
			f.setEvidence("/v1/native/retirement-operations/"+deleted.ID+"/evidence", descriptor)
			// The retained-diagnostics read itself refuses an unresolved
			// DELETE: no verified observation can exist for it.
			if _, err := nativeretained.Observe(ctx, nativeretained.Configuration{Endpoint: f.evidenceConfig.Endpoint, TLS: f.evidenceConfig.TLS, Expected: ownerDescriptor.Record(), Delete: deleteReceipt.Record}); err == nil {
				t.Fatal("unresolved DELETE produced retained diagnostics")
			}
			if _, err := s.ReleaseOriginalStockRunner(ctx, authority, handle, nativeretained.Observation{}); !errors.Is(err, ErrStockRelease) {
				t.Fatal("unresolved retirement released the slot", err)
			}
			if _, err := s.LookupRelease(ctx, ""); err == nil {
				t.Fatal("unexpected tombstone")
			}
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
				t.Fatal("unresolved retirement changed the charge")
			}
		},
	})
}
