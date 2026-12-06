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
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, ignoreStockCreateConfirmation, nativeJobRetirementFollowUp{
		confirmOriginal: confirmStockReleaseFixture(&handle),
		outcome:         "succeeded",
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
			observeFor := func(expected nativeidentity.Descriptor) nativeretained.Observation {
				t.Helper()
				observation, err := nativeretained.Observe(ctx, nativeretained.Configuration{Endpoint: f.evidenceConfig.Endpoint, TLS: f.evidenceConfig.TLS, Expected: expected, Delete: deleteReceipt.Record})
				if err != nil {
					t.Fatal(err)
				}
				return observation
			}
			observeDiagnostics := func() nativeretained.Observation { return observeFor(ownerDescriptor.Record()) }
			serve(descriptor)
			// A same-name replacement or storage mismatch in the retained
			// diagnostics never becomes an observation at all.
			replacement := descriptor
			replacement.Delete.ResourceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			serve(replacement)
			if _, err := nativeretained.Observe(ctx, nativeretained.Configuration{Endpoint: f.evidenceConfig.Endpoint, TLS: f.evidenceConfig.TLS, Expected: ownerDescriptor.Record(), Delete: deleteReceipt.Record}); err == nil {
				t.Fatal("replacement diagnostics observed")
			}
			// A leaf-valid exchange can still be caller-pinned to the wrong
			// role or daemon description. Its exact DELETE alone is not enough.
			for _, tc := range []struct {
				name string
				edit func(*nativeidentity.Descriptor)
			}{
				{"owner client role", func(d *nativeidentity.Descriptor) { d.OwnerClientLeaf = strings.Repeat("7", 64) }},
				{"native server key", func(d *nativeidentity.Descriptor) { d.NativeServerKey = strings.Repeat("8", 64) }},
				{"native origin", func(d *nativeidentity.Descriptor) { d.NativeOrigin = strings.Repeat("9", 64) }},
				{"native scope", func(d *nativeidentity.Descriptor) { d.NativeScope = strings.Repeat("d", 64) }},
				{"native server name", func(d *nativeidentity.Descriptor) { d.NativeServerName += "-other" }},
				{"native server version", func(d *nativeidentity.Descriptor) { d.NativeServerVersion += "-other" }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					mismatch := descriptor
					tc.edit(&mismatch.Owner)
					serve(mismatch)
					observation := observeFor(mismatch.Owner)
					if got, err := s.ReleaseOriginalStockRunner(ctx, authority, handle, observation); !errors.Is(err, ErrStockRelease) || got != (Release{}) {
						t.Fatalf("mismatched enrolled owner released the slot: %v", err)
					}
					if _, err := s.LookupRelease(ctx, intent.RequestKey); err == nil {
						t.Fatal("mismatched enrolled owner wrote a tombstone")
					}
				})
			}
			serve(descriptor)
			diagnostics := observeDiagnostics()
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
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, ignoreStockCreateConfirmation, nativeJobRetirementFollowUp{
		confirmOriginal: confirmStockReleaseFixture(&handle),
		outcome:         "unknown",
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
			intent, _, err := s.LookupNativeRetirement(ctx, permit)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.LookupRelease(ctx, intent.RequestKey); err == nil {
				t.Fatal("unexpected tombstone")
			}
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
				t.Fatal("unresolved retirement changed the charge")
			}
		},
	})
}

func confirmStockReleaseFixture(out *stockhandle.Handle) func(*testing.T, *SQLiteStore, StockProviderAuthority, DispatchPermit, DispatchReceipt) {
	return func(t *testing.T, s *SQLiteStore, authority StockProviderAuthority, permit DispatchPermit, receipt DispatchReceipt) {
		t.Helper()
		issued, err := s.confirmOfflineStockDispatchWithHandle(context.Background(), authority, permit, receipt)
		if err != nil || issued.Handle.String() == "" {
			t.Fatalf("fixture failed to confirm the original dispatch atomically: %v", err)
		}
		*out = issued.Handle
	}
}

func TestReleaseOriginalStockRunnerRefusesStandaloneHandleHistory(t *testing.T) {
	var handle stockhandle.Handle
	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, func(t *testing.T, s *SQLiteStore, authority StockProviderAuthority, permit DispatchPermit) {
		issued, err := s.RecordStockCreateHandle(context.Background(), authority, permit)
		if err != nil || issued.Handle.String() == "" {
			t.Fatalf("fixture failed to issue historical standalone handle: %v", err)
		}
		handle = issued.Handle
	}, nativeJobRetirementFollowUp{
		outcome: "succeeded",
		afterRetirement: func(t *testing.T, f nativeFixture, s *SQLiteStore, authority StockProviderAuthority, permit string) {
			ctx := context.Background()
			claim, err := s.LookupNativeRetirementClaim(ctx, permit, NativeRetireDelete)
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := s.LookupNativeRetirementReceipt(ctx, claim.ID, "succeeded")
			if err != nil {
				t.Fatal(err)
			}
			owner, err := nativeidentity.Observe(ctx, f.evidenceConfig)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			d := nativeretained.Descriptor{Version: nativeretained.Version, IssuedAt: now, Owner: owner.Record(), Delete: receipt.Record, Qualification: "retained_observations_only", NamespaceInode: 42, NamespaceTerminated: true, NamespaceObservedAt: now, InstanceAbsent: true, InstanceObservedAt: now, StorageObservedAt: now, RootGUID: "101", RootQuotaBytes: 4096, RootUsedBytes: 1024, RootAvailableBytes: 3072, PoolGUID: "102", PoolLoadGUID: "103", PoolAllocatedBytes: 1024, PoolFreeBytes: 3072, PoolSizeBytes: 4096}
			f.setEvidence(nativeretained.PathPrefix+claim.ID+"/evidence", d)
			observed, err := nativeretained.Observe(ctx, nativeretained.Configuration{Endpoint: f.evidenceConfig.Endpoint, TLS: f.evidenceConfig.TLS, Expected: owner.Record(), Delete: receipt.Record})
			if err != nil {
				t.Fatal(err)
			}
			record, err := s.LookupStockCreateHandle(ctx, authority, handle)
			if err != nil {
				t.Fatalf("standalone handle should remain inspectable: %v", err)
			}
			if got, err := s.ReleaseOriginalStockRunner(ctx, authority, handle, observed); !errors.Is(err, ErrStockRelease) || got != (Release{}) {
				t.Fatalf("standalone handle released capacity: %v", err)
			}
			if _, err := s.LookupRelease(ctx, record.RequestKey); err == nil || sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
				t.Fatal("standalone handle changed durable accounting")
			}
		},
	})
}
