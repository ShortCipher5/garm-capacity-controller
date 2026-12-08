//go:build linux

package tier1writer

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	common "github.com/cloudbase/garm-provider-common/params"
)

func TestGuardedDirScopeBlocksStockProviderWithoutRuntimeConfig(t *testing.T) {
	f := setupActiveTier1BackendFixture(t, nativeidentity.DirStorageBackend)
	for _, name := range []string{"initial", "reopened"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			srv, ts := startTestWriterServer(t, ctx, f, f.writer1TLS)
			config := ClientConfig{Endpoint: ts.URL, ServerLeafFingerprint: f.writer1FP, ExpectedLineageID: f.lineageID}
			gateway, err := NewClient(config, f.gatewayTLS)
			if err != nil {
				t.Fatal(err)
			}
			defer gateway.Close()
			allocator, err := NewClient(config, f.allocatorTLS)
			if err != nil {
				t.Fatal(err)
			}
			defer allocator.Close()

			active, _, err := srv.Store().LookupTier1Activation(ctx)
			if err != nil || !active.Spec.GuardsDirPool(f.poolA) {
				t.Fatalf("dir pin missing: %v", err)
			}
			exec := f.execImg
			exec.Name = "runner-original"
			boot := common.BootstrapInstance{Name: exec.Name, PoolID: f.poolA}
			op := admission.Tier1GatewayCreateOperationID(f.authA, boot.Name)
			if _, err := gateway.CreateStockProvider(ctx, op, 1, boot, f.authA); !errors.Is(err, ErrConflict) {
				t.Fatalf("expected backend conflict from the normal provider CREATE route: %v", err)
			}

			planning, err := allocator.ReadPlanningState(ctx)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			resources := admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
			batch := admission.BrokerGrantBatch{
				ID: DeterministicOperationID("ordinary-grant", "dir-pool"), ExpectedSequence: planning.State.Sequence,
				PolicyRevision: planning.State.Policy.Revision, EvidenceNotBefore: &now,
				Grants: []admission.BrokerGrantSpec{{
					Authority: f.authA, Host: "host-a", HostBindingSequence: f.hostBindingSeq,
					Resources: resources, Execution: f.execImg, ExpiresAt: now.Add(time.Minute),
				}},
			}
			if _, err := allocator.IssueGrants(ctx, batch.ID, 1, batch); !errors.Is(err, ErrConflict) {
				t.Fatalf("expected backend conflict from normal grant issuance: %v", err)
			}
			placement := admission.PlacementRequest{
				Key: nativeidentity.Fingerprint([]byte(f.controllerID + "\x00" + f.poolA + "\x00" + exec.Name)), Pool: f.poolA,
				Execution: exec, Hosts: []string{"host-a"}, Resources: resources, Strategy: "first_fit",
			}
			digest := strings.Repeat("a", 64)
			if _, err := gateway.AdmitStockPlacement(ctx, op, 1, placement, f.authA, digest); !errors.Is(err, ErrConflict) {
				t.Fatalf("expected backend conflict from normal placement: %v", err)
			}
			if _, err := srv.Store().AdmitStockProviderPlacement(ctx, placement, f.authA, digest); !errors.Is(err, admission.ErrGuardedDirLifecycle) {
				t.Fatalf("expected durable fence from direct placement: %v", err)
			}
			status, err := gateway.Status(ctx)
			if err != nil || status.HeldChargeCount != 0 || status.ActiveGrantCount != 0 || status.PendingOperationCount != 0 {
				t.Fatalf("generic routes created state: %+v, %v", status, err)
			}
			if len(status.GuardedDirPools) != 1 {
				t.Fatalf("missing operator dir status: %+v", status)
			}
			pool := status.GuardedDirPools[0]
			if pool.PoolID != f.poolA || pool.RepositoryID != f.repoA || pool.StorageBackend != nativeidentity.DirStorageBackend ||
				pool.WriteEligibility != "held" || pool.NextOperatorAction == "" || pool.GroupChargedRunners == nil || *pool.GroupChargedRunners != 0 {
				t.Fatalf("incorrect operator dir status: %+v", pool)
			}
		})
	}
}

func TestGuardedDirWriterEnrollmentPinsOriginalOwnerEpoch(t *testing.T) {
	f := setupActiveTier1BackendFixture(t, nativeidentity.DirStorageBackend)
	srv, _ := startTestWriterServer(t, t.Context(), f, f.writer1TLS)
	custodyServer, custodyTLS, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("writer enrollment must not call storage custody")
		w.WriteHeader(http.StatusForbidden)
	}))
	custody, err := dircustody.NewClient(custodyServer.URL, writeranchor.CheckpointKey(custodyServer.Certificate()), custodyTLS)
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.lifecycleOwner.Connection
	cfg.StorageBackend = nativeidentity.DirStorageBackend
	owner, err := nativeidentity.ObserveOwnerEpoch(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	allocation := fixtureDirAllocation(f, owner)
	entry := GuardedDirWriterEnrollment{
		Route: admission.GuardedDirRoute{Allocation: allocation, OwnerKey: strings.Repeat("c", 64), StorageKey: strings.Repeat("d", 64), FreeFloor: 1 << 20},
		Lease: custody, Reader: custody, OwnerEndpoint: cfg.Endpoint, OwnerTLS: cfg.TLS,
		ObservePool: func(context.Context, admission.StockProviderAuthority) (stockidentity.Observation, error) {
			t.Error("writer enrollment must not call stock GARM")
			return stockidentity.Observation{}, ErrUnavailable
		},
	}
	f.ownerClaimsReplacement.Store(true)
	if err := srv.AttachGuardedDirWriter(t.Context(), []GuardedDirWriterEnrollment{entry}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("replacement owner was accepted: %v", err)
	}
	f.ownerClaimsReplacement.Store(false)
	if err := srv.AttachGuardedDirWriter(t.Context(), []GuardedDirWriterEnrollment{entry}); err != nil {
		t.Fatalf("exact observed owner was rejected: %v", err)
	}
	active, _, err := srv.Store().LookupTier1Activation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	bound, err := srv.Store().LookupNativeOwnerEpoch(t.Context(), active.Spec.Owners[0].DomainBindingSequence)
	if err != nil || bound.OwnerIncarnation != allocation.OwnerIncarnation || bound.OwnerScopeSHA256 != allocation.OwnerScopeSHA256 ||
		bound.NativeServerKey != allocation.NativeServerKey {
		t.Fatalf("dir writer did not retain the exact owner: %+v, %v", bound, err)
	}
}

func fixtureDirAllocation(f *activeWriterFixture, owner nativeidentity.OwnerEpochObservation) nativeidentity.DirAllocation {
	record := owner.Record()
	return nativeidentity.DirAllocation{
		Version: nativeidentity.DirAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend,
		ID: strings.Repeat("a", 64), RequestKey: strings.Repeat("b", 64),
		Host: "host-a", Controller: f.controllerID, RepositoryID: f.repoA, GroupID: f.groupID, GARMPoolID: f.poolA,
		NativeProject: "default", NativePool: "storage", NativeServerKey: record.NativeServerKey,
		NativeOrigin: record.NativeOrigin, NativeScope: record.NativeScope, DomainID: record.DomainID, PolicyDigest: record.PolicyDigest,
		OwnerIncarnation: record.Incarnation, OwnerScopeSHA256: record.ScopeSHA256,
		BootID: f.repoB, KernelRelease: "6.12.1-fixture", MountNamespaceInode: 10,
		BackingDirectory: nativeidentity.DirMount{MountID: 20, Inode: 30, DeviceMajor: 253},
		BackingFile:      nativeidentity.DirMount{MountID: 20, Inode: 31, DeviceMajor: 253},
		SourceDirectory:  nativeidentity.DirMount{MountID: 21, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		LoopIndex:        9, DiskSequence: 15, FilesystemUUID: f.poolB, AllocatedBytes: 1 << 30,
	}
}
