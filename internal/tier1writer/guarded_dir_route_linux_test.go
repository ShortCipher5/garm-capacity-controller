//go:build linux

package tier1writer

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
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
		})
	}
}
