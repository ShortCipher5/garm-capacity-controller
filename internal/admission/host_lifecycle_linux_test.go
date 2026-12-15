//go:build linux

package admission

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHostMetadataEditSeparateFromIdentity(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), Config{
		Global: Resources{CPU: 16000, RAM: 32768, Runners: 8},
		Hosts: map[string]Host{
			"host-a": {Budget: Resources{CPU: 8000, RAM: 16384, Runners: 4}, Mode: "disabled", Healthy: true, ObservedAt: now},
			"host-b": {Budget: Resources{CPU: 8000, RAM: 16384, Runners: 4}, Mode: "disabled", Healthy: true, ObservedAt: now},
		},
		Pools:             map[string]Pool{"pool-1": {Budget: Resources{CPU: 8000, RAM: 16384, Runners: 4}, Hosts: []string{"host-a"}}},
		MaxObservationAge: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer store.Close()
	store.now = func() time.Time { return now }

	before, err := store.ReadSnapshot(context.Background())
	if err != nil {
		t.Fatalf("ReadSnapshot: %v", err)
	}
	rev0 := PolicyRevision(before.Config)

	err = store.ApplyAdminPolicyChange(context.Background(), PolicyChange{
		Revision: rev0,
		Action:   "host_metadata",
		Target:   "host-a",
		Metadata: &HostMetadata{
			Label:          "EU West Rack 2",
			Notes:          "General Linux build host",
			EligibleGroups: []string{"linux-medium", "linux-small", "linux-medium"},
		},
		Reason: "assign operator metadata",
	}, false)
	if err != nil {
		t.Fatalf("ApplyAdminPolicyChange host_metadata: %v", err)
	}

	after, err := store.ReadSnapshot(context.Background())
	if err != nil {
		t.Fatalf("ReadSnapshot after: %v", err)
	}
	got := after.Config.Hosts["host-a"]
	if got.Metadata == nil || got.Metadata.Label != "EU West Rack 2" || got.Metadata.Notes != "General Linux build host" {
		t.Fatalf("unexpected metadata: %+v", got.Metadata)
	}
	if strings.Join(got.Metadata.EligibleGroups, ",") != "linux-medium,linux-small" {
		t.Fatalf("expected deduplicated sorted eligible groups, got %v", got.Metadata.EligibleGroups)
	}
	if got.Mode != "disabled" || !got.Healthy || !got.ObservedAt.Equal(now) || got.Budget != before.Config.Hosts["host-a"].Budget {
		t.Fatal("host_metadata mutated non-metadata host state")
	}
	if PolicyRevision(after.Config) == rev0 {
		t.Fatal("expected PolicyRevision to advance after host_metadata edit")
	}

	// Stale revision is rejected.
	if err := store.ApplyAdminPolicyChange(context.Background(), PolicyChange{
		Revision: rev0,
		Action:   "host_metadata",
		Target:   "host-a",
		Metadata: &HostMetadata{Label: "stale"},
		Reason:   "stale test",
	}, false); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("expected ErrPolicyConflict, got %v", err)
	}

	// Invalid group identifier rejected.
	if err := store.ApplyAdminPolicyChange(context.Background(), PolicyChange{
		Revision: PolicyRevision(after.Config),
		Action:   "host_metadata",
		Target:   "host-a",
		Metadata: &HostMetadata{EligibleGroups: []string{"BAD GROUP!"}},
		Reason:   "invalid group",
	}, false); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ErrDenied on invalid group, got %v", err)
	}
}

func TestHostLifecycleAndSafeDecommission(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), Config{
		Global: Resources{CPU: 16000, RAM: 32768, Runners: 8},
		Hosts: map[string]Host{
			"host-keep":   {Budget: Resources{CPU: 8000, RAM: 16384, Runners: 4}, Mode: "disabled", Healthy: true, ObservedAt: now},
			"host-retire": {Budget: Resources{CPU: 8000, RAM: 16384, Runners: 4}, Mode: "enabled", Healthy: true, ObservedAt: now},
		},
		Pools:             map[string]Pool{"pool-1": {Budget: Resources{CPU: 8000, RAM: 16384, Runners: 4}, Hosts: []string{"host-keep"}}},
		MaxObservationAge: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer store.Close()
	store.now = func() time.Time { return now }

	// Seed an active reservation on host-retire, then verify both ReadHostLifecycle and decommission block.
	if _, err := store.db.ExecContext(ctx, `INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at,accounting_version)
VALUES('req-1','pool-1','host-retire',2000,4096,10240,1,'running',?,27)`, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("seed reservation: %v", err)
	}

	life, err := store.ReadHostLifecycle(ctx, "host-retire", false)
	if err != nil {
		t.Fatalf("ReadHostLifecycle: %v", err)
	}
	if life.DecommissionReady || life.ActiveReservations != 1 || life.Allocated.CPU != 2000 || life.Allocated.Disk != 10240 {
		t.Fatalf("unexpected lifecycle summary while active: %+v", life)
	}

	snap, _ := store.ReadSnapshot(ctx)
	if err := store.ApplyAdminPolicyChange(ctx, PolicyChange{
		Revision: PolicyRevision(snap.Config),
		Action:   "host_decommission",
		Target:   "host-retire",
		Reason:   "attempt while enabled with active runner",
	}, false); !errors.Is(err, ErrHostDecommissionBlocked) {
		t.Fatalf("expected ErrHostDecommissionBlocked, got %v", err)
	}

	// Pause/drain host-retire, keep reservation -> still blocked.
	if err := store.ApplyAdminPolicyChange(ctx, PolicyChange{
		Revision: PolicyRevision(snap.Config),
		Action:   "host_mode",
		Target:   "host-retire",
		Mode:     "draining",
		Reason:   "drain before decommission",
	}, false); err != nil {
		t.Fatalf("set draining: %v", err)
	}
	snap, _ = store.ReadSnapshot(ctx)
	if err := store.ApplyAdminPolicyChange(ctx, PolicyChange{
		Revision: PolicyRevision(snap.Config),
		Action:   "host_decommission",
		Target:   "host-retire",
		Reason:   "attempt with charged reservation",
	}, false); !errors.Is(err, ErrHostDecommissionBlocked) {
		t.Fatalf("expected ErrHostDecommissionBlocked with active reservation, got %v", err)
	}

	// Clear reservation and attach an active monitor adoption to verify atomic revocation on decommission.
	if _, err := store.db.ExecContext(ctx, "DELETE FROM reservations WHERE request_key='req-1'"); err != nil {
		t.Fatalf("clear reservation: %v", err)
	}
	if err := store.InitializeTier2MonitorAdoptions(ctx); err != nil {
		t.Fatalf("InitializeTier2MonitorAdoptions: %v", err)
	}
	enrollID := strings.Repeat("a", 64)
	if _, err := store.db.ExecContext(ctx, `INSERT INTO onboarding_monitor_adoptions
(host_id,connected_enrollment_id,machine_id_sha256,boot_id,collector,artifact_sha256,observer_server_spki_sha256,observer_client_spki_sha256,adopted_at)
VALUES('host-retire',?,?, '11111111-2222-4333-8444-555555555555', 'garm-usage-sampler', ?, ?, ?, ?)`,
		enrollID, strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64), now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("seed monitor adoption: %v", err)
	}

	lifeReady, err := store.ReadHostLifecycle(ctx, "host-retire", false)
	if err != nil {
		t.Fatalf("ReadHostLifecycle ready: %v", err)
	}
	if !lifeReady.DecommissionReady || lifeReady.MonitorAdoption == nil || lifeReady.MonitorAdoption.Collector != "garm-usage-sampler" {
		t.Fatalf("expected ready for decommission with active monitor adoption, got %+v", lifeReady)
	}

	// Safe controller decommission succeeds atomically.
	snap, _ = store.ReadSnapshot(ctx)
	if err := store.ApplyAdminPolicyChange(ctx, PolicyChange{
		Revision: PolicyRevision(snap.Config),
		Action:   "host_decommission",
		Target:   "host-retire",
		Reason:   "decommission retired server from controller",
	}, false); err != nil {
		t.Fatalf("host_decommission: %v", err)
	}

	after, err := store.ReadSnapshot(ctx)
	if err != nil {
		t.Fatalf("ReadSnapshot after decommission: %v", err)
	}
	if _, stillPresent := after.Config.Hosts["host-retire"]; stillPresent {
		t.Fatal("host-retire still present in active config after decommission")
	}
	var activeMonitors int
	if err := store.db.QueryRowContext(ctx, "SELECT count(*) FROM onboarding_monitor_adoptions WHERE host_id='host-retire' AND revoked_at IS NULL").Scan(&activeMonitors); err != nil {
		t.Fatalf("query monitor adoptions: %v", err)
	}
	if activeMonitors != 0 {
		t.Fatalf("expected monitor adoption atomically revoked, found %d active", activeMonitors)
	}
	var tombstones int
	if err := store.db.QueryRowContext(ctx, "SELECT count(*) FROM host_decommissions WHERE host_id='host-retire' AND revoked_monitor=1").Scan(&tombstones); err != nil {
		t.Fatalf("query host_decommissions: %v", err)
	}
	if tombstones != 1 {
		t.Fatalf("expected durable host_decommissions tombstone, found %d", tombstones)
	}
	foundAudit := false
	for _, ev := range after.Audit {
		if ev.Kind == "host_decommissioned" && ev.Host == "host-retire" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatal("expected host_decommissioned audit event preserved")
	}

	// Cannot decommission the sole remaining host.
	if err := store.ApplyAdminPolicyChange(ctx, PolicyChange{
		Revision: PolicyRevision(after.Config),
		Action:   "host_decommission",
		Target:   "host-keep",
		Reason:   "attempt sole host",
	}, false); !errors.Is(err, ErrHostDecommissionBlocked) {
		t.Fatalf("expected ErrHostDecommissionBlocked on sole host, got %v", err)
	}
}

func TestDetachStoppedHostFromOrdinaryPoolPreservesRemainingMember(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	capacity := Resources{CPU: 2000, RAM: 4096, Runners: 2}
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), Config{
		Global: capacity,
		Hosts: map[string]Host{
			"srv-1": {Budget: capacity, Mode: "draining", ObservedAt: now},
			"srv-2": {Budget: capacity, Mode: "disabled", ObservedAt: now},
		},
		Pools:             map[string]Pool{"ordinary-pool": {Budget: capacity, Hosts: []string{"srv-1", "srv-2"}}},
		MaxObservationAge: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	initial, err := store.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req := PolicyChange{Revision: PolicyRevision(initial.Config), Action: "pool_detach_host", Target: "ordinary-pool", Host: "srv-1", Reason: "remove drained member"}
	if _, err := store.db.ExecContext(ctx, `INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at,accounting_version)
		VALUES('held-pool-host','ordinary-pool','srv-1',1000,1024,0,1,'unknown',?,27)`, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyAdminPolicyChange(ctx, req, false); !errors.Is(err, ErrPoolDetachBlocked) {
		t.Fatalf("charged host detached: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, "DELETE FROM reservations WHERE request_key='held-pool-host'"); err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyAdminPolicyChange(ctx, req, false); err != nil {
		t.Fatal(err)
	}
	final, err := store.ReadSnapshot(ctx)
	if err != nil || strings.Join(final.Config.Pools["ordinary-pool"].Hosts, ",") != "srv-2" || final.Ready {
		t.Fatalf("remaining host or reconciliation barrier changed incorrectly: %+v %v", final.Config.Pools, err)
	}
	req.Host, req.Revision = "srv-2", PolicyRevision(final.Config)
	if err := store.ApplyAdminPolicyChange(ctx, req, false); !errors.Is(err, ErrPoolDetachBlocked) {
		t.Fatalf("detached last member: %v", err)
	}
}

func TestEnabledHostCommissioningExpiry(t *testing.T) {
	now := time.Now().UTC()
	r := Resources{CPU: 2000, RAM: 4000, Runners: 1}
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "db"), Config{Global: r, Hosts: map[string]Host{"host": {Budget: r, Healthy: true, ObservedAt: now, Mode: "enabled"}}, Pools: map[string]Pool{"pool": {Budget: r, Hosts: []string{"host"}}}, MaxObservationAge: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.now = func() time.Time { return now.Add(2 * time.Minute) }
	v, err := store.ReadHostLifecycle(context.Background(), "host", true)
	if err != nil || v.Commissioning.Stage != "Awaiting verification" || !strings.Contains(strings.Join(v.Commissioning.Blockers, " "), "fresh healthy") {
		t.Fatal(v, err)
	}
}
