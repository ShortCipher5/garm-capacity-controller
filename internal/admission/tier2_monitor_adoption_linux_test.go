//go:build linux

package admission

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestTier2MonitorAdoptionRevokesAtomicallyWithEnrollmentAndRejectsReplacement(t *testing.T) {
	ctx := t.Context()
	store := detectFixture(t)
	if err := store.InitializeGuidedOnboarding(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.InitializeTier2MonitorAdoptions(ctx); err != nil {
		t.Fatal(err)
	}
	daemon := testsupport.NewFakeIncus(t, "monitor-adoption-test")
	const mib = 1 << 20
	daemon.SetHostResources(8, 16*1024*mib, [][2]int64{{20000 * mib, 1000 * mib}})
	daemon.SetConnectedEnrollmentPool("dir", 12000*mib, 2000*mib)
	client := daemon.ConnectedEnrollmentObserver(t, "runner-pool")
	identity, err := client.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := store.PutConnection(ctx, Connection{
		ID: "mon-conn", Endpoint: daemon.Server.URL, Project: "runners",
		CredentialRef: "approved-alias", ServerKeySHA256: identity.ServerKeyFingerprint(),
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := store.TransitionConnection(ctx, draft.ID, draft.Revision, "approved", draft.ServerKeySHA256)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC()
	reviewID := "11111111-1111-4111-8111-111111111111"
	bracket, _, err := client.BeginDiscoveryOrigin(ctx, reviewID, approved.ID, approved.Revision)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := client.ReadConnectedReviewCapability(ctx, bracket)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := bracket.Finish()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, _ := json.Marshal(map[string]any{"connected_enrollment_capability": capability})
	rev, err := store.RecordConnectionDiscoveryReviewWithOrigin(ctx, reviewID, approved.ID, start, snapshot, nil, approved.Revision, origin)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := client.ObserveConnectedEnrollment(ctx, rev.ID, rev.Revision, rev.Profile, approved.Revision)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := store.EnrollConnectedHostFromReview(ctx, "mon-host", Resources{CPU: 2000, RAM: 4096, Disk: 8192, Runners: 2}, "disabled", rev, proof)
	if err != nil {
		t.Fatal(err)
	}

	pin := func(c string) string { return strings.Repeat(c, 64) }
	rec := Tier2MonitorAdoption{
		HostID:                enrolled.HostID,
		ConnectedEnrollmentID: enrolled.ID,
		MachineIDSHA256:       pin("1"),
		BootID:                "704c99fe-b941-4ab5-8255-8563e6eac2d6",
		Collector:             "capacity-host-inventory/garm-host-pressure-v1",
		ArtifactSHA256:        pin("2"),
		ObserverServerSPKISHA: pin("3"),
		ObserverClientSPKISHA: pin("4"),
	}
	for _, mode := range []string{"enabled", "draining"} {
		if err := store.SetHostMode(ctx, enrolled.HostID, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := store.RecordTier2MonitorAdoption(ctx, rec); err != ErrConflict {
			t.Fatalf("adopted after host changed to %s: %v", mode, err)
		}
		if _, found, err := store.ActiveTier2MonitorAdoption(ctx, enrolled.HostID); err != nil || found {
			t.Fatalf("unexpected adoption: %v %v", found, err)
		}
	}
	if err := store.SetHostMode(ctx, enrolled.HostID, "disabled"); err != nil {
		t.Fatal(err)
	}
	saved, err := store.RecordTier2MonitorAdoption(ctx, rec)
	if err != nil || saved.ConnectedEnrollmentID != enrolled.ID || saved.AdoptedAt.IsZero() {
		t.Fatalf("failed to adopt compatible monitor: %+v, %v", saved, err)
	}
	// Idempotent adoption of exact same identity succeeds without replacing.
	again, err := store.RecordTier2MonitorAdoption(ctx, rec)
	if err != nil || again != saved {
		t.Fatalf("exact monitor re-adoption failed: %+v, %v", again, err)
	}
	// Enabling after a successful adoption must preserve the original
	// monitoring identity for ongoing work. Only new writes are fenced.
	if err := store.SetHostMode(ctx, enrolled.HostID, "enabled"); err != nil {
		t.Fatal(err)
	}
	if got, found, err := store.ActiveTier2MonitorAdoption(ctx, enrolled.HostID); err != nil || !found || got != saved {
		t.Fatalf("active identity lost after enable: %+v %v", got, err)
	}
	if err := store.SetHostMode(ctx, enrolled.HostID, "disabled"); err != nil {
		t.Fatal(err)
	}
	// Different boot/machine claiming the same host without revocation conflicts.
	replaced := rec
	replaced.BootID = "99999999-b941-4ab5-8255-8563e6eac2d6"
	if _, err := store.RecordTier2MonitorAdoption(ctx, replaced); err != ErrConflict {
		t.Fatalf("expected conflict on replaced boot without revocation, got %v", err)
	}
	// Revoking the host's connection atomically revokes the monitor adoption too.
	if _, err := store.TransitionConnection(ctx, approved.ID, approved.Revision, "revoked", approved.ServerKeySHA256); err != nil {
		t.Fatalf("revoke connection failed: %v", err)
	}
	if active, found, err := store.ActiveTier2MonitorAdoption(ctx, enrolled.HostID); err != nil || found {
		t.Fatalf("monitor adoption survived host revocation: %+v found=%t err=%v", active, found, err)
	}
	// Adopting against the revoked enrollment ID must fail.
	if _, err := store.RecordTier2MonitorAdoption(ctx, rec); err == nil {
		t.Fatal("adopted monitor against revoked enrollment")
	}
}
