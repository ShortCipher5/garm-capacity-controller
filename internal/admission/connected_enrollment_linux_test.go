package admission

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestConnectedEnrollmentPersistsRevokesAndRejectsAliases(t *testing.T) {
	ctx := t.Context()
	store := detectFixture(t)
	var migrationInstalled bool
	if err := store.db.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='onboarding_connection_enrollments')").Scan(&migrationInstalled); err != nil {
		t.Fatal(err)
	}
	if !migrationInstalled {
		if _, err := store.db.Exec(ConnectedEnrollmentMigrationSQL()); err != nil {
			t.Fatal(err)
		}
	}
	daemon := testsupport.NewFakeIncus(t, "connected-enrollment-test")
	const mib = 1 << 20
	daemon.SetHostResources(8, 16*1024*mib, [][2]int64{{20000 * mib, 1000 * mib}})
	daemon.SetConnectedEnrollmentPool("dir", 12000*mib, 2000*mib)
	client := daemon.ConnectedEnrollmentObserver(t, "runner-pool")
	identity, err := client.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	newConnection := func(id string, expected int64) Connection {
		t.Helper()
		draft, err := store.PutConnection(ctx, Connection{ID: id, Endpoint: daemon.Server.URL, Project: "runners", CredentialRef: "approved-alias", ServerKeySHA256: identity.ServerKeyFingerprint()}, expected)
		if err != nil {
			t.Fatal(err)
		}
		approved, err := store.TransitionConnection(ctx, draft.ID, draft.Revision, "approved", draft.ServerKeySHA256)
		if err != nil {
			t.Fatal(err)
		}
		return approved
	}
	review := func(id string, connection Connection, wantProof bool) (DiscoveryReview, incusapi.ConnectedEnrollmentProof) {
		t.Helper()
		start := time.Now().UTC()
		bracket, _, err := client.BeginDiscoveryOrigin(ctx, id, connection.ID, connection.Revision)
		if err != nil {
			t.Fatal(err)
		}
		capability, capErr := client.ReadConnectedReviewCapability(ctx, bracket)
		if (capErr == nil) != wantProof {
			t.Fatalf("review storage capability: %v", capErr)
		}
		origin, err := bracket.Finish()
		if err != nil {
			t.Fatal(err)
		}
		snapshot, _ := json.Marshal(map[string]any{"connected_enrollment_capability": capability})
		r, err := store.RecordConnectionDiscoveryReviewWithOrigin(ctx, id, connection.ID, start, snapshot, nil, connection.Revision, origin)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := client.ObserveConnectedEnrollment(ctx, r.ID, r.Revision, r.Profile, connection.Revision)
		if (err == nil) != wantProof {
			t.Fatalf("credential storage proof: %v", err)
		}
		return r, proof
	}
	c := newConnection("approved-profile", 0)
	const host = "connected-host"
	budget := Resources{CPU: 2000, RAM: 4096, Disk: 8192, Runners: 2}
	r, p := review("11111111-1111-4111-8111-111111111111", c, true)
	if err := store.EnrollHostFromReview(ctx, host, budget, "disabled", r); !errors.Is(err, ErrDenied) {
		t.Fatalf("legacy path admitted dynamic receipt: %v", err)
	}
	if _, err := store.EnrollConnectedHostFromReview(ctx, host, budget, "disabled", r, incusapi.ConnectedEnrollmentProof{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("unsealed proof: %v", err)
	}
	if _, err := store.EnrollConnectedHostFromReview(ctx, host, Resources{CPU: 2000, RAM: 4096, Disk: 9000, Runners: 2}, "disabled", r, p); !errors.Is(err, ErrDenied) {
		t.Fatalf("oversized disk based on raw physical capacity not usable headroom: %v", err)
	}
	daemon.SetConnectedEnrollmentPool("zfs", 12000*mib, 2000*mib)
	changed, err := client.ObserveConnectedEnrollment(ctx, r.ID, r.Revision, r.Profile, c.Revision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnrollConnectedHostFromReview(ctx, host, budget, "disabled", r, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("pool backend changed after review: %v", err)
	}
	daemon.SetConnectedEnrollmentPool("dir", 12000*mib, 2000*mib)
	saved, err := store.EnrollConnectedHostFromReview(ctx, host, budget, "disabled", r, p)
	if err != nil {
		t.Fatal(err)
	}
	if saved.StorageDriver != "dir" || saved.ConnectorRole != "stock-observer" || saved.Headroom != (Resources{CPU: 6000, RAM: 14336, Disk: 8800}) ||
		saved.ID == "" || saved.OriginSHA256 != identity.OriginFingerprint() || saved.ScopeSHA256 != identity.ScopeFingerprint() || saved.DaemonSPKISHA256 != identity.ServerKeyFingerprint() {
		t.Fatalf("receipt = %+v", saved)
	}
	reopened, err := OpenSQLite(store.path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if x, e := reopened.ActiveConnectedHostEnrollment(ctx, host); e != nil || x.ID != saved.ID {
		t.Fatalf("second connection did not see durable enrollment: %+v %v", x, e)
	}
	if _, err := store.EnrollConnectedHostFromReview(ctx, "replay-host", budget, "disabled", r, p); !errors.Is(err, ErrConflict) {
		t.Fatalf("replay: %v", err)
	}
	alias := newConnection("alias-profile", 0)
	rAlias, pAlias := review("22222222-2222-4222-8222-222222222222", alias, true)
	if _, err := store.EnrollConnectedHostFromReview(ctx, "alias-host", budget, "disabled", rAlias, pAlias); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate source through alias: %v", err)
	}
	// Manual enable is separate from onboarding. Revoking immediately puts it
	// back behind the existing host/fence policy; never removes its ledger row.
	if err := store.SetHostMode(ctx, host, "enabled"); err != nil {
		t.Fatal(err)
	}
	stale, staleProof := review("33333333-3333-4333-8333-333333333333", c, true)
	revoked, err := store.TransitionConnection(ctx, c.ID, c.Revision, "revoked", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.ActiveConnectedHostEnrollment(ctx, host); !errors.Is(err, ErrDenied) {
		t.Fatalf("prior receipt still active: %v", err)
	}
	if err := store.SetHostMode(ctx, host, "enabled"); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked lineage re-enabled: %v", err)
	}
	if _, err := store.EnrollConnectedHostFromReview(ctx, host, budget, "disabled", stale, staleProof); !errors.Is(err, ErrConflict) {
		t.Fatalf("late proof after revocation: %v", err)
	}
	if _, err := store.EnrollConnectedHostFromReview(ctx, "alias-host", budget, "disabled", rAlias, pAlias); !errors.Is(err, ErrConflict) {
		t.Fatalf("alias after revocation: %v", err)
	}
	c = newConnection(c.ID, revoked.Revision)
	daemon.SetConnectedEnrollmentPool("btrfs", 12000*mib, 2000*mib)
	review("44444444-4444-4444-8444-444444444444", c, false)
	daemon.SetConnectedEnrollmentPool("zfs", 12000*mib, 2000*mib)
	r, p = review("55555555-5555-4555-8555-555555555555", c, true)
	if _, err := store.EnrollConnectedHostFromReview(ctx, host, budget, "disabled", r, p); !errors.Is(err, ErrConflict) {
		t.Fatalf("different driver during re-enrollment: %v", err)
	}
	daemon.SetConnectedEnrollmentPool("dir", 12000*mib, 2000*mib)
	r, p = review("66666666-6666-4666-8666-666666666666", c, true)
	again, err := store.EnrollConnectedHostFromReview(ctx, host, budget, "disabled", r, p)
	if err != nil || again.ID == saved.ID || again.ConnectionRevision != c.Revision {
		t.Fatalf("same subject re-enrollment: %+v %v", again, err)
	}
	if _, err := store.db.Exec("DELETE FROM onboarding_connection_enrollments WHERE id=?", saved.ID); err == nil {
		t.Fatal("old enrollment tombstone was removed")
	}
	if _, err := store.db.Exec("UPDATE onboarding_connection_enrollments SET revoked_at=NULL WHERE id=?", saved.ID); err == nil {
		t.Fatal("old enrollment tombstone was revived")
	}

	if err := store.RevalidateConnectedEnrollmentTargets(ctx, func(c Connection, pool string) bool {
		return c.CredentialRef == "approved-alias" && pool == "runner-pool"
	}); err != nil {
		t.Fatal(err)
	}
	if active, err := store.ActiveConnectedHostEnrollment(ctx, host); err != nil || active.ID != again.ID {
		t.Fatalf("unchanged deployed policy withdrew: %v %+v", err, active)
	}
	if err := store.RevalidateConnectedEnrollmentTargets(ctx, func(Connection, string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ActiveConnectedHostEnrollment(ctx, host); !errors.Is(err, ErrDenied) {
		t.Fatalf("withdrawn deployment route retained authority: %v", err)
	}
	if changed, err := store.Connection(ctx, c.ID); err != nil || changed.State != "revoked" || changed.Revision != c.Revision+1 {
		t.Fatalf("policy withdrawal did not advance revision: %v %+v", err, changed)
	}
	if untouched, err := store.Connection(ctx, alias.ID); err != nil || untouched.State != "approved" || untouched.Revision != alias.Revision {
		t.Fatalf("unbound intent was touched: %v %+v", err, untouched)
	}
	if daemon.CreatePosts.Load() != 0 || daemon.Deletes.Load() != 0 {
		t.Fatal("enrollment attempted host mutations")
	}
}

// The ordinary legacy schema has no guided capability. A pre-created
// similarly named table must not turn it on or be treated as clean absence.
func TestConnectedEnrollmentRefusesMissingAndPartialMigration(t *testing.T) {
	s := detectFixture(t)
	ctx := t.Context()
	allow := func(Connection, string) bool { return true }
	if _, err := s.ActiveConnectedHostEnrollment(ctx, "host-a"); !errors.Is(err, ErrConnectedEnrollmentUnavailable) {
		t.Fatalf("missing migration lookup = %v", err)
	}
	if err := s.RevalidateConnectedEnrollmentTargets(ctx, allow); !errors.Is(err, ErrConnectedEnrollmentUnavailable) {
		t.Fatalf("missing migration policy = %v", err)
	}
	if _, err := s.db.Exec("CREATE TABLE onboarding_connection_enrollments(id TEXT) STRICT"); err != nil {
		t.Fatal(err)
	}
	if err := s.RevalidateConnectedEnrollmentTargets(ctx, allow); !errors.Is(err, ErrConflict) {
		t.Fatalf("partial migration policy = %v", err)
	}
}
