//go:build garm_review_onboarding_origin

package admission

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

//go:embed migration-proposals/onboarding-review-connection-identity.sql
var reviewedDiscoveryOriginSQL string

func TestDiscoveryConnectionOriginAuthenticatedFixture(t *testing.T) {
	ctx := context.Background()
	store := detectFixture(t)
	var productionEnrollment bool
	if err := store.db.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='onboarding_connection_enrollments')").Scan(&productionEnrollment); err != nil {
		t.Fatal(err)
	}
	if !productionEnrollment {
		if _, err := store.db.Exec(reviewedDiscoveryOriginSQL); err != nil {
			t.Fatal(err)
		}
	}
	var schemaVersion int
	if err := store.db.QueryRow("PRAGMA user_version").Scan(&schemaVersion); err != nil || schemaVersion != sqliteCurrentVersion {
		t.Fatalf("review migration changed active version: %d %v", schemaVersion, err)
	}

	daemon := testsupport.NewFakeIncus(t, "origin-fixture")
	daemon.SetHostResources(8, 16384<<20, nil)
	daemon.SetConnectedEnrollmentPool("dir", 12000<<20, 2000<<20)
	observer := daemon.ConnectedEnrollmentObserver(t, "runner-pool")
	subject, err := daemon.Client.PhysicalIdentity(ctx)
	if err != nil || !subject.Valid() {
		t.Fatalf("authenticated fixture identity unavailable: %v", err)
	}
	c, err := store.PutConnection(ctx, Connection{ID: "origin-profile", CredentialRef: "fixture-alias", Endpoint: daemon.Server.URL,
		Project: "runners", ServerKeySHA256: subject.ServerKeyFingerprint()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, err = store.TransitionConnection(ctx, c.ID, c.Revision, "approved", c.ServerKeySHA256)
	if err != nil {
		t.Fatal(err)
	}
	const id = "11111111-1111-4111-8111-111111111111"
	canceled, cancel := context.WithCancel(ctx)
	canceledBracket, _, err := daemon.Client.BeginDiscoveryOrigin(canceled, id, c.ID, c.Revision)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := canceledBracket.Finish(); err == nil {
		t.Fatal("canceled bracket minted a proof")
	}
	start := time.Now().UTC()
	data := []byte(`{"fixture":"safe"}`)
	if productionEnrollment {
		capBracket, _, err := observer.BeginDiscoveryOrigin(ctx, id, c.ID, c.Revision)
		if err != nil {
			t.Fatal(err)
		}
		capability, err := observer.ReadConnectedReviewCapability(ctx, capBracket)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := capBracket.Finish(); err != nil {
			t.Fatal(err)
		}
		data, _ = json.Marshal(map[string]any{"connected_enrollment_capability": capability})
	}
	makeOrigin := func(requestID string, r int64) incusapi.DiscoveryOriginProof {
		t.Helper()
		owner, first, err := daemon.Client.BeginDiscoveryOrigin(ctx, requestID, c.ID, r)
		if err != nil || first != subject {
			t.Fatalf("authenticated fixture before: %v", err)
		}
		proof, err := owner.Finish()
		if err != nil {
			t.Fatalf("authenticated fixture after: %v", err)
		}
		if _, err := owner.Finish(); err == nil {
			t.Fatal("reused bracket minted a proof")
		}
		if _, _, _, ok := proof.Facts(requestID+"/different", c.ID, r); ok {
			t.Fatal("proof accepted under a different request")
		}
		return proof
	}
	// Same physically authenticated subject cannot be rebound to other
	// approved lifecycle data. Failed write rolls back both rows.
	if _, err := store.RecordConnectionDiscoveryReviewWithOrigin(ctx, id, c.ID, start, data, nil, c.Revision, makeOrigin(id, c.Revision+1)); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed review lineage: %v", err)
	}
	if err := store.db.QueryRow("SELECT id FROM onboarding_reviews WHERE id=?", id).Scan(new(string)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("partial review leaked: %v", err)
	}
	result, err := store.RecordConnectionDiscoveryReviewWithOrigin(ctx, id, c.ID, start, data, nil, c.Revision, makeOrigin(id, c.Revision))
	if err != nil {
		t.Fatal(err)
	}
	budget := Resources{CPU: 1000, RAM: 2048, Disk: 4096, Runners: 1}
	enroll := func(host string, reviewed DiscoveryReview) error {
		if !productionEnrollment {
			return store.EnrollHostFromReview(ctx, host, budget, "disabled", reviewed)
		}
		proof, err := observer.ObserveConnectedEnrollment(ctx, reviewed.ID, reviewed.Revision, reviewed.Profile, c.Revision)
		if err != nil {
			return err
		}
		_, err = store.EnrollConnectedHostFromReview(ctx, host, budget, "disabled", reviewed, proof)
		return err
	}
	if err := enroll("origin-host", result); err != nil {
		t.Fatal(err)
	}
	var host, spki string
	if err := store.db.QueryRow(`SELECT r.consumed_by, i.daemon_spki_sha256 FROM onboarding_reviews AS r
JOIN onboarding_review_connection_identity AS i ON i.review_id=r.id WHERE r.id=?`, id).Scan(&host, &spki); err != nil ||
		host != "origin-host" || spki != subject.ServerKeyFingerprint() {
		t.Fatalf("enrollment subject mismatch: %v", err)
	}
	if err := enroll("replay-host", result); !errors.Is(err, ErrConflict) {
		t.Fatalf("origin proof replay: %v", err)
	}
	const revokedID = "22222222-2222-4222-8222-222222222222"
	later := time.Now().UTC()
	expiring, err := store.RecordConnectionDiscoveryReviewWithOrigin(ctx, revokedID, c.ID, later, data, nil, c.Revision, makeOrigin(revokedID, c.Revision))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.TransitionConnection(ctx, c.ID, c.Revision, "revoked", c.ServerKeySHA256); err != nil {
		t.Fatal(err)
	}
	if err := enroll("revoked-host", expiring); !errors.Is(err, ErrConflict) {
		t.Fatalf("revoked review enrollment: %v", err)
	}
}

// Supplies an inherited deadline without firing Done: it models the small
// interval where the effective deadline passed but Err has not caught up.
type originDeadlineBeforeTimer struct {
	context.Context
	deadline time.Time
}

func (d originDeadlineBeforeTimer) Deadline() (time.Time, bool) { return d.deadline, true }

func TestDiscoveryConnectionOriginRefusesExpiredInheritedDeadlineBeforeSource(t *testing.T) {
	daemon := testsupport.NewFakeIncus(t, "deadline-origin")
	const id = "11111111-1111-4111-8111-111111111111"
	const profile = "origin-profile"
	ctx := t.Context()
	expired := originDeadlineBeforeTimer{Context: ctx, deadline: time.Now().Add(-time.Millisecond)}
	baseline := daemon.RootReads.Load()
	if _, _, err := daemon.Client.BeginDiscoveryOrigin(expired, id, profile, 2); err == nil || daemon.RootReads.Load() != baseline {
		t.Fatal("a passed deadline reached the first authenticated read before Err was delivered", err)
	}
	inherited := originDeadlineBeforeTimer{Context: ctx, deadline: time.Now().Add(time.Second)}
	bracket, _, err := daemon.Client.BeginDiscoveryOrigin(inherited, id, profile, 2)
	if err != nil || daemon.RootReads.Load() != baseline+1 {
		t.Fatal("valid first authenticated observation missing", err)
	}
	time.Sleep(time.Until(inherited.deadline))
	if _, err := bracket.Finish(); err == nil || daemon.RootReads.Load() != baseline+1 || inherited.Err() != nil {
		t.Fatal("a passed inherited deadline reached the follow-up authenticated read or minted proof", err)
	}
}
