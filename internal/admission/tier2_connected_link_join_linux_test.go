//go:build linux

package admission

import (
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestTier2ConnectedLinkReviewReadsRealEnrollmentWithoutWrites(t *testing.T) {
	ctx := t.Context()
	s, in, _ := tier2LinkTestFixture(t)
	if _, err := s.db.Exec(ConnectedEnrollmentMigrationSQL()); err != nil {
		t.Fatal(err)
	}
	daemon := testsupport.NewFakeIncus(t, "tier2-join-fixture")
	const mib = 1 << 20
	daemon.SetHostResources(8, 16*1024*mib, nil)
	daemon.SetConnectedEnrollmentPool("dir", 12000*mib, 2000*mib)
	observer := daemon.ConnectedEnrollmentObserver(t, "runner-pool")
	identity, err := observer.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := s.PutConnection(ctx, Connection{ID: "live-connector", CredentialRef: "setup-reviewed", Endpoint: daemon.Server.URL,
		Project: "runners", ServerKeySHA256: identity.ServerKeyFingerprint()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	connection, err = s.TransitionConnection(ctx, connection.ID, connection.Revision, "approved", connection.ServerKeySHA256)
	if err != nil {
		t.Fatal(err)
	}
	reviewAt := time.Now().UTC()
	bracket, _, err := observer.BeginDiscoveryOrigin(ctx, in.Enrollment.ReviewID, connection.ID, connection.Revision)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := observer.ReadConnectedReviewCapability(ctx, bracket)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := bracket.Finish()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := json.Marshal(map[string]any{"connected_enrollment_capability": capability})
	if err != nil {
		t.Fatal(err)
	}
	review, err := s.RecordConnectionDiscoveryReviewWithOrigin(ctx, in.Enrollment.ReviewID, connection.ID, reviewAt, snapshot, nil, connection.Revision, origin)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := observer.ObserveConnectedEnrollment(ctx, review.ID, review.Revision, review.Profile, connection.Revision)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := s.EnrollConnectedHostFromReview(ctx, "existing-guided", Resources{CPU: 1000, RAM: 2048, Disk: 4096, Runners: 1}, "disabled", review, proof)
	if err != nil {
		t.Fatal(err)
	}
	in.Enrollment = Tier2LinkEnrollmentRef{ID: enrollment.ID, HostID: enrollment.HostID, ReviewID: review.ID, ReviewRevision: review.Revision,
		ConnectionID: connection.ID, ConnectionRevision: connection.Revision, OriginSHA256: identity.OriginFingerprint(),
		ScopeSHA256: identity.ScopeFingerprint(), DaemonSPKISHA256: identity.ServerKeyFingerprint()}
	var actual Tier2LinkEnrollmentRef
	if err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		actual, err = LookupTier2LinkEnrollment(ctx, tx, enrollment.HostID)
		return err
	}); err != nil || actual != in.Enrollment {
		t.Fatalf("live mapping = %+v, %v", actual, err)
	}
	counts := func() (int, int) {
		t.Helper()
		var audit, links int
		if err := s.db.QueryRow("SELECT (SELECT count(*) FROM audit),(SELECT count(*) FROM onboarding_dormant_pool_links)").Scan(&audit, &links); err != nil {
			t.Fatal(err)
		}
		return audit, links
	}
	before, links := counts()
	reads := daemon.RootReads.Load()
	if needed, err := s.CheckTier2DormantPoolLinkReview(ctx, in, "runners"); err != nil || !needed {
		t.Fatalf("positive review = %v, %v", needed, err)
	}
	for _, tc := range []struct {
		name, project string
		change        func(*Tier2DormantPoolLinkRequest)
	}{
		{"host alias", "runners", func(r *Tier2DormantPoolLinkRequest) { r.Enrollment.HostID = "other-name" }},
		{"connection alias", "runners", func(r *Tier2DormantPoolLinkRequest) { r.Enrollment.ConnectionID = "other-connector" }},
		{"project alias", "different-project", func(*Tier2DormantPoolLinkRequest) {}},
		{"stale policy", "runners", func(r *Tier2DormantPoolLinkRequest) { r.GroupPolicyRevision++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := in
			tc.change(&request)
			if _, err := s.CheckTier2DormantPoolLinkReview(ctx, request, tc.project); !errors.Is(err, ErrTier2LinkConflict) {
				t.Fatalf("changed scope accepted: %v", err)
			}
		})
	}
	if now, n := counts(); now != before || n != links || daemon.RootReads.Load() != reads {
		t.Fatal("preview performed a write or new source read")
	}
	committed, err := s.CommitTier2DormantPoolLink(ctx, in, time.Now(), LookupTier2LinkEnrollment)
	if err != nil || committed.Request != in || !committed.NeedsPolicyReview {
		t.Fatalf("writer did not consume the exact local adapter: %+v, %v", committed, err)
	}
	if _, err := s.TransitionConnection(ctx, connection.ID, connection.Revision, "revoked", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckTier2DormantPoolLinkReview(ctx, in, "runners"); !errors.Is(err, ErrTier2LinkConflict) {
		t.Fatalf("revoked enrollment validated: %v", err)
	}
}
