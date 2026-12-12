//go:build linux

package admission

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func tier2MembershipFixture(t *testing.T, runtime ...bool) (*SQLiteStore, Tier2DormantGroupMembershipRequest, Connection) {
	t.Helper()
	ctx := t.Context()
	s, link, _ := tier2LinkTestFixture(t, runtime...)
	for _, ddl := range []string{ConnectedEnrollmentMigrationSQL(), Tier2DormantGroupMembershipSchema} {
		if _, err := s.db.Exec(ddl); err != nil {
			t.Fatal(err)
		}
	}
	daemon := testsupport.NewFakeIncus(t, "tier2-membership-fixture")
	const mib = 1 << 20
	daemon.SetHostResources(8, 16*1024*mib, nil)
	daemon.SetConnectedEnrollmentPool("dir", 12000*mib, 2000*mib)
	ob := daemon.ConnectedEnrollmentObserver(t, "runner-pool")
	id, err := ob.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := s.PutConnection(ctx, Connection{ID: "live-connector", CredentialRef: "setup-reviewed", Endpoint: daemon.Server.URL,
		Project: "runners", ServerKeySHA256: id.ServerKeyFingerprint()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn, err = s.TransitionConnection(ctx, conn.ID, conn.Revision, "approved", conn.ServerKeySHA256)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	bracket, _, err := ob.BeginDiscoveryOrigin(ctx, link.Enrollment.ReviewID, conn.ID, conn.Revision)
	if err != nil {
		t.Fatal(err)
	}
	cap, err := ob.ReadConnectedReviewCapability(ctx, bracket)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := bracket.Finish()
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := json.Marshal(map[string]any{"connected_enrollment_capability": cap})
	review, err := s.RecordConnectionDiscoveryReviewWithOrigin(ctx, link.Enrollment.ReviewID, conn.ID, at, snap, nil, conn.Revision, origin)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ob.ObserveConnectedEnrollment(ctx, review.ID, review.Revision, review.Profile, conn.Revision)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := s.EnrollConnectedHostFromReview(ctx, "staged-fixture", Resources{CPU: 1000, RAM: 2048, Disk: 4096, Runners: 1}, "disabled", review, proof)
	if err != nil {
		t.Fatal(err)
	}
	link.Enrollment = Tier2LinkEnrollmentRef{ID: enrolled.ID, HostID: enrolled.HostID, ReviewID: review.ID, ReviewRevision: review.Revision,
		ConnectionID: conn.ID, ConnectionRevision: conn.Revision, OriginSHA256: id.OriginFingerprint(),
		ScopeSHA256: id.ScopeFingerprint(), DaemonSPKISHA256: id.ServerKeyFingerprint()}
	return s, Tier2DormantGroupMembershipRequest{Link: link, ExpectedProject: "runners", ExpectedGroupRevision: link.GroupPolicyRevision}, conn
}

func TestTier2DormantGroupMembershipIsHistoricalAndInert(t *testing.T) {
	ctx := t.Context()
	s, in, conn := tier2MembershipFixture(t)
	at := time.Now()
	if _, err := s.StageTier2DormantGroupMembership(ctx, in, at); !errors.Is(err, ErrTier2LinkConflict) {
		t.Fatalf("staged without exact original link: %v", err)
	}
	original, err := s.CommitTier2DormantPoolLink(ctx, in.Link, at, LookupTier2LinkEnrollment)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.StageTier2DormantGroupMembership(ctx, in, at); !errors.Is(err, ErrTier2LinkManual) {
		t.Fatalf("initial unrefreshed stock proof accepted: %v", err)
	}
	project := in
	project.ExpectedProject = "other"
	if _, err = s.StageTier2DormantGroupMembership(ctx, project, time.Now()); !errors.Is(err, ErrTier2LinkConflict) {
		t.Fatal(err)
	}
	before, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	state, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.StageTier2DormantGroupMembership(ctx, in, time.Now())
	if err != nil || first.Request != in || first.AuditSequence <= original.AuditSequence {
		t.Fatalf("stage: %+v %v", first, err)
	}
	got, found, err := s.LookupTier2DormantGroupMembership(ctx, in)
	if err != nil || !found || got != first {
		t.Fatalf("lookup: %+v %v %v", got, found, err)
	}
	after, err := s.BrokerPolicy(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("live policy changed")
	}
	current, err := s.Snapshot(ctx)
	if err != nil || !reflect.DeepEqual(state.Config, current.Config) || current.Ready != state.Ready || len(current.Reservations) != 0 {
		t.Fatal("live placement/config changed", err)
	}
	if _, err = s.TransitionConnection(ctx, conn.ID, conn.Revision, "revoked", ""); err != nil {
		t.Fatal(err)
	}
	got, err = s.StageTier2DormantGroupMembership(ctx, in, time.Time{})
	if err != nil || got != first {
		t.Fatalf("historical retry unavailable after revocation: %+v %v", got, err)
	}
	other := in
	other.Link.Actor = "not-original-actor"
	if _, _, err = s.LookupTier2DormantGroupMembership(ctx, other); !errors.Is(err, ErrTier2LinkConflict) {
		t.Fatal(err)
	}
	var rows, audit int
	if err = s.db.QueryRow("SELECT (SELECT count(*) FROM onboarding_dormant_group_memberships),(SELECT count(*) FROM audit WHERE kind=?)", tier2DormantMembershipAudit).Scan(&rows, &audit); err != nil || rows != 1 || audit != 1 {
		t.Fatalf("not exactly one membership and audit: %d %d %v", rows, audit, err)
	}
}

func TestTier2DormantGroupMembershipRefusesChangedCurrentPolicy(t *testing.T) {
	ctx := t.Context()
	s, in, _ := tier2MembershipFixture(t)
	if _, err := s.CommitTier2DormantPoolLink(ctx, in.Link, time.Now(), LookupTier2LinkEnrollment); err != nil {
		t.Fatal(err)
	}
	p, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p.Groups[0].Name = "Changed group"
	if err = s.ReplaceBrokerPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err = s.StageTier2DormantGroupMembership(ctx, in, time.Now()); !errors.Is(err, ErrTier2LinkConflict) {
		t.Fatalf("stale approved group revision accepted: %v", err)
	}
	if _, found, err := s.LookupTier2DormantGroupMembership(ctx, in); err != nil || found {
		t.Fatalf("no intent expected: %v %v", found, err)
	}
	// Re-review of the same group in a later revision does not need to
	// rewrite the original immutable link.
	p, err = s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in.ExpectedGroupRevision = p.Revision
	if received, err := s.StageTier2DormantGroupMembership(ctx, in, time.Now()); err != nil || received.Request != in {
		t.Fatalf("fresh group re-review: %+v %v", received, err)
	}
}
