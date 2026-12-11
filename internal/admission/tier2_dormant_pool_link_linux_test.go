//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func tier2LinkTestFixture(t *testing.T, runtime ...bool) (*SQLiteStore, Tier2DormantPoolLinkRequest, Tier2LinkEnrollmentLookup) {
	t.Helper()
	ctx := t.Context()
	cfg := fixture(time.Now())
	host := cfg.Hosts["a"]
	host.Mode = "disabled"
	cfg.Hosts["a"] = host
	var s *SQLiteStore
	if len(runtime) > 0 && runtime[0] {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path, id := filepath.Join(dir, "ledger"), filepath.Join(dir, "identity")
		if err := InitializeSQLite(path, id, cfg); err != nil {
			t.Fatal(err)
		}
		var err error
		s, err = OpenRuntimeSQLite(path, id)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		reconcileSQLite(t, s, nil)
	} else {
		s = sqliteFixtureStore(t, cfg, true)
	}
	if _, err := s.db.Exec(Tier2DormantPoolLinkSchema); err != nil {
		t.Fatal(err)
	}
	group := "11111111-1111-4111-8111-111111111111"
	if err := s.ReplaceBrokerPolicy(ctx, BrokerPolicy{
		Repositories: []BrokerRepositoryPolicy{},
		Groups: []ServerGroup{{ID: group, Name: "Builders", Hosts: []string{"b"},
			Repositories: []string{}, Pools: []string{}, Limit: Resources{CPU: 1000, RAM: 2048, Runners: 1}}},
	}); err != nil {
		t.Fatal(err)
	}
	connection, err := s.PutConnection(ctx, connectionFixture(), 0)
	if err != nil {
		t.Fatal(err)
	}
	connection, err = s.TransitionConnection(ctx, connection.ID, connection.Revision, "approved", connection.ServerKeySHA256)
	if err != nil {
		t.Fatal(err)
	}
	e := Tier2LinkEnrollmentRef{
		ID: strings.Repeat("a", 64), HostID: "a", ReviewID: "22222222-2222-4222-8222-222222222222",
		ReviewRevision: strings.Repeat("b", 64), ConnectionID: connection.ID, ConnectionRevision: connection.Revision,
		OriginSHA256: strings.Repeat("c", 64), ScopeSHA256: strings.Repeat("d", 64), DaemonSPKISHA256: connection.ServerKeySHA256,
	}
	in := Tier2DormantPoolLinkRequest{RequestID: "33333333-3333-4333-8333-333333333333", Actor: "management-token",
		GroupID: group, GroupPolicyRevision: 1, Enrollment: e, Stock: Tier2LinkStockPins{
			RegistrationID: "44444444-4444-4444-8444-444444444444", StageID: "55555555-5555-4555-8555-555555555555",
			RepositoryID: "66666666-6666-4666-8666-666666666666", PoolID: "77777777-7777-4777-8777-777777777777",
			ProviderName: "fixture-provider", ForgeEndpoint: "fixture-forge", ManagementIdentity: strings.Repeat("1", 64),
			JournalLineage: strings.Repeat("2", 64), GitHubSource: strings.Repeat("3", 64),
			PoolFingerprint: strings.Repeat("4", 64), SpecFingerprint: strings.Repeat("5", 64),
			GitHubRepositoryID: 123, GitHubOwnerID: 42, PoolGeneration: 5,
		}}
	return s, in, func(context.Context, *sql.Tx, string) (Tier2LinkEnrollmentRef, error) { return e, nil }
}

func TestTier2DormantPoolLinkExactReplayAndConflict(t *testing.T) {
	ctx := t.Context()
	s, in, lookup := tier2LinkTestFixture(t)
	before, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stockAt := time.Now()
	one, err := s.CommitTier2DormantPoolLink(ctx, in, stockAt, lookup)
	if err != nil || one.Request != in || one.AuditSequence == 0 || !one.NeedsPolicyReview {
		t.Fatalf("did not stage the exact pending policy association: %+v, %v", one, err)
	}
	two, found, err := s.LookupTier2DormantPoolLink(ctx, in)
	if err != nil || !found || two != one {
		t.Fatalf("historical exact response changed: %+v, %v", two, err)
	}
	if _, err := s.LookupHostBinding(ctx, in.Enrollment.HostID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("inactive link fabricated a host authority: %v", err)
	}
	for _, mutate := range []func(*Tier2DormantPoolLinkRequest){
		func(x *Tier2DormantPoolLinkRequest) { x.Actor = "foreign-actor" },
		func(x *Tier2DormantPoolLinkRequest) { x.Stock.GitHubOwnerID++ },
		func(x *Tier2DormantPoolLinkRequest) { x.Stock.ProviderName = "other-provider" },
		func(x *Tier2DormantPoolLinkRequest) { x.Stock.PoolGeneration++ },
		func(x *Tier2DormantPoolLinkRequest) { x.GroupPolicyRevision++ },
		func(x *Tier2DormantPoolLinkRequest) { x.RequestID = "88888888-8888-4888-8888-888888888888" },
		func(x *Tier2DormantPoolLinkRequest) {
			x.RequestID = "88888888-8888-4888-8888-888888888888"
			x.Stock.RepositoryID = "99999999-9999-4999-8999-999999999999"
			x.Stock.PoolID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			x.Stock.StageID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
		},
	} {
		changed := in
		mutate(&changed)
		if _, err := s.CommitTier2DormantPoolLink(ctx, changed, time.Now(), lookup); !errors.Is(err, ErrTier2LinkConflict) {
			t.Fatalf("changed subject was accepted: %+v, %v", changed, err)
		}
	}
	policy, err := s.BrokerPolicy(ctx)
	view, viewErr := s.ReadSnapshot(ctx)
	if err != nil || !reflect.DeepEqual(policy, before) || viewErr != nil || len(view.Reservations) != 0 {
		t.Fatalf("dormant receipt mutated policy/capacity: %+v, %+v, %v/%v", policy, view.Reservations, err, viewErr)
	}
	var rows int
	if err := s.db.QueryRow("SELECT count(*) FROM onboarding_dormant_pool_links").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("expected one durable receipt: %d, %v", rows, err)
	}
	if _, err := s.TransitionConnection(ctx, in.Enrollment.ConnectionID, in.Enrollment.ConnectionRevision, "revoked", ""); err != nil {
		t.Fatal(err)
	}
	if got, err := s.CommitTier2DormantPoolLink(ctx, in, time.Time{}, lookup); err != nil || got != one {
		t.Fatalf("lost ACK after revocation did not return historical-only receipt: %+v, %v", got, err)
	}
	other := in
	other.RequestID = "88888888-8888-4888-8888-888888888888"
	other.Stock.PoolID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	other.Stock.StageID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	if _, err := s.CommitTier2DormantPoolLink(ctx, other, time.Now(), lookup); !errors.Is(err, ErrTier2LinkConflict) {
		t.Fatalf("revoked connection staged a new link: %v", err)
	}
}

func TestTier2DormantPoolLinkFreshnessAndConcurrentIdempotency(t *testing.T) {
	ctx := t.Context()
	s, in, lookup := tier2LinkTestFixture(t)
	if _, err := s.CommitTier2DormantPoolLink(ctx, in, time.Now().Add(-6*time.Second), lookup); !errors.Is(err, ErrTier2LinkManual) {
		t.Fatalf("stale stock evidence did not fall back: %v", err)
	}
	bad := in
	bad.Enrollment.OriginSHA256 = strings.Repeat("e", 64)
	if _, err := s.CommitTier2DormantPoolLink(ctx, bad, time.Now(), lookup); !errors.Is(err, ErrTier2LinkConflict) {
		t.Fatalf("replaced enrollment linked: %v", err)
	}
	bad = in
	bad.GroupPolicyRevision--
	if _, err := s.CommitTier2DormantPoolLink(ctx, bad, time.Now(), lookup); !errors.Is(err, ErrTier2LinkConflict) {
		t.Fatalf("stale group revision linked: %v", err)
	}
	var wg sync.WaitGroup
	var receipts [2]Tier2DormantPoolLink
	var errs [2]error
	for i := range receipts {
		wg.Go(func() { receipts[i], errs[i] = s.CommitTier2DormantPoolLink(ctx, in, time.Now(), lookup) })
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || receipts[0].AuditSequence <= 0 || receipts[0] != receipts[1] {
		t.Fatalf("parallel exact requests did not converge: %+v, %v", receipts, errs)
	}
}
