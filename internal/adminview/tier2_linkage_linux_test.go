//go:build linux

package adminview

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

const (
	linkTestRepo  = "55555555-5555-4555-8555-555555555555"
	linkTestPool  = "66666666-6666-4666-8666-666666666666"
	linkTestGroup = "77777777-7777-4777-8777-777777777777"
)

type linkTestBackend struct {
	stock     int
	commit    int
	pins      admission.Tier2LinkStockPins
	request   admission.Tier2DormantPoolLinkRequest
	commitErr error
}

func (b *linkTestBackend) ReviewStockPins(context.Context) (admission.Tier2LinkStockPins, error) {
	b.stock++
	return b.pins, nil
}
func (b *linkTestBackend) Commit(_ context.Context, actor string, p admission.Tier2DormantPoolLinkRequest) (admission.Tier2DormantPoolLink, error) {
	b.commit++
	b.request = p
	p.Actor = actor
	return admission.Tier2DormantPoolLink{Request: p, RecordedAt: time.Unix(1, 0), AuditSequence: 1, NeedsPolicyReview: true}, b.commitErr
}
func linkFixture() (Tier2DormantLinkageTarget, *linkTestBackend) {
	d := strings.Repeat("a", 64)
	t := Tier2DormantLinkageTarget{ID: "target-1", Project: "proj", Provider: "provider", Actor: "operator A", GroupID: linkTestGroup, GroupRevision: 42,
		Enrollment: admission.Tier2LinkEnrollmentRef{ID: d, HostID: "host", ReviewID: linkTestGroup, ReviewRevision: d, ConnectionID: "connection", ConnectionRevision: 4,
			OriginSHA256: d, ScopeSHA256: d, DaemonSPKISHA256: d}, CheckReview: func(context.Context) error { return nil }}
	return t, &linkTestBackend{pins: admission.Tier2LinkStockPins{RepositoryID: linkTestRepo, PoolID: linkTestPool, ProviderName: "provider", GitHubSource: "sensitive-source"}}
}
func testLinkAuth(r *http.Request) (string, bool) {
	return r.Header.Get("X-Test-Actor"), r.Header.Get("Origin") == "https://example.test" && r.Header.Get("Authorization") == "test"
}
func linkSend(fn http.HandlerFunc, method, body, actor, origin string, authorized bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://example.test/link", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Test-Actor", actor)
	r.Header.Set("Origin", origin)
	if authorized {
		r.Header.Set("Authorization", "test")
	}
	w := httptest.NewRecorder()
	fn(w, r)
	return w
}
func (b *linkTestBackend) linker(t *testing.T, target Tier2DormantLinkageTarget) *Tier2DormantLinkage {
	t.Helper()
	h, err := newTier2DormantLinkage([]Tier2DormantLinkageTarget{target}, testLinkAuth, func(Tier2DormantLinkageTarget) tier2LinkBackend { return b }, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func linkAuthorized(fn http.HandlerFunc, body string) *httptest.ResponseRecorder {
	return linkSend(fn, http.MethodPost, body, "operator A", "https://example.test", true)
}
func linkToken(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var res map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	v, _ := res["review_token"].(string)
	if !tier2LinkDigest(v) {
		t.Fatalf("wrong token: %v", res)
	}
	return v
}
func linkConfirmation(token string) string {
	return `{"target":"target-1","review_token":"` + token + `","confirm":true}`
}
func TestTier2DormantLinkageReviewConfirmAndHistoricalRetry(t *testing.T) {
	target, b := linkFixture()
	h := b.linker(t, target)
	now := time.Now()
	h.now = func() time.Time { return now }
	if w := linkAuthorized(h.Confirm, linkConfirmation(strings.Repeat("b", 64))); w.Code != 409 || b.commit != 0 {
		t.Fatal(w.Code, b.commit)
	}
	const review = `{"target":"target-1"}`
	a := linkAuthorized(h.Review, review)
	token := linkToken(t, a)
	if strings.Contains(a.Body.String(), "sensitive") || a.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(a.Body)
	}
	if other := linkToken(t, linkAuthorized(h.Review, review)); other != token {
		t.Fatal("repeat review replaced a stable pending token")
	}
	body := linkConfirmation(token)
	b.commitErr = admission.ErrTier2LinkConflict
	if w := linkAuthorized(h.Confirm, body); w.Code != 409 || b.commit != 1 {
		t.Fatalf("stale proof must stop: %d %s", w.Code, w.Body)
	}
	b.commitErr = nil
	w := linkAuthorized(h.Confirm, body)
	if w.Code != 200 || b.commit != 2 || b.request.Actor != "" || b.request.GroupPolicyRevision != 42 ||
		b.request.Enrollment != target.Enrollment || b.request.Stock != b.pins || !admission.ValidOnboardingRequestID(b.request.RequestID) ||
		!strings.Contains(w.Body.String(), "historical_dormant_link") || strings.Contains(w.Body.String(), token) || strings.Contains(w.Body.String(), "sensitive") {
		t.Fatalf("bad committed receipt: %d %s", w.Code, w.Body)
	}
	now = now.Add(10 * time.Minute)
	if again := linkAuthorized(h.Confirm, body); again.Code != 200 || again.Body.String() != w.Body.String() || b.commit != 2 {
		t.Fatalf("replay rechecked or mutated: %d %s", again.Code, again.Body)
	}
	if denied := linkSend(h.Confirm, http.MethodPost, body, "operator B", "https://example.test", true); denied.Code != 404 || b.commit != 2 {
		t.Fatal(denied.Code)
	}
}
func TestTier2DormantLinkageFailsClosedAndBoundsInput(t *testing.T) {
	target, b := linkFixture()
	ready := false
	target.CheckReview = func(context.Context) error {
		if !ready {
			return errors.New("private enrollment credential")
		}
		return nil
	}
	h := b.linker(t, target)
	const valid = `{"target":"target-1"}`
	for _, tc := range []struct {
		method, body, actor, origin string
		auth                        bool
		status                      int
	}{
		{"GET", valid, "operator A", "https://example.test", true, 405},
		{"POST", valid, "operator A", "https://not-example.test", true, 403},
		{"POST", valid, "operator A", "https://example.test", false, 403},
		{"POST", valid, "operator B", "https://example.test", true, 404},
		{"POST", `{"target":"target-1","actor":"operator A"}`, "operator A", "https://example.test", true, 400},
		{"POST", `{"target":"target-1","target":"target-1"}`, "operator A", "https://example.test", true, 400},
		{"POST", `{"target":"target-1","confirm":false}`, "operator A", "https://example.test", true, 400},
		{"POST", `{"target":"target-1"}` + strings.Repeat(" ", 1024), "operator A", "https://example.test", true, 400},
		{"POST", valid, "operator A", "https://example.test", true, 503},
	} {
		w := linkSend(h.Review, tc.method, tc.body, tc.actor, tc.origin, tc.auth)
		if w.Code != tc.status || b.stock != 0 || strings.Contains(w.Body.String(), "private") {
			t.Fatalf("%+v: %d %s", tc, w.Code, w.Body)
		}
	}
	if h2, err := newTier2DormantLinkage([]Tier2DormantLinkageTarget{target, target}, testLinkAuth, func(Tier2DormantLinkageTarget) tier2LinkBackend { return b }, nil); h2 != nil || err == nil {
		t.Fatal("duplicate targets accepted")
	}
	if h2, err := NewTier2DormantLinkage([]Tier2DormantLinkageTarget{target}, testLinkAuth); h2 != nil || err == nil {
		t.Fatal("no concrete trusted linker was accepted")
	}
	ready = true
	now := time.Now()
	h.now = func() time.Time { return now }
	token := linkToken(t, linkAuthorized(h.Review, valid))
	for _, body := range []string{
		strings.Replace(linkConfirmation(token), "true", "false", 1),
		strings.Replace(linkConfirmation(token), `"confirm":true`, `"confirm":true,"Confirm":true`, 1),
		strings.Replace(linkConfirmation(token), `"confirm":true`, `"confirm":true,"pins":{}`, 1),
	} {
		if w := linkAuthorized(h.Confirm, body); w.Code != 400 || b.commit != 0 {
			t.Fatal(w.Code, b.commit)
		}
	}
	now = now.Add(tier2LinkageTTL)
	if w := linkAuthorized(h.Confirm, linkConfirmation(token)); w.Code != 409 || b.commit != 0 {
		t.Fatal(w.Code, b.commit)
	}
	newToken := linkToken(t, linkAuthorized(h.Review, valid))
	if token == newToken {
		t.Fatal("expired review not renewed")
	}
}

func TestTier2DormantLinkageDynamicPinsConfirmationWithoutResolvingAgain(t *testing.T) {
	target, stock := linkFixture()
	original := target.Enrollment
	target.HostID, target.ConnectionID, target.Endpoint = original.HostID, original.ConnectionID, "https://192.0.2.10:8443"
	target.Enrollment = admission.Tier2LinkEnrollmentRef{}
	target.CheckReview = nil
	// Production constructor can mount before any enrollment exists.
	target.ResolveReview = func(context.Context) (admission.Tier2LinkEnrollmentRef, *garmmanagement.Tier2DormantPoolLinker, tier2LinkGroupState, int64, error) {
		return admission.Tier2LinkEnrollmentRef{}, nil, "", 0, admission.ErrTier2LinkManual
	}
	mounted, err := NewTier2DormantLinkage([]Tier2DormantLinkageTarget{target}, testLinkAuth)
	if err != nil {
		t.Fatal(err)
	}
	const review = `{"target":"target-1"}`
	if w := linkAuthorized(mounted.Review, review); w.Code != 503 {
		t.Fatal(w.Code)
	}
	mixed := target
	mixed.Enrollment = original
	if _, err := NewTier2DormantLinkage([]Tier2DormantLinkageTarget{mixed}, testLinkAuth); err == nil {
		t.Fatal("mixed configuration accepted")
	}

	var current admission.Tier2LinkEnrollmentRef
	first := &linkTestBackend{pins: stock.pins}
	second := &linkTestBackend{pins: stock.pins}
	backend := first
	resolved := 0
	h, err := newTier2DormantLinkage([]Tier2DormantLinkageTarget{target}, testLinkAuth, nil, func(Tier2DormantLinkageTarget) tier2LinkResolver {
		return func(context.Context) (admission.Tier2LinkEnrollmentRef, tier2LinkBackend, tier2LinkGroupState, int64, error) {
			resolved++
			return current, backend, tier2LinkGroupPolicyRequired, target.GroupRevision + 1, nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if w := linkSend(h.Review, http.MethodPost, review, "operator A", "https://wrong.test", true); w.Code != 403 || resolved != 0 {
		t.Fatal(w.Code, resolved)
	}
	if w := linkAuthorized(h.Review, review); w.Code != 503 || first.stock != 0 {
		t.Fatal(w.Code, first.stock)
	}
	current = original
	current.ConnectionID = "wrong-connection"
	if w := linkAuthorized(h.Review, review); w.Code != 503 || first.stock != 0 {
		t.Fatal(w.Code, first.stock)
	}
	current = original
	subject := linkAuthorized(h.Review, review)
	token := linkToken(t, subject)
	var reviewed map[string]any
	if err := json.Unmarshal(subject.Body.Bytes(), &reviewed); err != nil || reviewed["host_id"] != original.HostID || reviewed["endpoint"] != target.Endpoint ||
		reviewed["group_membership"] != string(tier2LinkGroupPolicyRequired) || reviewed["group_policy_revision"] != float64(target.GroupRevision+1) {
		t.Fatalf("wrong reviewed enrollment subject: %s, %v", subject.Body, err)
	}
	current.ID = strings.Repeat("b", 64)
	backend = second
	first.commitErr = admission.ErrTier2LinkConflict
	if w := linkAuthorized(h.Confirm, linkConfirmation(token)); w.Code != 409 || first.commit != 1 || second.commit != 0 || resolved != 3 || first.request.Enrollment != original {
		t.Fatal(w.Code, first.commit, second.commit, resolved)
	}
	newToken := linkToken(t, linkAuthorized(h.Review, review))
	if token == newToken {
		t.Fatal("re-enrollment reused original token")
	}
	if w := linkAuthorized(h.Confirm, linkConfirmation(token)); w.Code != 409 || first.commit != 1 || second.commit != 0 {
		t.Fatal(w.Code, first.commit, second.commit)
	}
	if w := linkAuthorized(h.Confirm, linkConfirmation(newToken)); w.Code != 200 || second.commit != 1 || resolved != 4 || second.request.Enrollment != current {
		t.Fatal(w.Code, second.commit, resolved)
	}
}

type linkSQLiteBackend struct {
	linkTestBackend
	store  *admission.SQLiteStore
	active admission.Tier2LinkEnrollmentRef
	last   admission.Tier2DormantPoolLink
}

func (b *linkSQLiteBackend) Commit(ctx context.Context, actor string, p admission.Tier2DormantPoolLinkRequest) (admission.Tier2DormantPoolLink, error) {
	p.Actor = actor
	out, err := b.store.CommitTier2DormantPoolLink(ctx, p, time.Now(), func(context.Context, *sql.Tx, string) (admission.Tier2LinkEnrollmentRef, error) { return b.active, nil })
	b.last = out
	return out, err
}

func TestTier2DormantLinkageRecoversCommittedReceiptAfterHandlerRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "linkage.db")
	target, fixture := linkFixture()
	budget := admission.Resources{CPU: 1000, RAM: 2048, Runners: 1}
	store, err := admission.OpenSQLite(path, admission.Config{
		Global: budget,
		Hosts: map[string]admission.Host{
			target.Enrollment.HostID: {Budget: budget, Mode: "disabled", ObservedAt: time.Now()},
			"other-host":             {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()},
		},
		Pools:             map[string]admission.Pool{"initial-pool": {Budget: budget, Hosts: []string{"other-host"}}},
		MaxObservationAge: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// The isolated linkage lane lacks the numbered integration migration;
	// the combined gateway build creates this table in OpenSQLite.
	var migrated bool
	if err = db.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='onboarding_dormant_pool_links')").Scan(&migrated); err != nil {
		t.Fatal(err)
	}
	if !migrated {
		if _, err = db.Exec(admission.Tier2DormantPoolLinkSchema); err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{
		{Host: target.Enrollment.HostID, ObservedAt: time.Now(), GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true},
		{Host: "other-host", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true},
	}}); err != nil {
		t.Fatal(err)
	}
	if err = store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{Repositories: []admission.BrokerRepositoryPolicy{},
		Groups: []admission.ServerGroup{{ID: target.GroupID, Name: "Builders", Hosts: []string{"other-host"},
			Repositories: []string{}, Pools: []string{}, Limit: budget}},
	}); err != nil {
		t.Fatal(err)
	}
	target.GroupRevision = 1
	c, err := store.PutConnection(ctx, admission.Connection{ID: target.Enrollment.ConnectionID, CredentialRef: "fixture",
		Endpoint: "https://192.0.2.10:8443", Project: target.Project, ServerKeySHA256: target.Enrollment.DaemonSPKISHA256}, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, err = store.TransitionConnection(ctx, c.ID, c.Revision, "approved", c.ServerKeySHA256)
	if err != nil {
		t.Fatal(err)
	}
	target.Enrollment.ConnectionRevision = c.Revision
	pins := &fixture.pins
	pins.RegistrationID = "44444444-4444-4444-8444-444444444444"
	pins.StageID = "33333333-3333-4333-8333-333333333333"
	pins.ForgeEndpoint = "fixture-forge"
	pins.ManagementIdentity, pins.JournalLineage, pins.GitHubSource = strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	pins.PoolFingerprint, pins.SpecFingerprint = strings.Repeat("4", 64), strings.Repeat("5", 64)
	pins.GitHubRepositoryID, pins.GitHubOwnerID, pins.PoolGeneration = 1, 2, 3
	b := &linkSQLiteBackend{linkTestBackend: *fixture, store: store, active: target.Enrollment}
	newHandler := func(target Tier2DormantLinkageTarget) *Tier2DormantLinkage {
		h, e := newTier2DormantLinkage([]Tier2DormantLinkageTarget{target}, testLinkAuth, func(Tier2DormantLinkageTarget) tier2LinkBackend { return b }, nil)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	const review = `{"target":"target-1"}`
	first := newHandler(target)
	token := linkToken(t, linkAuthorized(first.Review, review))
	w := linkAuthorized(first.Confirm, linkConfirmation(token))
	if w.Code != 200 || b.last.AuditSequence <= 0 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	saved := b.last
	restarted := newHandler(target)
	if old := linkAuthorized(restarted.Confirm, linkConfirmation(token)); old.Code != 409 {
		t.Fatal(old.Code)
	}
	reviewToken := linkToken(t, linkAuthorized(restarted.Review, review))
	if reviewToken == token {
		t.Fatal("restart did not issue independent token")
	}
	replay := linkAuthorized(restarted.Confirm, linkConfirmation(reviewToken))
	if replay.Code != 200 || replay.Body.String() != w.Body.String() || b.last != saved {
		t.Fatalf("original durable receipt not recovered: %d %s %+v", replay.Code, replay.Body, b.last)
	}
	// Same immutable stock/GARM pool but different actor/config may not
	// inherit another approved scope or get a second linkage.
	other := target
	other.Actor = "operator B"
	different := newHandler(other)
	otherReview := linkSend(different.Review, http.MethodPost, review, other.Actor, "https://example.test", true)
	otherToken := linkToken(t, otherReview)
	refused := linkSend(different.Confirm, http.MethodPost, linkConfirmation(otherToken), other.Actor, "https://example.test", true)
	if refused.Code != 409 {
		t.Fatalf("wrong scope retrieved a receipt: %d %s", refused.Code, refused.Body)
	}
	b.pins.PoolGeneration++
	changed := newHandler(target)
	changedToken := linkToken(t, linkAuthorized(changed.Review, review))
	if refused = linkAuthorized(changed.Confirm, linkConfirmation(changedToken)); refused.Code != 409 {
		t.Fatalf("changed stock retrieved a receipt: %d %s", refused.Code, refused.Body)
	}
	var rows int
	if err = db.QueryRow("SELECT count(*) FROM onboarding_dormant_pool_links").Scan(&rows); err != nil || rows != 1 {
		t.Fatal(rows, err)
	}
}

func TestDormantLinkStatusAuthenticatesAndReadsOnlyHistoricalScopeAfterRestart(t *testing.T) {
	target, b := linkFixture()
	target.GroupRevision = 99
	h := b.linker(t, target)
	out := admission.Tier2DormantPoolLink{Request: admission.Tier2DormantPoolLinkRequest{
		Actor: target.Actor, GroupID: target.GroupID, GroupPolicyRevision: 42, Enrollment: target.Enrollment, Stock: b.pins,
	}, RecordedAt: time.Unix(12, 0), AuditSequence: 1, NeedsPolicyReview: true}
	reads := 0
	h.history = func(context.Context) (admission.Tier2DormantPoolLink, bool, error) {
		reads++
		return out, true, nil
	}
	const request = `{"target":"target-1"}`
	if w := linkSend(h.Status, http.MethodPost, request, target.Actor, "https://bad.test", true); w.Code != 403 || reads != 0 {
		t.Fatalf("wrong origin reached history: %d", w.Code)
	}
	if w := linkAuthorized(h.Status, `{"target":"target-1","confirm":true}`); w.Code != 400 || reads != 0 {
		t.Fatalf("status accepted extra scope: %d", w.Code)
	}
	w := linkAuthorized(h.Status, request)
	var receipt tier2LinkReceipt
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt.Status != "historical_dormant_link" ||
		receipt.HostID != target.Enrollment.HostID || receipt.GroupPolicyRevision != 42 ||
		receipt.Repository != b.pins.RepositoryID || receipt.Pool != b.pins.PoolID || !receipt.RecordedAt.Equal(out.RecordedAt) ||
		b.commit != 0 || b.stock != 0 || reads != 1 {
		t.Fatalf("bad local history: %d %s", w.Code, w.Body)
	}
	out.Request.Enrollment.HostID = "other-host"
	if w := linkAuthorized(h.Status, request); w.Code != 409 || b.commit != 0 || b.stock != 0 {
		t.Fatalf("foreign history: %d %s", w.Code, w.Body)
	}
}
