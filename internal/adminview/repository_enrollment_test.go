package adminview

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

const fixtureStockRepo = "11111111-1111-4111-8111-111111111111"
const fixtureStockPool = "22222222-2222-4222-8222-222222222222"
const fixtureStockGroup = "33333333-3333-4333-8333-333333333333"

type stockRepoEnrollmentFixture struct {
	GarmManager
	calls        int
	budgetWrites int
	enableWrites int
	confirmErr   error
	// unresolvedLabels simulates a pinned pool that no longer resolves the
	// reviewed workflow labels; stagedAhead simulates a staged revision newer
	// than the current broker policy (e.g. a ledger rollback).
	unresolvedLabels bool
	stagedAhead      bool
}

func (s *stockRepoEnrollmentFixture) StockRepositoryEnrollmentEnabled() bool { return true }
func (s *stockRepoEnrollmentFixture) ReviewStockRepository(context.Context, int64) (garmmanagement.StockRepositoryReview, error) {
	s.calls++
	return garmmanagement.StockRepositoryReview{GitHubRepositoryID: "42", GitHubOwnerID: "3", Owner: "example", Name: ".github", Revision: strings.Repeat("a", 64), PoolStagingAvailable: true, GroupID: fixtureStockGroup, Readiness: "ready"}, nil
}
func (s *stockRepoEnrollmentFixture) ConfirmStockRepository(context.Context, int64, string, bool) (garmmanagement.RepositoryEnrollment, error) {
	s.calls++
	if s.confirmErr != nil {
		return garmmanagement.RepositoryEnrollment{}, s.confirmErr
	}
	return garmmanagement.RepositoryEnrollment{Plan: garmmanagement.RepositoryLinkPlan{GitHubRepositoryID: 42}, RepositoryID: fixtureStockRepo, Confirmed: true, StockBindingObserved: true}, nil
}
func (s *stockRepoEnrollmentFixture) StageStockRepositoryPool(context.Context, int64, string, bool) (garmmanagement.StockRepositoryPoolProof, error) {
	s.calls++
	return garmmanagement.StockRepositoryPoolProof{RepositoryID: fixtureStockRepo, PoolID: fixtureStockPool, GroupID: fixtureStockGroup}, nil
}

func (s *stockRepoEnrollmentFixture) WithReviewedStockBudget(_ context.Context, id int64, rev string, cb func(admission.RepositoryPoolTarget) error) error {
	if s.budgetWrites == 0 {
		return errors.New("no staged membership")
	}
	target := admission.RepositoryPoolTarget{Repository: fixtureStockRepo, Pool: fixtureStockPool, Group: fixtureStockGroup, Stage: "44444444-4444-4444-8444-444444444444", GitHubID: id, Recipe: rev, StagedRevision: 1, MaxRunners: 4, Management: strings.Repeat("a", 64), Journal: strings.Repeat("b", 64), WorkflowLabelsDigest: strings.Repeat("d", 64), Provider: "capacity"}
	if s.unresolvedLabels {
		target.WorkflowLabelsDigest = ""
	}
	if s.stagedAhead {
		target.StagedRevision = 2
	}
	return cb(target)
}
func (s *stockRepoEnrollmentFixture) RecordStockRepositoryBudget(_ context.Context, p garmmanagement.StockRepositoryPoolProof, r int64) error {
	if p.PoolID != fixtureStockPool || p.RepositoryID != fixtureStockRepo || p.GroupID != fixtureStockGroup || r != 1 {
		return errors.New("invalid stage")
	}
	s.budgetWrites++
	return nil
}

func (s *stockRepoEnrollmentFixture) RecordStockRepositoryPoolEnable(_ context.Context, p garmmanagement.StockRepositoryPoolProof, membership string, rev int64) (garmmanagement.Intent, error) {
	if p.PoolID != fixtureStockPool || p.RepositoryID != fixtureStockRepo || p.GroupID != fixtureStockGroup || len(membership) != 64 || rev < 1 {
		return garmmanagement.Intent{}, errors.New("invalid enable intent")
	}
	s.enableWrites++
	return garmmanagement.Intent{RequestID: stockPoolEnableFixtureID, State: "pending"}, nil
}

const stockPoolEnableFixtureID = "55555555-5555-4555-8555-555555555555"

func TestStockRepositoryRouteRequiresWriteRoleAndSameOrigin(t *testing.T) {
	h, store, ro := fixture(t)
	rw := strings.Repeat("b", 64)
	if e := h.EnableManagement(rw); e != nil {
		t.Fatal(e)
	}
	s := &stockRepoEnrollmentFixture{}
	if e := h.SetGarmManager(s, true); e != nil {
		t.Fatal(e)
	}
	req := func(method, token, origin, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://127.0.0.1"+stockRepoEnrollmentPath, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	valid := `{"action":"review","github_id":"42"}`
	for _, v := range []struct {
		method, key, origin, body string
		code                      int
	}{
		{"GET", rw, "", valid, 405}, {"POST", ro, "", valid, 401}, {"POST", rw, "https://example.invalid", valid, 403},
		{"POST", rw, "", `{"action":"review","github_id":"42","url":"unexpected"}`, 400},
		{"POST", rw, "", `{"action":"review","github_id":"42","github_id":"43"}`, 400},
		{"POST", rw, "", `{"action":"register","github_id":"42"}`, 400},
	} {
		if w := req(v.method, v.key, v.origin, v.body); w.Code != v.code || s.calls != 0 {
			t.Fatal(w.Code, w.Body.String(), s.calls)
		}
	}
	ctx := context.Background()
	baseline(t, store, nil)
	initial := admission.BrokerPolicy{Revision: 0, Repositories: []admission.BrokerRepositoryPolicy{}, Groups: []admission.ServerGroup{{ID: fixtureStockGroup, Name: "build", Hosts: []string{"host-a"}, Pools: []string{}, Repositories: []string{}, Limit: admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}}}}
	if e := store.ReplaceBrokerPolicy(ctx, initial); e != nil {
		t.Fatal(e)
	}
	before, e := store.ReadBrokerGrantState(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if w := req("POST", rw, "", valid); w.Code != 200 || !strings.Contains(w.Body.String(), `"budget_policy_revision":1`) || !strings.Contains(w.Body.String(), `"registration_readiness":"ready"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	rev := strings.Repeat("a", 64)
	mutate := func(action, add string) *httptest.ResponseRecorder {
		return req("POST", rw, "", `{"action":"`+action+`","github_id":"42","revision":"`+rev+`"`+add+`}`)
	}
	if w := mutate("register", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"immutable_binding":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	s.confirmErr = garmmanagement.ErrStockRegistrationUnverified
	if w := mutate("recover", ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"code":"stock_registration_unverified"`) || strings.Contains(w.Body.String(), `"registered":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	s.confirmErr = nil
	if w := mutate("stage", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"pool_staged":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := mutate("attach", `,"budget_policy_revision":0`); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	for range 2 {
		if w := mutate("attach", `,"budget_policy_revision":1`); w.Code != 200 || !strings.Contains(w.Body.String(), `"budget_staged":true`) || !strings.Contains(w.Body.String(), `"active":false`) {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	// Installed handler has no qualified adapter, but stage discovery survives
	// an unrelated broker edit, needs no reattach and never alters live policy.
	if w := mutate("inspect_stage", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"staged_policy_revision":1`) || !strings.Contains(w.Body.String(), `"promotion_adapter_available":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, a := range []string{"review_promotion", "promote"} {
		extra := ""
		if a == "promote" {
			extra = `,"promotion_revision":"` + rev + `"`
		}
		if w := mutate(a, extra); w.Code != 409 || !strings.Contains(w.Body.String(), "not qualified") {
			t.Fatal(a, w.Code, w.Body.String())
		}
	}
	if w := mutate("promote", `,"promotion_revision":"`+rev+`","qualified":true`); w.Code != 400 {
		t.Fatal("browser-controlled proof", w.Code)
	}
	after, e := store.ReadBrokerGrantState(ctx)
	if e != nil || !reflect.DeepEqual(before.Policy, after.Policy) || !reflect.DeepEqual(before.Config, after.Config) || s.budgetWrites != 2 {
		t.Fatal("staged membership changed live admission input", before.Policy, after.Policy, s.budgetWrites, e)
	}
	again := after.Policy
	if e := store.ReplaceBrokerPolicy(ctx, again); e != nil {
		t.Fatal(e)
	}
	if w := mutate("inspect_stage", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"staged_policy_revision":1`) || !strings.Contains(w.Body.String(), `"budget_policy_revision":2`) {
		t.Fatal(w.Code, w.Body.String())
	}
	_, e = store.Admit(ctx, admission.Request{Key: "unqualified-staged-pool", Pool: fixtureStockPool, Host: "host-a", Resources: admission.Resources{CPU: 1000, RAM: 1024, Runners: 1}})
	if !errors.Is(e, admission.ErrDenied) {
		t.Fatal("unqualified stage affected admission", e)
	}

	if w := request(t, h, http.MethodGet, "/admin/api/v1/overview", ro); w.Code != 200 || !strings.Contains(w.Body.String(), `"repository_enrollment_available":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
}

type fixtureRepositoryPoolFence struct{ calls int }

func (f *fixtureRepositoryPoolFence) WithQualifiedPool(_ context.Context, target admission.RepositoryPoolTarget, use func(admission.RepositoryPoolHandoff) error) error {
	f.calls++
	return use(admission.RepositoryPoolHandoff{Target: target})
}

// A saved stage whose pinned pool no longer resolves the reviewed workflow
// labels, or whose staged revision is newer than the current broker policy,
// must fail closed on inspection and promotion: no membership commit, an
// explicit visible reason, and no change to live admission inputs.
func TestStockRepositoryStaleStageFailsClosedInspectionAndPromotion(t *testing.T) {
	h, store, _ := fixture(t)
	rw := strings.Repeat("b", 64)
	if e := h.EnableManagement(rw); e != nil {
		t.Fatal(e)
	}
	s := &stockRepoEnrollmentFixture{}
	if e := h.SetGarmManager(s, true); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	baseline(t, store, nil)
	initial := admission.BrokerPolicy{Revision: 0, Repositories: []admission.BrokerRepositoryPolicy{}, Groups: []admission.ServerGroup{{ID: fixtureStockGroup, Name: "build", Hosts: []string{"host-a"}, Pools: []string{}, Repositories: []string{}, Limit: admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}}}}
	if e := store.ReplaceBrokerPolicy(ctx, initial); e != nil {
		t.Fatal(e)
	}
	before, e := store.ReadBrokerGrantState(ctx)
	if e != nil {
		t.Fatal(e)
	}
	rev := strings.Repeat("a", 64)
	post := func(action, extra string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://127.0.0.1"+stockRepoEnrollmentPath, strings.NewReader(`{"action":"`+action+`","github_id":"42","revision":"`+rev+`"`+extra+`}`))
		r.Header.Set("Authorization", "Bearer "+rw)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := post("attach", `,"budget_policy_revision":1`); w.Code != 200 || !strings.Contains(w.Body.String(), `"budget_staged":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	fence := &fixtureRepositoryPoolFence{}
	if e := h.SetRepositoryPoolFence(fence); e != nil {
		t.Fatal(e)
	}
	if e := h.SetRepositoryPoolFence(&fixtureRepositoryPoolFence{}); e == nil {
		t.Fatal("second fence installation accepted")
	}
	if w := post("inspect_stage", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"promotion_adapter_available":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	callsAfterHealthyInspect := fence.calls
	// The pinned pool no longer resolves the reviewed workflow labels: the
	// saved stage cannot be promoted and inspection says so explicitly.
	s.unresolvedLabels = true
	if w := post("inspect_stage", ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "no longer resolves the reviewed workflow labels") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := post("promote", `,"promotion_revision":"`+rev+`"`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "membership was not confirmed") {
		t.Fatal(w.Code, w.Body.String())
	}
	if fence.calls != callsAfterHealthyInspect {
		t.Fatal("unresolved-labels promotion consulted the fence", fence.calls)
	}
	// A staged revision newer than the current broker policy (rollback) fails
	// closed the same way, even against a qualified fence.
	s.unresolvedLabels = false
	s.stagedAhead = true
	if w := post("inspect_stage", ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "newer than the current broker policy") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := post("promote", `,"promotion_revision":"`+rev+`"`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "membership was not confirmed") {
		t.Fatal(w.Code, w.Body.String())
	}
	if fence.calls == callsAfterHealthyInspect {
		t.Fatal("stale-revision promotion never reached the membership check", fence.calls)
	}
	s.stagedAhead = false
	if w := post("inspect_stage", ""); w.Code != 200 {
		t.Fatal("healthy stage no longer inspects", w.Code, w.Body.String())
	}
	after, e := store.ReadBrokerGrantState(ctx)
	if e != nil || !reflect.DeepEqual(before.Policy, after.Policy) || !reflect.DeepEqual(before.Config, after.Config) || len(after.Grants) != 0 {
		t.Fatal("stale stage changed live admission input", before.Policy, after.Policy, e)
	}
}
