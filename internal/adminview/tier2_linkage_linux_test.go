//go:build linux

package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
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
	h, err := newTier2DormantLinkage([]Tier2DormantLinkageTarget{target}, testLinkAuth, func(Tier2DormantLinkageTarget) tier2LinkBackend { return b })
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
	if h2, err := newTier2DormantLinkage([]Tier2DormantLinkageTarget{target, target}, testLinkAuth, func(Tier2DormantLinkageTarget) tier2LinkBackend { return b }); h2 != nil || err == nil {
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
