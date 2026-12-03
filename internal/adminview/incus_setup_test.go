package adminview

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func TestIncusSetupReviewedAPIAndJournal(t *testing.T) {
	h, store, read := fixture(t)
	ctx := context.Background()
	if err := store.InitializeIncusSetup(ctx); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("b", 64)
	path := "/admin/api/v1/incus-setup"
	send := func(method, body, cred, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://127.0.0.1"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+cred)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if send("GET", "", token, "").Code != 404 {
		t.Fatal("must be disabled by default")
	}
	b := bootstrapFixture(t).Plan
	target := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint}
	no := false
	finish := make(chan struct{})
	started := make(chan struct{})
	targetID := "server1"
	targets := map[string]IncusSetupTarget{targetID: {Target: target, Execute: func(ctx context.Context, p *incussetup.Report) (incussetup.Report, error) {
		if p == nil {
			return incussetup.Report{Nonce: strings.Repeat("1", 64), State: "missing", Version: "6.0.4+deb13u1", Outcome: "observed", Eligible: &no}, nil
		}
		a, e := store.LatestIncusSetup(ctx, targetID)
		if e != nil || a.Status != "unknown" || a.Digest != target.Review(*p) {
			t.Errorf("missing intent: %+v %v", a, e)
		}
		close(started)
		select {
		case <-finish:
		case <-ctx.Done():
			return incussetup.Report{}, ctx.Err()
		}
		return incussetup.Report{State: "configured", Outcome: "verified", Eligible: &no}, nil
	}}}
	if _, e := h.SetIncusSetup(targets, read); e == nil {
		t.Fatal("read role accepted")
	}
	stop, e := h.SetIncusSetup(targets, token)
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	if send("GET", "", read, "").Code != 401 || send("GET", "", token, "https://other.invalid").Code != 403 {
		t.Fatal("role/origin")
	}
	if send("POST", `{"target_id":"server1","action":"inspect","command":"custom"}`, token, "").Code != 400 {
		t.Fatal("custom input accepted")
	}
	obs := send("POST", `{"target_id":"server1","action":"inspect"}`, token, "")
	var reply struct {
		Digest string `json:"review_digest"`
	}
	if obs.Code != 200 || json.Unmarshal(obs.Body.Bytes(), &reply) != nil || len(reply.Digest) != 64 {
		t.Fatal(obs.Code, obs.Body.String())
	}
	raw := `{"target_id":"server1","action":"apply","confirm_install":true,"review_digest":"` + reply.Digest + `"}`
	if send("POST", strings.Replace(raw, reply.Digest, strings.Repeat("0", 64), 1), token, "").Code != 409 {
		t.Fatal("wrong digest accepted")
	}
	if w := send("POST", raw, token, ""); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	<-started
	if send("POST", raw, token, "").Code != 409 {
		t.Fatal("review replay")
	}
	close(finish)
	until := time.Now().Add(3 * time.Second)
	for {
		a, e := store.LatestIncusSetup(ctx, targetID)
		if e != nil {
			t.Fatal(e)
		}
		if a.Status == "verified" {
			break
		}
		if time.Now().After(until) {
			t.Fatal(a)
		}
		time.Sleep(time.Millisecond)
	}
	if send("POST", raw, token, "").Code != 409 {
		t.Fatal("consumed review replay")
	}
}

func TestIncusSetupUnresolvedTargetHoldsFreshApprovalAfterRestart(t *testing.T) {
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "ledger.db")
	budget := admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}
	config := admission.Config{
		Global:            budget,
		Hosts:             map[string]admission.Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools:             map[string]admission.Pool{"pool-a": {Budget: budget, Hosts: []string{"host-a"}}},
		MaxObservationAge: time.Minute,
	}
	open := func() *admission.SQLiteStore {
		t.Helper()
		store, err := admission.OpenSQLite(db, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		if err := store.InitializeIncusSetup(ctx); err != nil {
			t.Fatal(err)
		}
		return store
	}

	const held, other = "server1", "server2"
	token := strings.Repeat("b", 64)
	path := "/admin/api/v1/incus-setup"
	b := bootstrapFixture(t).Plan
	target := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint}
	peer := target
	if target.Address == "192.0.2.20" {
		peer.Address = "192.0.2.21"
	} else {
		peer.Address = "192.0.2.20"
	}

	eligible := false
	var heldApplies, otherApplies atomic.Int32
	inspectReply := func(nonce string) incussetup.Report {
		return incussetup.Report{Nonce: strings.Repeat(nonce, 64), State: "missing", Version: "6.0.4+deb13u1", Outcome: "observed", Eligible: &eligible}
	}
	var otherInspects int
	start := func(store *admission.SQLiteStore, heldNonce string) (*Handler, func()) {
		t.Helper()
		h, err := New(store, strings.Repeat("a", 64), nil, true)
		if err != nil {
			t.Fatal(err)
		}
		stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{
			held: {Target: target, Execute: func(_ context.Context, prev *incussetup.Report) (incussetup.Report, error) {
				if prev == nil {
					return inspectReply(heldNonce), nil
				}
				heldApplies.Add(1)
				return incussetup.Report{}, incussetup.Err
			}},
			other: {Target: peer, Execute: func(_ context.Context, prev *incussetup.Report) (incussetup.Report, error) {
				if prev == nil {
					otherInspects++
					if otherInspects == 1 {
						return inspectReply("3"), nil
					}
					return inspectReply("4"), nil
				}
				if otherApplies.Add(1) == 1 {
					return incussetup.Report{State: "configured", Outcome: "verified", Eligible: &eligible}, nil
				}
				return incussetup.Report{State: "configured", Outcome: "changed", Eligible: &eligible}, nil
			}},
		}, token)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		return h, stop
	}
	send := func(h *Handler, method, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://127.0.0.1"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	inspect := func(h *Handler, id string) string {
		t.Helper()
		w := send(h, "POST", `{"target_id":"`+id+`","action":"inspect"}`)
		var res struct {
			Digest string `json:"review_digest"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil || len(res.Digest) != 64 {
			t.Fatalf("inspect %s: %d %s", id, w.Code, w.Body)
		}
		return res.Digest
	}
	apply := func(h *Handler, id, digest string) *httptest.ResponseRecorder {
		return send(h, "POST", `{"target_id":"`+id+`","action":"apply","confirm_install":true,"review_digest":"`+digest+`"}`)
	}
	requireAttempt := func(store *admission.SQLiteStore, id, digest, status string) {
		t.Helper()
		until := time.Now().Add(3 * time.Second)
		for {
			got, err := store.LatestIncusSetup(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if got.Target == id && got.Digest == digest && got.Status == status {
				return
			}
			if !time.Now().Before(until) {
				t.Fatalf("want %s/%s/%s, got %+v", id, digest, status, got)
			}
			time.Sleep(time.Millisecond)
		}
	}

	store := open()
	h, stop := start(store, "1")
	first := inspect(h, held)
	if w := apply(h, held, first); w.Code != 202 {
		t.Fatalf("first apply: %d %s", w.Code, w.Body)
	}
	stop() // Wait for the first executor result to be lost to the controller.
	requireAttempt(store, held, first, "unknown")
	if heldApplies.Load() != 1 {
		t.Fatal("fixture did not execute the initial apply exactly once")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store = open()
	h, _ = start(store, "2")
	if w := send(h, "GET", ""); w.Code != 200 || !strings.Contains(w.Body.String(), first) {
		t.Fatalf("held target must still support status reads: %d %s", w.Code, w.Body)
	}
	fresh := inspect(h, held)
	if fresh == first {
		t.Fatal("fixture did not obtain a new approval digest")
	}
	before, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if w := apply(h, held, fresh); w.Code != 409 || !strings.Contains(w.Body.String(), "earlier installation outcome is unknown") {
		t.Fatalf("fresh approval for unresolved target: %d %s", w.Code, w.Body)
	}
	requireAttempt(store, held, first, "unknown")
	after, err := store.Snapshot(ctx)
	if err != nil || heldApplies.Load() != 1 || len(after.Audit) != len(before.Audit) {
		t.Fatalf("refusal dispatched or changed the ledger: attempts %d, audit %d to %d, error %v", heldApplies.Load(), len(before.Audit), len(after.Audit), err)
	}

	unrelated := inspect(h, other)
	if w := apply(h, other, unrelated); w.Code != 202 {
		t.Fatalf("different target refused: %d %s", w.Code, w.Body)
	}
	requireAttempt(store, other, unrelated, "verified")
	next := inspect(h, other)
	if next == unrelated {
		t.Fatal("terminal control did not obtain a fresh approval")
	}
	if w := apply(h, other, next); w.Code != 202 {
		t.Fatalf("known terminal result blocked a newly reviewed attempt: %d %s", w.Code, w.Body)
	}
	requireAttempt(store, other, next, "changed")
	if otherApplies.Load() != 2 || heldApplies.Load() != 1 {
		t.Fatal("executor count does not match the three accepted attempts")
	}
}
