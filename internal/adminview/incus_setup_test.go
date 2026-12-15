package adminview

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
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
	var pins struct {
		Targets []struct {
			Revision    string `json:"target_revision"`
			Fingerprint string `json:"host_key_fingerprint"`
		} `json:"targets"`
	}
	if e := json.Unmarshal(send("GET", "", token, "").Body.Bytes(), &pins); e != nil || len(pins.Targets) != 1 || len(pins.Targets[0].Revision) != 64 || !strings.HasPrefix(pins.Targets[0].Fingerprint, "SHA256:") {
		t.Fatal("missing target pins", e)
	}
	changed := targets[targetID]
	changed.Profile = "another-connector"
	if send("POST", `{"target_id":"server1","action":"inspect","target_revision":"`+setupTargetRevision(targetID, changed)+`"}`, token, "").Code != http.StatusPreconditionFailed {
		t.Fatal("stale target accepted")
	}
	obs := send("POST", `{"target_id":"server1","action":"inspect","target_revision":"`+pins.Targets[0].Revision+`"}`, token, "")
	var reply struct {
		Digest   string             `json:"review_digest"`
		Workflow incusSetupWorkflow `json:"workflow"`
	}
	if obs.Code != 200 || json.Unmarshal(obs.Body.Bytes(), &reply) != nil || len(reply.Digest) != 64 {
		t.Fatal(obs.Code, obs.Body.String())
	}
	if reply.Workflow.Verify.State != "verified" || reply.Workflow.Prerequisites.State != "awaiting_approval" ||
		reply.Workflow.Enrollment.State != "not_configured" || reply.Workflow.Linkage.State != "not_configured" {
		t.Fatalf("inspect should report only its authorized scope: %+v", reply.Workflow)
	}
	raw := `{"target_id":"server1","action":"apply","confirm_install":true,"review_digest":"` + reply.Digest + `"}`
	if send("POST", strings.Replace(raw, reply.Digest, strings.Repeat("0", 64), 1), token, "").Code != 409 {
		t.Fatal("wrong digest accepted")
	}
	if w := send("POST", raw, token, ""); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	<-started
	var listing struct {
		Targets []struct {
			Progress setupPhase                    `json:"progress"`
			Workflow incusSetupWorkflow            `json:"workflow"`
			Recent   []admission.IncusSetupAttempt `json:"recent_attempts"`
		} `json:"targets"`
	}
	w := send("GET", "", token, "")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil || len(listing.Targets) != 1 ||
		listing.Targets[0].Workflow.Prerequisites.State != "pending" || listing.Targets[0].Progress.Step != "applying_recipe" || listing.Targets[0].Progress.Digest != reply.Digest || listing.Targets[0].Progress.Since.IsZero() {
		t.Fatalf("expected approved operation to be visibly pending: %d %s", w.Code, w.Body.String())
	}
	if got := listing.Targets[0].Recent; len(got) != 1 || got[0] != (admission.IncusSetupAttempt{Target: targetID, Digest: reply.Digest, Status: "unknown"}) {
		t.Fatalf("unexpected setup journal: %+v", got)
	}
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

	type targetStatus struct {
		ID          string                      `json:"target_id"`
		Hold        *bool                       `json:"unresolved_installation_hold"`
		Running     bool                        `json:"running"`
		LastAttempt admission.IncusSetupAttempt `json:"last_attempt"`
	}
	status := func(h *Handler, id string) targetStatus {
		t.Helper()
		w := send(h, "GET", "")
		var res struct {
			Targets []targetStatus `json:"targets"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil {
			t.Fatalf("setup status: %d %s", w.Code, w.Body)
		}
		for _, target := range res.Targets {
			if target.ID == id && target.Hold != nil {
				return target
			}
		}
		t.Fatalf("status omitted target or hold for %s: %s", id, w.Body)
		return targetStatus{}
	}
	code := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		var reply struct {
			Code string `json:"code"`
		}
		if json.Unmarshal(w.Body.Bytes(), &reply) != nil {
			t.Fatalf("invalid setup response: %s", w.Body)
		}
		return reply.Code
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

	// Recreate a history that could be written by older controllers: a later
	// terminal attempt did not settle this target's original unknown row.
	legacyDigest := strings.Repeat("9", 64)
	legacy, err := sql.Open("sqlite3", db)
	if err != nil {
		t.Fatal(err)
	}
	_, insertErr := legacy.ExecContext(ctx, "INSERT INTO incus_setup_v1(target,digest,status) VALUES(?,?,'verified')", held, legacyDigest)
	closeErr := legacy.Close()
	if insertErr != nil || closeErr != nil {
		t.Fatalf("legacy history fixture: %v, %v", insertErr, closeErr)
	}

	store = open()
	h, _ = start(store, "2")
	latest := admission.IncusSetupAttempt{Target: held, Digest: legacyDigest, Status: "verified"}
	if got := status(h, held); !*got.Hold || got.LastAttempt != latest || got.Running {
		t.Fatalf("status must show the latest terminal row and the older hold: %+v", got)
	}
	if got := status(h, other); *got.Hold || got.LastAttempt != (admission.IncusSetupAttempt{}) {
		t.Fatalf("different target should have no attempt or hold: %+v", got)
	}
	w := send(h, "POST", `{"target_id":"`+held+`","action":"inspect"}`)
	var diagnostic struct {
		Digest string            `json:"review_digest"`
		Hold   bool              `json:"unresolved_installation_hold"`
		Report incussetup.Report `json:"report"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &diagnostic) != nil || diagnostic.Digest != "" ||
		!diagnostic.Hold || diagnostic.Report.Outcome != "observed" || diagnostic.Report.State != "missing" {
		t.Fatalf("restart hold must permit diagnosis without granting review: %d %s", w.Code, w.Body)
	}
	before, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if w := apply(h, held, strings.Repeat("0", 64)); w.Code != 409 || code(w) != "" {
		t.Fatalf("wrong digest must not be reported as a definite hold: %d %s", w.Code, w.Body)
	}
	if w := apply(h, held, first); w.Code != 409 || code(w) != "" {
		t.Fatalf("previous approval must not survive restart: %d %s", w.Code, w.Body)
	}
	requireAttempt(store, held, legacyDigest, "verified")
	if got := status(h, held); !*got.Hold || got.LastAttempt != latest {
		t.Fatalf("inspection or blocked apply changed the durable status: %+v", got)
	}
	after, err := store.Snapshot(ctx)
	if err != nil || heldApplies.Load() != 1 || len(after.Audit) != len(before.Audit) {
		t.Fatalf("refusal dispatched or changed the ledger: attempts %d, audit %d to %d, error %v", heldApplies.Load(), len(before.Audit), len(after.Audit), err)
	}

	unrelated := inspect(h, other)
	if w := apply(h, other, unrelated); w.Code != 202 || code(w) != "" {
		t.Fatalf("different target refused or mislabeled: %d %s", w.Code, w.Body)
	}
	requireAttempt(store, other, unrelated, "verified")
	until := time.Now().Add(3 * time.Second)
	for {
		got := status(h, other)
		if *got.Hold {
			t.Fatal("known terminal outcome still has a hold")
		}
		if !got.Running {
			break
		}
		if !time.Now().Before(until) {
			t.Fatal("first unrelated attempt did not finish")
		}
		time.Sleep(time.Millisecond)
	}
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

func TestIncusSetupInspectionFencesConnectorHandoffOnDurableHold(t *testing.T) {
	for _, tc := range []struct {
		name      string
		before    bool
		inProbe   bool
		journal   bool
		wantRoute string
		wantProbe int
	}{
		{"current target", false, false, true, "authenticated_same_daemon", 1},
		{"known hold", true, false, true, "not_checked", 0},
		{"hold during connector probe", false, true, true, "unavailable_or_mismatch", 1},
		{"journal unavailable", false, false, false, "not_checked", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store, _ := fixture(t)
			const id = "server1"
			if tc.journal {
				if err := store.InitializeIncusSetup(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			markHeld := func(ctx context.Context) {
				t.Helper()
				if err := store.BeginIncusSetup(ctx, id, strings.Repeat("c", 64)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.before {
				markHeld(t.Context())
			}
			calls := 0
			b := bootstrapFixture(t).Plan
			target := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint}
			cert := strings.Repeat("1", 64)
			const version = "6.0.4"
			eligible := false
			token := strings.Repeat("b", 64)
			stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{
				id: {
					Target: target, Profile: "connector-1",
					Execute: func(_ context.Context, prev *incussetup.Report) (incussetup.Report, error) {
						if prev != nil {
							t.Fatal("external mutation from inspection")
						}
						return incussetup.Report{State: "configured", Outcome: "observed", Certificate: cert, Version: version, Eligible: &eligible}, nil
					},
					VerifyRoute: func(ctx context.Context, gotCert, gotVersion string) bool {
						calls++
						if gotCert != cert || gotVersion != version {
							t.Fatal("verify did not receive the exact host inspection")
						}
						if tc.inProbe {
							markHeld(ctx)
						}
						return true
					},
				},
			}, token)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			w := incusSetupHoldRequest(h, token, `{"target_id":"server1","action":"inspect"}`)
			var got struct {
				Route  string            `json:"connector_route"`
				Digest string            `json:"review_digest"`
				Hold   bool              `json:"unresolved_installation_hold"`
				Report incussetup.Report `json:"report"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Route != tc.wantRoute ||
				got.Hold != (tc.before || tc.inProbe) || got.Digest != "" || got.Report.State != "configured" || calls != tc.wantProbe {
				t.Fatalf("unexpected diagnostic and handoff: code %d, response %s, verify calls %d", w.Code, w.Body, calls)
			}
		})
	}
}

func TestIncusSetupApplyRechecksHoldAfterInspect(t *testing.T) {
	h, store, _ := fixture(t)
	if err := store.InitializeIncusSetup(t.Context()); err != nil {
		t.Fatal(err)
	}
	b := bootstrapFixture(t).Plan
	target := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint}
	eligible := false
	var applied atomic.Bool
	token := strings.Repeat("b", 64)
	stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{
		"server1": {Target: target, Execute: func(_ context.Context, prev *incussetup.Report) (incussetup.Report, error) {
			if prev != nil {
				applied.Store(true)
			}
			return incussetup.Report{State: "missing", Outcome: "observed", Nonce: strings.Repeat("1", 64), Eligible: &eligible}, nil
		}},
	}, token)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	obs := incusSetupHoldRequest(h, token, `{"target_id":"server1","action":"inspect"}`)
	var review struct {
		Digest string `json:"review_digest"`
	}
	if obs.Code != 200 || json.Unmarshal(obs.Body.Bytes(), &review) != nil || len(review.Digest) != 64 {
		t.Fatalf("expected a valid review before the hold: %d %s", obs.Code, obs.Body)
	}
	if err := store.BeginIncusSetup(t.Context(), "server1", strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
	apply := incusSetupHoldRequest(h, token, `{"target_id":"server1","action":"apply","confirm_install":true,"review_digest":"`+review.Digest+`"}`)
	stop() // Do not infer an absent execution from a still-running goroutine.
	var response struct {
		Code string `json:"code"`
	}
	if apply.Code != 409 || json.Unmarshal(apply.Body.Bytes(), &response) != nil ||
		response.Code != incusSetupUnresolvedHoldCode || applied.Load() {
		t.Fatalf("apply did not preserve the newly established hold: %d %s", apply.Code, apply.Body)
	}
}

func incusSetupHoldRequest(h *Handler, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://127.0.0.1/admin/api/v1/incus-setup", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestIncusSetupOptionalInspectionRemainsReadOnlyWithoutQualifiedReview(t *testing.T) {
	h, store, _ := fixture(t)
	if err := store.InitializeIncusSetup(t.Context()); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("b", 64)
	b := bootstrapFixture(t).Plan
	target := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint}
	no := false
	inspects, executes := 0, 0
	stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{"server1": {Target: target,
		Execute: func(context.Context, *incussetup.Report) (incussetup.Report, error) {
			executes++
			return incussetup.Report{}, nil
		},
		Inspect: func(ctx context.Context) (incussetup.Report, incussetup.BridgeDependencyReview, error) {
			inspects++
			return incussetup.Report{State: "pristine_missing_dnsmasq", Outcome: "observed", Eligible: &no,
					BridgeAPTHint: &incussetup.BridgeAPTHint{Status: "unverified_local_candidate", Version: "9.9", Architecture: "amd64"}},
				incussetup.BridgeDependencyReview{}, nil
		},
	}}, token)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	send := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "https://127.0.0.1/admin/api/v1/incus-setup", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	res := send(`{"target_id":"server1","action":"inspect"}`)
	var reply map[string]json.RawMessage
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &reply) != nil || reply["bridge_dependency_preview"] != nil ||
		string(reply["review_digest"]) != `""` || !strings.Contains(string(reply["report"]), "unverified_local_candidate") ||
		inspects != 1 || executes != 0 || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("no-review inspection changed authority or repeated read: %d %s", res.Code, res.Body.String())
	}
	if send(`{"target_id":"server1","action":"inspect","bridge_dependency_preview":{}}`).Code != 400 ||
		send(`{"target_id":"server1","action":"apply","review_digest":"fake","confirm_install":true}`).Code != 409 ||
		inspects != 1 || executes != 0 {
		t.Fatal("request supplied bridge authority or invoked a write")
	}
}

func TestPreparedSetupRecoveryOnlySettlesTheExactPendingAttempt(t *testing.T) {
	h, store, _ := fixture(t)
	ctx := t.Context()
	if err := store.InitializeIncusSetup(ctx); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("1", 64)
	if err := store.BeginIncusSetup(ctx, "server1", digest); err != nil {
		t.Fatal(err)
	}
	b := bootstrapFixture(t).Plan
	target := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint}
	var verified bool
	calls := 0
	token := strings.Repeat("b", 64)
	stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{"server1": {
		Target: target,
		Execute: func(context.Context, *incussetup.Report) (incussetup.Report, error) {
			t.Fatal("receipt recovery dispatched the setup recipe")
			return incussetup.Report{}, nil
		},
		RecoverCompletedSetup: func(ctx context.Context, attempt string) error {
			calls++
			if attempt != digest {
				t.Fatalf("recovery retargeted the pending attempt: %s", attempt)
			}
			if !verified {
				return admission.ErrIncusSetupPending
			}
			return store.FinishIncusSetup(ctx, "server1", attempt, "verified")
		},
	}}, token)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	send := func(extra string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://127.0.0.1/admin/api/v1/incus-setup",
			strings.NewReader(`{"target_id":"server1","action":"recover_completed_setup"`+extra+`}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://127.0.0.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if out := send(`,"review_digest":"` + strings.Repeat("2", 64) + `"`); out.Code != http.StatusConflict || calls != 0 {
		t.Fatalf("caller-selected receipt reached recovery: %d, %d", out.Code, calls)
	}
	if out := send(""); out.Code != http.StatusConflict || calls != 1 {
		t.Fatalf("incomplete result cleared the hold: %d, %s", out.Code, out.Body)
	}
	verified = true
	if out := send(""); out.Code != http.StatusOK || !strings.Contains(out.Body.String(), `"unresolved_installation_hold":false`) || calls != 2 {
		t.Fatalf("exact completed receipt did not settle: %d, %s", out.Code, out.Body)
	}
	if out := send(""); out.Code != http.StatusConflict || calls != 2 {
		t.Fatalf("settled setup repeated recovery: %d, %d", out.Code, calls)
	}
}

func TestIncusSetupJournalBoundedAndTargetScoped(t *testing.T) {
	_, store, _ := fixture(t)
	ctx := t.Context()
	if err := store.InitializeIncusSetup(ctx); err != nil {
		t.Fatal(err)
	}
	for _, char := range "0123456789" {
		digest := strings.Repeat(string(char), 64)
		if err := store.BeginIncusSetup(ctx, "server1", digest); err != nil {
			t.Fatal(err)
		}
		if char != '9' {
			if err := store.FinishIncusSetup(ctx, "server1", digest, "changed"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := store.BeginIncusSetup(ctx, "server2", strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	attempts, held, err := store.IncusSetupJournal(ctx, "server1")
	if err != nil || !held || len(attempts) != 8 {
		t.Fatalf("attempts=%v held=%t err=%v", attempts, held, err)
	}
	for i, char := range "98765432" {
		if attempts[i].Target != "server1" || attempts[i].Digest != strings.Repeat(string(char), 64) {
			t.Fatalf("unexpected attempt %d: %+v", i, attempts[i])
		}
	}
}
