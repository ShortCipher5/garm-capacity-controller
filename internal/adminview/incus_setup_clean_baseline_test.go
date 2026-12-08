package adminview

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func TestPreparedCleanSetupRequiresExactPristineAndRechecksRevocationBeforeIntent(t *testing.T) {
	h, store, _ := fixture(t)
	ctx := context.Background()
	if err := store.InitializeIncusSetup(ctx); err != nil {
		t.Fatal(err)
	}
	b := bootstrapFixture(t).Plan
	der := []byte("fixture public connector")
	leafHash := sha256.Sum256(der)
	target := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint,
		Bootstrap: &incussetup.ConnectorBootstrap{Project: "setup-stock", Listen: "10.1.0.2:8443", Fingerprint: hex.EncodeToString(leafHash[:]), PublicDER: base64.StdEncoding.EncodeToString(der)}}
	token := strings.Repeat("b", 64)
	digest := strings.Repeat("a", 64)
	state := "missing"
	current := false
	receipt := ""
	var checks, applies atomic.Int32
	enrolled := make(chan struct{}, 1)
	config := IncusSetupTarget{Target: target, Profile: "setup-stock", StoragePreflightDriver: "dir",
		Execute: func(_ context.Context, prior *incussetup.Report) (incussetup.Report, error) {
			if prior == nil {
				return incussetup.Report{State: state, Outcome: "observed", Version: "6.0.4", CleanBaselineReceipt: receipt}, nil
			}
			applies.Add(1)
			attempt, err := store.LatestIncusSetup(ctx, "clean-target")
			if err != nil || attempt.Status != "unknown" || attempt.Digest != digest || prior.State != "pristine" {
				t.Errorf("apply did not retain original exact intent: %+v %v", attempt, err)
			}
			return incussetup.Report{State: "configured", Outcome: "verified"}, nil
		},
		CleanBaselineReview: func(r incussetup.Report) string {
			checks.Add(1)
			if current && r.State == "pristine" {
				return digest
			}
			return ""
		},
		EnrollFresh: func(_ context.Context, got string, report incussetup.Report) error {
			if got != digest || report.State != "configured" || report.Outcome != "verified" {
				t.Errorf("unexpected verified enrollment: %s %+v", got, report)
			}
			enrolled <- struct{}{}
			return nil
		},
	}
	invalid := config
	invalid.StoragePreflightDriver = "zfs"
	if _, err := h.SetIncusSetup(map[string]IncusSetupTarget{"clean-target": invalid}, token); err == nil {
		t.Fatal("prepared stock-dir path accepted ZFS intent")
	}
	stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{"clean-target": config}, token)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	send := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://127.0.0.1/admin/api/v1/incus-setup", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if w := send("GET", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"clean_baseline_profile":true`) {
		t.Fatalf("expected safe display flag: %d %s", w.Code, w.Body)
	}
	if w := send("POST", `{"target_id":"clean-target","action":"inspect","clean_baseline_profile":true}`); w.Code != 400 {
		t.Fatal("caller controlled profile accepted")
	}
	inspect := func(want string) {
		t.Helper()
		w := send("POST", `{"target_id":"clean-target","action":"inspect"}`)
		var out struct {
			Digest string `json:"review_digest"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Digest != want || strings.Contains(w.Body.String(), "clean_baseline_receipt") {
			t.Fatalf("unexpected review for %s: %d %s", state, w.Code, w.Body)
		}
	}
	apply := func() *httptest.ResponseRecorder {
		return send("POST", `{"target_id":"clean-target","action":"apply","confirm_install":true,"review_digest":"`+digest+`"}`)
	}
	for _, bad := range []string{"missing", "pristine_missing_dnsmasq", "manual_review", "configured"} {
		state = bad
		inspect("")
	}
	if checks.Load() != 0 {
		t.Fatal("non-pristine state entered the prepared review")
	}
	state = "pristine"
	current = true
	inspect("") // Pristine alone is not an attestation.
	receipt = strings.Repeat("e", 64)
	current = false
	inspect("")
	current = true
	inspect(digest)
	current = false
	if w := send("GET", ""); w.Code != 200 || strings.Contains(w.Body.String(), "awaiting_approval") {
		t.Fatalf("withdrawn clean review still advertised as current: %d %s", w.Code, w.Body)
	}
	if w := apply(); w.Code != 409 || applies.Load() != 0 {
		t.Fatalf("revoked receipt reached dispatcher: %d %s", w.Code, w.Body)
	}
	if _, held, e := store.IncusSetupStatus(ctx, "clean-target"); e != nil || held {
		t.Fatalf("revoked approval consumed installation journal: %t %v", held, e)
	}
	if w := send("POST", `{"target_id":"clean-target","action":"bridge_apply","confirm_install":true,"review_digest":"`+digest+`"}`); w.Code != 409 {
		t.Fatal("direct bridge fallback accepted")
	}
	current = true
	inspect(digest)
	if w := apply(); w.Code != 202 {
		t.Fatalf("approved pristine initialization refused: %d %s", w.Code, w.Body)
	}
	select {
	case <-enrolled:
	case <-time.After(3 * time.Second):
		t.Fatal("verified result did not hand off to the scoped disabled enrollment step")
	}
	if applies.Load() != 1 || apply().Code != 409 {
		t.Fatal("prepared review replayed")
	}
}
