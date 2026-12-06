package adminview

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func TestIncusSetupProjectsExactAdvisoryPreflightUnderOriginalToken(t *testing.T) {
	h, store, readToken := fixture(t)
	if err := store.InitializeIncusSetup(t.Context()); err != nil {
		t.Fatal(err)
	}
	b := bootstrapFixture(t).Plan
	target := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint}
	no, reads := false, 0
	report := incussetup.Report{
		Nonce: strings.Repeat("1", 64), State: "configured", Version: "6.0.4", Outcome: "observed",
		Eligible: &no, Certificate: strings.Repeat("a", 64), RootStorageDriver: "dir", IncusPreflightReason: "configured_preserve",
	}
	token := strings.Repeat("b", 64)
	stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{"server1": {
		Target: target, StoragePreflightDriver: "zfs",
		Execute: func(_ context.Context, previous *incussetup.Report) (incussetup.Report, error) {
			if previous != nil {
				t.Fatal("inspection became a mutation")
			}
			reads++
			return report, nil
		},
	}}, token)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	send := func(cred, data string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://127.0.0.1/admin/api/v1/incus-setup", strings.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+cred)
		h.ServeHTTP(w, r)
		return w
	}
	body := `{"target_id":"server1","action":"inspect"}`
	if w := send(readToken, body); w.Code != 401 || reads != 0 {
		t.Fatalf("ordinary read token saw privileged inventory: %d, %d reads", w.Code, reads)
	}
	if w := send(token, `{"target_id":"server1","action":"inspect","storage_preflight_driver":"dir"}`); w.Code != 400 || reads != 0 {
		t.Fatalf("browser supplied storage intent: %d, %d reads", w.Code, reads)
	}
	w := send(token, body)
	var reply struct {
		Preflight incusSetupPreflight `json:"host_preflight"`
		Digest    string              `json:"review_digest"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reads != 1 || reply.Digest != "" {
		t.Fatalf("no one-shot advisory inspection: %d %s (%d reads)", w.Code, w.Body.String(), reads)
	}
	if reply.Preflight.Incus.State != "configured" || reply.Preflight.Incus.ReasonCode != "configured_preserve" ||
		reply.Preflight.ZFS.State != "wrong_driver" || reply.Preflight.ZFS.ConfiguredDriver != "dir" ||
		reply.Preflight.ZFS.RequestedDriver != "zfs" || reply.Preflight.Monitor.State != "not_requested" {
		t.Fatalf("unsafe or incomplete projection: %+v", reply.Preflight)
	}
}

func TestIncusSetupMissingSourcesDoNotInventInventory(t *testing.T) {
	no := false
	r := incussetup.Report{
		Nonce: strings.Repeat("1", 64), Outcome: "observed", State: "missing", Version: "6.0.4",
		Eligible: &no, IncusPreflightReason: "clean_candidate",
	}
	ctx := t.Context()
	p := projectIncusSetupPreflight(ctx, "server1", IncusSetupTarget{}, r)
	if p.Incus.State != "missing" || p.ZFS.State != "not_requested" || p.Monitor.State != "not_requested" {
		t.Fatalf("empty deployment inventory falsely observed: %+v", p)
	}
	tgt := IncusSetupTarget{
		StoragePreflightDriver: "zfs",
		ObserveMonitor: func(context.Context, string, incussetup.Target, incussetup.Report) incussetup.Tier2MonitorReview {
			return incussetup.Tier2MonitorReview{State: incussetup.Tier2MonitorUnknown, NextAction: "verify_evidence"}
		},
	}
	p = projectIncusSetupPreflight(ctx, "server1", tgt, r)
	if p.ZFS.State != "observation_unavailable" || p.ZFS.ReasonCode != "zfs_inventory_unverified" ||
		p.Monitor.State != "observation_unavailable" {
		t.Fatalf("commissioned but missing evidence inferred absence: %+v", p)
	}
	if row, ok := projectIncusSetupMonitor(incussetup.Tier2MonitorReview{
		State: incussetup.Tier2MonitorInactive, NextAction: "review_start", Activation: incussetup.Tier2MonitorFixedSSH,
	}); ok || row.NextAction != "" {
		t.Fatalf("fixed SSH incorrectly called a service: %+v", row)
	}
}

func TestIncusSetupZFSIntentNeverIssuesOrSpendsStockDirApproval(t *testing.T) {
	for _, state := range []string{"missing", "pristine"} {
		t.Run(state, func(t *testing.T) {
			h, store, _ := fixture(t)
			if err := store.InitializeIncusSetup(t.Context()); err != nil {
				t.Fatal(err)
			}
			b := bootstrapFixture(t).Plan
			target := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint}
			no := false
			report := incussetup.Report{Nonce: strings.Repeat("1", 64), State: state, Version: "6.0.4", Outcome: "observed", Eligible: &no}
			token := strings.Repeat("b", 64)
			stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{"server1": {
				Target: target, StoragePreflightDriver: "zfs",
				Execute: func(_ context.Context, previous *incussetup.Report) (incussetup.Report, error) {
					if previous != nil {
						t.Error("ZFS intent fell back to stock dir")
					}
					return report, nil
				},
			}}, token)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			send := func(data string) *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				r := httptest.NewRequest("POST", "https://127.0.0.1/admin/api/v1/incus-setup", strings.NewReader(data))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Authorization", "Bearer "+token)
				h.ServeHTTP(w, r)
				return w
			}
			w := send(`{"target_id":"server1","action":"inspect"}`)
			var reply struct {
				Preflight incusSetupPreflight `json:"host_preflight"`
				Digest    string              `json:"review_digest"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Digest != "" ||
				!reply.Preflight.StockDirApplyWithheld || reply.Preflight.ZFS.NextAction != "review_zfs_without_stock_dir" {
				t.Fatalf("stock approval not withheld: %d %s", w.Code, w.Body.String())
			}
			digest := target.Review(report)
			h.incusSetup.mu.Lock()
			h.incusSetup.reviews["server1"] = setupReview{report, digest, time.Now().Add(time.Minute)}
			h.incusSetup.mu.Unlock()
			w = send(`{"target_id":"server1","action":"apply","confirm_install":true,"review_digest":"` + digest + `"}`)
			if w.Code != 409 || !strings.Contains(w.Body.String(), "stock dir setup is withheld") {
				t.Fatalf("cached stock approval not refused: %d %s", w.Code, w.Body.String())
			}
			attempt, held, err := store.IncusSetupStatus(t.Context(), "server1")
			if err != nil || held || attempt.Status != "" {
				t.Fatalf("blocked fallback created intent: %+v %t %v", attempt, held, err)
			}
		})
	}
}
