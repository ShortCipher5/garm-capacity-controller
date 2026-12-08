package adminview

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestAdminHostLifecycleEndpointAndPolicyDecommission(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), admission.Config{
		Global: admission.Resources{CPU: 16000, RAM: 32768, Runners: 8},
		Hosts: map[string]admission.Host{
			"srv-a": {Budget: admission.Resources{CPU: 8000, RAM: 16384, Runners: 4}, Mode: "disabled", Healthy: true, ObservedAt: now},
			"srv-b": {Budget: admission.Resources{CPU: 8000, RAM: 16384, Runners: 4}, Mode: "disabled", Healthy: true, ObservedAt: now},
		},
		Pools:             map[string]admission.Pool{"pool-1": {Budget: admission.Resources{CPU: 8000, RAM: 16384, Runners: 4}, Hosts: []string{"srv-a"}}},
		MaxObservationAge: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer store.Close()

	readTok := strings.Repeat("1", 64)
	writeTok := strings.Repeat("2", 64)
	h, err := New(store, readTok, nil, false)
	if err != nil {
		t.Fatalf("New handler: %v", err)
	}
	if err := h.EnableManagement(writeTok); err != nil {
		t.Fatalf("EnableManagement: %v", err)
	}

	// 1. Read-only lifecycle endpoint requires read token and returns blockers for srv-a (linked to pool-1).
	req := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/hosts/srv-a/lifecycle", nil)
	req.Header.Set("Authorization", "Bearer "+readTok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET lifecycle srv-a status=%d body=%s", rec.Code, rec.Body.String())
	}
	var lifeA admission.HostLifecycleSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &lifeA); err != nil {
		t.Fatalf("decode lifecycle: %v", err)
	}
	if lifeA.DecommissionReady || len(lifeA.Pools) != 1 || lifeA.Pools[0] != "pool-1" {
		t.Fatalf("expected srv-a blocked by pool-1, got %+v", lifeA)
	}

	// 2. Edit metadata on srv-b via POST /admin/api/v1/policy.
	snap, _ := store.ReadSnapshot(req.Context())
	metaBody, _ := json.Marshal(admission.PolicyChange{
		Revision: admission.PolicyRevision(snap.Config),
		Action:   "host_metadata",
		Target:   "srv-b",
		Metadata: &admission.HostMetadata{Label: "Rack 7", Notes: "Staging", EligibleGroups: []string{"linux-small"}},
		Reason:   "label staging host",
	})
	postPolicy := func(body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://127.0.0.1/admin/api/v1/policy", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+writeTok)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := postPolicy(metaBody); w.Code != http.StatusOK {
		t.Fatalf("POST host_metadata status=%d body=%s", w.Code, w.Body.String())
	}

	// Verify overview exposes metadata cleanly.
	ovReq := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/overview", nil)
	ovReq.Header.Set("Authorization", "Bearer "+readTok)
	ovRec := httptest.NewRecorder()
	h.ServeHTTP(ovRec, ovReq)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("GET overview status=%d", ovRec.Code)
	}
	var ov Overview
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	foundMeta := false
	for _, host := range ov.Hosts {
		if host.ID == "srv-b" && host.Metadata != nil && host.Metadata.Label == "Rack 7" {
			foundMeta = true
		}
	}
	if !foundMeta {
		t.Fatalf("overview did not include srv-b metadata: %+v", ov.Hosts)
	}

	// 3. Decommission blocked on srv-a (422) because pool-1 references it.
	blockBody, _ := json.Marshal(admission.PolicyChange{
		Revision: ov.PolicyRevision,
		Action:   "host_decommission",
		Target:   "srv-a",
		Reason:   "attempt blocked decommission",
	})
	if w := postPolicy(blockBody); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on blocked decommission, got %d body=%s", w.Code, w.Body.String())
	}

	// 4. Decommission succeeds on srv-b (200) since it is disabled, unlinked, and has zero charges.
	okBody, _ := json.Marshal(admission.PolicyChange{
		Revision: ov.PolicyRevision,
		Action:   "host_decommission",
		Target:   "srv-b",
		Reason:   "retire unlinked staging host",
	})
	if w := postPolicy(okBody); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on clean decommission, got %d body=%s", w.Code, w.Body.String())
	}

	// Lifecycle endpoint now returns 404 for decommissioned srv-b.
	reqGone := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/hosts/srv-b/lifecycle", nil)
	reqGone.Header.Set("Authorization", "Bearer "+readTok)
	recGone := httptest.NewRecorder()
	h.ServeHTTP(recGone, reqGone)
	if recGone.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after decommission, got %d", recGone.Code)
	}
}
