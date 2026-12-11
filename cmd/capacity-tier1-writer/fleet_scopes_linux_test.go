//go:build linux

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func reconcileFleetScopeFixture(t *testing.T, s *admission.SQLiteStore) {
	t.Helper()
	fence, err := s.BeginReconciliation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteReconciliation(t.Context(), fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}}}); err != nil {
		t.Fatal(err)
	}
}
func TestEnableCommissionedPoolRequiresCurrentScopeAndReplaysOriginalReceipt(t *testing.T) {
	pki := newCLITestPKI(t)
	ctx := t.Context()
	db, id, _, _, _, writerTLS, operator := setupActivatedCLIWithPoolLimit(t, pki, 0)
	srv, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{Database: db, IdentityFile: id, ServerTLS: writerTLS})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	store := srv.Store()
	reconcileFleetScopeFixture(t, store)
	act, auth, err := store.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, write := strings.Repeat("a", 64), strings.Repeat("b", 64)
	ui, err := adminview.New(store, read, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	ui.SetFleetPolicyGeneration(auth.Generation)
	handler := &fleetPolicyHandler{store: store, generation: auth.Generation, operatorLeaf: act.Spec.OperatorClientLeaf, tokenHash: sha256.Sum256([]byte("Bearer " + write))}
	mux := http.NewServeMux()
	mux.Handle("/admin/api/v1/fleet-policy", handler)
	mux.Handle("/admin/api/v1/fleet-policy/receipts/", handler)
	mux.Handle("/", ui)
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = srv.TLSConfig()
	ts.TLS.ClientAuth = tls.VerifyClientCertIfGiven
	ts.StartTLS()
	defer ts.Close()
	trust, err := securefiles.LoadTLS(operator)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: trust}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	call := func(path, method, token string, v any, want int, out any) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", ts.URL)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s %s status %d, want %d", method, path, resp.StatusCode, want)
		}
		if out != nil {
			if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
				t.Fatal(err)
			}
		}
	}
	var view admission.FleetScopes
	call("/admin/api/v1/fleet-scopes", "GET", read, nil, 200, &view)
	if len(view.Scopes) != 1 || view.Scopes[0].Status != "ready_to_enable" || view.Scopes[0].MaxRunners != 1 {
		t.Fatal(view)
	}
	row := view.Scopes[0]
	change := admission.FleetScopeChange{Host: row.Host, GroupID: row.GroupID, PoolID: row.PoolID, RepositoryID: row.RepositoryID, Revision: view.Revision, MaxRunners: 1, Review: row.Review, Reason: "scheduled additional commissioned pool"}
	envelope := func(id string, c admission.FleetScopeChange) any {
		return map[string]any{"operation_id": strings.Repeat(id, 64), "generation": auth.Generation, "scope_change": c}
	}
	path := "/admin/api/v1/fleet-policy"
	foreign := change
	foreign.PoolID = change.RepositoryID
	call(path, "POST", write, envelope("1", foreign), 422, nil)
	bad := change
	bad.Review = strings.Repeat("4", 64)
	call(path, "POST", write, envelope("2", bad), 409, nil)
	high := change
	high.MaxRunners = 2
	call(path, "POST", write, envelope("3", high), 422, nil)
	var first, again tier1writer.MutationReceipt
	call(path, "POST", write, envelope("5", change), 200, &first)
	call(path, "POST", write, envelope("5", change), 200, &again)
	if !again.Replayed || first.AuditSequence != again.AuditSequence || again.AuditSequence <= 0 {
		t.Fatal(first, again)
	}
	var receipt admission.FleetPolicyReceipt
	call(path+"/receipts/"+first.OperationID, "GET", write, nil, 200, &receipt)
	if receipt.Kind != "enable_commissioned_pool" || receipt.AuditSequence != first.AuditSequence {
		t.Fatal(receipt)
	}
	call("/admin/api/v1/fleet-scopes", "GET", read, nil, 200, &view)
	if view.Scopes[0].Status != "placements_enabled" || view.Scopes[0].PoolLimit != 1 || view.Scopes[0].RepositoryLimit != 1 || view.Scopes[0].Review == row.Review {
		t.Fatal(view)
	}
	call(path, "POST", write, envelope("6", change), 409, nil)
}
