//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestFleetConsoleActivePolicyOverTLS(t *testing.T) {
	ctx := context.Background()
	pki := newCLITestPKI(t)
	db, ident, _, _, _, writerTLS, operatorFiles := setupActivatedCLILedger(t, pki)
	srv, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{Database: db, IdentityFile: ident, ServerTLS: writerTLS})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	act, authority, err := srv.Store().LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, write := strings.Repeat("a", 64), strings.Repeat("b", 64)
	handler, err := adminview.New(srv.Store(), read, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	handler.SetFleetPolicyGeneration(authority.Generation)
	mux := http.NewServeMux()
	mutations := &fleetPolicyHandler{store: srv.Store(), generation: authority.Generation, operatorLeaf: act.Spec.OperatorClientLeaf, tokenHash: sha256.Sum256([]byte("Bearer " + write))}
	mux.Handle("/admin/api/v1/fleet-policy", mutations)
	mux.Handle("/admin/api/v1/fleet-policy/receipts/", mutations)
	mux.Handle("/", readOnlyFleetDashboard(handler, read, func(ctx context.Context) bool {
		_, current, err := srv.Store().LookupTier1Activation(ctx)
		return err == nil && current.Generation == authority.Generation && current.Status == "active"
	}))
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = srv.TLSConfig()
	ts.TLS.ClientAuth = tls.VerifyClientCertIfGiven
	ts.StartTLS()
	defer ts.Close()
	op, err := securefiles.LoadTLS(operatorFiles)
	if err != nil {
		t.Fatal(err)
	}
	client := func(config *tls.Config) *http.Client {
		transport := &http.Transport{TLSClientConfig: config}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport}
	}
	operator := client(op)
	reader := client(&tls.Config{RootCAs: pki.roots, MinVersion: tls.VersionTLS13})
	send := func(c *http.Client, method, path, token, origin string, body []byte, want int) []byte {
		t.Helper()
		r, err := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		resp, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s got %d %s, want %d (%v)", method, path, resp.StatusCode, data, want, err)
		}
		return data
	}
	var overview adminview.Overview
	if err := json.Unmarshal(send(reader, "GET", "/admin/api/v1/overview", read, ts.URL, nil, 200), &overview); err != nil || overview.FleetPolicyGeneration != 1 || overview.ManagementEnabled {
		t.Fatalf("overview %+v %v", overview, err)
	}
	body := []byte(`{"generation":1,"operation_id":"` + strings.Repeat("1", 64) + `","profile":{"action":"upsert","name":"medium","cpu_millis":2000,"ram_mib":4096,"disk_mib":2048}}`)
	const endpoint = "/admin/api/v1/fleet-policy"
	send(reader, "POST", endpoint, write, ts.URL, body, 403)
	send(operator, "POST", endpoint, read, ts.URL, body, 401)
	send(operator, "POST", endpoint, write, "https://untrusted.invalid", body, 403)
	raw := send(operator, "POST", endpoint, write, ts.URL, body, 200)
	var receipt tier1writer.MutationReceipt
	if json.Unmarshal(raw, &receipt) != nil || receipt.Replayed || receipt.AuditSequence < 1 {
		t.Fatalf("first receipt %s", raw)
	}
	var original admission.FleetPolicyReceipt
	url := endpoint + "/receipts/" + receipt.OperationID
	if err := json.Unmarshal(send(operator, "GET", url, write, ts.URL, nil, 200), &original); err != nil || original.OperationID != receipt.OperationID || original.AuditSequence != receipt.AuditSequence || original.Kind != "mutate_size_profile" {
		t.Fatalf("invalid original receipt %+v %v", original, err)
	}
	send(reader, "GET", url, write, ts.URL, nil, 403)
	seq := receipt.AuditSequence
	raw = send(operator, "POST", endpoint, write, ts.URL, body, 200)
	if json.Unmarshal(raw, &receipt) != nil || !receipt.Replayed || receipt.AuditSequence != seq {
		t.Fatalf("replay %s", raw)
	}
	var profiles struct {
		Profiles []admission.Profile `json:"profiles"`
	}
	if err := json.Unmarshal(send(reader, "GET", "/admin/api/v1/profiles", read, ts.URL, nil, 200), &profiles); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range profiles.Profiles {
		if p.Name == "medium" && p.CPUMillis == 2000 {
			found = true
		}
	}
	if !found {
		t.Fatalf("managed profile missing: %+v", profiles)
	}
	send(operator, "POST", endpoint, write, ts.URL, bytes.Replace(body, []byte("2000"), []byte("3000"), 1), 409)
	send(operator, "POST", endpoint, write, ts.URL, bytes.Replace(body, []byte(`"generation":1`), []byte(`"generation":2`), 1), 409)
}

func TestWriterFleetConfigStrictWire(t *testing.T) {
	var cfg writerServeConfig
	raw := `{"fleet_dashboard":{"listener":{"listen":"127.0.0.1:9044","token_file":"/private/read","assets":"/www","tls":{"certificate":"/private/cert","key":"/private/key","ca":"/private/ca"}},"write_token_file":"/private/write"}}`
	if err := gatewayrpc.Decode(strings.NewReader(raw), &cfg); err != nil || cfg.FleetDashboard == nil || !cfg.FleetDashboard.Listener.valid() {
		t.Fatalf("fleet config rejected: %v", err)
	}
}
