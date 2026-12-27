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
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestFleetConsoleActivePolicyOverTLS(t *testing.T) {
	ctx := context.Background()
	pki := newCLITestPKI(t)
	var recipe adminview.BrokerProfileRecipe
	db, ident, _, _, _, writerTLS, operatorFiles := setupActivatedCLILedger(t, pki, &recipe)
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
	if err := handler.SetBrokerProfileRecipes([]adminview.BrokerProfileRecipe{recipe}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mutations := &fleetPolicyHandler{remap: handler.RemapActivePoolProfile, store: srv.Store(), generation: authority.Generation, operatorLeaf: act.Spec.OperatorClientLeaf, tokenHash: sha256.Sum256([]byte("Bearer " + write))}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	monitor, err := adminview.OpenIncidents(adminview.IncidentConfig{Directory: dir, FreePercent: 10, QueueSeconds: 300}, "test")
	if err != nil {
		t.Fatal(err)
	}
	handler.SetIncidents(monitor)
	mutations.current = func(context.Context) bool { return true }
	mutations.incidents = monitor
	watch, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan struct{})
	go func() { defer close(done); handler.WatchIncidents(watch, mutations.current) }()
	deadline := time.Now().Add(10 * time.Second)
	for monitor.Report().Revision == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond * 10)
	}
	stop()
	<-done
	if monitor.Report().Revision != 1 {
		t.Fatal("background pass missing")
	}
	mux.Handle("/admin/api/v1/incident-action", mutations)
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
	const incident = "/admin/api/v1/incident-action"
	if overview.Incidents == nil || overview.Incidents.Revision != 1 {
		t.Fatal("missing journal")
	}
	action, _ := json.Marshal(adminview.IncidentAction{Generation: 1, ID: 1, Revision: 1, Handoff: "review inventory", MuteMinutes: 5})
	send(reader, "POST", incident, write, ts.URL, action, 403)
	send(operator, "POST", incident, read, ts.URL, action, 401)
	send(operator, "POST", incident, write, "https://untrusted.invalid", action, 403)
	if len(overview.Incidents.Rows) > 0 {
		send(operator, "POST", incident, write, ts.URL, action, 204)
		if monitor.Report().Rows[0].Ack != "review inventory" {
			t.Fatal("missing handoff")
		}
	}
	send(operator, "POST", incident, write, ts.URL, action, 409)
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
	const mappingsURL = "/admin/api/v1/broker-profiles"
	var mappings struct {
		Writes  bool `json:"writes_enabled"`
		Recipes []struct {
			ID, Pool, Revision string
			AllowedSizes       map[string]admission.Resources `json:"allowed_sizes"`
		}
		Profiles []struct {
			Sequence int64
			Pool     string
		}
	}
	if err := json.Unmarshal(send(reader, "GET", mappingsURL, read, ts.URL, nil, 200), &mappings); err != nil || !mappings.Writes || len(mappings.Recipes) != 1 || len(mappings.Profiles) != 1 || !reflect.DeepEqual(mappings.Recipes[0].AllowedSizes, recipe.AllowedSizes) {
		t.Fatalf("commissioned sizes: %+v, %v", mappings, err)
	}
	oldProfiles, err := srv.Store().CurrentBrokerPoolProfiles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pool := recipe.Request.Authority.PoolID
	old := oldProfiles[pool]
	selection := adminview.BrokerProfileSelection{RecipeRevision: mappings.Recipes[0].Revision, Recipe: recipe.ID, Size: "medium", Previous: old.Sequence, Resources: recipe.AllowedSizes["medium"]}
	request := func(id string, sel adminview.BrokerProfileSelection) []byte {
		b, e := json.Marshal(map[string]any{"generation": authority.Generation, "operation_id": id, "pool_mapping": sel})
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	id := strings.Repeat("4", 64)
	save := request(id, selection)
	send(reader, "POST", endpoint, write, ts.URL, save, 403)
	send(operator, "POST", mappingsURL, write, ts.URL, save, 405)
	wrong := selection
	wrong.Resources.Disk++
	send(operator, "POST", endpoint, write, ts.URL, request(id, wrong), 422)
	wrong = selection
	wrong.RecipeRevision = strings.Repeat("0", 64)
	send(operator, "POST", endpoint, write, ts.URL, request(id, wrong), 409)
	reconcile := func(resources []admission.InventoryResource) {
		t.Helper()
		fence, err := srv.Store().BeginReconciliation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = srv.Store().CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}}, Resources: resources}); err != nil {
			t.Fatal(err)
		}
	}
	reconcile(nil)
	// Exercise the authority checks even when an authenticated operator supplies
	// a private recipe whose immutable inputs drifted from original enrollment.
	observed, err := stockidentity.Observe(ctx, recipe.Transport)
	if err != nil {
		t.Fatal(err)
	}
	env := admission.Tier1WriterEnvelope{Generation: authority.Generation, Role: admission.Tier1RoleOperator, CallerFingerprint: act.Spec.OperatorClientLeaf, OperationID: id, RequestDigest: selection.RecipeRevision}
	valid := recipe.Request
	valid.ExpectedResources, valid.SizeProfile, valid.ExpectedProfileSequence = selection.Resources, selection.Size, selection.Previous
	for _, change := range []func(*admission.BrokerPoolProfileRequest){
		func(r *admission.BrokerPoolProfileRequest) { r.Authority.ClientFingerprint = strings.Repeat("0", 64) },
		func(r *admission.BrokerPoolProfileRequest) { r.SourceIdentity = strings.Repeat("a", 64) },
		func(r *admission.BrokerPoolProfileRequest) { r.Execution.Profiles = []string{"other"} },
		func(r *admission.BrokerPoolProfileRequest) { r.Execution.Fingerprint = strings.Repeat("c", 64) },
	} {
		modified := valid
		change(&modified)
		if _, _, err = srv.Store().RemapActivePoolProfile(ctx, env, modified, observed, recipe.Policies); err == nil {
			t.Fatal("altered authority or execution shape accepted")
		}
	}
	wrongPolicy, err := nativeapi.NewPolicy(makeCLIProtectedPolicySpec(valid.Authority.Controller, "host-a", strings.Repeat("9", 64), pool))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = srv.Store().RemapActivePoolProfile(ctx, env, valid, observed, map[int64]nativeapi.Policy{old.Domains[0].Sequence: wrongPolicy}); err == nil {
		t.Fatal("unenrolled native policy accepted")
	}
	if _, err = srv.Store().RegisterBrokerPoolProfile(ctx, valid, observed, recipe.Policies); err == nil {
		t.Fatal("active writer accepted unfenced legacy mutation")
	}

	raw = send(operator, "POST", endpoint, write, ts.URL, save, 200)
	if err := json.Unmarshal(raw, &receipt); err != nil || receipt.Replayed || receipt.OperationID != id || receipt.AuditSequence <= 0 {
		t.Fatalf("remap receipt %s", raw)
	}
	if err := json.Unmarshal(send(operator, "GET", endpoint+"/receipts/"+id, write, ts.URL, nil, 200), &original); err != nil || original.Kind != "remap_active_pool_profile" || original.AuditSequence != receipt.AuditSequence {
		t.Fatalf("original remap %+v", original)
	}
	raw = send(operator, "POST", endpoint, write, ts.URL, save, 200)
	if err := json.Unmarshal(raw, &receipt); err != nil || !receipt.Replayed || receipt.AuditSequence != original.AuditSequence {
		t.Fatalf("replay %s", raw)
	}
	now, err := srv.Store().CurrentBrokerPoolProfiles(ctx)
	p := now[pool]
	if err != nil || p.Previous != old.Sequence || p.SizeProfile != "medium" || p.Resources != selection.Resources || !reflect.DeepEqual(p.Domains, old.Domains) || !reflect.DeepEqual(p.Execution, old.Execution) || p.Authority != old.Authority || p.PoolFingerprint != old.PoolFingerprint || p.SourceIdentity != old.SourceIdentity || p.Repository != old.Repository {
		t.Fatalf("saved pool mapping %+v: %v", p, err)
	}
	planning, charges, err := srv.Store().ReadBrokerPlanningState(ctx)
	if err != nil || len(charges) != 0 || planning.PoolProfiles[pool].Sequence != p.Sequence || planning.PoolProfiles[pool].Resources != p.Resources {
		t.Fatalf("planner did not observe the new mapping: %+v (%v)", planning.PoolProfiles[pool], err)
	}
	send(operator, "POST", endpoint, write, ts.URL, request(strings.Repeat("6", 64), selection), 409)
	reconcile([]admission.InventoryResource{{ID: "private/existing", Host: "host-a", Pool: pool, State: "unknown", Resources: p.Resources}})
	selection.Previous = p.Sequence
	selection.Size = "small"
	selection.Resources = recipe.AllowedSizes["small"]
	send(operator, "POST", endpoint, write, ts.URL, request(id, selection), 409)
	heldID := strings.Repeat("5", 64)
	send(operator, "POST", endpoint, write, ts.URL, request(heldID, selection), 422)
	send(operator, "GET", endpoint+"/receipts/"+heldID, write, ts.URL, nil, 404)
	now, err = srv.Store().CurrentBrokerPoolProfiles(ctx)
	if err != nil || now[pool].Sequence != p.Sequence {
		t.Fatalf("refused remap changed revision: %+v %v", now[pool], err)
	}
}

func TestWriterFleetConfigStrictWire(t *testing.T) {
	var cfg writerServeConfig
	raw := `{"fleet_dashboard":{"listener":{"listen":"127.0.0.1:9044","token_file":"/private/read","assets":"/www","tls":{"certificate":"/private/cert","key":"/private/key","ca":"/private/ca"}},"write_token_file":"/private/write"}}`
	if err := gatewayrpc.Decode(strings.NewReader(raw), &cfg); err != nil || cfg.FleetDashboard == nil || !cfg.FleetDashboard.Listener.valid() {
		t.Fatalf("fleet config rejected: %v", err)
	}
}
