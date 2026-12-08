//go:build linux

package brokerinput

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

func TestFixedStockGrantCycleHonorsObservedCapWithoutStarvingSibling(t *testing.T) {
	for _, tc := range []struct {
		name    string
		include bool
		limit   uint64
	}{
		{"already at installed cap", true, 1},
		{"enabled with explicit zero", true, 0},
		{"enabled with omitted maximum", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, scRepoA, false}}
			stock, trust, source := fixedStockGrantSource(t, pools, tc.include, tc.limit)
			store, _ := enrolledSharedCapacityStore(t, stock, trust, pools, []string{scPoolA})

			// Consume the original grant once in the SQLite ledger, but do
			// not dispatch. The matched idle stock row is a TLS fixture.
			execution := scExecution()
			execution.Name = "retained-idle"
			digest := sha256.Sum256([]byte(execution.Controller + "\x00" + scPoolA + "\x00" + execution.Name))
			key := hex.EncodeToString(digest[:])
			if _, err := store.AdmitStockProviderPlacement(ctx, admission.PlacementRequest{
				Key: key, Pool: scPoolA, Resources: scSize, Execution: execution,
				Hosts: []string{"host"}, Strategy: "first_fit",
			}, scAuthority(scPoolA), strings.Repeat("d", 64)); err != nil {
				t.Fatal("could not retain the original slot", err)
			}
			before, _, err := store.ReadBrokerPlanningState(ctx)
			if err != nil || before.Allocated.Global != scSize || len(before.Grants) != 1 || before.Grants[0].State != "consumed" {
				t.Fatal("expected one original charged reservation", err)
			}

			result, err := GrantCycle(ctx, store, source, capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 10}, time.Minute)
			if err != nil || len(result.Grants) != 3 || len(result.Plan.Assignments) != 3 ||
				result.Plan.CoveredByIdle[scRepoA+":1"] != scPoolA ||
				len(result.Plan.RemainingJobs) != 1 || result.Plan.RemainingJobs[0].ID != scRepoA+":2" {
				t.Fatalf("unsafe fixed-pool grant plan: %+v %v", result, err)
			}
			for _, grant := range result.Grants {
				if grant.Spec.Authority.PoolID != scPoolB || grant.Spec.Resources != scSize {
					t.Fatal("assigned new capacity to the capped pool or changed the charge")
				}
			}
			after, err := store.ReadBrokerGrantState(ctx)
			if err != nil || after.Allocated.Global.Runners != 4 || after.Allocated.Pools[scPoolA] != scSize ||
				after.Allocated.Pools[scPoolB].Runners != 3 || len(after.Reservations) != 1 ||
				!reflect.DeepEqual(after.Reservations[key], before.Reservations[key]) || !reflect.DeepEqual(after.Released, before.Released) {
				t.Fatal("original capacity was released, replaced, or double charged", err)
			}
			if !reflect.DeepEqual(after.Policy, before.Policy) {
				t.Fatal("observed source limit replaced the saved policy")
			}
		})
	}
}

func fixedStockGrantSource(t *testing.T, pools []scPool, include bool, limit uint64) (*httptest.Server, *tls.Config, *garmapi.DemandClient) {
	t.Helper()
	rows := make([]map[string]any, 0, len(pools))
	for _, p := range pools {
		row := map[string]any{
			"id": p.id, "repo_id": p.repo, "provider_name": "capacity", "generation": 1,
			"enabled": true, "tags": []map[string]string{{"name": p.id}}, "flavor": "small",
			"image": "image", "os_arch": "amd64", "os_type": "linux",
		}
		if p.id == scPoolB {
			row["max_runners"] = 4
		} else if include {
			row["max_runners"] = limit
		}
		rows = append(rows, row)
	}
	jobs := make([]map[string]any, 0, 5)
	created := time.Now().UTC().Add(-time.Minute)
	for id, pool := range []string{scPoolA, scPoolA, scPoolB, scPoolB, scPoolB} {
		jobs = append(jobs, map[string]any{
			"workflow_job_id": id + 1, "repo_id": scRepoA, "status": "queued", "labels": []string{pool},
			"created_at": created.Add(time.Duration(id) * time.Millisecond),
			"locked_by":  "00000000-0000-0000-0000-000000000000",
		})
	}
	instances := []map[string]any{{
		"id": "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", "name": "retained-idle", "pool_id": scPoolA,
		"provider_name": "capacity", "status": "running", "runner_status": "idle",
	}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer token" {
			t.Error("unexpected fixture request")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var value any
		switch r.URL.Path {
		case "/api/v1/pools":
			value = rows
		case "/api/v1/pools/" + scPoolA:
			value = rows[0]
		case "/api/v1/pools/" + scPoolB:
			value = rows[1]
		case "/api/v1/jobs":
			value = jobs
		case "/api/v1/instances":
			value = instances
		default:
			t.Errorf("unexpected fixture route %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewEncoder(w).Encode(value); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	trust := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	source, err := garmapi.NewDemand(server.URL, "token", trust, []string{"capacity"}, []string{scRepoA})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(source.Close)
	return server, trust, source
}

func TestFixedStockGrantPolicyClampsWarmWithoutMutatingSavedPolicy(t *testing.T) {
	policy := admission.BrokerPolicy{Repositories: []admission.BrokerRepositoryPolicy{{
		ID: scRepoA, Weight: 1, MaxRunners: 4, Pools: []admission.BrokerPoolPolicy{
			{ID: scPoolA, MaxRunners: 4, WarmIdle: 3}, {ID: scPoolB, MaxRunners: 4, WarmIdle: 3},
		},
	}}}
	obs := garmapi.DemandObservation{Pools: []garmapi.DiscoveredPool{
		{ManagedPool: garmapi.ManagedPool{ID: scPoolA, MaxRunners: 1}},
		{ManagedPool: garmapi.ManagedPool{ID: scPoolB, MaxRunners: 10}},
	}}
	derived := fixedStockGrantPolicy(policy, obs)
	got := derived.Repositories[0].Pools
	if got[0].MaxRunners != 1 || got[0].WarmIdle != 1 || got[1] != policy.Repositories[0].Pools[1] ||
		policy.Repositories[0].Pools[0].MaxRunners != 4 || policy.Repositories[0].Pools[0].WarmIdle != 3 ||
		derived.Repositories[0].MaxRunners != policy.Repositories[0].MaxRunners {
		t.Fatal("derived stock cap changed saved policy, the sibling, or repository budget")
	}
}
