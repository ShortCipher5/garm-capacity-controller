package brokerinput

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

func TestOfflineCapLabelSelectionRefusesAmbiguousOrAlreadyPlacedJob(t *testing.T) {
	scope := offlineCapReadScope{GARMRepository: "b", JobID: 42}
	row := garmapi.QueuedJob{WorkflowJobID: 42, RepositoryID: "b", Labels: []string{"self-hosted"}, CandidatePoolIDs: []string{"pool"}}
	if labels, ok := exactOfflineCapLabels(garmapi.DemandObservation{Jobs: []garmapi.QueuedJob{row}}, scope, "pool"); !ok || len(labels) != 1 {
		t.Fatal("missing exact match")
	}
	locked, alternative := row, row
	locked.Locked = true
	alternative.CandidatePoolIDs = []string{"pool", "other"}
	for _, jobs := range [][]garmapi.QueuedJob{{row, row}, {locked}, {alternative}} {
		if _, ok := exactOfflineCapLabels(garmapi.DemandObservation{Jobs: jobs}, scope, "pool"); ok {
			t.Fatal("ambiguous or placed candidate was selected")
		}
	}
}

func TestOfflineCapReadsDoNotAcceptAbsentConcreteClients(t *testing.T) {
	got, err := observeOfflineCapReads(context.Background(), nil, nil, nil, offlineCapReadScope{}, capacitybroker.Options{})
	if !errors.Is(err, capacitybroker.ErrSnapshot) || got.DemandDigest != "" {
		t.Fatalf("unexpected partial observation: %+v %v", got, err)
	}
}

func TestOfflineCapReadsComposesExactScopedSamplesWithoutWriting(t *testing.T) {
	for _, scenario := range []string{"valid", "wrong source", "wrong labels", "moved ledger"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			pools := []scPool{{scPoolA, scRepoA, false}, {scPoolB, scRepoB, false}}
			stock, trust, garm := scStock(t, pools, []string{scPoolB}, nil)
			store, _ := enrolledSharedCapacityStore(t, stock, trust, pools, nil)
			policy, err := store.BrokerPolicy(ctx)
			if err != nil {
				t.Fatal(err)
			}
			const group = "33333333-3333-4333-8333-333333333333"
			policy.Groups = []admission.ServerGroup{{ID: group, Name: "Shared CI", Hosts: []string{"host"},
				Repositories: []string{scRepoA, scRepoB}, Pools: []string{},
				Limit: admission.Resources{CPU: 4000, RAM: 4000, Runners: 1}}}
			if err := store.ReplaceBrokerPolicy(ctx, policy); err != nil {
				t.Fatal(err)
			}
			// Join both fresh uncharged members before the group acquires A.
			if _, err := store.IssueBrokerGrants(ctx, sharedGrantBatch(t, store, "offline-cap-original-a", scPoolA)); err != nil {
				t.Fatal(err)
			}
			a := sharedPlacement(scPoolA, "original-a")
			if _, err := store.AdmitStockProviderPlacement(ctx, a, scAuthority(scPoolA), strings.Repeat("d", 64)); err != nil {
				t.Fatal(err)
			}
			before, err := store.ReadBrokerGrantState(ctx)
			if err != nil || before.Allocated.Global.Runners != 1 || len(before.Reservations) != 1 ||
				before.Reservations[a.Key].Request.Resources.Runners != 1 {
				t.Fatalf("fixture did not establish A's single held charge: %+v %v", before.Allocated, err)
			}

			const attemptPath = "/repos/owner/repo/actions/runs/9/attempts/2"
			const numericRepo = 12345
			gh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer queued-fixture-token" {
					t.Error("unexpected GitHub method/auth")
					http.NotFound(w, r)
					return
				}
				switch r.URL.Path {
				case attemptPath:
					io.WriteString(w, `{"id":9,"workflow_id":8,"run_attempt":2,"repository":{"id":12345,"full_name":"owner/repo"},"name":"Build","status":"queued","conclusion":null}`)
				case attemptPath + "/jobs":
					label := scPoolB
					if scenario == "wrong labels" {
						label = scPoolA
					}
					if scenario == "moved ledger" {
						changed, err := store.BrokerPolicy(ctx)
						if err == nil {
							changed.Groups[0].Name = "Changed while GitHub was read"
							err = store.ReplaceBrokerPolicy(ctx, changed)
						}
						if err != nil {
							t.Error("fixture mutation failed:", err)
							http.Error(w, "fixture mutation failed", http.StatusInternalServerError)
							return
						}
					}
					fmt.Fprintf(w, `{"total_count":1,"jobs":[{"id":1,"run_id":9,"run_attempt":2,"status":"queued","runner_id":null,"runner_name":"","conclusion":null,"started_at":null,"completed_at":null,"labels":[%q]}]}`, label)
				default:
					t.Errorf("unexpected GitHub path: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(gh.Close)
			roots := x509.NewCertPool()
			roots.AddCert(gh.Certificate())
			repository := demandrepair.Repository{GarmID: scRepoB, Host: "github.example", Owner: "owner", Name: "repo"}
			client, err := demandrepair.NewCIHealthGitHub(gh.URL, repository.Host, "fixture",
				func(context.Context, string) (string, error) { return "queued-fixture-token", nil },
				&tls.Config{RootCAs: roots}, []demandrepair.Repository{repository})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			github, err := demandrepair.NewCIHealthSource(client, []demandrepair.CIRepository{{Repository: repository, GitHubID: numericRepo}})
			if err != nil {
				t.Fatal(err)
			}
			profile := before.PoolProfiles[scPoolB]
			scope := offlineCapReadScope{GARMSource: profile.SourceIdentity, GitHubSource: github.SourceID(),
				GARMRepository: scRepoB, HeldRequestKey: a.Key, RepositoryID: numericRepo,
				JobID: 1, RunID: 9, Attempt: 2}
			if scenario == "wrong source" {
				scope.GARMSource = strings.Repeat("f", 64)
			}
			out, err := observeOfflineCapReads(ctx, store, garm, github, scope,
				capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 10})
			if scenario == "valid" {
				if err != nil || out.DemandDigest == "" || out.GitHub.RepositoryID != numericRepo ||
					out.GitHub.JobID != 1 || out.Ledger.GroupID != group || out.Ledger.Limit != 1 ||
					out.Ledger.HeldRequestKey != a.Key || out.Ledger.CandidateDigest == "" {
					t.Fatalf("no exact scoped single-slot observation: %+v %v", out, err)
				}
			} else if !errors.Is(err, capacitybroker.ErrSnapshot) || out.DemandDigest != "" {
				t.Fatalf("accepted failing sample: %+v %v", out, err)
			}

			after, err := store.ReadBrokerGrantState(ctx)
			if err != nil || after.Allocated.Global.Runners != 1 || !reflect.DeepEqual(before.Reservations, after.Reservations) ||
				!reflect.DeepEqual(before.Grants, after.Grants) || !reflect.DeepEqual(before.Released, after.Released) {
				t.Fatal("observation modified allocation, charges or release history", err)
			}
			if (after.Sequence != before.Sequence) != (scenario == "moved ledger") {
				t.Fatalf("unexpected audit sequence: %d -> %d", before.Sequence, after.Sequence)
			}
		})
	}
}
