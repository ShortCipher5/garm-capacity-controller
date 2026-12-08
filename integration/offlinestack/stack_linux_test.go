//go:build linux

package offlinestack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	common "github.com/cloudbase/garm-provider-common/params"
)

// This is an offline protocol integration, not a root-host qualification. The
// ledger, managed transport, demand planner, grant issue/redemption, opaque JIT
// producer and native coordinator are real implementations. The native owner
// boundary is explicitly a test TLS server: no Incus, ZFS, PID1 or live runner.
const sharedPoolB = "66666666-6666-4666-8666-666666666666"
const sharedRepoB = "77777777-7777-4777-8777-777777777777"
const sharedGroup = "88888888-8888-4888-8888-888888888888"

func TestOfflineManagedDemandThroughNativeCreationAndRestart(t *testing.T) {
	for _, mode := range []string{"retire-evidence-mismatch", "retire-stop-cancel-restart", "retire-success", "retire-release", "shared-cap", "legacy-protected-entry", "retire-stop-ack-lost", "retire-delete-ack-lost", "retire-stop-unknown", "retire-delete-unknown", "success", "grant-result-lost", "journal-ack-lost", "create-ack-lost", "bootstrap-ack-lost", "start-ack-lost"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			const controller = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			const repository = "22222222-2222-4222-8222-222222222222"
			f := nativeBridgeSetupConfigured(t, mode, controller)
			var rpc *httptest.Server
			var stockLeaf, ordinaryLeaf *tls.Config
			var routes *http.ServeMux
			if mode == "success" {
				routes = http.NewServeMux()
				rpc, stockLeaf, ordinaryLeaf = testsupport.NativeTLS(t, routes)
				f.auth.ClientFingerprint = offlineStockLeafFingerprint(stockLeaf)
			}
			var pending atomic.Bool
			pool := map[string]any{"id": bridgePool, "repo_id": repository, "provider_name": "stock", "generation": 1, "enabled": true, "max_runners": 1, "min_idle_runners": 0, "tags": []map[string]string{{"name": "linux"}}, "flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64"}
			poolB := map[string]any{"id": sharedPoolB, "repo_id": sharedRepoB, "provider_name": "stock", "generation": 1, "enabled": true, "max_runners": 1, "min_idle_runners": 0, "tags": []map[string]string{{"name": "linux"}}, "flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64"}
			instance := map[string]any{"id": "33333333-3333-4333-8333-333333333333", "name": "runner-test", "pool_id": bridgePool, "provider_name": "stock", "agent_id": 123, "status": "creating", "runner_status": "pending"}
			originalRunner := `{"agentId":123,"agentName":"runner-test","gitHubUrl":"https://github.com/example/disposable","ephemeral":true,"workFolder":"_work","disableUpdate":true}`
			var credentialReads atomic.Int32
			stock, trust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "" {
					t.Error("managed scope/credential violated")
					w.WriteHeader(401)
					return
				}
				w.Header().Set(managedsource.SourceHeader, strings.Repeat("1", 64))
				w.Header().Set(managedsource.ControllerHeader, controller)
				if r.Method == http.MethodPost {
					prefix := "/v1/managed/metadata/" + bridgePool + "/runner-test/"
					if !pending.Load() || !strings.HasPrefix(r.URL.Path, prefix) {
						t.Error("unexpected metadata target")
						w.WriteHeader(400)
						return
					}
					var body map[string]string
					if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body["instance_token"] != "instance-secret" {
						t.Error("wrong metadata token")
						w.WriteHeader(401)
						return
					}
					credentialReads.Add(1)
					switch strings.TrimPrefix(r.URL.Path, prefix) {
					case "runner":
						fmt.Fprint(w, originalRunner)
					case "credentials":
						fmt.Fprint(w, `{"scheme":"OAuth","secret":"offline-fixture"}`)
					case "credentials_rsaparams":
						fmt.Fprint(w, `{"D":"offline-rsa-fixture"}`)
					default:
						t.Error("arbitrary credential path")
						w.WriteHeader(404)
					}
					return
				}
				if r.Method != http.MethodGet {
					t.Error("unexpected mutation")
					w.WriteHeader(405)
					return
				}
				switch r.URL.Path {
				case "/api/v1/pools":
					json.NewEncoder(w).Encode([]any{pool, poolB})
				case "/api/v1/pools/" + bridgePool:
					json.NewEncoder(w).Encode(pool)
				case "/api/v1/pools/" + sharedPoolB:
					json.NewEncoder(w).Encode(poolB)
				case "/api/v1/jobs":
					json.NewEncoder(w).Encode([]any{map[string]any{"workflow_job_id": 1, "repo_id": repository, "status": "queued", "labels": []string{"linux"}, "created_at": time.Now().Add(-time.Minute), "locked_by": "00000000-0000-0000-0000-000000000000"}})
				case "/api/v1/instances":
					if pending.Load() {
						json.NewEncoder(w).Encode([]any{instance})
					} else {
						json.NewEncoder(w).Encode([]any{})
					}
				default:
					t.Error("unapproved source path", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer stock.Close()
			pin := sha256.Sum256(stock.Certificate().RawSubjectPublicKeyInfo)
			ownership := stockidentity.Configuration{Endpoint: stock.URL, Provider: "stock", Pool: bridgePool, TLS: trust, ManagedServerKeyPin: hex.EncodeToString(pin[:]), ManagedControllerID: controller}
			observed, e := stockidentity.Observe(ctx, ownership)
			if e != nil {
				t.Fatal(e)
			}
			if e = f.s.ProfileUpsert(ctx, "small", 1000, 1024, 4096); e != nil {
				t.Fatal(e)
			}
			execution := admission.ExecutionImage{Controller: controller, Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("d", 64), Profiles: []string{"runner"}, Type: "container", Arch: "amd64"}
			_, e = f.s.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{SourceIdentity: observed.SourceIdentity(), SizeProfile: "small", Authority: f.auth, Execution: execution}, observed, map[int64]nativeapi.Policy{f.config.DomainBindingSequence: f.config.Policy})
			if e != nil {
				t.Fatal(e)
			}
			brokerPolicy := admission.BrokerPolicy{Repositories: []admission.BrokerRepositoryPolicy{{ID: repository, Weight: 1, MaxRunners: 1, Pools: []admission.BrokerPoolPolicy{{ID: bridgePool, MaxRunners: 1}}}}}
			if mode == "shared-cap" {
				ownershipB := stockidentity.Configuration{Endpoint: stock.URL, Provider: "stock", Pool: sharedPoolB, TLS: trust, ManagedServerKeyPin: ownership.ManagedServerKeyPin, ManagedControllerID: controller}
				observedB, err := stockidentity.Observe(ctx, ownershipB)
				if err != nil {
					t.Fatal(err)
				}
				authorityB := admission.StockProviderAuthority{Controller: controller, PoolID: sharedPoolB, ProviderName: "stock", ClientFingerprint: f.auth.ClientFingerprint}
				if _, err = f.s.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{SourceIdentity: observedB.SourceIdentity(), SizeProfile: "small", Authority: authorityB, Execution: execution}, observedB, map[int64]nativeapi.Policy{f.config.DomainBindingSequence: f.config.Policy}); err != nil {
					t.Fatal(err)
				}
				brokerPolicy.Repositories = append(brokerPolicy.Repositories, admission.BrokerRepositoryPolicy{ID: sharedRepoB, Weight: 1, MaxRunners: 1, Pools: []admission.BrokerPoolPolicy{{ID: sharedPoolB, MaxRunners: 1}}})
				// CPU and RAM can fit both fixtures; only the shared runner count
				// is meant to refuse B while A's grant or reservation is charged.
				brokerPolicy.Groups = []admission.ServerGroup{{ID: sharedGroup, Name: "shared cap", Hosts: []string{"a"}, Repositories: []string{repository, sharedRepoB}, Pools: []string{}, Limit: admission.Resources{CPU: 2000, RAM: 2048, Runners: 1}}}
			}
			if e = f.s.ReplaceBrokerPolicy(ctx, brokerPolicy); e != nil {
				t.Fatal(e)
			}
			demandRepos := []string{repository}
			if mode == "shared-cap" {
				demandRepos = append(demandRepos, sharedRepoB)
			}
			demand, e := garmapi.NewManagedDemand(stock.URL, ownership.ManagedServerKeyPin, controller, trust, []string{"stock"}, demandRepos)
			if e != nil {
				t.Fatal(e)
			}
			defer demand.Close()
			opt := capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 10}
			first, e := brokerinput.GrantCycle(ctx, f.s, demand, opt, time.Minute)
			if e != nil || len(first.Grants) != 1 {
				t.Fatalf("real demand did not issue one grant: %+v %v", first, e)
			}
			reopen := func() {
				if e = f.s.Close(); e != nil {
					t.Fatal(e)
				}
				f.s, e = admission.OpenSQLite(f.path, admission.Config{})
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { f.s.Close() })
				f.owner.mu.Lock()
				f.owner.store = f.s
				f.owner.mu.Unlock()
				f.config.Store = f.s
			}
			// Deliberately discard the first successful caller result: restart must reuse
			// the durable pregrant, not issue a second charge or invent an acknowledgement.
			if mode == "grant-result-lost" {
				first = brokerinput.GrantCycleResult{}
				reopen()
			}
			again, e := brokerinput.GrantCycle(ctx, f.s, demand, opt, time.Minute)
			if e != nil || len(again.Grants) != 0 || len(again.Plan.CoveredByGrant) != 1 {
				t.Fatalf("pregrant replay duplicated capacity: %+v %v", again, e)
			}
			authorityB := admission.StockProviderAuthority{Controller: controller, PoolID: sharedPoolB, ProviderName: "stock", ClientFingerprint: f.auth.ClientFingerprint}
			executionB := execution
			executionB.Name = "runner-b"
			readSharedState := func() admission.BrokerGrantState {
				t.Helper()
				state, err := f.s.ReadBrokerGrantState(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return state
			}
			batchB := func(state admission.BrokerGrantState, digit string) admission.BrokerGrantBatch {
				t.Helper()
				host, ok := state.HostBindings["a"]
				if !ok {
					t.Fatal("shared fixture has no enrolled host binding")
				}
				evidenceAt := time.Now().UTC()
				spec := admission.BrokerGrantSpec{Authority: authorityB, Host: "a", HostBindingSequence: host.Sequence, Resources: admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}, Execution: execution, ExpiresAt: evidenceAt.Add(time.Hour)}
				return admission.BrokerGrantBatch{ID: strings.Repeat(digit, 64), ExpectedSequence: state.Sequence, PolicyRevision: state.Policy.Revision, EvidenceNotBefore: &evidenceAt, Grants: []admission.BrokerGrantSpec{spec}}
			}
			issueB := func(state admission.BrokerGrantState, digit string) ([]admission.BrokerGrant, admission.BrokerGrantIssuanceDiagnostic, error) {
				return f.s.IssueBrokerGrantsWithDiagnostic(ctx, batchB(state, digit))
			}
			assertRefusedB := func(digit string, want admission.BrokerGrantIssuanceDiagnostic) {
				t.Helper()
				before := readSharedState()
				grants, why, err := issueB(before, digit)
				if err != admission.ErrBrokerGrant || why != want || len(grants) != 0 {
					t.Fatalf("wrong shared-fixture grant refusal: cause=%v want=%v grants=%d err=%v", why, want, len(grants), err)
				}
				if after := readSharedState(); !reflect.DeepEqual(before, after) {
					t.Fatal("refused issuance changed the coherent ledger snapshot")
				}
			}
			assertBoundRefusedB := func(batch admission.BrokerGrantBatch, key string, wantBound bool) {
				t.Helper()
				before := readSharedState()
				grants, observation, err := f.s.IssueBrokerGrantsWithBoundDenialObservation(ctx, batch, key)
				if err != admission.ErrBrokerGrant || len(grants) != 0 {
					t.Fatalf("wrong bound grant refusal: grants=%d err=%v", len(grants), err)
				}
				raw, err := json.Marshal(batch)
				if err != nil {
					t.Fatal(err)
				}
				digest := sha256.Sum256(raw)
				snapshot, ok := observation.Snapshot()
				if !ok || snapshot.CandidateBatchDigest != hex.EncodeToString(digest[:]) ||
					snapshot.AuditSequence != batch.ExpectedSequence || snapshot.PolicyRevision != batch.PolicyRevision ||
					snapshot.GroupID != sharedGroup || snapshot.RequestedRunners != 1 || snapshot.GroupRunnerLimit != 1 ||
					snapshot.ChargedGroupRunners != 1 || snapshot.ChargedGlobalRunners != 1 ||
					snapshot.ChargedHostRunners != 1 || snapshot.ChargedPoolRunners != 0 || snapshot.ObservedAt.IsZero() {
					t.Fatalf("bound call lost the exact B refusal: %+v", snapshot)
				}
				charged, bound := observation.ChargedRunner()
				if wantBound {
					if !bound || charged.RequestKey != key || charged.GroupID != sharedGroup || charged.Host != "a" ||
						charged.Pool != bridgePool || charged.ChargedRunners != 1 || charged.GroupRunners != 1 ||
						!charged.ObservedAt.Equal(snapshot.ObservedAt) {
						t.Fatalf("wrong original A charge in the refusing transaction: %+v", charged)
					}
				} else if bound || charged != (admission.BrokerGrantDenialChargedRunner{}) {
					t.Fatalf("unredeemed pregrant was treated as a reservation: %+v", charged)
				}
				if after := readSharedState(); !reflect.DeepEqual(before, after) {
					t.Fatal("bound refusal changed the coherent ledger snapshot")
				}
			}
			if mode == "shared-cap" {
				// A's pregrant charges the group but has no reservation to bind.
				assertRefusedB("9", admission.BrokerGrantNamedGroupRunnerLimit)
				assertBoundRefusedB(batchB(readSharedState(), "9"), first.Grants[0].ID, false)
			}
			pending.Store(true)
			policy := stockjit.Policy{MetadataURL: "https://stock.invalid/api/v1/metadata", ControllerID: controller, PoolID: bridgePool, GitHubURL: "https://github.com/example/disposable"}
			metadata, e := stockjit.NewManaged(ctx, policy, ownership)
			if e != nil {
				t.Fatal(e)
			}
			defer metadata.Close()
			facade := func() *gateway.NativeStock {
				v, e := gateway.NewNativeStock(ctx, f.s, controller, map[string]gateway.NativeStockPool{bridgePool: {Metadata: metadata, Ownership: ownership, Hosts: map[string]nativecontroller.Configuration{"a": f.config}}})
				if e != nil {
					t.Fatal(e)
				}
				return v
			}
			b := bootstrap("runner-test", bridgePool)
			b.Flavor = "small"
			b.Image = "prebuilt"
			b.MetadataURL = policy.MetadataURL
			b.InstanceToken = "instance-secret"
			b.OSType = common.Linux
			if mode == "legacy-protected-entry" {
				verifyLegacyProtectedCoordinatorEntry(t, ctx, f, metadata, ownership, b, execution)
				return
			}
			var result common.ProviderInstance
			if mode == "success" {
				result = verifyScopedNativeStockTLS(t, ctx, f, facade(), routes, rpc.URL, stockLeaf, ordinaryLeaf, b, &credentialReads)
			} else {
				result, e = facade().CreateStockProvider(ctx, b, f.auth)
			}
			success := strings.HasPrefix(mode, "retire-") || mode == "shared-cap" || mode == "success" || mode == "grant-result-lost" || mode == "journal-ack-lost"
			if success {
				if e != nil || result.Status != common.InstanceRunning {
					t.Fatal("complete offline path failed", e)
				}
			} else if e == nil {
				t.Fatal("lost response reported successful")
			}
			if credentialReads.Load() < 4 {
				t.Fatal("did not retrieve authentic managed files")
			}
			f.owner.mu.Lock()
			creates, boots, starts := f.owner.createCalls, f.owner.bootstrapCalls, f.owner.startCalls
			permit := f.owner.parent.Envelope.PermitID
			f.owner.mu.Unlock()
			if creates != 1 || success && (boots != 1 || starts != 1) || mode == "create-ack-lost" && (boots != 0 || starts != 0) || mode == "bootstrap-ack-lost" && (boots != 1 || starts != 0) || mode == "start-ack-lost" && (boots != 1 || starts != 1) {
				t.Fatalf("unexpected native sequence %d/%d/%d", creates, boots, starts)
			}
			if success {
				linked, e := f.s.LookupNativeRunnerBinding(ctx, permit)
				if e != nil || linked.Runner.RunnerID != 123 || linked.StockSourceIdentity != observed.SourceIdentity() {
					t.Fatal("durable native runner linkage missing", e)
				}
			}
			var chargedAKey string
			var refusedB admission.BrokerGrantBatch
			if mode == "shared-cap" {
				// A's actual fixture CREATE redeemed the grant into a reservation.
				// Read its immutable request key from the authorized original
				// handle, not from a runner name or the aggregate count.
				original, err := stockhandle.Parse(result.ProviderID)
				if err != nil {
					t.Fatal(err)
				}
				chargedA, err := f.s.LookupStockCreateHandle(ctx, f.auth, original)
				if err != nil || chargedA.Handle != original || chargedA.RequestKey == "" {
					t.Fatal("original fixture CREATE did not identify A's charged reservation", chargedA, err)
				}
				chargedAKey = chargedA.RequestKey
				refusedB = batchB(readSharedState(), "9")
				assertBoundRefusedB(refusedB, chargedAKey, true)
			}
			reopen()
			if mode == "shared-cap" {
				// Recheck the exact same B batch after reopening the ledger,
				// before a separate historical CREATE replay probe runs.
				assertBoundRefusedB(refusedB, chargedAKey, true)
			}
			// A lost acknowledgment or restart never re-runs CREATE and never
			// presents the historical original as a live Running response.
			if restarted, e := facade().CreateStockProvider(ctx, b, f.auth); e == nil || restarted.ProviderID != "" || restarted.Status != "" {
				t.Fatal("restart re-ran or presented history as a live CREATE", restarted, e)
			}
			if success {
				// The exact committed handle stays retrievable through the
				// authorized recovery read, bound to the original incarnation.
				original, err := stockhandle.Parse(result.ProviderID)
				if err != nil {
					t.Fatal(err)
				}
				recovered, err := f.s.LookupStockCreateHandle(ctx, f.auth, original)
				if err != nil || recovered.Handle != original || recovered.ResourceID != bridgeResource || recovered.NativeName != "runner-test" {
					t.Fatal("authorized recovery lost the committed original", recovered, err)
				}
				if mode == "shared-cap" && recovered.RequestKey != chargedAKey {
					t.Fatal("reopen changed the charged reservation behind the original handle")
				}
				receipt, err := f.s.LookupStockIdentityReceipt(ctx, f.auth, original)
				if err != nil || receipt.Handle != original || receipt.Record.ResourceID != bridgeResource ||
					receipt.Record.Generation != bridgeGeneration || receipt.Record.StartOperationID != bridgeStartOp {
					t.Fatal("authorized recovery lost the versioned identity receipt", receipt, err)
				}
			}
			f.owner.mu.Lock()
			if f.owner.createCalls != creates || f.owner.bootstrapCalls != boots || f.owner.startCalls != starts {
				t.Error("restart replayed native mutation")
			}
			f.owner.mu.Unlock()
			if success {
				// A runner binding alone is not permission to retire. Exercise the
				// real service before any canonical terminal job/root receipt exists.
				if strings.HasPrefix(mode, "retire-") {
					service, e := nativecontroller.NewRetirementService(ctx, nativecontroller.RetirementConfiguration{Store: f.s, Owners: []nativecontroller.Configuration{f.config}, Interval: time.Second})
					if e != nil {
						t.Fatal(e)
					}
					cycle, e := service.Cycle(ctx)
					if e != nil || cycle.AwaitingEvidence != 1 || cycle.OperationsCompleted != 0 || cycle.ReleaseAuthorized {
						t.Fatal("retired without evidence", cycle, e)
					}
					f.owner.mu.Lock()
					calls := len(f.owner.retirementCalls)
					f.owner.mu.Unlock()
					if calls != 0 {
						t.Fatal("retirement POST before positive evidence")
					}
				}
				observeTerminal(t, &f, repository, permit, reopen)
				if strings.HasPrefix(mode, "retire-") || mode == "shared-cap" {
					exerciseRetirement(t, &f, permit, reopen)
				}
				if mode == "retire-release" || mode == "shared-cap" {
					// The exact original runner and its storage are proven
					// retired: the slot is released exactly once, the tombstone
					// survives restart, and a retry never double-credits.
					coordinator, err := nativecontroller.New(ctx, f.config)
					if err != nil {
						t.Fatal(err)
					}
					original, err := stockhandle.Parse(result.ProviderID)
					if err != nil {
						t.Fatal(err)
					}
					if mode == "retire-release" {
						verifyRetirementRefusesStalePhysicalSamples(t, ctx, &f, coordinator, permit, original)
					}
					release, err := coordinator.ReleaseRetired(ctx, permit, f.auth, original)
					if err != nil || release.AbsenceDigest == "" {
						t.Fatal("exact release failed", release, err)
					}
					if _, err = coordinator.ReleaseRetired(ctx, permit, f.auth, original); err == nil {
						t.Fatal("duplicate release accepted")
					}
					reopen()
					tombstone, err := f.s.LookupRelease(ctx, release.Request.Key)
					if err != nil || tombstone != release {
						t.Fatal("restart lost the release tombstone", tombstone, err)
					}
					if mode == "shared-cap" {
						if release.Request.Key != chargedAKey {
							t.Fatal("turnover released a different reservation than the one that blocked B")
						}
						// The released slot is reusable exactly once: repo B's
						// grant now succeeds and its placement takes the slot on
						// a distinct runner, never a second credit.
						free := readSharedState()
						if free.Allocated.Global.Runners != 0 || !free.Released[release.Request.Key] {
							t.Fatal("original release did not reopen exactly the fixture slot")
						}
						grants, why, err := issueB(free, "9")
						if err != nil || why != admission.BrokerGrantNoDiagnostic || len(grants) != 1 || grants[0].Spec.Authority != authorityB {
							t.Fatal("released slot was not reusable by repo B", err)
						}
						keySum := sha256.Sum256([]byte(controller + "\x00" + sharedPoolB + "\x00" + executionB.Name))
						planB, err := f.s.AdmitStockProviderPlacement(ctx, admission.PlacementRequest{Key: hex.EncodeToString(keySum[:]), Pool: sharedPoolB, Resources: admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}, Execution: executionB, Hosts: []string{"a"}, Strategy: "first_fit"}, authorityB, strings.Repeat("a", 64))
						if err != nil || planB.Replay || planB.Request.Pool != sharedPoolB || planB.Execution.Name != "runner-b" {
							t.Fatal("repo B did not take the released slot on a distinct runner", planB, err)
						}
						// A fresh batch tests actual cap enforcement, not a reused-batch
						// hash conflict. B's repo/pool cap now binds too, so this is
						// intentionally not attributed to the shared count alone.
						assertRefusedB("8", admission.BrokerGrantNoDiagnostic)
					}
				}
			}
			state, e := f.s.ReadBrokerGrantState(ctx)
			wantRunners := int64(1)
			wantGrants := 1
			if mode == "retire-release" {
				wantRunners = 0
			}
			if mode == "shared-cap" {
				// Repo B's reservation holds the one slot; both grants are consumed.
				wantGrants = 2
			}
			if e != nil || state.Allocated.Global.Runners != wantRunners || len(state.Grants) != wantGrants {
				t.Fatal("restart released or duplicated capacity", e, state.Allocated)
			}
		})
	}
}

func verifyLegacyProtectedCoordinatorEntry(t *testing.T, ctx context.Context, f nativeBridgeFixture, metadata *stockjit.Client, ownership stockidentity.Configuration, b common.BootstrapInstance, execution admission.ExecutionImage) {
	t.Helper()
	coordinator, err := nativecontroller.New(ctx, f.config)
	if err != nil {
		t.Fatal(err)
	}
	image, ok := f.config.Policy.ProtectedImage(b.PoolID)
	if !ok {
		t.Fatal("missing fixture image")
	}
	source, err := metadata.FetchProtected(ctx, f.auth.Controller, b, image, ownership)
	if err != nil || !source.Valid() {
		t.Fatal("missing authentic fixture source", err)
	}
	digest, err := gateway.StockCommandDigest(f.auth.Controller, f.auth.ProviderName, b)
	if err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte(f.auth.Controller + "\x00" + b.PoolID + "\x00" + b.Name))
	execution.Name = b.Name
	plan, err := f.s.AdmitStockProviderPlacement(ctx, admission.PlacementRequest{Key: hex.EncodeToString(key[:]), Pool: b.PoolID, Resources: admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}, Execution: execution, Hosts: []string{"a"}, Strategy: "first_fit"}, f.auth, digest)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := f.s.LookupHostBinding(ctx, plan.Request.Host)
	if err != nil {
		t.Fatal(err)
	}
	calls := func() [3]int {
		f.owner.mu.Lock()
		defer f.owner.mu.Unlock()
		return [3]int{f.owner.createCalls, f.owner.bootstrapCalls, f.owner.startCalls}
	}
	original, err := coordinator.ExecuteProtectedOriginal(ctx, plan, binding, f.auth, digest, source)
	if !errors.Is(err, admission.ErrStockCreateHandle) || original.Handle.String() != "" || calls() != [3]int{} {
		t.Fatal("original entry ran without a prepared identity journal", err, calls())
	}

	// The refusal must leave the exact dispatch unclaimed. Authenticated
	// bootstrap alone does not select v2; the legacy call can use that same
	// plan and source without a private journal or versioned receipt.
	record, err := coordinator.ExecuteProtected(ctx, plan, binding, f.auth, digest, source)
	if err != nil || record.State != "confirmed" || record.ResourceID != bridgeResource || record.OperationID != bridgeStartOp {
		t.Fatal("legacy protected execution did not confirm", record, err)
	}
	if _, err := coordinator.ExecuteProtected(ctx, plan, binding, f.auth, digest, source); !errors.Is(err, admission.ErrDispatchClaimed) {
		t.Fatal("legacy execution lost its one-shot dispatch guard", err)
	}
	if got := calls(); got != [3]int{1, 1, 1} {
		t.Fatal("unexpected native call counts", got)
	}
	snapshot, err := f.s.Snapshot(ctx)
	if err != nil || snapshot.Allocated.Global.Runners != 1 {
		t.Fatal("legacy execution lost the retained charge", err)
	}
}

func offlineStockLeafFingerprint(config *tls.Config) string {
	sum := sha256.Sum256(config.Certificates[0].Certificate[0])
	return hex.EncodeToString(sum[:])
}

func verifyScopedNativeStockTLS(t *testing.T, ctx context.Context, f nativeBridgeFixture, native *gateway.NativeStock, routes *http.ServeMux, endpoint string, stockLeaf, ordinaryLeaf *tls.Config, boot common.BootstrapInstance, credentialReads *atomic.Int32) common.ProviderInstance {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Prepared provisioning is OFF. Any unexpected backend call fails this
	// fixture; only NativeStock may reach the synthetic protected owner.
	ordinaryFacade, err := gateway.New(ctx, f.s, f.auth.Controller, map[string]gateway.PoolPolicy{
		f.auth.PoolID: {Host: "a", SizeProfile: "small", Flavor: boot.Flavor, Image: boot.Image,
			Fingerprint: strings.Repeat("d", 64), Profiles: []string{"runner"}, Type: "container", Arch: common.Amd64},
	}, map[string]gateway.Backend{"a": struct{ gateway.Backend }{}})
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := gatewayrpc.NewHandler(ordinaryFacade, []string{offlineStockLeafFingerprint(ordinaryLeaf)}, false)
	if err != nil {
		t.Fatal(err)
	}
	scope := gatewayrpc.StockScope{
		Controller: f.auth.Controller, PoolID: f.auth.PoolID, ProviderName: f.auth.ProviderName, ClientFingerprint: f.auth.ClientFingerprint,
	}
	wrongProvider := scope
	wrongProvider.ProviderName = "unreviewed-provider"
	if _, err := gatewayrpc.NewNativeStockHandler(ordinary, native, []gatewayrpc.StockScope{wrongProvider}); err == nil {
		t.Fatal("native handler accepted a provider outside its original ledger profile")
	}
	stock, err := gatewayrpc.NewNativeStockHandler(ordinary, native, []gatewayrpc.StockScope{scope})
	if err != nil {
		t.Fatal(err)
	}
	routes.Handle(gatewayrpc.NativeStockCreatePath, stock)
	routes.Handle("/", ordinary)

	before, err := f.s.ReadBrokerGrantState(ctx)
	if err != nil || len(before.Grants) != 1 || before.Grants[0].State != "unused" ||
		before.Grants[0].Spec.Authority != f.auth || len(before.Reservations) != 0 {
		t.Fatal("expected one exact unspent stock grant", err)
	}
	originalReads := credentialReads.Load()
	wrongPool := boot
	wrongPool.PoolID = "44444444-4444-4444-8444-444444444444"
	cases := []struct {
		name, path string
		leaf       *tls.Config
		bootstrap  common.BootstrapInstance
	}{
		{"wrong pool", gatewayrpc.NativeStockCreatePath, stockLeaf, wrongPool},
		{"ordinary leaf on stock", gatewayrpc.NativeStockCreatePath, ordinaryLeaf, boot},
		{"legacy path on native-only bridge", "/v1/stock/create", stockLeaf, boot},
		{"stock leaf on prepared", "/v1/create", stockLeaf, boot},
		{"disabled ordinary CREATE", "/v1/create", ordinaryLeaf, boot},
	}
	for _, tc := range cases {
		raw, err := json.Marshal(tc.bootstrap)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+tc.path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		transport := &http.Transport{TLSClientConfig: tc.leaf, DisableKeepAlives: true}
		client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		response, err := client.Do(req)
		transport.CloseIdleConnections()
		if err != nil {
			t.Fatalf("%s did not reach the authenticated role gate: %v", tc.name, err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: status = %d; want %d", tc.name, response.StatusCode, http.StatusForbidden)
		}
	}
	unspent, err := f.s.ReadBrokerGrantState(ctx)
	if err != nil || unspent.Sequence != before.Sequence || len(unspent.Grants) != 1 ||
		unspent.Grants[0].ID != before.Grants[0].ID || unspent.Grants[0].State != "unused" ||
		len(unspent.Reservations) != 0 || credentialReads.Load() != originalReads {
		t.Fatal("rejected requests changed the ledger or fetched original bootstrap", err)
	}
	f.owner.mu.Lock()
	noOwnerDispatch := f.owner.createCalls == 0 && f.owner.bootstrapCalls == 0 && f.owner.startCalls == 0
	f.owner.mu.Unlock()
	if !noOwnerDispatch {
		t.Fatal("rejected requests reached the protected owner")
	}

	client, err := gatewayrpc.NewClient(endpoint, stockLeaf)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	result, err := client.CreateNativeStockProvider(ctx, boot)
	if err != nil || result.Status != common.InstanceRunning {
		t.Fatal("exact enrolled stock leaf did not traverse the protected dispatch", err)
	}
	spent, err := f.s.ReadBrokerGrantState(ctx)
	if err != nil || len(spent.Grants) != 1 || spent.Grants[0].ID != before.Grants[0].ID ||
		spent.Grants[0].State != "consumed" || spent.Grants[0].RequestKey == "" ||
		len(spent.Reservations) != 1 || spent.Allocated.Global != before.Allocated.Global {
		t.Fatal("exact CREATE did not transfer the one existing stock grant without double charge", err)
	}
	if _, ok := spent.Reservations[spent.Grants[0].RequestKey]; !ok {
		t.Fatal("consumed grant does not identify the only committed reservation")
	}
	return result
}
