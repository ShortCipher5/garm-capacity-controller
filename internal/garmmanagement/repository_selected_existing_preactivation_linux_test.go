package garmmanagement

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

const selectedReviewController = "11111111-1111-4111-8111-111111111111"

func selectedReviewLocalAdmission(t *testing.T) (*admission.SQLiteStore, admission.SelectedExistingPoolPins, func() stockidentity.Observation, func() error, func() error) {
	t.Helper()
	ctx := t.Context()
	size := admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}
	budget := admission.Resources{CPU: 4000, RAM: 4096, Disk: 16384, Runners: 4}
	config := admission.Config{Global: budget, MaxObservationAge: time.Minute,
		Hosts: map[string]admission.Host{"a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{poolID: {Budget: budget, Hosts: []string{"a"}}}}
	path, anchor := filepath.Join(privateJournalDir(t), "active.db"), filepath.Join(privateJournalDir(t), "ledger.anchor")
	if err := admission.InitializeSQLite(path, anchor, config); err != nil {
		t.Fatal(err)
	}
	store, err := admission.OpenRuntimeSQLite(path, anchor)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	domain := strings.Repeat("a", 64)
	image := nativeapi.Pool{Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("a", 64),
		Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"}, StoragePool: "storage", Bridge: "bridge"}
	policy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{Version: nativeapi.PolicyVersion, Controller: selectedReviewController,
		Host: "a", DomainID: domain, NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64),
		ServerVersion: nativeapi.NativeVersion, Pools: map[string]nativeapi.Pool{poolID: image}})
	if err != nil {
		t.Fatal(err)
	}
	var nativeDescriptor nativeidentity.Descriptor
	nativeServer, tlsClient, tlsOwner := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != nativeidentity.Path || r.Method != "GET" || r.TLS == nil || len(r.TLS.VerifiedChains) != 1 {
			t.Error("native fixture exceeded identity read")
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(nativeDescriptor)
	}))
	nativeDescriptor = nativeidentity.Descriptor{DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf:  nativeidentity.Fingerprint(nativeServer.Certificate().Raw),
		OwnerClientLeaf:  nativeidentity.Fingerprint(tlsOwner.Certificates[0].Certificate[0]),
		NativeServerKey:  strings.Repeat("c", 64),
		NativeOrigin:     nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)),
		NativeScope:      nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")),
		NativeServerName: "isolated-native", NativeServerVersion: "6.0.4"}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	native, err := nativeidentity.Observe(ctx, nativeidentity.Configuration{Endpoint: nativeServer.URL, TLS: tlsClient,
		OwnerServerLeaf: nativeDescriptor.OwnerServerLeaf, OwnerClientLeaf: nativeDescriptor.OwnerClientLeaf,
		PolicyDigest: policy.Digest(), DomainID: domain})
	if err != nil {
		t.Fatal(err)
	}
	bound, err := admission.ObservedNativeHostBinding("a", native)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindHostIdentities(ctx, fence, []admission.HostBinding{bound}); err != nil {
		t.Fatal(err)
	}
	bound, err = store.LookupHostBinding(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := store.EnrollNativeDomain(ctx, admission.NativeDomainSpec{Controller: selectedReviewController, Host: "a",
		HostBindingSequence: bound.Sequence, DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerClientLeaf: nativeDescriptor.OwnerClientLeaf, OwnerServerLeaf: nativeDescriptor.OwnerServerLeaf}, native)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{Host: "a",
		ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}}}); err != nil {
		t.Fatal(err)
	}
	if err := store.ProfileUpsert(ctx, "small", size.CPU, size.RAM, size.Disk); err != nil {
		t.Fatal(err)
	}
	managed, tlsManaged, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/pools/"+poolID || r.TLS == nil || len(r.TLS.VerifiedChains) != 1 {
			t.Error("managed fixture exceeded exact pool scope")
			w.WriteHeader(400)
			return
		}
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("7", 64))
		w.Header().Set(managedsource.ControllerHeader, selectedReviewController)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": poolID, "repo_id": repoID, "provider_name": "capacity", "flavor": "small",
			"image": "prebuilt", "os_type": "linux", "os_arch": "amd64"})
	}))
	key := sha256.Sum256(managed.Certificate().RawSubjectPublicKeyInfo)
	observe := func() stockidentity.Observation {
		t.Helper()
		o, err := stockidentity.Observe(ctx, stockidentity.Configuration{Endpoint: managed.URL, TLS: tlsManaged, Pool: poolID,
			Provider: "capacity", ManagedServerKeyPin: hex.EncodeToString(key[:]), ManagedControllerID: selectedReviewController})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	o := observe()
	authority := admission.StockProviderAuthority{Controller: selectedReviewController, PoolID: poolID, ProviderName: "capacity", ClientFingerprint: strings.Repeat("f", 64)}
	request := admission.BrokerPoolProfileRequest{ExpectedResources: size,
		SourceIdentity: o.SourceIdentity(), SizeProfile: "small", Authority: authority,
		Execution: admission.ExecutionImage{Controller: selectedReviewController, Flavor: "small", Image: "prebuilt",
			Fingerprint: image.Fingerprint, Type: "container", Arch: "amd64", Profiles: []string{"runner"}}}
	policies := map[int64]nativeapi.Policy{enrolled.Sequence: policy}
	recorded, err := store.RegisterBrokerPoolProfile(ctx, request, o, policies)
	if err != nil || len(recorded.Domains) != 1 {
		t.Fatal("missing authentic prior selected profile", err)
	}
	pin := admission.SelectedExistingPoolPins{AdmissionLineage: store.RuntimeLineageFingerprint(), RepositoryID: repoID,
		StockSourceIdentity: o.SourceIdentity(), ProfileSequence: recorded.Sequence, Authority: authority, Domain: recorded.Domains[0], Host: bound}
	revise := func() error {
		next := request
		next.ExpectedProfileSequence = recorded.Sequence
		out, err := store.RegisterBrokerPoolProfile(ctx, next, o, policies)
		if err == nil && out.Sequence == recorded.Sequence {
			return errors.New("selected fixture did not advance profile revision")
		}
		return err
	}
	replacePath := func() error {
		displaced := path + ".displaced"
		if err := os.Rename(path, displaced); err != nil {
			return err
		}
		t.Cleanup(func() {
			_ = os.Remove(path)
			if err := os.Rename(displaced, path); err != nil {
				t.Errorf("restore only the local fixture path: %v", err)
			}
		})
		return os.WriteFile(path, []byte("different fixture inode"), 0600)
	}
	return store, pin, observe, revise, replacePath
}

func selectedReviewSettingsRow() map[string]any {
	return map[string]any{"id": poolID, "repo_id": repoID, "provider_name": "capacity", "image": "prebuilt", "flavor": "small",
		"os_type": "linux", "os_arch": "amd64", "max_runners": 2,
		"generation": 19, "template_id": 7, "enable_shell": false, "tags": []any{map[string]string{"name": "isolated-runner"}},
		"extra_specs": map[string]string{}, "endpoint": map[string]string{"name": "reviewed-github"}}
}

func TestSelectedExistingRepositoryReadOnlyJoinsIndependentExactSources(t *testing.T) {
	for _, mode := range []string{"exact", "without-original-ack", "unconfirmed-original-ack", "wrong-owner-pin", "changed-github-after-read",
		"lost-local-selection", "enabled", "same-spec-changed-fingerprint", "different-forge", "controller-changed-after-pool", "profile-changed-during-read", "expired-before-read", "admission-path-replaced-during-read", "original-observation-expires-during-read", "writes-enabled"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			store, selection, observe, revise, replaceAdmissionPath := selectedReviewLocalAdmission(t)
			var mu sync.Mutex
			var stockCalls []string
			var returnAfterOriginalExpiry time.Time
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.Method != "GET" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer selected-read-fixture" {
					t.Errorf("read-only reviewer leaked source scope: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(403)
					return
				}
				stockCalls = append(stockCalls, r.URL.Path)
				switch r.URL.Path {
				case "/api/v1/controller":
					if len(stockCalls) == 1 {
						switch mode {
						case "admission-path-replaced-during-read":
							if err := replaceAdmissionPath(); err != nil {
								t.Errorf("could not replace private admission fixture: %v", err)
							}
						case "original-observation-expires-during-read":
							// This response crosses the original sample's cutoff,
							// while the independently timed review is still live.
							time.Sleep(time.Until(returnAfterOriginalExpiry))
						}
					}
					id := selectedReviewController
					if mode == "controller-changed-after-pool" && len(stockCalls) == 4 {
						id = nextID
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"controller_id": id, "version": "v0.2.2"})
				case "/api/v1/repositories/" + repoID:
					end := map[string]any{"name": "reviewed-github", "endpoint_type": "github", "base_url": "https://github.com/", "api_base_url": "https://api.github.com"}
					cred := map[string]any{"name": "reviewed-app", "forge_type": "github", "auth-type": "app", "id": 27, "endpoint": end}
					_ = json.NewEncoder(w).Encode(map[string]any{"id": repoID, "owner": "team", "name": "repo", "credentials_id": 27,
						"credentials_name": "reviewed-app", "credentials": cred, "endpoint": end})
				case "/api/v1/repositories/" + repoID + "/pools/" + poolID:
					row := selectedReviewSettingsRow()
					switch mode {
					case "profile-changed-during-read":
						if err := revise(); err != nil {
							t.Errorf("could not record new, otherwise matching profile: %v", err)
						}
					case "enabled":
						row["enabled"] = true
					case "same-spec-changed-fingerprint":
						row["generation"] = 20
					case "different-forge":
						row["endpoint"] = map[string]string{"name": "other-forge"}
					}
					_ = json.NewEncoder(w).Encode(row)
				default:
					t.Error("unexpected stock route", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			client, err := garmapi.NewManagement(garmapi.ManagementConfig{Endpoint: server.URL, Token: "selected-read-fixture",
				Trust: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, Providers: []string{"capacity"},
				RepositoryIDs: []string{repoID}, AllowWrites: mode == "writes-enabled"})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			j, err := InitializeJournal(filepath.Join(privateJournalDir(t), "settings.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			m, err := New(client, j)
			if err != nil {
				t.Fatal(err)
			}
			github, origin, writer, gitCalls, moved := originFixtureAtAuthority(t, j, client, "github.com")
			if mode == "without-original-ack" {
				writer.createErr = errors.New("original acknowledgement unavailable")
			}
			if mode == "unconfirmed-original-ack" {
				writer.readErr = errors.New("original readback unavailable")
			}
			if _, err := m.registerRepositoryOrigin(ctx, origin, github, writer); err != nil &&
				!((mode == "without-original-ack" || mode == "unconfirmed-original-ack") && errors.Is(err, ErrOutcomeUnknown)) {
				t.Fatal(err)
			}
			if mode == "wrong-owner-pin" {
				origin.GitHubOwnerID++
			}
			poolPinBytes, err := json.Marshal(selectedReviewSettingsRow())
			if err != nil {
				t.Fatal(err)
			}
			poolPin := sha256.Sum256(poolPinBytes)
			spec := garmapi.DisabledPoolSpec{ProviderName: "capacity", MaxRunners: 2, Image: "prebuilt", Flavor: "small",
				Arch: "amd64", TemplateID: 7, Tags: []string{"isolated-runner"}}
			fixed := selectedExistingRepositoryScope{RegistrationID: origin.key(), ForgeEndpoint: origin.ForgeEndpoint, SettingsFingerprint: hex.EncodeToString(poolPin[:]),
				GitHubRepositoryID: origin.GitHubID, GitHubOwnerID: origin.GitHubOwnerID, Selection: selection, Spec: spec}
			review, err := newSelectedExistingRepositoryReviewer(m, store, fixed, github)
			if mode == "writes-enabled" {
				if err == nil || review != nil || len(stockCalls) != 0 {
					t.Fatal("write-capable source became eligible")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// Mutating the caller slice cannot change fixed configuration.
			spec.Tags[0] = "incorrect-caller-mutation"
			if mode == "changed-github-after-read" {
				moved.Store(gitCalls.Load() + 2)
			}
			priorCalls := gitCalls.Load()
			previousAudit, err := j.Audit(ctx, 0, 30)
			if err != nil {
				t.Fatal(err)
			}
			selected := observe()
			if mode == "lost-local-selection" {
				selected = stockidentity.Observation{}
			}
			if mode == "original-observation-expires-during-read" {
				mu.Lock()
				returnAfterOriginalExpiry = selected.ObservedAt().Add(5*time.Second + 20*time.Millisecond)
				mu.Unlock()
				// Give the original age cutoff headroom before the whole-call
				// timeout. This is a genuine old mTLS sample, not a fake clock.
				time.Sleep(time.Second)
			}
			reviewStarted := time.Now()
			reviewCtx := ctx
			if mode == "expired-before-read" {
				reviewCtx = deadlineBeforeTimerFixture{Context: ctx, deadline: time.Now().Add(-time.Nanosecond)}
			}
			got, err := review.review(reviewCtx, selected)
			reviewElapsed := time.Since(reviewStarted)
			mu.Lock()
			paths := append([]string(nil), stockCalls...)
			mu.Unlock()
			if mode == "exact" {
				wantPaths := []string{"/api/v1/controller", "/api/v1/repositories/" + repoID, "/api/v1/repositories/" + repoID + "/pools/" + poolID, "/api/v1/controller"}
				if err != nil || !got.HistoricalRegistrationAcknowledged || !got.SelectedExistingPoolDisabled || got.PoolObservedAt.IsZero() ||
					gitCalls.Load()-priorCalls != 2 || !reflect.DeepEqual(paths, wantPaths) {
					t.Fatalf("wrong authentic selected review: %+v %v %v", got, err, paths)
				}
			} else if !errors.Is(err, errSelectedExistingRepositoryReview) || got != (selectedExistingRepositoryReview{}) {
				t.Fatalf("ambiguous evidence returned a positive review: %+v %v", got, err)
			}
			switch mode {
			case "without-original-ack", "unconfirmed-original-ack", "wrong-owner-pin", "lost-local-selection", "expired-before-read":
				if len(paths) != 0 || gitCalls.Load() != priorCalls {
					t.Fatal("missing local origin crossed a remote query boundary")
				}
			case "admission-path-replaced-during-read", "original-observation-expires-during-read":
				if !reflect.DeepEqual(paths, []string{"/api/v1/controller"}) || gitCalls.Load()-priorCalls != 1 {
					t.Fatalf("stale/replaced selection allowed a later upstream read: stock=%v GitHub delta=%d", paths, gitCalls.Load()-priorCalls)
				}
				if mode == "original-observation-expires-during-read" && (reviewElapsed >= 5*time.Second || time.Now().Before(returnAfterOriginalExpiry)) {
					t.Fatal("fixture did not isolate original observation expiry from the review deadline", reviewElapsed)
				}
			}
			afterAudit, err := j.Audit(ctx, 0, 30)
			if err != nil || !reflect.DeepEqual(afterAudit, previousAudit) || writer.creates != 1 {
				t.Fatal("selected-existing observation changed journal or re-entered the writer", err)
			}
		})
	}
}
