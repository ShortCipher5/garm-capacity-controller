package admission

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

const selectedPoolController = "33333333-3333-4333-8333-333333333333"
const selectedPoolSibling = "44444444-4444-4444-8444-444444444444"

type selectedPoolObserve func(pool string, provider ...string) stockidentity.Observation
type selectedPoolRegister func(pool string, sequence int64, observed stockidentity.Observation, leaf ...string) BrokerPoolProfile

func selectedPoolManagedFixture(t *testing.T, identity string) selectedPoolObserve {
	t.Helper()
	// The fixture's same held TLS endpoint and source header expose either
	// real provider name. Changing only this field must not change SourceIdentity.
	var providers sync.Map
	server, trust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pool := strings.TrimPrefix(r.URL.Path, "/api/v1/pools/")
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.TLS == nil ||
			len(r.TLS.VerifiedChains) != 1 || (pool != profilePool && pool != selectedPoolSibling) {
			t.Error("selected observation did not use the pinned read-only mTLS path")
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		provider, ok := providers.Load(pool)
		if !ok {
			t.Error("missing fixture provider selection")
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		w.Header().Set(managedsource.SourceHeader, identity)
		w.Header().Set(managedsource.ControllerHeader, selectedPoolController)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": pool, "repo_id": profileRepo, "provider_name": provider, "flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64"})
	}))
	pin := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	return func(pool string, selection ...string) stockidentity.Observation {
		t.Helper()
		provider := "capacity"
		if len(selection) != 0 {
			provider = selection[0]
		}
		providers.Store(pool, provider)
		v, err := stockidentity.Observe(context.Background(), stockidentity.Configuration{Endpoint: server.URL, Provider: provider, Pool: pool,
			ManagedServerKeyPin: hex.EncodeToString(pin[:]), ManagedControllerID: selectedPoolController, TLS: trust})
		if err != nil || !v.Valid() || v.ControllerID() != selectedPoolController {
			t.Fatal("could not obtain genuine managed-source observation", err)
		}
		return v
	}
}

func selectedExistingFixture(t *testing.T) (*SQLiteStore, SelectedExistingPoolPins, selectedPoolObserve, selectedPoolRegister) {
	t.Helper()
	ctx := context.Background()
	config := fixture(time.Now())
	budget := Pool{Budget: Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}, Hosts: []string{"a"}}
	config.Pools[profilePool] = budget
	config.Pools[selectedPoolSibling] = budget
	db := filepath.Join(sqliteBackupDir(t), "active.db")
	pin := filepath.Join(sqliteBackupDir(t), "holder.anchor")
	if err := InitializeSQLite(db, pin, config); err != nil {
		t.Fatal(err)
	}
	store, err := OpenRuntimeSQLite(db, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	p := nativeapi.Pool{Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("a", 64), Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"}, StoragePool: "storage", Bridge: "bridge"}
	policy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{Version: nativeapi.PolicyVersion, Controller: selectedPoolController, Host: "a", DomainID: strings.Repeat("a", 64),
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: nativeapi.NativeVersion,
		Pools: map[string]nativeapi.Pool{profilePool: p, selectedPoolSibling: p}})
	if err != nil {
		t.Fatal(err)
	}
	f := nativeExecutionFixtureOnStoreForController(t, config, store, selectedPoolController, policy.Digest())
	if err := store.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	observe := selectedPoolManagedFixture(t, strings.Repeat("7", 64))
	register := func(pool string, sequence int64, o stockidentity.Observation, leaf ...string) BrokerPoolProfile {
		t.Helper()
		client := strings.Repeat("f", 64)
		if len(leaf) != 0 {
			client = leaf[0]
		}
		execution := placementRequest("unused").Execution
		execution.Controller, execution.Name = selectedPoolController, ""
		got, err := store.RegisterBrokerPoolProfile(ctx, BrokerPoolProfileRequest{ExpectedProfileSequence: sequence,
			SourceIdentity: o.SourceIdentity(), SizeProfile: "small", Execution: execution,
			Authority: StockProviderAuthority{Controller: selectedPoolController, PoolID: pool, ProviderName: o.Facts().Provider, ClientFingerprint: client}},
			o, map[int64]nativeapi.Policy{f.binding.Sequence: policy})
		if err != nil {
			t.Fatal("register real fixture profile", err)
		}
		return got
	}
	v := register(profilePool, 0, observe(profilePool))
	host, err := store.LookupHostBinding(ctx, "a")
	if err != nil || len(v.Domains) != 1 {
		t.Fatal("missing exact native host evidence", err)
	}
	return store, SelectedExistingPoolPins{AdmissionLineage: store.RuntimeLineageFingerprint(), RepositoryID: profileRepo, StockSourceIdentity: v.SourceIdentity,
		ProfileSequence: v.Sequence, Authority: v.Authority, Domain: v.Domains[0], Host: host}, observe, register
}

func TestSelectedExistingPoolUsesExactPinnedReadWithoutWriting(t *testing.T) {
	store, pin, observe, register := selectedExistingFixture(t)
	ctx := context.Background()
	observeThis := observe(profilePool)
	// A second pool owned by the same exact authority is ordinary, not ambiguous.
	_ = register(selectedPoolSibling, 0, observe(selectedPoolSibling))
	var before int64
	if err := store.db.QueryRow("SELECT max(sequence) FROM audit").Scan(&before); err != nil {
		t.Fatal(err)
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE metadata SET config=? WHERE id=1", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	// A separate committed WAL reader sees the authentic configuration, even
	// while the writer holds changed, uncommitted bytes on its connection.
	got, err := store.ReviewSelectedExistingPool(ctx, pin, observeThis)
	if err != nil || !got.Matches(pin) || !got.ObservedAt().Equal(observeThis.ObservedAt()) {
		t.Fatalf("exact selected identity unavailable: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var after int64
	if err := store.db.QueryRow("SELECT max(sequence) FROM audit").Scan(&after); err != nil || before != after {
		t.Fatal("read changed authoritative audit", err)
	}
	var none SelectedExistingPoolIdentity
	if none.Matches(pin) {
		t.Fatal("zero observation passed match")
	}
}

func TestSelectedExistingPoolRefusesChangedScopesAndHistoricalAmbiguity(t *testing.T) {
	store, pin, observe, register := selectedExistingFixture(t)
	ctx := context.Background()
	o := observe(profilePool)
	for _, tc := range []struct {
		name   string
		change func(*SelectedExistingPoolPins)
	}{
		{"repository", func(p *SelectedExistingPoolPins) { p.RepositoryID = selectedPoolSibling }},
		{"controller", func(p *SelectedExistingPoolPins) { p.Authority.Controller = selectedPoolSibling }},
		{"pool", func(p *SelectedExistingPoolPins) { p.Authority.PoolID = selectedPoolSibling }},
		{"provider leaf", func(p *SelectedExistingPoolPins) { p.Authority.ClientFingerprint = strings.Repeat("e", 64) }},
		{"source", func(p *SelectedExistingPoolPins) { p.StockSourceIdentity = strings.Repeat("e", 64) }},
		{"profile", func(p *SelectedExistingPoolPins) { p.ProfileSequence++ }},
		{"domain", func(p *SelectedExistingPoolPins) { p.Domain.PolicyDigest = strings.Repeat("e", 64) }},
		{"host", func(p *SelectedExistingPoolPins) { p.Host.ScopeFingerprint = strings.Repeat("e", 64) }},
		{"lineage", func(p *SelectedExistingPoolPins) { p.AdmissionLineage = strings.Repeat("e", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := pin
			tc.change(&changed)
			if got, err := store.ReviewSelectedExistingPool(ctx, changed, o); !errors.Is(err, ErrSelectedExistingPool) || got.Matches(changed) {
				t.Fatal("changed scope supplied positive evidence", err)
			}
		})
	}
	if _, err := store.ReviewSelectedExistingPool(ctx, pin, stockidentity.Observation{}); !errors.Is(err, ErrSelectedExistingPool) {
		t.Fatal("unverified source accepted", err)
	}
	stale, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	if _, err := store.ReviewSelectedExistingPool(stale, pin, o); !errors.Is(err, ErrSelectedExistingPool) {
		t.Fatal("expired context accepted", err)
	}
	other := selectedPoolManagedFixture(t, strings.Repeat("8", 64))
	sibling := register(selectedPoolSibling, 0, other(selectedPoolSibling))
	register(selectedPoolSibling, sibling.Sequence, observe(selectedPoolSibling))
	// Every current profile now agrees, but the sibling really had a
	// different source identity for this repository earlier. Do not choose a
	// winner from only the latest head.
	if _, err := store.ReviewSelectedExistingPool(ctx, pin, observe(profilePool)); !errors.Is(err, ErrSelectedExistingPool) {
		t.Fatal("historical owner ambiguity ignored", err)
	}
}

func TestSelectedExistingPoolRefusesLaterEquivalentProfileAndOfflineClone(t *testing.T) {
	store, pin, observe, register := selectedExistingFixture(t)
	ctx := context.Background()
	latest := observe(profilePool)
	next := register(profilePool, pin.ProfileSequence, latest)
	if next.Sequence == pin.ProfileSequence || next.PoolFingerprint == "" {
		t.Fatal("missing later same-owner profile")
	}
	if _, err := store.ReviewSelectedExistingPool(ctx, pin, latest); !errors.Is(err, ErrSelectedExistingPool) {
		t.Fatal("superseded profile sequence was reused", err)
	}
	pin.ProfileSequence = next.Sequence
	if _, err := store.ReviewSelectedExistingPool(ctx, pin, latest); err != nil {
		t.Fatal("independently selected current revision unavailable", err)
	}
	path := filepath.Join(sqliteBackupDir(t), "selected.db")
	if err := store.BackupSQLite(ctx, path); err != nil {
		t.Fatal(err)
	}
	copy, err := OpenSQLite(path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer copy.Close()
	if _, err := copy.ReviewSelectedExistingPool(ctx, pin, observe(profilePool)); !errors.Is(err, ErrSelectedExistingPool) {
		t.Fatal("diagnostic archive used as active corroboration", err)
	}
}

func TestSelectedExistingPoolRejectsHistoricalProviderAuthorityDrift(t *testing.T) {
	ctx := context.Background()
	for _, pool := range []string{profilePool, selectedPoolSibling} {
		which := "selected/"
		if pool == selectedPoolSibling {
			which = "sibling/"
		}
		for _, field := range []string{"provider name", "client leaf"} {
			t.Run(which+field, func(t *testing.T) {
				store, pin, observe, register := selectedExistingFixture(t)
				previous := pin.ProfileSequence
				first := observe(pool)
				if pool == selectedPoolSibling {
					previous = register(pool, 0, first).Sequence
				}
				var changed BrokerPoolProfile
				switch field {
				case "provider name":
					drift := observe(pool, "capacity-alt")
					if drift.SourceIdentity() != first.SourceIdentity() {
						t.Fatal("test must change only provider name on the same authenticated source")
					}
					changed = register(pool, previous, drift)
					if changed.Authority.ProviderName != "capacity-alt" ||
						changed.Authority.ClientFingerprint != pin.Authority.ClientFingerprint {
						t.Fatal("fixture did not record exact provider-name drift")
					}
				case "client leaf":
					changed = register(pool, previous, first, strings.Repeat("e", 64))
					if changed.Authority.ProviderName != pin.Authority.ProviderName ||
						changed.Authority.ClientFingerprint != strings.Repeat("e", 64) {
						t.Fatal("fixture did not record exact client-leaf drift")
					}
				}
				restored := register(pool, changed.Sequence, observe(pool))
				if restored.SourceIdentity != pin.StockSourceIdentity || restored.Authority.ProviderName != pin.Authority.ProviderName ||
					restored.Authority.ClientFingerprint != pin.Authority.ClientFingerprint {
					t.Fatal("head was not restored to matching authority")
				}
				if pool == profilePool {
					// Make all current state and the selected revision agree,
					// so only the permanent historical disagreement refuses.
					pin.ProfileSequence = restored.Sequence
				}
				if got, err := store.ReviewSelectedExistingPool(ctx, pin, observe(profilePool)); !errors.Is(err, ErrSelectedExistingPool) || got.Matches(pin) {
					t.Fatal("historical provider authority drift was silently resolved", err)
				}
			})
		}
	}
}

func TestSelectedExistingPoolObservationFreshnessIndependentOfLiveContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		seen time.Time
		want bool
	}{
		{"now", now, true},
		{"exact bound", now.Add(-selectedExistingPoolMaxAge), true},
		{"too old", now.Add(-selectedExistingPoolMaxAge - time.Nanosecond), false},
		{"future", now.Add(time.Nanosecond), false},
		{"absent", time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ctx.Err() != nil || selectedPoolObservationCurrent(tc.seen, now) != tc.want {
				t.Fatal("observation timestamp or live context mishandled")
			}
		})
	}
}
