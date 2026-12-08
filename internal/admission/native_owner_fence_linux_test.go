//go:build linux

package admission

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestGuardedOwnerEpochReconnectAllowsSameOwnerAndFencesReplacement(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	incarnation := strings.Repeat("1", 64)
	scopeHash := strings.Repeat("2", 64)
	domain := strings.Repeat("a", 64)

	var descriptor nativeidentity.Descriptor
	server, controllerTLS, ownerTLS := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		curIncarnation := incarnation
		curScope := scopeHash
		desc := descriptor
		mu.Unlock()

		w.Header().Set(nativeidentity.OwnerEpochHeader, curIncarnation)
		w.Header().Set(nativeidentity.OwnerEpochScopeHeader, curScope)
		switch r.URL.Path {
		case nativeidentity.Path:
			_ = json.NewEncoder(w).Encode(desc)
		case nativeidentity.OwnerEpochPath:
			challenge := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
			if len(challenge) != 64 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if want := r.Header.Get(nativeidentity.OwnerEpochHeader); want != "" && want != curIncarnation {
				w.WriteHeader(http.StatusConflict)
				return
			}
			_ = json.NewEncoder(w).Encode(nativeidentity.OwnerEpochRecord{
				Version:             nativeidentity.OwnerEpochVersion,
				DomainID:            desc.DomainID,
				PolicyDigest:        desc.PolicyDigest,
				OwnerClientLeaf:     desc.OwnerClientLeaf,
				OwnerServerLeaf:     desc.OwnerServerLeaf,
				ScopeSHA256:         curScope,
				Incarnation:         curIncarnation,
				Challenge:           challenge,
				NativeServerKey:     desc.NativeServerKey,
				NativeOrigin:        desc.NativeOrigin,
				NativeScope:         desc.NativeScope,
				NativeServerName:    desc.NativeServerName,
				NativeServerVersion: desc.NativeServerVersion,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	files := map[string]string{"bin/Runner.Listener": strings.Repeat("3", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	rawFiles, _ := json.Marshal(files)
	image := protectedboot.ImageDescriptor{
		InitSHA256: strings.Repeat("4", 64), LauncherSHA256: strings.Repeat("5", 64),
		BundleDigest: protectedboot.Hash(rawFiles), RunnerRelease: "2.321.0", UID: 1001, GID: 1001, Files: files,
	}
	policy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{
		Version: nativeapi.ProtectedPolicyVersion, Controller: "ctrl", Host: "host-a", DomainID: domain,
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4",
		Pools: map[string]nativeapi.Pool{
			"11111111-1111-4111-8111-111111111111": {
				Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("d", 64),
				Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"},
				StoragePool: "storage", Bridge: "bridge", ZFSDataset: "private", ProtectedImage: &image,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	descriptor = nativeidentity.Descriptor{
		DomainID:            domain,
		PolicyDigest:        policy.Digest(),
		OwnerServerLeaf:     nativeidentity.Fingerprint(server.TLS.Certificates[0].Certificate[0]),
		OwnerClientLeaf:     nativeidentity.Fingerprint(ownerTLS.Certificates[0].Certificate[0]),
		NativeServerKey:     strings.Repeat("e", 64),
		NativeOrigin:        nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)),
		NativeScope:         nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")),
		NativeServerName:    "owner-a",
		NativeServerVersion: "6.0.4",
	}

	budget := Resources{CPU: 2000, RAM: 2048, Disk: 8192, Runners: 1}
	dbPath := filepath.Join(t.TempDir(), "ledger.db")
	store, err := OpenSQLite(dbPath, Config{
		Global:            budget,
		MaxObservationAge: time.Hour,
		Hosts:             map[string]Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools:             map[string]Pool{"11111111-1111-4111-8111-111111111111": {Budget: budget, Hosts: []string{"host-a"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if err := store.PrepareGuardedStockTier1Journal(ctx); err != nil {
		t.Fatal(err)
	}

	ownerCfg := nativeidentity.Configuration{
		Endpoint:        server.URL,
		TLS:             controllerTLS,
		DomainID:        domain,
		PolicyDigest:    policy.Digest(),
		OwnerServerLeaf: descriptor.OwnerServerLeaf,
		OwnerClientLeaf: descriptor.OwnerClientLeaf,
	}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	obs, err := nativeidentity.Observe(ctx, ownerCfg)
	if err != nil {
		t.Fatal(err)
	}
	measured, err := ObservedNativeHostBinding("host-a", obs)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindHostIdentities(ctx, fence, []HostBinding{measured}); err != nil {
		t.Fatal(err)
	}
	host, err := store.LookupHostBinding(ctx, "host-a")
	if err != nil {
		t.Fatal(err)
	}
	domainBinding, err := store.EnrollNativeDomain(ctx, NativeDomainSpec{
		Controller: "ctrl", Host: "host-a", HostBindingSequence: host.Sequence,
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerClientLeaf: ownerCfg.OwnerClientLeaf, OwnerServerLeaf: ownerCfg.OwnerServerLeaf,
	}, obs)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteReconciliation(ctx, fence, InventorySnapshot{
		Hosts: []HostObservation{{Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}},
	}); err != nil {
		t.Fatal(err)
	}

	// Reserve one runner slot so we can verify charges remain held on owner replacement.
	if _, err := store.Admit(ctx, Request{
		Key:       "charged-slot",
		Pool:      "11111111-1111-4111-8111-111111111111",
		Host:      "host-a",
		Resources: Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1},
	}); err != nil {
		t.Fatal(err)
	}

	epochObs, err := nativeidentity.ObserveOwnerEpoch(ctx, ownerCfg)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := store.BindOrVerifyNativeOwnerEpoch(ctx, domainBinding.Sequence, epochObs)
	if err != nil || bound.OwnerIncarnation != incarnation || bound.OwnerScopeSHA256 != scopeHash {
		t.Fatalf("failed to bind initial owner epoch: %+v %v", bound, err)
	}

	// Reopen controller ledger and reconnect to the SAME still-authoritative owner.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenSQLite(dbPath, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ownerCfg.ExpectedOwnerEpoch = bound.OwnerIncarnation
	ownerCfg.ExpectedOwnerScope = bound.OwnerScopeSHA256
	reconnectObs, err := nativeidentity.ObserveOwnerEpoch(ctx, ownerCfg)
	if err != nil {
		t.Fatalf("controller restart could not observe same live owner: %v", err)
	}
	reconnected, err := store.BindOrVerifyNativeOwnerEpoch(ctx, domainBinding.Sequence, reconnectObs)
	if err != nil || reconnected != bound {
		t.Fatalf("controller restart did not reconnect to same owner epoch: %+v %v", reconnected, err)
	}

	// Simulate owner replacement/restore presenting the SAME TLS certificates and domain ID,
	// but a different in-memory CSPRNG OwnerIncarnation.
	mu.Lock()
	incarnation = strings.Repeat("9", 64)
	mu.Unlock()

	if _, err := nativeidentity.ObserveOwnerEpoch(ctx, ownerCfg); err == nil {
		t.Fatal("pinned client accepted replacement owner incarnation")
	}
	unpinned := ownerCfg
	unpinned.ExpectedOwnerEpoch = ""
	unpinned.ExpectedOwnerScope = ""
	replacementObs, err := nativeidentity.ObserveOwnerEpoch(ctx, unpinned)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.BindOrVerifyNativeOwnerEpoch(ctx, domainBinding.Sequence, replacementObs); !errors.Is(err, ErrNativeOwnerFence) {
		t.Fatalf("replacement owner inherited write authority: %v", err)
	}

	// Verify the reservation remains charged and original owner epoch remains immutable.
	snap, err := store.Snapshot(ctx)
	if err != nil || snap.Allocated.Global.Runners != 1 {
		t.Fatalf("owner replacement altered held reservation charge: %+v %v", snap.Allocated, err)
	}
	stillBound, err := store.LookupNativeOwnerEpoch(ctx, domainBinding.Sequence)
	if err != nil || stillBound != bound {
		t.Fatalf("replacement attempt altered durable owner epoch binding: %+v %v", stillBound, err)
	}
}
