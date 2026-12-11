package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type reportingFleetBrowserStore struct {
	*admission.SQLiteStore
	t *testing.T
}

func (s reportingFleetBrowserStore) ReplaceActiveBrokerPolicy(ctx context.Context, change admission.Tier1WriterEnvelope, policy admission.BrokerPolicy) (int64, bool, error) {
	sequence, replayed, err := s.SQLiteStore.ReplaceActiveBrokerPolicy(ctx, change, policy)
	if err != nil {
		state, readErr := s.SQLiteStore.ReadBrokerGrantState(ctx)
		s.t.Logf("writer policy outcome: %v; initial validation: %v; readiness: %t; charged: %+v; current read: %v; draft: %+v",
			err, admission.ValidateBrokerPolicy(policy), state.Ready, state.Allocated.Global, readErr, policy)
	}
	return sequence, replayed, err
}

// Browser CI builds the production assets and opts in to the subprocess. The
// listener, activated writer, original roles and ledger are all disposable.
func TestActiveFleetBrowser(t *testing.T) {
	assetPath := os.Getenv("GARM_ACTIVE_FLEET_BROWSER_ASSETS")
	if assetPath == "" {
		t.Skip("set GARM_ACTIVE_FLEET_BROWSER_ASSETS to the built console assets")
	}
	assets, err := os.OpenRoot(assetPath)
	if err != nil {
		t.Fatal(err)
	}
	defer assets.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	pki := newCLITestPKI(t)
	db, identity, _, _, _, writerTLS, operator := setupActivatedCLILedger(t, pki)
	srv, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{Database: db, IdentityFile: identity, ServerTLS: writerTLS})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	store := srv.Store()
	activation, authority, err := store.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.ReadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !snapshot.Ready {
		fence, err := store.BeginReconciliation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// The independent loopback fixture observes one empty host after the
		// real store has started a fresh reconciliation fence.
		if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{
			Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true,
		}}}); err != nil {
			t.Fatal(err)
		}
	}
	read, write := strings.Repeat("a", 64), strings.Repeat("b", 64)
	admin, err := adminview.New(store, read, assets, true)
	if err != nil {
		t.Fatal(err)
	}
	admin.SetFleetPolicyGeneration(authority.Generation)
	policy := &fleetPolicyHandler{store: reportingFleetBrowserStore{store, t}, generation: authority.Generation, operatorLeaf: activation.Spec.OperatorClientLeaf, tokenHash: sha256.Sum256([]byte("Bearer " + write))}
	mux := http.NewServeMux()
	mux.Handle("/admin/api/v1/fleet-policy", policy)
	mux.Handle("/admin/api/v1/fleet-policy/receipts/", policy)
	mux.Handle("/", readOnlyFleetDashboard(admin, read, func(ctx context.Context) bool {
		_, current, err := store.LookupTier1Activation(ctx)
		return err == nil && current.Generation == authority.Generation && current.Status == "active"
	}))
	server := httptest.NewUnstartedServer(mux)
	server.TLS = srv.TLSConfig()
	server.TLS.ClientAuth = tls.VerifyClientCertIfGiven
	server.StartTLS()
	defer server.Close()
	leaf, err := x509.ParseCertificate(server.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	manifest, err := json.Marshal(map[string]string{
		"origin": server.URL, "spki": base64.StdEncoding.EncodeToString(spki[:]), "ca": pki.caPath,
		"cert": operator.Certificate, "key": operator.Key, "read": read, "write": write,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "browser-fixture.json")
	if err := os.WriteFile(path, manifest, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "node", "../../web/e2e/active-fleet.mjs", path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("active fleet browser check failed: %v\n%s", err, out)
	}
	profiles, err := store.Profiles(ctx)
	if err != nil || !slices.ContainsFunc(profiles, func(profile admission.Profile) bool {
		return profile.Name == "browser-medium" && profile.CPUMillis == 2000 && profile.RAMMiB == 3072 && profile.DiskMiB == 8192
	}) || slices.ContainsFunc(profiles, func(profile admission.Profile) bool { return profile.Name == "denied-size" }) {
		t.Fatalf("unexpected persisted size catalog: %+v (%v)", profiles, err)
	}
	state, err := store.ReadBrokerGrantState(ctx)
	if err != nil || !slices.ContainsFunc(state.Policy.Groups, func(group admission.ServerGroup) bool {
		return group.ID == activation.Spec.Scopes[0].GroupID && group.Limit.CPU == 1500 && group.Limit.Disk == 8192
	}) || !slices.ContainsFunc(state.Policy.Groups, func(group admission.ServerGroup) bool {
		return group.Name == "Browser standby group" && slices.Equal(group.Hosts, []string{"host-a"}) && len(group.Repositories)+len(group.Pools) == 0
	}) {
		t.Fatalf("unexpected persisted group policy: %+v (%v)", state.Policy, err)
	}
}
