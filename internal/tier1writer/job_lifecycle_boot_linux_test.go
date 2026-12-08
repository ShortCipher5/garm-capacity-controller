//go:build linux

package tier1writer

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
)

func TestActivatedWriterStartsExactLifecycleWithMetricsOff(t *testing.T) {
	fixture := setupActiveTier1Fixture(t)
	srv, _ := startTestWriterServer(t, t.Context(), fixture, fixture.writer1TLS)
	store := srv.Store()
	_, authority, err := store.LookupTier1Activation(t.Context())
	if err != nil || authority.Status != "active" || authority.Generation != 1 {
		t.Fatalf("real writer did not activate: %v", err)
	}
	github := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("binding-free lifecycle boot attempted unrelated upstream traffic: %s", r.URL.Path)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer github.Close()
	root := t.TempDir()
	ca, token := filepath.Join(root, "ca"), filepath.Join(root, "token")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: github.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("lifecycle-fixture-token"), 0600); err != nil {
		t.Fatal(err)
	}
	repositories := []demandrepair.Repository{
		{GarmID: fixture.repoA, Host: "github.example", Owner: "fixture", Name: "app"},
		{GarmID: fixture.repoB, Host: "github.example", Owner: "fixture", Name: "api"},
	}
	approved := demandobserver.Config{Enabled: true, GitHubEndpoint: github.URL, GitHubAuthority: "github.example", GitHubTokenFile: token, GitHubCAFile: ca,
		Repositories: repositories, InitialFrom: time.Now().Add(-time.Hour), IntervalSeconds: 60, MaxBackoffSeconds: 60, CheckpointPath: filepath.Join(root, "unused")}
	pins := []demandobserver.CIHealthRepositoryPin{{GarmID: fixture.repoA, GitHubID: 23}, {GarmID: fixture.repoB, GitHubID: 24}}
	source, err := demandobserver.NewCIHealthSource(approved, demandobserver.CIHealthInput{Enabled: true, Repositories: pins})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	// Same sealed service and generation checked start function used by the
	// metrics-off writer entry point. No usage hook, counters or history.
	observer, err := source.BindTier1JobObserver(store, authority.Generation, []jobobserver.Owner{fixture.lifecycleOwner}, 15*time.Second, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if stop, err := observer.StartBoundTier1(t.Context(), authority.AuthorityID+"stale"); !errors.Is(err, jobobserver.ErrConfiguration) {
		stop()
		t.Fatal("another authority started the installed observer")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	stop, err := observer.StartBoundTier1(ctx, authority.AuthorityID)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for observer.Latest().At.IsZero() {
		select {
		case <-ctx.Done():
			t.Fatal("metrics-off installed observer did not run an initial cycle")
		case <-poll.C:
		}
	}
	if status := observer.Latest(); status.Incomplete || status.Result.Examined != 0 {
		t.Fatalf("empty installed boot created evidence: %+v", status)
	}
	if _, err := os.Stat(approved.CheckpointPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("metrics-off core lifecycle touched demand checkpoints")
	}
}
