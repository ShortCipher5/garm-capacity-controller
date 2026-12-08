package garmapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSingleStockStageCapabilityRejectsAllOtherWritesBeforeNetwork(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(503)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	repo := "00000000-0000-4000-8000-000000000123"
	foreign := "00000000-0000-4000-8000-000000000124"
	config := ManagementConfig{
		Endpoint: server.URL, Token: "synthetic", Trust: &tls.Config{RootCAs: roots},
		Providers: []string{"reviewed"}, RepositoryIDs: []string{repo},
	}
	spec := DisabledPoolSpec{ProviderName: "reviewed", MaxRunners: 2, Image: "exact-1", Flavor: "standard", Arch: "amd64", Tags: []string{"test"}, TemplateID: 7}
	c, err := NewStockPoolStageClient(config, spec)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.PermitsStockRegistrationReadback(repo) || !c.DisabledPoolCreationEnabled() {
		t.Fatal("stage capability cannot establish a stock registration proof")
	}
	ctx := context.Background()
	digest := strings.Repeat("a", 64)
	if _, err := c.UpdatePool(ctx, repo, digest, PoolUpdate{}); !errors.Is(err, ErrManagementDisabled) {
		t.Fatalf("pool update: %v", err)
	}
	if _, err := c.UpdateRepositoryBalancer(ctx, repo, digest, "roundrobin"); !errors.Is(err, ErrManagementDisabled) {
		t.Fatalf("repository update: %v", err)
	}
	for _, template := range []uint64{0, 8} {
		wrong := spec
		wrong.TemplateID = template
		if _, err := c.PostDisabledRepoPool(ctx, repo, digest, wrong); !errors.Is(err, ErrManagementDisabled) {
			t.Fatalf("template drift: %v", err)
		}
	}
	if _, err := c.PostDisabledRepoPoolGuarded(ctx, foreign, digest, spec, func(context.Context) error { return nil }); !errors.Is(err, ErrManagementUnsafe) {
		t.Fatalf("repository drift: %v", err)
	}
	if attempts.Load() != 0 {
		t.Fatal("out-of-scope request contacted the API")
	}
	other := config
	other.AllowWrites = true
	if _, err := NewStockPoolStageClient(other, spec); !errors.Is(err, ErrManagementUnsafe) {
		t.Fatal("constructor admitted broad management grant")
	}
}

func TestStockStageGuardRunsAfterFinalRepositoryRead(t *testing.T) {
	repo := "00000000-0000-4000-8000-000000000123"
	var reads, posts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/api/v1/repositories/"+repo {
			reads.Add(1)
			_, _ = w.Write([]byte(`{"id":"` + repo + `","owner":"fixture","name":"known","pool_balancing_type":"roundrobin"}`))
			return
		}
		posts.Add(1)
		w.WriteHeader(503)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	config := ManagementConfig{Endpoint: server.URL, Token: "synthetic", Trust: &tls.Config{RootCAs: roots}, Providers: []string{"capacity"}, RepositoryIDs: []string{repo}}
	spec := DisabledPoolSpec{ProviderName: "capacity", MaxRunners: 2, Image: "exact", Flavor: "small", Arch: "amd64", Tags: []string{"reviewed"}, TemplateID: 7}
	c, err := NewStockPoolStageClient(config, spec)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	r, err := c.Repository(ctx, repo)
	if err != nil || reads.Load() != 1 {
		t.Fatalf("read: %v %d", err, reads.Load())
	}
	if _, err = c.PostDisabledRepoPool(ctx, repo, r.Fingerprint, spec); !errors.Is(err, ErrManagementNotDispatched) || reads.Load() != 1 {
		t.Fatalf("dedicated stage accepted unguarded operation: %v", err)
	}
	calls := 0
	_, err = c.PostDisabledRepoPoolGuarded(ctx, repo, r.Fingerprint, spec, func(context.Context) error {
		calls++
		if reads.Load() != 2 {
			t.Fatal("last stock read did not finish before the guard")
		}
		return ErrManagementUnsafe
	})
	if !errors.Is(err, ErrManagementNotDispatched) || calls != 1 || posts.Load() != 0 {
		t.Fatalf("revoked no-dispatch check: error=%v guards=%d posts=%d", err, calls, posts.Load())
	}
}
