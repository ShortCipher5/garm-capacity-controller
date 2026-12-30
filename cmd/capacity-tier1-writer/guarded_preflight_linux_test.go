package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
)

func TestGuardedPreflightPrivateCustody(t *testing.T) {
	pki := newCLITestPKI(t)
	cfg := fixtureGuardedDirServeConfig()
	cfg.Database = filepath.Join(pki.dir, "must-not-exist.db")
	cfg.ServerTLS, _, _ = pki.mintFiles(t, "server", false)
	cfg.Garm.TLS, _, _ = pki.mintFiles(t, "proxy", true)
	r := cfg.GuardedDir[0]
	r.Provider = nil
	r.RetainedOnly = true
	r.LeaseTLS, _, _ = pki.mintFiles(t, "lease", true)
	r.ReaderTLS, _, _ = pki.mintFiles(t, "reader", true)
	r.OwnerTLS, _, _ = pki.mintFiles(t, "owner", true)
	r.ServerSPKI = strings.Repeat("3", 64)
	cfg.GuardedDir = []writerGuardedDirConfig{r, r}
	addresses := []string{"172.31.254.1:9444", "172.31.254.2:9444"}
	for i, addr := range addresses {
		cfg.GuardedDir[i].Endpoint = "https://" + addr
	}
	check := func(wantOK bool) {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(pki.dir, "serve.json")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		err = run(context.Background(), []string{"serve", "--config", path, "--check-config", "--allow-experimental-tier1-writer", "--allow-experimental-guarded-dir-writer"}, io.Discard, io.Discard)
		if (err == nil) != wantOK || err != nil && (!errors.Is(err, errConfig) || strings.Contains(err.Error(), "172.31.") || strings.Contains(err.Error(), pki.dir)) {
			t.Fatalf("expected success=%v, got %v", wantOK, err)
		}
		if _, err := os.Stat(cfg.Database); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("preflight touched database")
		}
	}
	check(false)
	cfg.GuardedDir[0].CustodianPrivateAddress = addresses[0]
	check(false)
	second := &cfg.GuardedDir[1]
	for _, bad := range []string{addresses[0], "172.31.254.2:9445", "192.0.2.1:9444"} {
		second.CustodianPrivateAddress = bad
		check(false)
	}
	second.CustodianPrivateAddress = addresses[1]
	check(true)
	second.ReaderTLS = second.LeaseTLS
	check(false)
}

func TestGuardedPreflightRepositoryCoverage(t *testing.T) {
	cfg := fixtureGuardedDirServeConfig()
	cfg.GuardedDir[0].LaneTemplateOnly = true
	id := cfg.GuardedDir[0].Route.Allocation.RepositoryID
	cfg.GuardedDirJobs = &writerJobLifecycleConfig{
		Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: id, GitHubID: 101}},
	}
	if err := checkGuardedJobCoverage(cfg, nil); err != nil {
		t.Fatal(err)
	}
	pins := cfg.GuardedDirJobs.Repositories
	cfg.GuardedDirJobs.Repositories = append(pins, demandobserver.CIHealthRepositoryPin{GarmID: "uncovered", GitHubID: 102})
	if err := checkGuardedJobCoverage(cfg, nil); !errors.Is(err, errWriterJobLifecycle) {
		t.Fatal("extra repository passed without a route or enrollment bundle", err)
	}
	cfg.GuardedDirJobs.Repositories = cfg.GuardedDirJobs.Repositories[1:]
	if err := checkGuardedJobCoverage(cfg, nil); !errors.Is(err, errWriterJobLifecycle) {
		t.Fatal("wrong repository passed with the same pin count", err)
	}
}
