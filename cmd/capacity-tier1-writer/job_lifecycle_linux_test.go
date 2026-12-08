//go:build linux

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestWriterCoreLifecycleEnrollmentWithMetricsOff(t *testing.T) {
	input := writerJobLifecycleConfig{GitHubConfig: "/private/github", Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: "repo", GitHubID: 23}}}
	leaf := strings.Repeat("a", 64)
	pin := admission.Tier1OwnerIdentityPin{Host: "host", DomainBindingSequence: 2, DomainID: leaf, PolicyDigest: strings.Repeat("b", 64), OwnerClientLeaf: leaf, OwnerServerLeaf: strings.Repeat("c", 64)}
	authority := admission.StockProviderAuthority{Controller: "controller", PoolID: "pool", ProviderName: "stock", ClientFingerprint: strings.Repeat("d", 64)}
	scope := admission.Tier1ScopePin{PoolID: "pool", RepositoryID: "repo", Host: "host", Authority: authority}
	profile := admission.BrokerPoolProfile{Repository: "repo", Authority: authority, SourceIdentity: leaf, PoolFingerprint: leaf,
		Domains: []admission.BrokerProfileDomain{{Host: "host", Sequence: 2, DomainID: pin.DomainID, PolicyDigest: pin.PolicyDigest}}}
	cfg := writerServeConfig{Controller: "controller", JobLifecycle: &input, Pools: map[string]writerPoolConfig{"pool": {GitHubURL: "https://github.example/org/app",
		Hosts: map[string]writerHostConfig{"host": {DomainBindingSequence: 2, OwnerClientLeaf: pin.OwnerClientLeaf, OwnerServerLeaf: pin.OwnerServerLeaf}}}}}
	spec := admission.Tier1ActivationSpec{ControllerID: cfg.Controller, Owners: []admission.Tier1OwnerIdentityPin{pin}, Scopes: []admission.Tier1ScopePin{scope}}
	spec.Scopes = append(spec.Scopes, admission.Tier1ScopePin{PoolID: "dir-pool", RepositoryID: "dir-repo", Host: "dir-host", StorageBackend: nativeidentity.DirStorageBackend})
	repos := []demandrepair.CIRepository{{Repository: demandrepair.Repository{GarmID: "repo", Host: "github.example", Owner: "org", Name: "app"}, GitHubID: 23}}
	resolved, err := configuredWriterJobLifecycle(cfg)
	if err != nil || cfg.JobUsage != nil || cfg.jobUsageEnabled || resolved.Repositories[0].GitHubID != 23 {
		t.Fatalf("metrics-off lifecycle config refused: %v", err)
	}
	routes, err := verifiedWriterLifecycleRoutes(cfg, spec, map[string]admission.BrokerPoolProfile{"pool": profile}, repos)
	if err != nil || len(routes) != 1 || routes[0].pin != pin {
		t.Fatalf("exact lifecycle route refused: %v", err)
	}
	mismatch := profile
	mismatch.Repository = "other"
	if _, err := verifiedWriterLifecycleRoutes(cfg, spec, map[string]admission.BrokerPoolProfile{"pool": mismatch}, repos); !errors.Is(err, errWriterJobLifecycle) {
		t.Fatal("foreign repository accepted")
	}
	if _, err := verifiedWriterLifecycleRoutes(cfg, spec, map[string]admission.BrokerPoolProfile{"pool": profile}, nil); !errors.Is(err, errWriterJobLifecycle) {
		t.Fatal("partial numeric repository roster accepted")
	}
	cfg.JobLifecycle = nil
	if _, err := configuredWriterJobLifecycle(cfg); !errors.Is(err, errWriterJobLifecycle) {
		t.Fatal("active lane missing exact lifecycle configuration was accepted")
	}
	cfg.JobUsage = &writerJobUsageConfig{GitHubConfig: input.GitHubConfig, Repositories: input.Repositories}
	if _, err := configuredWriterJobLifecycle(cfg); err != nil {
		t.Fatal("existing usage enrollment cannot supply common lifecycle", err)
	}
	cfg.JobLifecycle = &writerJobLifecycleConfig{GitHubConfig: input.GitHubConfig, Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: "repo", GitHubID: 24}}}
	if _, err := configuredWriterJobLifecycle(cfg); !errors.Is(err, errWriterJobLifecycle) {
		t.Fatal("two competing lifecycle enrollments accepted")
	}
}
