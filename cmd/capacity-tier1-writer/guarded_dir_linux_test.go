//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func fixtureGuardedDirAllocation(controllerID, host, poolID, repoID, groupID string, tag byte) nativeidentity.DirAllocation {
	h := func(b byte) string { return string(bytes.Repeat([]byte{b}, 64)) }
	id := h(tag)
	return nativeidentity.DirAllocation{
		Version:             nativeidentity.DirStagedAllocationVersion,
		StorageBackend:      nativeidentity.DirStorageBackend,
		ID:                  id,
		RequestKey:          id,
		RepositoryID:        repoID,
		GroupID:             groupID,
		GARMPoolID:          poolID,
		Controller:          controllerID,
		Host:                host,
		NativeProject:       "default",
		NativePool:          "isolated",
		NativeServerKey:     h('c'),
		NativeOrigin:        h('d'),
		NativeScope:         h('e'),
		DomainID:            h('f'),
		PolicyDigest:        h('6'),
		OwnerIncarnation:    h('1'),
		OwnerScopeSHA256:    h('2'),
		BootID:              "22222222-2222-4222-8222-222222222222",
		KernelRelease:       "6.12.1-fixture",
		MountNamespaceInode: 1,
		BackingDirectory:    nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253},
		BackingFile:         nativeidentity.DirMount{MountID: 19, Inode: 82 + uint64(tag), DeviceMajor: 253},
		SourceDirectory:     nativeidentity.DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID:      "66666666-6666-4666-8666-666666666666",
		LoopIndex:           9,
		DiskSequence:        33,
		AllocatedBytes:      1 << 30,
	}
}

func fixtureGuardedDirServeConfig() writerServeConfig {
	controllerID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	poolID := "11111111-1111-4111-8111-111111111111"
	repoID := "22222222-2222-4222-8222-222222222222"
	groupID := "88888888-8888-4888-8888-888888888888"
	const host = "host-a"

	alloc := fixtureGuardedDirAllocation(controllerID, host, poolID, repoID, groupID, 'a')
	route := admission.GuardedDirRoute{
		Allocation:            alloc,
		OwnerKey:              strings.Repeat("a", 64),
		StorageKey:            strings.Repeat("b", 64),
		FreeFloor:             1 << 20,
		PolicyGeneration:      3,
		ExclusionPolicySHA256: strings.Repeat("e", 64),
	}
	return writerServeConfig{
		guardedDirEnabled: true,
		Listen:            "127.0.0.1:9440",
		Controller:        controllerID,
		Database:          "/var/lib/garm-tier1-writer/active-v33.db",
		IdentityFile:      "/etc/garm-tier1-writer/writer-identity.json",
		ServerTLS:         securefiles.TLSFiles{},
		Garm: writerGarmConfig{
			ManagedProxy:      true,
			ProxyServerKeyPin: strings.Repeat("9", 64),
			Endpoint:          "https://127.0.0.1:9430",
		},
		GuardedDirRollout: &tier1writer.GuardedDirRolloutPolicy{
			Mode:                 tier1writer.GuardedDirModeCommissionedLive,
			AllowedRepositoryIDs: []int64{101},
			AllowedWorkflowIDs:   []int64{40},
			AdmittedHosts: map[string]tier1writer.GuardedDirHostAdmission{
				host: {
					Host:                   host,
					HostMode:               dircustody.HostModeCoexistenceScoped,
					OnboardingConfigSHA256: strings.Repeat("7", 64),
					Eligible:               true,
					Commissioned:           true,
				},
			},
		},
		GuardedDir: []writerGuardedDirConfig{{
			RepositoryNumericID: 101,
			Route:               route,
			Provider: &writerGuardedDirProviderConfig{
				RepositoryNumericID: 101,
				AllowedWorkflowIDs:  []int64{40},
			},
		}},
	}
}

func TestValidateServeConfigGuardedDirPolicyPins(t *testing.T) {
	base := fixtureGuardedDirServeConfig()
	if err := validateServeConfig(base); err != nil {
		t.Fatalf("correctly pinned commissioned_live config rejected: %v", err)
	}

	// Verify legacy unpinned shape remains separately permitted by GuardedDirRoute.Valid(),
	// while PolicyPinned() and ValidDeployed() reject it.
	legacyRoute := base.GuardedDir[0].Route
	legacyRoute.PolicyGeneration = 0
	legacyRoute.ExclusionPolicySHA256 = ""
	if !legacyRoute.Valid() {
		t.Fatal("legacy unpinned fixture shape should remain accepted by GuardedDirRoute.Valid()")
	}
	if legacyRoute.PolicyPinned() || legacyRoute.ValidDeployed() {
		t.Fatal("legacy unpinned route must fail PolicyPinned() and ValidDeployed()")
	}

	// Correctly pinned active + retained-only release route passes startup validation.
	retainedAlloc := fixtureGuardedDirAllocation(
		base.Controller, "host-a",
		"11111111-1111-4111-8111-111111111111",
		"22222222-2222-4222-8222-222222222222",
		"88888888-8888-4888-8888-888888888888",
		'9',
	)
	pinnedRetained := writerGuardedDirConfig{
		RetainedOnly: true,
		Route: admission.GuardedDirRoute{
			Allocation:            retainedAlloc,
			OwnerKey:              strings.Repeat("a", 64),
			StorageKey:            strings.Repeat("b", 64),
			FreeFloor:             1 << 20,
			PolicyGeneration:      2,
			ExclusionPolicySHA256: strings.Repeat("d", 64),
		},
	}
	withRetained := fixtureGuardedDirServeConfig()
	withRetained.GuardedDir = append(withRetained.GuardedDir, pinnedRetained)
	if err := validateServeConfig(withRetained); err != nil {
		t.Fatalf("correctly pinned active + retained_only release routes rejected: %v", err)
	}

	// Correctly pinned observation_only and rollout-less routes pass startup validation.
	obsOK := fixtureGuardedDirServeConfig()
	obsOK.GuardedDirRollout.Mode = tier1writer.GuardedDirModeObservationOnly
	obsOK.GuardedDir = append(obsOK.GuardedDir, pinnedRetained)
	if err := validateServeConfig(obsOK); err != nil {
		t.Fatalf("correctly pinned observation_only config rejected: %v", err)
	}
	noRolloutOK := fixtureGuardedDirServeConfig()
	noRolloutOK.GuardedDirRollout = nil
	noRolloutOK.GuardedDir = append(noRolloutOK.GuardedDir, pinnedRetained)
	if err := validateServeConfig(noRolloutOK); err != nil {
		t.Fatalf("correctly pinned rollout-less config rejected: %v", err)
	}

	// Exact startup-validation regressions: every deployed route shape must reject
	// blank, zero, partial, all-zero, or malformed policy pins before enabling.
	for _, tc := range []struct {
		name   string
		mutate func(*writerServeConfig)
	}{
		{
			name: "commissioned_live_both_pins_blank",
			mutate: func(cfg *writerServeConfig) {
				cfg.GuardedDir[0].Route.PolicyGeneration = 0
				cfg.GuardedDir[0].Route.ExclusionPolicySHA256 = ""
			},
		},
		{
			name: "commissioned_live_zero_policy_generation",
			mutate: func(cfg *writerServeConfig) {
				cfg.GuardedDir[0].Route.PolicyGeneration = 0
			},
		},
		{
			name: "commissioned_live_blank_exclusion_policy_sha256",
			mutate: func(cfg *writerServeConfig) {
				cfg.GuardedDir[0].Route.ExclusionPolicySHA256 = ""
			},
		},
		{
			name: "commissioned_live_all_zero_exclusion_policy_sha256",
			mutate: func(cfg *writerServeConfig) {
				cfg.GuardedDir[0].Route.ExclusionPolicySHA256 = strings.Repeat("0", 64)
			},
		},
		{
			name: "commissioned_live_uppercase_exclusion_policy_sha256",
			mutate: func(cfg *writerServeConfig) {
				cfg.GuardedDir[0].Route.ExclusionPolicySHA256 = strings.Repeat("E", 64)
			},
		},
		{
			name: "commissioned_live_short_exclusion_policy_sha256",
			mutate: func(cfg *writerServeConfig) {
				cfg.GuardedDir[0].Route.ExclusionPolicySHA256 = "abcd"
			},
		},
		{
			name: "commissioned_live_retained_only_both_pins_blank",
			mutate: func(cfg *writerServeConfig) {
				ret := pinnedRetained
				ret.Route.PolicyGeneration = 0
				ret.Route.ExclusionPolicySHA256 = ""
				cfg.GuardedDir = append(cfg.GuardedDir, ret)
			},
		},
		{
			name: "commissioned_live_retained_only_zero_policy_generation",
			mutate: func(cfg *writerServeConfig) {
				ret := pinnedRetained
				ret.Route.PolicyGeneration = 0
				cfg.GuardedDir = append(cfg.GuardedDir, ret)
			},
		},
		{
			name: "commissioned_live_retained_only_all_zero_digest",
			mutate: func(cfg *writerServeConfig) {
				ret := pinnedRetained
				ret.Route.ExclusionPolicySHA256 = strings.Repeat("0", 64)
				cfg.GuardedDir = append(cfg.GuardedDir, ret)
			},
		},
		{
			name: "observation_only_active_both_pins_blank",
			mutate: func(cfg *writerServeConfig) {
				cfg.GuardedDirRollout.Mode = tier1writer.GuardedDirModeObservationOnly
				cfg.GuardedDir[0].Route.PolicyGeneration = 0
				cfg.GuardedDir[0].Route.ExclusionPolicySHA256 = ""
			},
		},
		{
			name: "observation_only_retained_only_both_pins_blank",
			mutate: func(cfg *writerServeConfig) {
				cfg.GuardedDirRollout.Mode = tier1writer.GuardedDirModeObservationOnly
				ret := pinnedRetained
				ret.Route.PolicyGeneration = 0
				ret.Route.ExclusionPolicySHA256 = ""
				cfg.GuardedDir = append(cfg.GuardedDir, ret)
			},
		},
		{
			name: "rollout_nil_active_both_pins_blank",
			mutate: func(cfg *writerServeConfig) {
				cfg.GuardedDirRollout = nil
				cfg.GuardedDir[0].Route.PolicyGeneration = 0
				cfg.GuardedDir[0].Route.ExclusionPolicySHA256 = ""
			},
		},
		{
			name: "rollout_nil_retained_only_both_pins_blank",
			mutate: func(cfg *writerServeConfig) {
				cfg.GuardedDirRollout = nil
				ret := pinnedRetained
				ret.Route.PolicyGeneration = 0
				ret.Route.ExclusionPolicySHA256 = ""
				cfg.GuardedDir = append(cfg.GuardedDir, ret)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fixtureGuardedDirServeConfig()
			tc.mutate(&cfg)
			err := validateServeConfig(cfg)
			if !errors.Is(err, errGuardedDirPolicyPins) || !errors.Is(err, errConfig) {
				t.Fatalf("%s: expected errGuardedDirPolicyPins wrapping errConfig, got %v", tc.name, err)
			}
		})
	}

	// End-to-end CLI startup path: commissioned_live config with blank pins is
	// refused before opening any listener.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	unpinnedCfg := fixtureGuardedDirServeConfig()
	unpinnedCfg.GuardedDir[0].Route.PolicyGeneration = 0
	unpinnedCfg.GuardedDir[0].Route.ExclusionPolicySHA256 = ""
	raw, err := json.Marshal(unpinnedCfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "writer-unpinned.json")
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err = run(context.Background(), []string{"serve", "--config", cfgPath}, &stdout, &stderr)
	if !errors.Is(err, errGuardedDirPolicyPins) || !errors.Is(err, errConfig) {
		t.Fatalf("CLI serve accepted unpinned commissioned_live config or returned wrong error: %v", err)
	}
}

func TestProspectiveTemplateDoesNotInventStoragePolicy(t *testing.T) {
	cfg := fixtureGuardedDirServeConfig()
	x := &cfg.GuardedDir[0]
	x.LaneTemplateOnly = true
	x.Route.Allocation = nativeidentity.DirAllocation{Controller: cfg.Controller, Host: x.Route.Allocation.Host,
		GARMPoolID: x.Route.Allocation.GARMPoolID, RepositoryID: x.Route.Allocation.RepositoryID,
		GroupID: x.Route.Allocation.GroupID}
	x.Route.ExclusionPolicySHA256 = ""
	x.Fence = &writerGuardedDirFenceConfig{}
	x.GenerationContinuity = &dircapsule.GenerationContinuity{}
	x.Intake = &writerGuardedDirIntakeConfig{Continuity: &dirintake.ContinuityEndpoint{}}
	cfg.GuardedDirRollout.Mode = tier1writer.GuardedDirModeObservationOnly
	cfg.DirLaneProvisioners = []string{strings.Repeat("a", 64)}
	if err := validateServeConfig(cfg); err != nil {
		t.Fatalf("unallocated generation template rejected at config preflight: %v", err)
	}
	for name, bad := range map[string]func(*writerGuardedDirConfig){
		"static template":           func(c *writerGuardedDirConfig) { c.GenerationContinuity = nil },
		"live route":                func(c *writerGuardedDirConfig) { c.LaneTemplateOnly = false },
		"retained route":            func(c *writerGuardedDirConfig) { c.RetainedOnly = true },
		"allocated route":           func(c *writerGuardedDirConfig) { c.Route.Allocation.ID = strings.Repeat("a", 64) },
		"missing policy generation": func(c *writerGuardedDirConfig) { c.Route.PolicyGeneration = 0 },
		"malformed policy":          func(c *writerGuardedDirConfig) { c.Route.ExclusionPolicySHA256 = "not-a-hash" },
		"prebound lease": func(c *writerGuardedDirConfig) {
			c.Intake = &writerGuardedDirIntakeConfig{Continuity: &dirintake.ContinuityEndpoint{Pin: dirintake.ContinuityPin{LeaseID: strings.Repeat("a", 64)}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := *x
			bad(&c)
			if c.policyPinsReady() {
				t.Fatal("unproven route claimed policy readiness")
			}
		})
	}
}

func TestProspectiveBirthServeConfigRequiresExactCommissioningAndOptIn(t *testing.T) {
	// Exercise the writer config boundary, not the separate signed reader.
	// A passing preflight never fabricates successful live commissioning.
	cfg := fixtureGuardedDirServeConfig()
	d := &cfg.GuardedDir[0]
	a := d.Route.Allocation
	d.LaneTemplateOnly = true
	d.Route.Allocation = nativeidentity.DirAllocation{Controller: a.Controller, Host: a.Host,
		GARMPoolID: a.GARMPoolID, RepositoryID: a.RepositoryID, GroupID: a.GroupID}
	d.Fence = &writerGuardedDirFenceConfig{}
	d.Intake = &writerGuardedDirIntakeConfig{}
	d.InitialCommissioning = &dircommission.ReaderConfig{Scope: dircommission.Scope{
		Host: a.Host, RepositoryID: a.RepositoryID, RepositoryNumericID: 101,
	}}
	cfg.DirLaneProvisioners = []string{strings.Repeat("a", 64)}
	cfg.GuardedDirJobs = &writerJobLifecycleConfig{GitHubConfig: "fixture-only.json",
		Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: a.RepositoryID, GitHubID: 101}}}
	p := cfg.GuardedDirRollout.AdmittedHosts[a.Host]
	p.Eligible, p.Commissioned, p.ProspectiveBirth = false, false, true
	cfg.GuardedDirRollout.AdmittedHosts[a.Host] = p
	if err := validateServeConfig(cfg); err != nil {
		t.Fatalf("empty commissioned birth template rejected: %v", err)
	}
	if cfg.GuardedDirRollout.CommissionedLiveReady() {
		t.Fatal("prospective-only policy was allowed to auto-enable live writer startup")
	}
	commission := d.InitialCommissioning
	d.InitialCommissioning = nil
	if err := validateServeConfig(cfg); err == nil {
		t.Fatal("prospective template accepted without initial commissioning configuration")
	}
	d.InitialCommissioning = commission
	p.ProspectiveBirth = false
	cfg.GuardedDirRollout.AdmittedHosts[a.Host] = p
	if err := validateServeConfig(cfg); err == nil {
		t.Fatal("prospective template accepted without explicit opt-in")
	}
}
