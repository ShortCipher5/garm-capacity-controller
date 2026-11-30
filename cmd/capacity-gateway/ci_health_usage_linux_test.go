package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/workflowevidence"
)

const testUsageRefusal = "CI Health history startup refused: verified job-usage attachments are unavailable from documented sources"

func TestCIHealthUsageOptInShape(t *testing.T) {
	base := testReviewShape()
	base.EnableCIHealthUsage = true
	base.CIHealth.Usage = &ciHealthUsageConfiguration{Directory: "/var/lib/fixture-ci/usage", Device: 3, Inode: 4}
	for name, mutate := range map[string]func(*configuration){
		"usage flag only":    func(c *configuration) { c.CIHealth.Usage = nil },
		"usage block only":   func(c *configuration) { c.EnableCIHealthUsage = false },
		"no history opt-in":  func(c *configuration) { c.EnableCIHealthHistory = false },
		"no history block":   func(c *configuration) { c.CIHealth.History = nil },
		"relative directory": func(c *configuration) { c.CIHealth.Usage.Directory = "./usage" },
		"missing device pin": func(c *configuration) { c.CIHealth.Usage.Device = 0 },
		"timing directory": func(c *configuration) {
			c.CIHealth.Usage.Device, c.CIHealth.Usage.Inode = c.CIHealth.History.Device, c.CIHealth.History.Inode
		},
	} {
		t.Run(name, func(t *testing.T) {
			usage := *base.CIHealth.Usage
			history := *base.CIHealth.History
			conf := base
			conf.CIHealth = &ciHealthConfiguration{Repositories: base.CIHealth.Repositories, History: &history, Usage: &usage}
			mutate(&conf)
			if err := validateCIHealthConfiguration(conf); err != errCIHealthConfiguration {
				t.Fatalf("invalid usage startup shape accepted: %v", err)
			}
		})
	}
	if err := validateCIHealthConfiguration(base); err != nil {
		t.Fatal("valid static usage shape rejected", err)
	}
	if err := validateCIHealthConfiguration(configuration{}); err != nil {
		t.Fatal("default startup touched usage", err)
	}
	plain := testReviewShape()
	if err := validateCIHealthConfiguration(plain); err != nil {
		t.Fatal("history-only startup required usage", err)
	}
	if err := attachConfiguredCIUsage(t.Context(), plain, nil, nil); err != nil {
		t.Fatal("usage-disabled startup touched the sidecar", err)
	}
	if err := attachConfiguredCIUsage(t.Context(), configuration{}, nil, nil); err != nil {
		t.Fatal("default startup touched the sidecar", err)
	}
	if err := validateCIHealthConfiguration(configuration{EnableCIHealthUsage: true}); err != errCIHealthConfiguration {
		t.Fatal("usage opt-in without any CI Health configuration was accepted", err)
	}
}

func TestCIHealthUsageStartupFailsClosedWithoutQualifiedSource(t *testing.T) {
	historyDir := testReviewDirectory(t)
	usageDir := testReviewDirectory(t)
	f := newCIHistoryFixture(t)
	ctx := t.Context()
	conf := f.startup
	conf.Admin.Listen = "127.0.0.1:0"
	conf.EnableCIHealthHistory = true
	conf.EnableCIHealthUsage = true
	conf.CIHealth.History = new(ciHealthHistoryConfiguration)
	*conf.CIHealth.History = testReviewPin(t, historyDir)
	usagePin := func(dir string) ciHealthUsageConfiguration {
		t.Helper()
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		stat := info.Sys().(*syscall.Stat_t)
		return ciHealthUsageConfiguration{Directory: dir, Device: uint64(stat.Dev), Inode: stat.Ino}
	}
	conf.CIHealth.Usage = new(ciHealthUsageConfiguration)
	*conf.CIHealth.Usage = usagePin(usageDir)
	review := conf.CIHealth.History
	review.SourceID = f.runtime.source.SourceID()
	review.SnapshotSHA256 = strings.Repeat("a", 64)
	scope := f.expect[0].Scope
	zero := int64(0)
	review.Workflows = []ciHealthHistoryScope{{RepositoryID: scope.RepositoryID, WorkflowID: scope.WorkflowID, Revision: &zero, Checkpoint: &zero}}
	root, err := os.OpenRoot(historyDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	seed, err := cihealth.OpenHistory(ctx, cihealth.HistoryInput{Enabled: true, Root: root, Initialize: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(historyDir, testHistorySnapshot))
	if err != nil {
		t.Fatal(err)
	}
	review.SnapshotSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	runtime, err := buildCIHealth(conf, &f.demand)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.close)
	readsBefore := f.reads.Load()
	if err := attachConfiguredCIHistory(ctx, conf, runtime); !errors.Is(err, errCIHealthConfiguration) ||
		gatewayStartupFailureMessage(err) != testUsageRefusal {
		t.Fatalf("usage sidecar opened without a qualified source: %v", err)
	}
	if runtime.activeUsage() != nil || runtime.activeHistory() != nil {
		t.Fatal("refused startup left runtime attachments behind")
	}
	if entries, err := os.ReadDir(usageDir); err != nil || len(entries) != 0 {
		t.Fatalf("refused startup touched the usage directory: %v, %v", entries, err)
	}
	if f.reads.Load() != readsBefore {
		t.Fatal("startup polled the read source")
	}
	// Even a canonical empty sidecar snapshot is not adopted: the documented
	// capability matrix is enforced before any file is interpreted.
	const emptySidecar = `{"format":"garm-ci-job-usage-v2","enrolled":[],"attachments":[]}`
	sidecarPath := filepath.Join(usageDir, "ci-job-usage-v2.json")
	if err := os.WriteFile(sidecarPath, []byte(emptySidecar), 0600); err != nil {
		t.Fatal(err)
	}
	if err := attachConfiguredCIHistory(ctx, conf, runtime); gatewayStartupFailureMessage(err) != testUsageRefusal {
		t.Fatalf("unqualified source adopted a sidecar snapshot: %v", err)
	}
	if raw, err := os.ReadFile(sidecarPath); err != nil || string(raw) != emptySidecar {
		t.Fatalf("refused startup rewrote the sidecar snapshot: %q, %v", raw, err)
	}
	conf.CIHealth.Usage.Inode++
	if err := attachConfiguredCIHistory(ctx, conf, runtime); gatewayStartupFailureMessage(err) !=
		"CI Health history startup refused: reviewed history directory custody could not be verified" {
		t.Fatalf("mismatched usage directory identity accepted: %v", err)
	}
	conf.CIHealth.Usage.Inode--
	conf.EnableCIWorkflowResources = true
	conf.CIHealth.WorkflowEvidence = &workflowevidence.Config{
		RepositoryID: scope.RepositoryID,
		WorkflowID:   scope.WorkflowID,
		Metadata:     workflowevidence.Pin{Socket: "/private/fixture-metadata", PublicKey: strings.Repeat("a", 64), PeerUID: 59001},
		Capture:      workflowevidence.Pin{Socket: "/private/fixture-capture", PublicKey: strings.Repeat("b", 64), PeerUID: 59002},
	}
	if err := validateCIHealthConfiguration(conf); err != nil {
		t.Fatal("independent workflow and usage opt-ins did not compose statically", err)
	}
	both, err := buildCIHealth(conf, &f.demand)
	if err != nil || both.sizing == nil {
		t.Fatal("both opt-ins failed static runtime composition", err)
	}
	t.Cleanup(both.close)
	if err := attachConfiguredCIHistory(ctx, conf, both); gatewayStartupFailureMessage(err) != testUsageRefusal ||
		both.activeHistory() != nil || both.activeUsage() != nil || both.resourceSource.Load() != nil {
		t.Fatal("signed workflow reader configuration must not qualify the sidecar or start an owner", err)
	}
	if f.reads.Load() != readsBefore {
		t.Fatal("combined refusal polled GitHub timing")
	}
	if raw, err := os.ReadFile(sidecarPath); err != nil || string(raw) != emptySidecar {
		t.Fatal("combined refusal changed the sidecar", err)
	}

}

func TestCIHealthUsageOffByDefaultLeavesPlainTiming(t *testing.T) {
	f := newCIHistoryFixture(t)
	if f.runtime.activeUsage() != nil {
		t.Fatal("default runtime constructed a usage sidecar")
	}
	if err := f.runtime.attachOwnedHistory(f.owned, f.expect); err != nil {
		t.Fatal(err)
	}
	if !f.runtime.runCycle(t.Context()) || f.runtime.activeHistory() == nil {
		t.Fatal("plain positive cycle failed")
	}
	to := time.Now().UTC().Truncate(time.Second)
	cycle, err := cihealthsource.ReadCycle(t.Context(), f.runtime.source, f.runtime.repos, to.Add(-time.Hour), to)
	if err != nil || len(cycle.Facts()) == 0 {
		t.Fatalf("fixture cycle unavailable: %v, %v", cycle.State(), err)
	}
	if got := observeCycleJobUsage(t.Context(), f.runtime.activeHistory(), nil, cycle); len(got) != 0 {
		t.Fatalf("nil sidecar leaked usage: %d", len(got))
	}
}
