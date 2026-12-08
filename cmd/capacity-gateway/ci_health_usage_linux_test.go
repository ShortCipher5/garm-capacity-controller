package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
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

func TestCIHealthUsagePersistenceFailureAttemptsOnceAndKeepsTiming(t *testing.T) {
	f := newCIHistoryFixture(t)
	ctx := t.Context()
	if err := f.runtime.attachOwnedHistoryWithTrends(f.owned, f.expect); err != nil {
		t.Fatal(err)
	}
	stage := f.runtime.activeHistory()

	// Use a real empty, flocked sidecar as a lifecycle fixture. Its separate
	// history is never consulted for usage since timing persistence will fail.
	sidecarHistoryRoot, err := os.OpenRoot(testReviewDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	defer sidecarHistoryRoot.Close()
	sidecarHistory, err := cihealth.OpenHistory(ctx, cihealth.HistoryInput{Enabled: true, Root: sidecarHistoryRoot, Initialize: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sidecarHistory.Close()
	usageDir := testReviewDirectory(t)
	usageRoot, err := os.OpenRoot(usageDir)
	if err != nil {
		t.Fatal(err)
	}
	defer usageRoot.Close()
	sidecarInput := cihealth.UsageAttachmentInput{Enabled: true, Root: usageRoot, History: sidecarHistory, Initialize: true}
	usage, err := cihealth.OpenQualifiedUsageAttachments(ctx, sidecarInput)
	if err != nil {
		t.Fatal(err)
	}
	f.runtime.attachUsage(usage)

	to := time.Now().UTC().Truncate(time.Second)
	cycle, err := cihealthsource.ReadCycle(ctx, f.runtime.source, f.runtime.repos, to.Add(-time.Hour), to)
	if err != nil || cycle.State() != cihealthsource.CycleObserved {
		t.Fatalf("expected clean timing cycle, got %v: %v", cycle.State(), err)
	}
	const intent = "ci-health-history-v1.intent"
	file, err := f.root.OpenFile(intent, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil || file.Close() != nil {
		t.Fatal("could not stage fixture uncertainty marker", err)
	}
	calls := 0
	persist := func(h *cihealthsource.BackgroundCycleHistory, ctx context.Context, c cihealthsource.Cycle) (cihealthsource.HistoryCycleReceipt, error) {
		calls++
		if h != stage {
			t.Fatal("persistence crossed history owner")
		}
		r, err := h.PersistCycle(ctx, c)
		if err == nil {
			t.Fatal("uncertain retained history unexpectedly accepted persistence")
		}
		return r, err
	}
	if err := f.runtime.publishCycleWithPersistence(ctx, cycle, persist); err != nil || calls != 1 {
		t.Fatalf("wanted exactly one optional persistence attempt without timing loss: calls=%d, err=%v", calls, err)
	}
	if f.runtime.activeHistory() != nil || f.runtime.activeUsage() != nil {
		t.Fatal("optional history or dependent usage remained attached")
	}
	if _, err := f.root.Stat(intent); err != nil {
		t.Fatal("uncertain retention state was modified", err)
	}

	// Repeated concurrent cleanup must not affect new ownership of the same
	// sidecar directory after its old lock and retention worker were released.
	sidecarInput.Initialize = false
	reopened, err := cihealth.OpenQualifiedUsageAttachments(ctx, sidecarInput)
	if err != nil {
		t.Fatal("dependent sidecar lock was not released", err)
	}
	defer reopened.Close()
	var detach sync.WaitGroup
	for range 4 {
		detach.Go(f.runtime.disableHistory)
	}
	detach.Wait()
	replaced, err := cihealth.OpenQualifiedUsageAttachments(ctx, sidecarInput)
	if err == nil {
		_ = replaced.Close()
		t.Fatal("old runtime disturbed the replacement sidecar owner")
	}

	const token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	budget := admission.Resources{CPU: 1, RAM: 1, Runners: 1}
	policy := admission.Config{Global: budget, Hosts: map[string]admission.Host{"a": {Budget: budget, Mode: "enabled", ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{"pool": {Budget: budget, Hosts: []string{"a"}}}, MaxObservationAge: time.Minute}
	store, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "admission.db"), policy)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h, err := adminview.New(store, token, nil, false)
	if err != nil || h.SetCIHealthSnapshot(f.runtime.snapshot) != nil {
		t.Fatal("fixture owner route unavailable", err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/admin/api/v1/ci-health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	h.ServeHTTP(response, req)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `"state":"observed"`) || strings.Contains(body, `"history":`) || strings.Contains(body, `"resource_usage":`) || strings.Contains(body, `"usage_expires_at":`) {
		t.Fatalf("ordinary timing did not survive without optional usage and history: %d %s", response.Code, body)
	}
}
