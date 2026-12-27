//go:build linux

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerpressureowner"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestInstalledPressureRefusesRootCollectorAndWritableInputs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixture uses root-controlled parents and the collector UID")
	}
	if installedObserverProcess() {
		t.Fatal("root accepted as collector")
	}
	// An isolated root-owned parent can replace /run in restricted test environments.
	// The production private-path checks still apply to every ancestor.
	parent := os.Getenv("GARM_TEST_PRIVATE_ROOT")
	if parent == "" {
		parent = "/run"
	}
	dir, err := os.MkdirTemp(parent, "garm-pressure-input-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "private.input")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, observerpressureowner.CollectorUID, observerpressureowner.CollectorUID); err != nil {
		t.Fatal(err)
	}
	if installedObserverFile(path, observerpressureowner.CollectorUID, 0600) == nil {
		t.Fatal("ordinary writable file accepted as a protected deployment input")
	}
}

func TestInstalledPressureMatchesWriterScopeAndPhysicalRoute(t *testing.T) {
	pin := strings.Repeat("d", 64)
	site := tier1writer.SiteAssignmentReport{
		WriterGeneration: 3, WriterLineage: pin, Activation: pin,
		Site: gateway.SiteAssignments{Host: "site", Owner: gateway.SiteOwner{
			NativeKey: pin, NativeOrigin: pin, NativeRoute: pin, BindingRevision: 4,
		}, Assignments: []gateway.SiteAssignment{
			{Repository: "repo-a", Pool: "pool-a", Provider: "capacity"},
			{Repository: "repo-b", Pool: "pool-b", Provider: "capacity"},
		}},
	}
	digest, err := siteRosterDigest(site)
	if err != nil {
		t.Fatal(err)
	}
	roster := installedPressureRoster{epoch: 2, digest: digest, report: site}
	config := observerDashboardConfig{Stock: observerStockConfig{
		Repositories: []string{"repo-b", "repo-a"}, Providers: []string{"capacity"},
	}}
	if !matchesManagedObserverScope(config, site) {
		t.Fatal("matching canonical managed scope refused")
	}
	config.Stock.Repositories = config.Stock.Repositories[:1]
	if matchesManagedObserverScope(config, site) {
		t.Fatal("partial observer scope accepted")
	}
	cohorts := []observerPressureCohort{{host: "site", monitoring: enrolledmonitoring.OptIn{
		Enrollment: enrolledmonitoring.Enrollment{
			HostID: "site", ConnectionRevision: 13, OriginSHA256: pin, ScopeSHA256: pin, DaemonSPKISHA256: pin,
		},
	}}}
	if !roster.matches(cohorts) {
		t.Fatal("same original physical route refused across independent revision counters")
	}
	cohorts[0].monitoring.Enrollment.ConnectionRevision = 0
	if roster.matches(cohorts) {
		t.Fatal("missing connection revision was accepted")
	}
	cohorts[0].monitoring.Enrollment.ConnectionRevision = 13
	cohorts[0].monitoring.Enrollment.DaemonSPKISHA256 = strings.Repeat("e", 64)
	if roster.matches(cohorts) {
		t.Fatal("a same-name replacement daemon inherited the signed roster")
	}
	site.Site.Assignments[0].Repository = "other"
	different, err := siteRosterDigest(site)
	if err != nil || different == digest {
		t.Fatal("assignment change retained the old signed identity")
	}
}

func installedVerifierFixture(t *testing.T) (installedPressureVerifier, tier1writer.SiteAssignmentReport) {
	t.Helper()
	pin := strings.Repeat("d", 64)
	r := tier1writer.SiteAssignmentReport{WriterGeneration: 1, WriterLineage: pin, Activation: pin,
		Site: gateway.SiteAssignments{Host: "site", Assignments: []gateway.SiteAssignment{{Repository: "repo", Pool: "pool"}}}}
	digest, err := siteRosterDigest(r)
	if err != nil {
		t.Fatal(err)
	}
	trust := observerPressureDeploymentTrust{epoch: 1}
	return installedPressureVerifier{
		trust: trust, expected: digest, ownerLive: func() bool { return true },
		trustRead: func() (observerPressureDeploymentTrust, error) { return trust, nil },
	}, r
}

func TestInstalledPressureRefusesWithdrawnWriterBeforeSpawnEvenWithManagedLock(t *testing.T) {
	v, original := installedVerifierFixture(t)
	// The identity read before lock acquisition saw this report. The proxy
	// still holds its own lock after the canonical writer was withdrawn.
	if digest, err := siteRosterDigest(original); err != nil || digest != v.expected {
		t.Fatal("fixture")
	}
	v.read = func(context.Context) (tier1writer.SiteAssignmentReport, error) {
		return tier1writer.SiteAssignmentReport{}, errors.New("writer withdrawn")
	}
	if child, err := startInstalledPressure(context.Background(), v, func() (*observerpressureowner.Generation, error) {
		t.Fatal("supervisor started child without canonical writer under lock")
		return nil, nil
	}); child != nil || err == nil {
		t.Fatal("stale proposal retained authority", err)
	}
}

func TestInstalledPressureMonitorRenewsImmediatelyAndStopsOnWriterWithdrawal(t *testing.T) {
	v, original := installedVerifierFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	readCount, renewCount := 0, 0
	v.read = func(probe context.Context) (tier1writer.SiteAssignmentReport, error) {
		if _, ok := probe.Deadline(); !ok {
			t.Fatal("unbounded writer read")
		}
		readCount++
		if readCount > 1 {
			return tier1writer.SiteAssignmentReport{}, errors.New("writer withdrawn")
		}
		return original, nil
	}
	if err := monitorInstalledPressure(ctx, v, make(chan struct{}), func(observerpressureowner.ProofWindow) error {
		renewCount++
		return nil
	}); err == nil || readCount != 2 || renewCount != 1 {
		t.Fatalf("monitor reused old proof or waited before first verification: reads=%d renewals=%d err=%v", readCount, renewCount, err)
	}
}

func TestPreparedDashboardCannotPublishAfterOwnerWithdrawal(t *testing.T) {
	live := true
	w := httptest.NewRecorder()
	h := guardedObserverResponse(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		live = false
		_, _ = w.Write([]byte("stale"))
	}), func() bool { return live })
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/api/observer", nil))
	if w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 {
		t.Fatal("withdrawn owner emitted a dashboard response", w.Result().Status)
	}
}
