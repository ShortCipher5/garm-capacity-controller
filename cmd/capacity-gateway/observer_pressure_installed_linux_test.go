//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	dir, err := os.MkdirTemp("/run", "garm-pressure-input-fixture-")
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
			HostID: "site", ConnectionRevision: 4, OriginSHA256: pin, ScopeSHA256: pin, DaemonSPKISHA256: pin,
		},
	}}}
	if !roster.matches(cohorts) {
		t.Fatal("same original physical route refused")
	}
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
