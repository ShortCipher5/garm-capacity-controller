package main

import (
	"os"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

type diskCache map[string][]adminview.RunnerDiskHealthReading

func (d diskCache) SnapshotRunnerDiskHealth() map[string][]adminview.RunnerDiskHealthReading {
	return d
}
func TestDiskArchiveVerifiedCacheAndAliases(t *testing.T) {
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil || observations.Init(dir, "site", 1, 100) != nil {
		t.Fatal("init")
	}
	a, err := observations.Open(dir, "site", true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	now := time.Now().UTC()
	r := remoteRunnerDiskRouteConfiguration{HostID: "demo", ReviewExpiresAt: now.Add(time.Minute), Scope: remoteRunnerDiskScope{StoragePool: "one", DeviceMajor: 8}}
	cfg := diskArchiveConfig{Directory: dir, Lineage: "site"}
	alias := r
	alias.Scope.StoragePool = "two"
	alias.Scope.MountID++
	if cfg.valid([]remoteRunnerDiskRouteConfiguration{r, alias}) {
		t.Fatal("duplicate device")
	}
	d := diskCache{"demo": {{StoragePool: "one", ObservedAt: now.Add(-time.Second), ExpiresAt: now.Add(30 * time.Second), TotalBytes: 8000, AvailableBytes: 7000, TotalInodes: 100, AvailableInodes: 0}}}
	for range 2 {
		if err := archiveDiskSnapshot(t.Context(), []remoteRunnerDiskRouteConfiguration{r}, d, a); err != nil {
			t.Fatal(err)
		}
	}
	d["demo"][0].ObservedAt = now.Add(-time.Minute)
	d["demo"][0].ExpiresAt = now.Add(-time.Second)
	if err := archiveDiskSnapshot(t.Context(), []remoteRunnerDiskRouteConfiguration{r}, d, a); err != nil {
		t.Fatal(err)
	}
	page, err := a.Query(t.Context(), observations.Filter{})
	if err != nil || len(page.Events) != 1 || *page.Events[0].Sample.StorageAvailableInodes != 0 || page.Events[0].Sample.StorageScope != "runner" {
		t.Fatal(page, err)
	}
}
