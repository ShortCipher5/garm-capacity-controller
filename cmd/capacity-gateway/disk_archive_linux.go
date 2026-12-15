package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"path/filepath"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

type diskArchiveConfig struct {
	Directory string `json:"directory"`
	Lineage   string `json:"lineage"`
}

// Independent paths or bind mounts of one ext4 device are not additional
// runner capacity. An archive review selects one canonical route per device.
func diskDevice(s remoteRunnerDiskScope) string {
	return fmt.Sprintf("runner-dir-%x", sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d/%d", s.HostFingerprint, s.BootID, s.DeviceMajor, s.DeviceMinor))))
}
func (cfg diskArchiveConfig) valid(routes []remoteRunnerDiskRouteConfiguration) bool {
	if !filepath.IsAbs(cfg.Directory) || cfg.Directory != filepath.Clean(cfg.Directory) || cfg.Lineage == "" || len(cfg.Lineage) > 256 {
		return false
	}
	seen := map[string]bool{}
	for _, r := range routes {
		key := diskDevice(r.Scope)
		if seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

// This observes only the already reviewed display cache. It never probes a
// host, renews a review, reads the ledger or supplies allocation evidence.
func startDiskArchive(ctx context.Context, cfg *remoteRunnerDiskConfiguration, source adminview.RunnerDiskHealthSource) (func(), error) {
	a, err := observations.Open(cfg.Archive.Directory, cfg.Archive.Lineage, true)
	if err != nil {
		return nil, errRemoteRunnerDiskConfig
	}
	life, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer a.Close()
		timer := time.NewTicker(15 * time.Second)
		defer timer.Stop()
		for life.Err() == nil {
			if err := archiveDiskSnapshot(life, cfg.Routes, source, a); err != nil && life.Err() == nil {
				log.Print("reviewed runner disk archive capture incomplete")
			}
			select {
			case <-life.Done():
				return
			case <-timer.C:
			}
		}
	}()
	return func() { cancel(); <-done }, nil
}

func archiveDiskSnapshot(parent context.Context, routes []remoteRunnerDiskRouteConfiguration, source adminview.RunnerDiskHealthSource, a *observations.Archive) error {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	var incomplete error
	snapshot := source.SnapshotRunnerDiskHealth()
	for _, r := range routes {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		for _, p := range snapshot[r.HostID] {
			if p.StoragePool != r.Scope.StoragePool || p.ExpiresAt.After(r.ReviewExpiresAt) || !p.ObservedAt.Before(p.ExpiresAt) {
				continue
			}
			e := observations.Event{Kind: "sample", Source: diskDevice(r.Scope), Confidence: "provider", Server: r.HostID, Pool: p.StoragePool, OccurredAt: p.ObservedAt.UTC(), ObservedAt: p.ObservedAt.UTC(),
				EventID: p.ObservedAt.UTC().Format(time.RFC3339Nano), Sample: &observations.Sample{StorageScope: "runner", StorageTotalBytes: &p.TotalBytes, StorageAvailableBytes: &p.AvailableBytes, StorageTotalInodes: &p.TotalInodes, StorageAvailableInodes: &p.AvailableInodes}}
			current := func() bool {
				now := time.Now().UTC()
				if ctx.Err() != nil || p.ObservedAt.After(now) || !now.Before(p.ExpiresAt) {
					return false
				}
				for _, q := range source.SnapshotRunnerDiskHealth()[r.HostID] {
					if q == p {
						return true
					}
				}
				return false
			}
			if !current() {
				continue
			}
			if _, err := a.Capture(ctx, []observations.Event{e}, current); err != nil {
				incomplete = err
			}
		}
	}
	return incomplete
}
