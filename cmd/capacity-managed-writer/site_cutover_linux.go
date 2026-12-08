//go:build linux

package main

import (
	"context"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedwriter"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerpressureowner"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type siteCutoverConfig struct {
	Directory string                    `json:"directory"`
	Device    uint64                    `json:"device"`
	Inode     uint64                    `json:"inode"`
	Epoch     uint64                    `json:"epoch"`
	Prior     *tier1writer.ClientConfig `json:"prior_writer,omitempty"`
	PriorTLS  securefiles.TLSFiles      `json:"prior_writer_tls"`
}

func prepareManagedSite(ctx context.Context, c siteCutoverConfig, readOnly bool) (managedwriter.Options, func(), func(), error) {
	bad := managedgarm.ErrBoundary
	if c.Epoch == 0 || (c.Epoch > 1) != (c.Prior != nil) ||
		managedgarm.ValidateSupervisorFilePath(c.Directory) != nil {
		return managedwriter.Options{}, nil, nil, bad
	}
	lock, err := observerpressureowner.LockSiteReplacement(c.Directory, c.Device, c.Inode, c.Epoch)
	if err != nil {
		return managedwriter.Options{}, nil, nil, bad
	}
	if c.Prior != nil && (priorWriterPin(*c.Prior) != lock.PreviousWriter() || !priorWriterFenced(ctx, *c.Prior, c.PriorTLS)) {
		_ = lock.Close()
		return managedwriter.Options{}, nil, nil, bad
	}
	owner, err := lock.ClaimManagedOwner()
	if err != nil {
		_ = lock.Close()
		return managedwriter.Options{}, nil, nil, bad
	}
	var once sync.Once
	release := func() { once.Do(func() { _ = lock.Close() }) }
	return managedwriter.Options{ReadOnly: readOnly, SiteAssignments: true,
		SiteGuard: observerpressureowner.SiteDirectoryIdentity(c.Device, c.Inode), SiteEpoch: c.Epoch}, release, func() { _ = owner.Close() }, nil
}

func priorWriterFenced(ctx context.Context, cfg tier1writer.ClientConfig, files securefiles.TLSFiles) bool {
	if cfg.ExpectedGeneration == 0 || cfg.ExpectedLineageID == "" {
		return false
	}
	tls, err := securefiles.LoadTLS(files)
	if err != nil {
		return false
	}
	writer, err := tier1writer.NewClient(cfg, tls)
	if err != nil {
		return false
	}
	defer writer.Close()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	status, err := writer.Status(ctx)
	return err == nil && status.Activated && status.Fenced && status.Generation == cfg.ExpectedGeneration
}

func priorWriterPin(cfg tier1writer.ClientConfig) observerpressureowner.WriterPin {
	return observerpressureowner.WriterPin{Lineage: cfg.ExpectedLineageID, ServerLeaf: cfg.ServerLeafFingerprint, Generation: cfg.ExpectedGeneration}
}
