//go:build linux

package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"path/filepath"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerpressureowner"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	"golang.org/x/sys/unix"
)

type signedPressureAdvisory struct {
	Database         string `json:"database"`
	Device           uint64 `json:"device"`
	Inode            uint64 `json:"inode"`
	ExpectedRevision int64  `json:"expected_revision"`
	ExpectedEvidence string `json:"expected_evidence,omitempty"`
	RecoverySHA256   string `json:"recovery_sha256"`
}

func (c signedPressureAdvisory) valid() bool {
	return filepath.IsAbs(c.Database) && filepath.Clean(c.Database) == c.Database &&
		c.Device != 0 && c.Inode != 0 && c.ExpectedRevision >= 0 && c.ExpectedRevision <= 4095 &&
		(c.ExpectedRevision == 0 && c.ExpectedEvidence == "" ||
			c.ExpectedRevision > 0 && observerPressurePin(c.ExpectedEvidence)) &&
		observerPressurePin(c.RecoverySHA256)
}

type installedPressureAdvisory struct {
	db        *sql.DB
	policy    *pressurehold.InstalledPolicy
	live      context.Context
	identity  pressurehold.WindowIdentity
	recovery  [32]byte
	placement observerview.PressurePlacementAuthority
}

func (a *installedPressureAdvisory) attach(handler *observerview.Handler) {
	handler.SetPressureAdvisory(a.live, a.policy, a.identity, a.recovery, a.placement)
}

func openInstalledPressureAdvisory(ctx context.Context, cfg signedPressureAdvisory, identity pressurehold.WindowIdentity, report tier1writer.SiteAssignmentReport) (*installedPressureAdvisory, error) {
	bad := gatewayrpc.ErrConfiguration
	placement := observerview.PressurePlacementAuthority{WriterLineage: report.WriterLineage, WriterGeneration: report.WriterGeneration,
		DomainBinding: report.Site.Owner.BindingRevision, PoolRevisions: make(map[string]int64, len(report.Site.Assignments))}
	for _, row := range report.Site.Assignments {
		if row.ProfileRevision <= 0 || placement.PoolRevisions[row.Pool] != 0 {
			return nil, bad
		}
		placement.PoolRevisions[row.Pool] = row.ProfileRevision
	}
	directory := filepath.Dir(cfg.Database)
	if !cfg.valid() || managedgarm.ValidateSupervisorFilePath(directory) != nil || ctx.Err() != nil {
		return nil, bad
	}
	var dir, st unix.Stat_t
	if unix.Lstat(directory, &dir) != nil || dir.Uid != observerpressureowner.CollectorUID || dir.Mode != unix.S_IFDIR|0700 ||
		unix.Lstat(cfg.Database, &st) != nil || st.Uid != observerpressureowner.CollectorUID || st.Mode != unix.S_IFREG|0600 ||
		st.Dev != cfg.Device || st.Ino != cfg.Inode || st.Nlink != 1 {
		return nil, bad
	}
	uri := url.URL{Scheme: "file", Path: cfg.Database, RawQuery: "mode=rw&_busy_timeout=1000&_synchronous=FULL&_txlock=immediate"}
	db, err := sql.Open("sqlite3", uri.String())
	if err != nil {
		return nil, bad
	}
	db.SetMaxOpenConns(1)
	ok := false
	defer func() {
		if !ok {
			_ = db.Close()
		}
	}()
	store, err := pressurehold.Open(ctx, db)
	if err != nil {
		return nil, bad
	}
	current, err := store.Current(ctx, identity.Host)
	if cfg.ExpectedRevision == 0 && !errors.Is(err, pressurehold.ErrUninitialized) ||
		cfg.ExpectedRevision != 0 && (err != nil || current.Revision != cfg.ExpectedRevision || current.EvidenceDigest != cfg.ExpectedEvidence) {
		return nil, bad
	}
	policy, err := pressurehold.NewInstalledPolicy(store, identity.Host, current)
	if err != nil {
		return nil, bad
	}
	var recovery [32]byte
	if _, err := hex.Decode(recovery[:], []byte(cfg.RecoverySHA256)); err != nil {
		return nil, bad
	}
	var after unix.Stat_t
	if unix.Lstat(cfg.Database, &after) != nil || after.Mode != st.Mode || after.Dev != st.Dev ||
		after.Ino != st.Ino || after.Uid != st.Uid || !observerPressureAuthorityLive(ctx) {
		return nil, bad
	}
	ok = true
	return &installedPressureAdvisory{db, policy, ctx, identity, recovery, placement}, nil
}
