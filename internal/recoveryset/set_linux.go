// Package recoveryset publishes self-contained historical recovery points.
// It has no activation, provider or credential loading path.
package recoveryset

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"golang.org/x/sys/unix"
)

type Config struct {
	Directory    string `json:"directory"`
	Custody      string `json:"custody_sha256"`
	Interval     int    `json:"interval_seconds"`
	Timeout      int    `json:"timeout_seconds"`
	Retain       int    `json:"retain"`
	Reserve      int64  `json:"reserve_mib"`
	Limit        int64  `json:"maximum_mib"`
	Observations bool   `json:"observations"`
	Loss         int    `json:"loss_goal_seconds"`
	Recovery     int    `json:"recovery_goal_seconds"`
}
type Manifest struct {
	Version  int                   `json:"version"`
	Custody  string                `json:"custody_sha256"`
	Start    time.Time             `json:"started_at"`
	Verified time.Time             `json:"verified_at"`
	Ledger   admission.SetEvidence `json:"ledger"`
	Files    map[string]string     `json:"files"`
}
type Point struct {
	Manifest Manifest `json:"manifest"`
	Digest   string   `json:"manifest_sha256"`
}
type Service struct {
	Config           Config
	dir              *os.File
	lineage, archive string
	store            *admission.SQLiteStore
	run              sync.Mutex
	mu               sync.Mutex
	points           []Point
	problem          string
}

const ledger = "ledger.db"
const policy = "fleet.json"
const history = "observations.db"
const manifest = "manifest.json"

var invalid = errors.New("incomplete or incompatible recovery point")

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func valid(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && s != strings.Repeat("0", 64) && strings.ToLower(s) == s
}
func privateDir(p string) bool {
	info, e := os.Lstat(p)
	resolved, err := filepath.EvalSymlinks(p)
	return e == nil && err == nil && resolved == p && filepath.IsAbs(p) && info.IsDir() && info.Mode().Perm() == 0700 && info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}
func Open(c Config, store *admission.SQLiteStore, lineage, archive string) (*Service, error) {
	if !store.ActiveTier1WriterBound() || !valid(lineage) || !valid(c.Custody) || !privateDir(c.Directory) || c.Observations && (archive == "" || archive == c.Directory) || c.Retain < 2 || c.Retain > 32 || c.Interval < 300 || c.Interval > 604800 || c.Timeout < 5 || c.Timeout >= c.Interval || c.Timeout > 600 || c.Limit < 1 || c.Limit > 8192 || c.Reserve < 64 || c.Reserve > 1048576 || c.Loss < 1 || c.Loss > 31536000 || c.Recovery < 1 || c.Recovery > 31536000 {
		return nil, invalid
	}
	f, e := os.Open(c.Directory)
	if e != nil {
		return nil, e
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, invalid
	}
	return &Service{Config: c, dir: f, lineage: lineage, archive: archive, store: store}, nil
}
func (s *Service) Close() { s.dir.Close() }
func (s *Service) space(bytes int64) bool {
	var fs syscall.Statfs_t
	dir, e := os.Lstat(s.Config.Directory)
	held, err := s.dir.Stat()
	return e == nil && err == nil && os.SameFile(dir, held) && privateDir(s.Config.Directory) && syscall.Fstatfs(int(s.dir.Fd()), &fs) == nil && fs.Bsize > 0 && fs.Bavail > uint64(((s.Config.Reserve<<20)+bytes)/int64(fs.Bsize))
}
func write(dir, name string, b []byte) error {
	f, e := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	return f.Sync()
}
func hashFile(ctx context.Context, p string, limit int64) (string, int64, error) {
	info, e := os.Lstat(p)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Size() > limit || info.Size() < 1 {
		return "", 0, invalid
	}
	f, e := os.Open(p)
	if e != nil {
		return "", 0, e
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 128<<10)
	for remaining := info.Size(); remaining > 0; {
		if ctx.Err() != nil {
			return "", 0, ctx.Err()
		}
		n, e := io.ReadFull(f, buf[:min(remaining, int64(len(buf)))])
		if e != nil {
			return "", 0, e
		}
		h.Write(buf[:n])
		remaining -= int64(n)
	}
	return hex.EncodeToString(h.Sum(nil)), info.Size(), nil
}
func inspect(ctx context.Context, dir string, include bool, limit int64, create bool) (admission.SetEvidence, map[string]string, error) {
	v, b, e := admission.InspectSetLedger(ctx, filepath.Join(dir, ledger))
	if e != nil || len(b) > 1<<20 {
		return v, nil, invalid
	}
	if create && write(dir, policy, b) != nil {
		return v, nil, invalid
	}
	names := []string{ledger, policy}
	if include {
		if observations.Verify(ctx, dir, v.Lineage) != nil {
			return v, nil, invalid
		}
		names = append(names, history)
	}
	files := map[string]string{}
	for _, n := range names {
		d, size, e := hashFile(ctx, filepath.Join(dir, n), limit)
		if e != nil {
			return v, nil, e
		}
		limit -= size
		files[n] = d
	}
	if files[policy] != digest(b) {
		return v, nil, invalid
	}
	return v, files, nil
}
func metadata(dir string) (Point, error) {
	var p Point
	if !privateDir(dir) {
		return p, invalid
	}
	b, e := securefiles.Read(filepath.Join(dir, manifest), 32768)
	m := &p.Manifest
	if e != nil || json.Unmarshal(b, m) != nil || m.Version != 1 || !valid(m.Custody) || !valid(m.Ledger.Site) || m.Start.IsZero() || m.Start.After(m.Ledger.Point.At) || m.Ledger.Point.At.After(m.Verified) || m.Verified.After(time.Now()) {
		return p, invalid
	}
	raw, _ := json.Marshal(m)
	if !bytes.Equal(raw, b) {
		return p, invalid
	}
	p.Digest = digest(b)
	return p, nil
}

// Verify requires an independent pin when inspecting an offline handoff.
func Verify(ctx context.Context, dir, pin string) (Point, error) {
	p, e := metadata(dir)
	if e != nil || pin != p.Digest {
		return Point{}, invalid
	}
	m := p.Manifest
	dirHandle, err := os.Open(dir)
	if err != nil {
		return Point{}, invalid
	}
	entries, err := dirHandle.ReadDir(5)
	dirHandle.Close()
	if err != nil && err != io.EOF || len(entries) != len(m.Files)+1 {
		return Point{}, invalid
	}
	for _, name := range []string{ledger, policy, history} {
		if name == history && m.Files[name] == "" {
			continue
		}
		d, _, err := hashFile(ctx, filepath.Join(dir, name), 8192<<20)
		if err != nil || m.Files[name] != d {
			return Point{}, invalid
		}
	}
	v, files, e := inspect(ctx, dir, m.Files[history] != "", 8192<<20, false)
	actual, _ := json.Marshal([]any{v, files})
	want, _ := json.Marshal([]any{m.Ledger, m.Files})
	if e != nil || !bytes.Equal(actual, want) {
		return Point{}, invalid
	}
	return p, nil
}
func (s *Service) scan(ctx context.Context) ([]Point, string) {
	var points []Point
	warning := ""
	f, e := os.Open(s.Config.Directory)
	if e != nil {
		return nil, "destination_unknown"
	}
	defer f.Close()
	entries, e := f.ReadDir(129)
	if len(entries) > 128 || e != nil && e != io.EOF {
		return nil, "directory_limit"
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "point-") {
			if strings.HasPrefix(name, ".capture-") {
				warning = "interrupted_stage"
			}
			continue
		}
		d := filepath.Join(s.Config.Directory, name)
		p, e := metadata(d)
		if e != nil || name != "point-"+p.Digest || p.Manifest.Custody != s.Config.Custody || p.Manifest.Ledger.Site != admission.RecoverySite(s.lineage) {
			warning = "custody_or_manifest_mismatch"
			continue
		}
		points = append(points, p)
	}
	sort.Slice(points, func(i, j int) bool { return points[i].Manifest.Verified.After(points[j].Manifest.Verified) })
	for len(points) > 0 {
		p := points[0]
		if _, e := Verify(ctx, s.path(p), p.Digest); e == nil {
			break
		}
		warning = "verification_failed"
		points = points[1:]
	}
	return points, warning
}
func (s *Service) path(p Point) string { return filepath.Join(s.Config.Directory, "point-"+p.Digest) }
func (s *Service) remember(points []Point, warning string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.points = points
	s.problem = warning
}
func (s *Service) Capture(ctx context.Context, generation uint64, current func(context.Context) bool) (time.Time, string) {
	if !s.run.TryLock() {
		return time.Time{}, "busy"
	}
	defer s.run.Unlock()
	c := s.Config
	if !s.space(0) {
		s.remember(nil, "destination_unavailable")
		return time.Time{}, "destination_unavailable"
	}
	points, warning := s.scan(ctx)
	if ctx.Err() != nil {
		s.remember(nil, "verification_timeout")
		return time.Time{}, "verification_timeout"
	}
	s.remember(points, warning)
	if warning == "directory_limit" || warning == "destination_unknown" {
		return time.Time{}, warning
	}
	maxBytes := c.Limit << 20
	if !s.space(3 * maxBytes) {
		return time.Time{}, "space_reserve"
	}
	dir, e := os.MkdirTemp(c.Directory, ".capture-")
	if e != nil {
		return time.Time{}, "stage_failed"
	}
	defer os.RemoveAll(dir)
	start := time.Now().UTC()
	if !current(ctx) || s.store.ExportActiveBackup(ctx, filepath.Join(dir, ledger), maxBytes) != nil {
		return time.Time{}, "ledger_export_failed"
	}
	if c.Observations {
		if !s.space(maxBytes) || observations.BackupLimited(ctx, s.archive, s.lineage, dir, maxBytes) != nil {
			return time.Time{}, "observation_export_failed"
		}
	}
	v, files, e := inspect(ctx, dir, c.Observations, maxBytes, true)
	if e != nil || v.Lineage != s.lineage || v.Generation != generation || len(points) > 0 && v.Point.Sequence < points[0].Manifest.Ledger.Point.Sequence {
		return time.Time{}, "verification_failed"
	}
	p := Point{Manifest: Manifest{1, c.Custody, start, time.Now().UTC(), v, files}}
	raw, _ := json.Marshal(p.Manifest)
	p.Digest = digest(raw)
	if write(dir, manifest, raw) != nil {
		return time.Time{}, "manifest_failed"
	}
	if _, e := Verify(ctx, dir, p.Digest); e != nil {
		return time.Time{}, "readback_failed"
	}
	d, e := os.Open(dir)
	if e != nil {
		return time.Time{}, "stage_failed"
	}
	defer d.Close()
	if d.Sync() != nil || !s.space(0) || !current(ctx) || ctx.Err() != nil || unix.Renameat2(unix.AT_FDCWD, dir, unix.AT_FDCWD, s.path(p), unix.RENAME_NOREPLACE) != nil || s.dir.Sync() != nil {
		return time.Time{}, "publication_uncertain"
	}
	points = append([]Point{p}, points...)
	s.remember(points, warning)
	if warning == "" {
		for len(points) > c.Retain {
			old := points[len(points)-1]
			if _, err := Verify(ctx, s.path(old), old.Digest); err != nil || !current(ctx) || !s.prune(old) {
				warning = "retention_review"
				break
			}
			points = points[:len(points)-1]
		}
	}
	s.remember(points, warning)
	return start, ""
}
func (s *Service) prune(p Point) bool {
	path := s.path(p)
	dir, e := os.Open(path)
	if e != nil {
		return false
	}
	defer dir.Close()
	files, e := dir.ReadDir(5)
	if e == io.EOF {
		e = nil
	}
	if e != nil || len(files) != len(p.Manifest.Files)+1 {
		return false
	}
	for _, f := range files {
		if !f.Type().IsRegular() || f.Name() != manifest && p.Manifest.Files[f.Name()] == "" {
			return false
		}
	}
	trash := filepath.Join(s.Config.Directory, ".retired-"+p.Digest)
	return unix.Renameat2(unix.AT_FDCWD, path, unix.AT_FDCWD, trash, unix.RENAME_NOREPLACE) == nil && s.dir.Sync() == nil && os.RemoveAll(trash) == nil && s.dir.Sync() == nil
}

type Status struct {
	Enabled      bool   `json:"enabled"`
	Last         *Point `json:"last,omitempty"`
	Retained     int    `json:"retained"`
	Warning      string `json:"warning,omitempty"`
	Age          int64  `json:"age_seconds"`
	LossGoal     int    `json:"loss_goal_seconds"`
	RecoveryGoal int    `json:"recovery_goal_seconds"`
	Exposed      int64  `json:"potential_loss_seconds"`
	Drift        *int64 `json:"audit_delta,omitempty"`
}

func (s *Service) LocalStatus(now time.Time) Status {
	if s == nil {
		return Status{}
	}
	s.mu.Lock()
	v := Status{Enabled: true, Retained: len(s.points), Warning: s.problem, LossGoal: s.Config.Loss, RecoveryGoal: s.Config.Recovery}
	if len(s.points) > 0 {
		p := s.points[0]
		v.Last = &p
	}
	s.mu.Unlock()
	if v.Last == nil {
		return v
	}
	m := v.Last.Manifest
	if now.Before(m.Verified) {
		v.Last = nil
		v.Warning = "clock_regressed"
		return v
	}
	v.Age = int64(now.Sub(m.Verified) / time.Second)
	v.Exposed = int64((now.Sub(m.Start) + time.Second - 1) / time.Second)
	return v
}
func (s *Service) Status(ctx context.Context, now time.Time) Status {
	v := s.LocalStatus(now)
	if v.Last == nil {
		return v
	}
	m := v.Last.Manifest
	if n, e := s.store.RecoveryHead(ctx); e == nil && n >= m.Ledger.Point.Sequence {
		delta := n - m.Ledger.Point.Sequence
		v.Drift = &delta
	} else {
		v.Warning = "audit_head_unknown"
	}
	return v
}

// Rehearse is an offline command only. Both inputs require separately
// recorded manifest pins. No production identity is accepted.
type Rehearsal struct {
	Version      int                          `json:"version"`
	Digest       string                       `json:"manifest_sha256"`
	Later        string                       `json:"later_sha256,omitempty"`
	At           time.Time                    `json:"finished_at"`
	Duration     int64                        `json:"disabled_recovery_ms"`
	Loss         *int64                       `json:"exposure_seconds,omitempty"`
	Comparison   admission.RecoveryComparison `json:"comparison"`
	LaterPending int                          `json:"later_pending"`
	Custody      []string                     `json:"independent_evidence_required"`
}

func Rehearse(ctx context.Context, source, pin, later, laterPin, destination string) (Rehearsal, error) {
	var r Rehearsal
	start := time.Now()
	if !privateDir(filepath.Dir(destination)) || filepath.Clean(destination) != destination || !filepath.IsAbs(destination) || filepath.Dir(destination) == source || filepath.Dir(destination) == later {
		return r, invalid
	}
	old, e := Verify(ctx, source, pin)
	if e != nil {
		return r, invalid
	}
	next := ""
	if later != "" || laterPin != "" {
		p, e := Verify(ctx, later, laterPin)
		if e != nil || p.Manifest.Ledger.Site != old.Manifest.Ledger.Site || p.Manifest.Custody != old.Manifest.Custody || !p.Manifest.Start.After(old.Manifest.Verified) {
			return r, invalid
		}
		next = filepath.Join(later, ledger)
		delta := int64((p.Manifest.Ledger.Point.At.Sub(old.Manifest.Start) + time.Second - 1) / time.Second)
		r.Loss = &delta
		r.LaterPending = p.Manifest.Ledger.Pending
	}
	if admission.RestoreSQLite(ctx, filepath.Join(source, ledger), destination) != nil {
		return r, invalid
	}
	comparison, e := admission.CompareRecoverySQLiteFiles(ctx, destination, next)
	if e != nil || comparison.ResumeAuthorized || comparison.Snapshot.Sequence != old.Manifest.Ledger.Point.Sequence {
		return r, invalid
	}
	r.Version, r.Digest, r.Later, r.At, r.Duration, r.Comparison = 1, pin, laterPin, time.Now().UTC(), time.Since(start).Milliseconds(), comparison
	r.Custody = []string{"Writer fence and post-snapshot operations", "Independent host and storage journals", "Stock registrations and intake closure", "Certificate custody and deployment approval"}
	return r, nil
}
