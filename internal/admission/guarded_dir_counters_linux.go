//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/neutralcapture/contract"
)

// Counter points are optional historical observations, outside all charge,
// grant and retirement calculations. The latest 241 are retained per runner.
const dirCounterSchema = `CREATE TABLE guarded_dir_counter_points (
 request_key TEXT NOT NULL REFERENCES guarded_dir_charges(request_key), original_sha TEXT NOT NULL,
 sequence INTEGER PRIMARY KEY, after_at TEXT NOT NULL, payload TEXT NOT NULL CHECK(length(payload)<=1024),
 UNIQUE(request_key,after_at)) STRICT`

var dirCounterCatalog = observationCatalog{"guarded_dir_counter_points", []string{dirCounterSchema}}

type DirCounterTarget struct {
	Original   nativeidentity.DirIncarnation
	RunnerID   int64
	RequestKey string
}

func (s *SQLiteStore) dirCounterTarget(tx *sql.Tx, route GuardedDirRoute, generation uint64) (DirCounterTarget, error) {
	var target DirCounterTarget
	act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
	if err != nil || auth.Generation != generation || !guardedDirRouteMatches(act, route, "", nil) || !route.Allocation.Staged() {
		return target, ErrGuardedDirLifecycle
	}
	t, err := dirJobTarget(tx, route, generation)
	if err != nil {
		return target, err
	}
	if err := readDirEvent(tx, t.RequestKey, "started", &target.Original); err != nil || target.Original.Digest() != t.OriginalSHA {
		return DirCounterTarget{}, ErrGuardedDirLifecycle
	}
	var done bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='guarded_dir_job_events')").Scan(&done); err != nil {
		return DirCounterTarget{}, err
	}
	if done {
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_job_events WHERE request_key=? AND kind IN ('conflict','completed'))", t.RequestKey).Scan(&done); err != nil || done {
			return DirCounterTarget{}, ErrGuardedDirLifecycle
		}
	}
	target.RunnerID, target.RequestKey = t.RunnerID, t.RequestKey
	return target, nil
}

func (s *SQLiteStore) DirCounterTarget(ctx context.Context, route GuardedDirRoute, generation uint64) (DirCounterTarget, error) {
	var out DirCounterTarget
	if !s.ActiveTier1WriterBound() {
		return out, ErrGuardedDirLifecycle
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		out, err = s.dirCounterTarget(tx, route, generation)
		return err
	})
	return out, err
}

func (s *SQLiteStore) RecordDirCounter(ctx context.Context, route GuardedDirRoute, generation uint64, target DirCounterTarget, p cihealth.AllocationCounterPoint) error {
	if !s.ActiveTier1WriterBound() {
		return ErrGuardedDirLifecycle
	}
	return s.observationTransaction(ctx, func(tx *sql.Tx) error {
		current, err := s.dirCounterTarget(tx, route, generation)
		now := s.now()
		if err != nil || current != target || p.Before.IsZero() || p.Before.After(p.After) ||
			p.After.After(now) || now.Sub(p.Before) > cihealth.MaxJobResourceGap || p.Inode == 0 || p.Inode != target.Original.CgroupInode ||
			!p.CPUTimeNanos.Known && !p.MemoryBytes.Known && !p.DiskReadBytes.Known && !p.DiskWriteBytes.Known && !p.DiskUsedBytes.Known ||
			!validDirCounterValue(p.CPUTimeNanos) || !validDirCounterValue(p.MemoryBytes) ||
			!validDirCounterValue(p.DiskReadBytes) || !validDirCounterValue(p.DiskWriteBytes) || !validDirCounterValue(p.DiskUsedBytes) ||
			!validDirCounterValue(p.DiskAvailableBytes) || !validDirCounterValue(p.ThrottledNanos) || !validDirCounterValue(p.OOMKills) {
			return ErrGuardedDirLifecycle
		}
		startClaim, err := guardedDirJobStartClaimAt(tx, target.RequestKey)
		if err != nil || p.Before.Before(startClaim) {
			return ErrGuardedDirLifecycle
		}
		if _, err := dirCounterCatalog.check(tx, true); err != nil {
			return err
		}
		key := target.RequestKey
		body, err := json.Marshal(p)
		if err != nil {
			return err
		}
		var prevRaw, original string
		err = tx.QueryRow("SELECT payload,original_sha FROM guarded_dir_counter_points WHERE request_key=? ORDER BY sequence DESC LIMIT 1", key).Scan(&prevRaw, &original)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			var prev cihealth.AllocationCounterPoint
			if original != target.Original.Digest() || json.Unmarshal([]byte(prevRaw), &prev) != nil || prev.Device != p.Device || prev.Inode != p.Inode {
				return ErrGuardedDirLifecycle
			}
			if prevRaw == string(body) {
				return nil
			}
			if p.Before.Before(prev.After) || !p.After.After(prev.After) || dirCounterDecreased(prev.CPUTimeNanos, p.CPUTimeNanos) ||
				dirCounterDecreased(prev.DiskReadBytes, p.DiskReadBytes) || dirCounterDecreased(prev.DiskWriteBytes, p.DiskWriteBytes) ||
				dirCounterDecreased(prev.ThrottledNanos, p.ThrottledNanos) || dirCounterDecreased(prev.OOMKills, p.OOMKills) {
				return ErrGuardedDirLifecycle
			}
		}
		if _, err = tx.Exec("INSERT INTO guarded_dir_counter_points(request_key,original_sha,after_at,payload) VALUES(?,?,?,?)", key, target.Original.Digest(), p.After.UTC().Format(time.RFC3339Nano), string(body)); err != nil {
			return err
		}
		_, err = tx.Exec(`DELETE FROM guarded_dir_counter_points WHERE request_key=? AND sequence <=
(SELECT sequence FROM guarded_dir_counter_points WHERE request_key=? ORDER BY sequence DESC LIMIT 1 OFFSET ?)`, key, key, contract.MaxAllocationWindowPoints)
		return err
	})
}

func validDirCounterValue(v cihealth.ResourceValue) bool { return v.Known || v.Value == 0 }

func dirCounterDecreased(previous, latest cihealth.ResourceValue) bool {
	return previous.Known && latest.Known && latest.Value < previous.Value
}

func dirAllocationUsage(ctx context.Context, tx *sql.Tx, key string, original nativeidentity.DirIncarnation, fact guardedDirJobFact, captured *[]cihealth.AllocationCounterPoint) (*cihealth.ObservedAllocationUsage, error) {
	if fact.CompletedAt.IsZero() {
		return nil, nil
	}
	if exists, err := dirCounterCatalog.check(tx, false); err != nil || !exists {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT payload FROM guarded_dir_counter_points WHERE request_key=? AND original_sha=? ORDER BY sequence LIMIT ?", key, original.Digest(), contract.MaxAllocationWindowPoints+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	points := cihealth.AllocationCounterSeries{RunnerIncarnation: original.Digest()}
	for rows.Next() {
		var raw string
		var point cihealth.AllocationCounterPoint
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(raw), &point) != nil || point.Inode != original.CgroupInode {
			return nil, nil
		}
		if !point.Before.Before(fact.StartedAt) && !point.After.After(fact.CompletedAt) {
			points.Points = append(points.Points, point)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	scope := cihealth.JobResourceScope{Job: fact.Job, RunnerIncarnation: original.Digest(), StartedAt: fact.StartedAt, EndAt: fact.CompletedAt, AsOf: fact.ObservedAt, MaxGap: cihealth.MaxJobResourceGap}
	measured, err := cihealth.SummarizeObservedAllocationWindow(scope, points)
	if err != nil {
		return nil, nil
	}
	if captured != nil {
		*captured = points.Points
	}
	return &measured, nil
}
