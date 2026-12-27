package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"syscall"
	"time"
)

const usagePruneBatch = 256

var historyBins = observationCatalog{table: "history_bins", ddl: []string{
	`CREATE TABLE history_bins (class TEXT NOT NULL,bucket TEXT NOT NULL,subject TEXT NOT NULL,source TEXT NOT NULL,n INTEGER NOT NULL,cpu INTEGER NOT NULL,ram INTEGER NOT NULL,disk INTEGER NOT NULL,PRIMARY KEY(class,bucket,subject,source)) STRICT`,
}}
var historyControl = observationCatalog{table: "history_control", ddl: []string{
	`CREATE TABLE history_control (id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL CHECK(version=1),body BLOB NOT NULL) STRICT`,
}}

type RetentionPolicy struct {
	RawDays, HourlyDays, SummaryMonths, DailyMonths int
	PinFrom, PinUntil                               string
}
type RetentionCommand struct {
	Generation uint64          `json:"generation"`
	Operation  string          `json:"operation"`
	Action     string          `json:"action"`
	Policy     RetentionPolicy `json:"policy"`
	Cutoff     string          `json:"cutoff"`
	Review     string          `json:"review"`
}
type RetentionState struct {
	Policy                             RetentionPolicy
	Status, Cutoff, Operation, Failure string
	Batches, Removed, Failures         int64
	LastSuccess, Changed               time.Time
	Watermark                          map[string]string
}
type StorageRange struct {
	Class, Cutoff, First, Last                     string
	Count, Bytes, Eligible, EstimatedBytes, Pinned int64
}
type HistoryInventory struct {
	Generation     uint64 `json:"generation"`
	State          RetentionState
	Proposed       RetentionPolicy
	Cutoff, Review string
	Classes        []StorageRange
	FreeBytes      uint64
	Recent         []HistoryPoint
}
type HistoryPoint struct {
	Class, Bucket, Subject, Source string
	N, CPU, RAM, Disk              int64
}

func defaultHistory() RetentionState {
	return RetentionState{Policy: RetentionPolicy{RawDays: 7, HourlyDays: 90, SummaryMonths: 12, DailyMonths: 24}, Status: "collector", Watermark: map[string]string{}}
}
func (p RetentionPolicy) valid() bool {
	if p.RawDays < 7 || p.RawDays > 365 || p.HourlyDays < 90 || p.HourlyDays < p.RawDays || p.HourlyDays > 365 || p.SummaryMonths < 4 || p.SummaryMonths > 60 || p.DailyMonths < 12 || p.DailyMonths < p.SummaryMonths || p.DailyMonths > 120 {
		return false
	}
	if p.PinFrom == "" && p.PinUntil == "" {
		return true
	}
	_, a := time.Parse(time.DateOnly, p.PinFrom)
	_, b := time.Parse(time.DateOnly, p.PinUntil)
	return a == nil && b == nil && p.PinFrom < p.PinUntil
}
func historyState(tx *sql.Tx, init bool) (RetentionState, bool, error) {
	s := defaultHistory()
	installed, e := historyControl.check(tx, false)
	if e != nil {
		return s, false, e
	}
	bins, e := historyBins.check(tx, false)
	if e != nil || installed != bins {
		return s, false, ErrDenied
	}
	var bad bool
	if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='trigger' AND tbl_name='usage_samples')").Scan(&bad) != nil || bad {
		return s, false, ErrDenied
	}
	if !installed {
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind='retention')").Scan(&bad) != nil || bad {
			return s, false, ErrDenied
		}
		if init {
			if _, e := historyControl.check(tx, true); e != nil {
				return s, false, e
			}
			if _, e := historyBins.check(tx, true); e != nil {
				return s, false, e
			}
		}
		return s, init, nil
	}
	var raw []byte
	e = tx.QueryRow("SELECT body FROM history_control WHERE id=1 AND version=1").Scan(&raw)

	if e != nil || json.Unmarshal(raw, &s) != nil || s.Watermark == nil || !s.Policy.valid() {
		return s, false, ErrDenied
	}
	return s, true, nil
}
func saveHistory(tx *sql.Tx, s RetentionState) error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	_, e = tx.Exec("INSERT INTO history_control VALUES(1,1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body", b)
	return e
}
func freeHistory(path string) uint64 {
	var fs syscall.Statfs_t
	if syscall.Statfs(path, &fs) != nil {
		return 0
	}
	return fs.Bavail * uint64(fs.Bsize)
}

type historySource struct{ class, table, stamp, bytes, columns, where, cut string }

func historySources(p RetentionPolicy, day time.Time) []historySource {
	// Whole calendar months only. Never round a leap day forward into a shorter month.
	month := day.AddDate(0, 0, 1-day.Day())
	list := []historySource{{"raw", "usage_samples", "sampled_at", "length(host)+length(source)+length(sampled_at)+24", "sampled_at,host,source,1,cpu_used_millis,ram_used_mib,disk_used_mib", "1", day.AddDate(0, 0, -p.RawDays).Format(time.DateOnly)}}
	for _, k := range []string{"hour", "job", "incident", "day", "total"} {
		cut := month.AddDate(0, -p.SummaryMonths, 0).Format(time.DateOnly)
		switch k {
		case "hour":
			cut = day.AddDate(0, 0, -p.HourlyDays).Format(time.DateOnly)
		case "day":
			cut = month.AddDate(0, -p.DailyMonths, 0).Format(time.DateOnly)
		case "total":
			cut = ""
		}
		list = append(list, historySource{k, "history_bins", "bucket", "length(subject)+length(source)+length(bucket)+32", "bucket,subject,source,n,cpu,ram,disk", "class='" + k + "'", cut})
	}
	return list
}
func (src historySource) eligible(p RetentionPolicy) (string, []any) {
	return src.where + " AND " + src.stamp + "<? AND (" + src.stamp + "<? OR " + src.stamp + ">=?)", []any{src.cut, p.PinFrom, p.PinUntil}
}
func inventoryHistory(tx *sql.Tx, p RetentionPolicy, day time.Time, installed bool) ([]StorageRange, error) {
	var ranges []StorageRange
	for _, src := range historySources(p, day) {
		r := StorageRange{Class: src.class, Cutoff: src.cut}
		if installed || src.class == "raw" {
			filter, args := src.eligible(p)
			stmt := "SELECT count(*),coalesce(sum(size),0),count(*) FILTER(WHERE eligible),coalesce(sum(size) FILTER(WHERE eligible),0),count(*) FILTER(WHERE stamp<? AND NOT eligible),coalesce(min(stamp) FILTER(WHERE eligible),''),coalesce(max(stamp) FILTER(WHERE eligible),'') FROM (SELECT " + src.bytes + " size," + src.stamp + " stamp,(" + filter + ") eligible FROM " + src.table + " WHERE " + src.where + ")"
			if tx.QueryRow(stmt, append([]any{src.cut}, args...)...).Scan(&r.Count, &r.Bytes, &r.Eligible, &r.EstimatedBytes, &r.Pinned, &r.First, &r.Last) != nil {
				return nil, ErrDenied
			}
		}
		ranges = append(ranges, r)
	}
	return ranges, nil
}

// Summaries contain only pseudonymous terminal observation identities.
// A missing observation has no row and is excluded from the denominator.
func (s *SQLiteStore) RecordHistory(ctx context.Context, points []HistoryPoint) error {
	if len(points) == 0 {
		return nil
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		state, on, e := historyState(tx, false)
		if e != nil || !on || state.Status == "collector" {
			return e
		}
		for _, x := range points {
			if x.Class != "job" && x.Class != "incident" || !nonZeroDigest(x.Subject) || !nonZeroDigest(x.Source) || len(x.Bucket) != 10 {
				return ErrDenied
			}
			if x.Bucket < state.Watermark[x.Class] {
				continue
			}
			if _, e = tx.Exec("INSERT OR IGNORE INTO history_bins VALUES(?,?,?,?,1,0,0,0)", x.Class, x.Bucket, x.Subject, x.Source); e != nil {
				return e
			}
		}
		return nil
	})
}
func mergeHistory(tx *sql.Tx, x HistoryPoint) error {
	var before, after [4]int64
	read := func(v *[4]int64) error {
		return tx.QueryRow("SELECT n,cpu,ram,disk FROM history_bins WHERE class=? AND bucket=? AND subject=? AND source=?", x.Class, x.Bucket, x.Subject, x.Source).Scan(&v[0], &v[1], &v[2], &v[3])
	}
	if e := read(&before); e != nil && e != sql.ErrNoRows {
		return e
	}
	if _, e := tx.Exec("INSERT INTO history_bins VALUES(?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n,cpu=cpu+excluded.cpu,ram=ram+excluded.ram,disk=disk+excluded.disk", x.Class, x.Bucket, x.Subject, x.Source, x.N, x.CPU, x.RAM, x.Disk); e != nil {
		return e
	}
	if read(&after) != nil || after != [4]int64{before[0] + x.N, before[1] + x.CPU, before[2] + x.RAM, before[3] + x.Disk} {
		return ErrDenied
	}
	return nil
}
func compactHistory(tx *sql.Tx, state *RetentionState, day time.Time) (int, error) {
	for _, src := range historySources(state.Policy, day) {
		if src.class == "total" {
			break
		}
		where, args := src.eligible(state.Policy)
		rows, e := tx.Query("SELECT rowid,"+src.columns+" FROM "+src.table+" WHERE "+where+" ORDER BY "+src.stamp+",rowid LIMIT ?", append(args, usagePruneBatch)...)
		if e != nil {
			return 0, e
		}
		type item struct {
			id int64
			HistoryPoint
		}
		var items []item
		for rows.Next() {
			var x item
			if rows.Scan(&x.id, &x.Bucket, &x.Subject, &x.Source, &x.N, &x.CPU, &x.RAM, &x.Disk) != nil || len(x.Bucket) < 10 {
				rows.Close()
				return 0, ErrDenied
			}
			items = append(items, x)
		}
		if rows.Close() != nil || rows.Err() != nil {
			return 0, ErrDenied
		}
		if len(items) == 0 {
			continue
		}
		for _, x := range items {
			switch src.class {
			case "raw":
				if len(x.Bucket) < 13 {
					return 0, ErrDenied
				}
				x.Class = "hour"
				x.Bucket = x.Bucket[:13]
			case "hour":
				x.Class = "day"
				x.Bucket = x.Bucket[:10]
			case "job", "incident":
				x.Class = "day"
				x.Subject = src.class
			case "day":
				x.Class = "total"
				x.Bucket = "all"
			}
			if e := mergeHistory(tx, x.HistoryPoint); e != nil {
				return 0, e
			}
			res, e := tx.Exec("DELETE FROM "+src.table+" WHERE rowid=?", x.id)
			if e != nil {
				return 0, e
			}
			if n, e := res.RowsAffected(); e != nil || n != 1 {
				return 0, ErrDenied
			}
		}
		state.Watermark[src.class] = max(src.cut, state.Watermark[src.class])
		return len(items), nil
	}
	return 0, nil
}

// The legacy collector owns the seven-day default until an operator takes
// over. Once reviewed, even cancellation leaves automatic expiry suspended.
func (s *SQLiteStore) PruneUsageSamples(ctx context.Context, cutoff time.Time) (bool, error) {
	if cutoff.IsZero() {
		return false, ErrDenied
	}
	n := 0
	e := s.transaction(ctx, func(tx *sql.Tx) error {
		state, _, e := historyState(tx, true)
		if e != nil || state.Status != "collector" {
			return e
		}
		if freeHistory(s.path) < 64<<20 {
			return ErrDenied
		}
		n, e = compactHistory(tx, &state, cutoff.UTC().AddDate(0, 0, 7))
		if e != nil {
			return e
		}
		if n > 0 {
			state.LastSuccess = s.now().UTC()
			state.Batches++
			state.Removed += int64(n)
		}
		return saveHistory(tx, state)
	})
	return n > 0 && e == nil, e
}

func (s *SQLiteStore) Retention(ctx context.Context, gen uint64, actor string, c *RetentionCommand) (HistoryInventory, error) {
	var out HistoryInventory
	out.Generation = gen
	read := func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != gen || act.Spec.OperatorClientLeaf != actor {
			return ErrDenied
		}
		state, installed, e := historyState(tx, false)
		if e != nil {
			return e
		}
		now := s.now().UTC()
		out.State = state
		out.FreeBytes = freeHistory(s.path)
		p, cut := state.Policy, now.Format(time.DateOnly)
		if state.Status == "running" || state.Status == "paused" {
			cut = state.Cutoff
		}
		if c != nil {
			if c.Generation != gen {
				return ErrDenied
			}
			switch c.Action {
			case "start":
				if !c.Policy.valid() || c.Cutoff > now.Format(time.DateOnly) || c.Cutoff < now.AddDate(0, 0, -1).Format(time.DateOnly) {
					return ErrDenied
				}
				p, cut = c.Policy, c.Cutoff
			case "batch", "cancel":
				if state.Status != "running" && state.Status != "paused" {
					return ErrDenied
				}
			default:
				return ErrDenied
			}
		}
		day, e := time.Parse(time.DateOnly, cut)
		if e != nil {
			return e
		}
		out.Cutoff = cut
		out.Proposed = p
		out.Classes, e = inventoryHistory(tx, p, day, installed)
		if e != nil {
			return e
		}
		if installed {
			rows, e := tx.Query("SELECT class,bucket,subject,source,n,cpu,ram,disk FROM history_bins WHERE class IN ('day','hour','total') ORDER BY bucket DESC LIMIT 20")
			if e != nil {
				return e
			}
			defer rows.Close()
			out.Recent = nil
			for rows.Next() {
				var x HistoryPoint
				if rows.Scan(&x.Class, &x.Bucket, &x.Subject, &x.Source, &x.N, &x.CPU, &x.RAM, &x.Disk) != nil {
					return ErrDenied
				}
				out.Recent = append(out.Recent, x)
			}
			if rows.Err() != nil {
				return ErrDenied
			}
		}
		if c != nil {
			// Only expired candidates affect the reviewed plan. Fresh samples
			// arriving during the review should not invalidate it.
			affected := append([]StorageRange(nil), out.Classes...)
			for i := range affected {
				affected[i].Count = 0
				affected[i].Bytes = 0
			}
			out.Review = fleetHash([]any{"retention/v1", act.PayloadHash, gen, actor, c.Action, state, p, cut, affected})
		}
		return nil
	}
	if e := s.readTransaction(ctx, read); e != nil || c == nil || c.Review == "" {
		return out, e
	}
	env := Tier1WriterEnvelope{Generation: gen, OperationID: c.Operation, CallerFingerprint: actor, Role: Tier1RoleOperator, OpKind: "retention", RequestDigest: fleetHash(c)}
	_, _, _, e := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if read(tx) != nil || out.Review != c.Review {
			return nil, ErrBrokerConflict
		}
		if _, _, e := historyState(tx, true); e != nil {
			return nil, e
		}
		state := out.State
		now := s.now().UTC()
		state.Changed = now
		state.Operation = c.Operation
		state.Failure = ""
		switch c.Action {
		case "start":
			state.Status = "running"
			state.Cutoff = out.Cutoff
			state.Policy = out.Proposed
			state.Removed = 0
			state.Batches = 0
		case "cancel":
			state.Status = "cancelled"
		case "batch":
			day, _ := time.Parse(time.DateOnly, out.Cutoff)
			state.Status = "paused"
			if out.FreeBytes < 64<<20 {
				state.Failure = "storage_pressure"
			} else {
				if _, e := tx.Exec("SAVEPOINT history_batch"); e != nil {
					return nil, e
				}
				n, e := compactHistory(tx, &state, day)
				if e != nil {
					if _, err := tx.Exec("ROLLBACK TO history_batch"); err != nil {
						return nil, err
					}
					state.Failure = "rollup_failed"
				} else {
					state.Removed += int64(n)
					state.Batches++
					state.LastSuccess = now
					state.Status = "running"
					if n == 0 {
						state.Status = "complete"
					}
				}
				if _, e = tx.Exec("RELEASE history_batch"); e != nil {
					return nil, e
				}
			}
			if state.Failure != "" {
				state.Failures++
			}
		}
		if e := saveHistory(tx, state); e != nil {
			return nil, e
		}
		_, e := appendOperator(tx, now, gen, c.Operation, actor, "retention", "fleet", c.Review, state)
		return []byte("{}"), e
	})
	if e != nil {
		return out, e
	}
	return s.Retention(ctx, gen, actor, nil)
}
