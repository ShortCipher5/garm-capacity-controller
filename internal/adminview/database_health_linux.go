package adminview

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dbhealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

type DatabaseLimits struct {
	Disk     int64 `json:"min_available_bytes"`
	Growth   int64 `json:"growth_bytes_per_second"`
	Frames   int64 `json:"pending_frames"`
	Wait     int64 `json:"mean_wait_us"`
	Duration int64 `json:"mean_duration_us"`
	Reader   int64 `json:"reader_seconds"`
	Busy     int64 `json:"busy_events"`
	Samples  int64 `json:"samples"`
}
type databasePoint struct {
	At     time.Time       `json:"at"`
	Values dbhealth.Values `json:"values"`
	Streak dbhealth.Values `json:"pressure"`
	Alerts []string        `json:"alerts"`
}
type databaseHistory struct {
	Limits    DatabaseLimits             `json:"limits"`
	Databases map[string][]databasePoint `json:"databases"`
}

func (h *Handler) DatabaseWorker(l DatabaseLimits, producer *observations.Archive) (WorkerSpec, bool) {
	for p, d := range map[*int64]int64{&l.Disk: 1 << 30, &l.Growth: 1 << 20, &l.Frames: 4096, &l.Wait: 50000, &l.Duration: 250000, &l.Reader: 60, &l.Busy: 1, &l.Samples: 3} {
		if *p < 0 {
			return WorkerSpec{}, false
		}
		if *p == 0 {
			*p = d
		}
	}
	if l.Samples < 2 || l.Samples > 30 {
		return WorkerSpec{}, false
	}
	return WorkerSpec{Name: "database", Owner: "Storage operator", Enabled: true, Interval: 30, Timeout: 3, Run: func(ctx context.Context) WorkerOutcome {
		at := time.Now().UTC()
		series := map[string]dbhealth.Values{"ledger": h.store.DatabaseHealth(ctx)}
		b := h.backups.LocalStatus(at)
		if b.Enabled {
			series["ledger"]["loss_goal_seconds"] = int64(b.LossGoal)
			if b.Last != nil {
				series["ledger"]["backup_age_seconds"] = b.Age
				series["ledger"]["backup_exposure_seconds"] = b.Exposed
			}
		}
		if h.observations != nil {
			series["archive"] = h.observations.DatabaseHealth(ctx, producer)
		}
		old := h.database.Load()
		current := &databaseHistory{l, map[string][]databasePoint{}}
		for name, v := range series {
			var prev []databasePoint
			if old != nil {
				prev = old.Databases[name]
			}
			point := l.assess(at, v, prev)
			current.Databases[name] = append([]databasePoint{point}, prev[:min(len(prev), 29)]...)
		}
		if ctx.Err() == nil {
			h.database.Store(current)
		}
		return WorkerOutcome{Source: at, Expiry: at.Add(75 * time.Second)}
	}}, true
}

func (l DatabaseLimits) assess(at time.Time, v dbhealth.Values, history []databasePoint) databasePoint {
	p := databasePoint{at, v, dbhealth.Values{}, []string{}}
	var prev databasePoint
	if len(history) > 0 && at.After(history[0].At) && at.Sub(history[0].At) <= 75*time.Second {
		prev = history[0]
	}
	warn := func(reason string, hit bool) {
		if !hit {
			return
		}
		p.Streak[reason] = prev.Streak[reason] + 1
		if p.Streak[reason] >= l.Samples {
			p.Alerts = append(p.Alerts, reason)
		}
	}
	disk, free := v["available_bytes"]
	_, pages := v["pages"]
	_, copied := v["copied_frames"]
	_, mode := v["wal_mode"]
	_, freePages := v["free_pages"]
	warn("unavailable", !free || !pages || !freePages || !mode || v["wal_mode"] == 1 && !copied)
	warn("disk", free && disk <= l.Disk)
	warn("readers", v["continuous_read_seconds"] >= l.Reader)
	exposure, verified := v["backup_exposure_seconds"]
	warn("backup", v["loss_goal_seconds"] > 0 && (!verified || exposure > v["loss_goal_seconds"]))
	if _, ok := v["shm_bytes"]; ok {
		v["footprint_bytes"] = v["database_bytes"] + v["wal_bytes"] + v["shm_bytes"]
	}
	old := prev.Values
	if old == nil {
		return p
	}
	delta := func(k string) (int64, bool) { x, a := v[k]; y, b := old[k]; return x - y, a && b }
	if diff, ok := delta("footprint_bytes"); ok {
		v["growth_bytes_per_second"] = int64(float64(diff) / at.Sub(prev.At).Seconds())
		warn("growth", v["growth_bytes_per_second"] >= l.Growth)
	}
	if diff, ok := delta("copied_frames"); ok {
		warn("checkpoint", diff == 0 && v["wal_frames"] > old["wal_frames"] && v["wal_frames"]-v["copied_frames"] >= l.Frames)
	}
	if diff, ok := delta("busy_total"); ok {
		v["busy_events"] = diff
		warn("busy", diff >= l.Busy)
	}
	for _, m := range []struct {
		name, count string
		limit       int64
	}{{"wait", "attempts_total", l.Wait}, {"duration", "writes_total", l.Duration}} {
		d, ok := delta(m.name + "_us_total")
		if n, both := delta(m.count); both && ok && n > 0 {
			v["mean_"+m.name+"_us"] = d / n
			warn(m.name, d/n >= m.limit)
		}
	}
	return p
}
func (h *Handler) databaseHealth(context.Context) (any, error) {
	now := time.Now().UTC()
	return map[string]any{"version": 1, "observed_at": now, "valid_until": now.Add(20 * time.Second), "history": h.database.Load()}, nil
}
func (h *Handler) databaseMetrics(w io.Writer) {
	x := h.database.Load()
	if x == nil {
		return
	}
	for db, rows := range x.Databases {
		p := rows[0]
		fmt.Fprintf(w, "capacity_sqlite_sample_timestamp_seconds{database=%q} %d\n", db, p.At.Unix())
		if age := time.Since(p.At); age < 0 || age > 75*time.Second {
			continue
		}
		for k, n := range p.Values {
			fmt.Fprintf(w, "capacity_sqlite_%s{database=%q} %d\n", k, db, n)
		}
		for _, k := range p.Alerts {
			fmt.Fprintf(w, "capacity_sqlite_alert{database=%q,reason=%q} 1\n", db, k)
		}
	}
}
