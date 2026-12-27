package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const pressureFile = "pressure.v1.json"
const pressureSize = 32 << 20

type pressurePoint struct {
	T int64
	V float64
}
type pressureScore struct {
	Scored, Hits, Misses, FalseAlarms, Censored int
	AbsoluteError, LeadMinutes                  float64
	LastMiss                                    int64
}
type pressureGuess struct {
	Model               string
	Minutes             int
	Origin              int64
	Estimate, Low, High float64
	Crossing            [2]int
	Samples             int
	Alarm               bool
	FirstHigh           int64
}
type pressureTrack struct {
	Reset                        map[string]pressureScore
	Last                         int64
	Host, Metric, Unit, Identity string
	Threshold                    float64
	Recent, Hours                []pressurePoint
	Pending                      []pressureGuess
	Scores                       map[string]pressureScore
	Alert                        bool
	Consecutive                  int
	Seen                         int64
}
type pressureCounter struct {
	Boot   string
	Uptime int64
	Ticks  [8]uint64
}
type pressureBook struct {
	Site     string
	Tracks   map[string]*pressureTrack
	Counters map[string]pressureCounter
}
type hostRisk struct {
	Host, Status, Leader, Advice, PeerKey string
	Peers                                 []string
	At                                    time.Time
	ManagedCPU, OtherCPU                  *int64
	Values                                map[string]pressureMetric
	Warning                               bool
	Clear                                 bool
}
type pressureMetric struct {
	Unit               string
	Current, Threshold float64
	Sample             int64
	Observations       int
	Forecasts          []pressureGuess
	Accuracy           map[string]pressureScore
}
type pressureView struct {
	Version  int        `json:"version"`
	At       time.Time  `json:"observed_at"`
	Until    time.Time  `json:"valid_until"`
	Hosts    []hostRisk `json:"hosts"`
	Warnings int        `json:"warnings"`
	Missing  int        `json:"abstentions"`
}

func (w *reportWorker) pressureLoad(site string) (*pressureBook, error) {
	p := filepath.Join(w.config.Directory, pressureFile)
	b := &pressureBook{site, map[string]*pressureTrack{}, map[string]pressureCounter{}}
	if _, e := os.Lstat(p); errors.Is(e, os.ErrNotExist) {
		return b, nil
	}
	raw, e := securefiles.Read(p, pressureSize)
	if e != nil || json.Unmarshal(raw, b) != nil || b.Site != site || b.Tracks == nil || b.Counters == nil || len(b.Tracks) > 1024 {
		return nil, ErrConfiguration
	}
	for k, t := range b.Tracks {
		if t == nil || k != pressureID(t.Host, t.Metric) || t.Scores == nil || len(t.Pending) > 4 || len(t.Recent) > 16 || len(t.Hours) > 528 || t.Seen > time.Now().Unix() {
			return nil, ErrConfiguration
		}
		for _, g := range t.Pending {
			if g.Model != "recent" && g.Model != "weekly" || g.Minutes != 60 && g.Minutes != 360 || g.Origin > time.Now().Unix() {
				return nil, ErrConfiguration
			}
		}
	}
	return b, nil
}
func pressureID(host, metric string) string { return notify.Hash([2]string{host, metric}) }
func (g pressureGuess) key() string         { return fmt.Sprintf("%s %d min", g.Model, g.Minutes) }
func (t *pressureTrack) settle(at int64, value float64, gap bool) {
	pending := t.Pending[:0]
	for _, g := range t.Pending {
		due := g.Origin + int64(g.Minutes*60)
		key := g.key()
		s := t.Scores[key]
		if !gap && at <= g.Origin {
			pending = append(pending, g)
			continue
		}
		if gap || at > due+900 {
			s.Censored++
		} else {
			if value >= t.Threshold && g.FirstHigh == 0 {
				g.FirstHigh = at
			}
			if at < due {
				pending = append(pending, g)
				continue
			}
			s.Scored++
			s.AbsoluteError += math.Abs(value - g.Estimate)
			switch {
			case g.FirstHigh > 0 && g.Alarm:
				s.Hits++
				s.LeadMinutes += float64(g.FirstHigh-g.Origin) / 60
			case g.FirstHigh > 0:
				s.Misses++
				s.LastMiss = at
			case g.Alarm:
				s.FalseAlarms++
			}
		}
		t.Scores[key] = s
	}
	t.Pending = pending
}
func (t *pressureTrack) reset() {
	t.settle(0, 0, true)
	t.Reset = map[string]pressureScore{}
	for k, s := range t.Scores {
		t.Reset[k] = s
	}
	t.Recent = nil
	t.Hours = nil
	t.Consecutive = 0
	t.Seen = 0
}
func pressureModel(t *pressureTrack, point pressurePoint, origin int64, horizon int, model string) (pressureGuess, bool) {
	g := pressureGuess{Model: model, Minutes: horizon, Origin: origin}
	var changes []float64
	if len(t.Recent) < 6 || point.T-t.Recent[0].T < 1200 || point.V >= t.Threshold {
		return g, false
	}
	if model == "recent" {
		for i, p := range t.Recent {
			for _, q := range t.Recent[i+1:] {
				if q.T-p.T >= 600 {
					changes = append(changes, (q.V-p.V)*float64(60*horizon)/float64(q.T-p.T))
				}
			}
		}
		if len(changes) < 4 {
			return g, false
		}
	} else {
		bins := map[int64]float64{}
		for _, p := range t.Hours {
			if p.T <= origin {
				bins[p.T/3600] = p.V
			}
		}
		for week := int64(1); week <= 3; week++ {
			k := point.T/3600 - week*168
			a, x := bins[k]
			b, y := bins[k+int64(horizon/60)]
			if x && y {
				changes = append(changes, b-a)
			}
		}
		if len(changes) < 2 {
			return g, false
		}
	}
	slices.Sort(changes)
	g.Samples = len(changes)
	g.Estimate = point.V + workloadMedian(changes)
	g.Low = point.V + changes[len(changes)/10]
	g.High = point.V + changes[len(changes)*9/10]
	g.Alarm = g.Estimate >= t.Threshold
	for i, v := range []float64{g.High, g.Low} {
		if v >= t.Threshold {
			g.Crossing[i] = max(1, int(math.Ceil(float64(horizon)*(t.Threshold-point.V)/(v-point.V))))
		}
	}
	return g, true
}

func (b *pressureBook) add(h *hostRisk, now int64, identity, name, unit string, at int64, value, threshold float64, signature any) {
	if at > now || now-at > 900 || threshold == 0 || math.IsInf(value, 0) || math.IsNaN(value) {
		return
	}
	key := pressureID(h.Host, name)
	t := b.Tracks[key]
	if t == nil {
		if len(b.Tracks) >= 1024 {
			return
		}
		t = &pressureTrack{Host: h.Host, Metric: name, Unit: unit, Threshold: threshold, Scores: map[string]pressureScore{}}
		b.Tracks[key] = t
	}
	pin := notify.Hash([]any{identity, signature, threshold})
	if pin != t.Identity {
		t.reset()
		t.Identity = pin
		t.Threshold = threshold
	}
	if at < t.Seen {
		return
	}
	if at > t.Seen {
		if t.Seen > 0 && at-t.Seen > 1200 {
			t.reset()
		}
		p := pressurePoint{at, value}
		t.settle(at, value, false)
		t.Seen = at
		t.Last = at
		if len(t.Recent) == 0 || at-t.Recent[len(t.Recent)-1].T >= 240 {
			t.Recent = append(t.Recent, p)
			t.Recent = t.Recent[max(0, len(t.Recent)-16):]
			if len(t.Hours) == 0 || t.Hours[len(t.Hours)-1].T/3600 != at/3600 {
				t.Hours = append(t.Hours, p)
				t.Hours = t.Hours[max(0, len(t.Hours)-528):]
			}
			warning := false
			for _, minutes := range []int{60, 360} {
				for _, model := range []string{"recent", "weekly"} {
					g, ok := pressureModel(t, p, now, minutes, model)
					if !ok {
						continue
					}
					if !slices.ContainsFunc(t.Pending, func(old pressureGuess) bool { return old.key() == g.key() }) {
						t.Pending = append(t.Pending, g)
					}
					s := t.Scores[g.key()]
					z := t.Reset[g.key()]
					s.Scored -= z.Scored
					s.Hits -= z.Hits
					s.FalseAlarms -= z.FalseAlarms
					s.Misses -= z.Misses
					if g.Low >= threshold && s.Scored >= 4 && s.Hits >= 2 && s.Hits >= 3*s.FalseAlarms && s.Hits >= 2*s.Misses {
						warning = true
					}
				}
			}
			if warning || t.Consecutive >= 2 && value >= threshold {
				t.Consecutive++
			} else {
				t.Consecutive = 0
			}
		}
	}
	metric := pressureMetric{Unit: unit, Current: value, Sample: at, Threshold: threshold, Observations: len(t.Recent), Accuracy: t.Scores}
	for _, minutes := range []int{60, 360} {
		for _, model := range []string{"recent", "weekly"} {
			g, ok := pressureModel(t, pressurePoint{at, value}, now, minutes, model)
			if ok {
				metric.Forecasts = append(metric.Forecasts, g)
			}
		}
	}
	h.Values[name] = metric
	if t.Consecutive >= 2 {
		h.Warning = true
	}
	if value >= threshold || len(metric.Forecasts) > 0 {
		h.Status = "observed"
	}
}

func (h *Handler) collectHostRisk(ctx context.Context, b *pressureBook, v admission.ForecastLedger, feed reportTiming, id string, disks []RunnerDiskHealthReading) hostRisk {
	now := v.At
	r := hostRisk{Host: id, Status: "insufficient history", Values: map[string]pressureMetric{}, Advice: "Inspect source coverage and current reservations."}
	host := v.Config.Hosts[id]
	maintenance := host.Mode != "enabled"
	if h.incidents != nil {
		for _, m := range h.incidents.config.Maintenance {
			if m.Host == id && !now.Before(m.Start) && now.Before(m.End) {
				maintenance = true
			}
		}
	}
	rows, e := h.store.FleetHistory(ctx, id, now.Add(-5*time.Minute), now, 6)
	var row admission.FleetObservation
	for _, x := range rows {
		if x.OS != nil && x.OS.Counters != nil {
			row = x
			break
		}
	}
	if e != nil || maintenance || !host.Healthy || row.OS == nil || row.OS.ObservedUnixMillis > now.UnixMilli() || now.Sub(time.UnixMilli(row.OS.ObservedUnixMillis)) > 3*time.Minute {
		r.Status = "maintenance or stale signed host input"
		for _, t := range b.Tracks {
			if t.Host == id {
				t.reset()
			}
		}
		return r
	}
	m, c := row.OS, row.OS.Counters
	r.At = time.UnixMilli(m.ObservedUnixMillis).UTC()
	old := b.Counters[id]
	reset := old.Boot != c.Boot || c.Uptime < old.Uptime
	for i, n := range c.Ticks {
		if n < old.Ticks[i] {
			reset = true
		}
	}
	if reset {
		for _, t := range b.Tracks {
			if t.Host == id {
				t.reset()
			}
		}
	}
	b.Counters[id] = pressureCounter{c.Boot, c.Uptime, c.Ticks}
	if x := c.Runtime; x != nil {
		r.ManagedCPU = x.Managed
		r.OtherCPU = x.Other
	}
	pin := notify.Hash([]any{c.Boot, row.OSBindingSequence, c.Online, m.RAMKiB, m.RootKiB, host.Budget})
	add := func(name, unit string, at time.Time, value, limit float64, signature any) {
		b.add(&r, now.Unix(), pin, name, unit, at.Unix(), value, limit, signature)
	}
	if m.CPUNonIdleBP != nil {
		add("CPU non-idle", "%", r.At, float64(*m.CPUNonIdleBP)/100, 90, nil)
	}
	if m.MemoryStallBP != nil {
		add("Memory stall", "%", r.At, float64(*m.MemoryStallBP)/100, 10, nil)
	}
	if m.RAMKiB != nil && m.AvailableRAMKiB != nil {
		add("Memory used", "%", r.At, 100*(1-float64(*m.AvailableRAMKiB)/float64(*m.RAMKiB)), 90, nil)
	}
	if m.RootKiB != nil && m.AvailableRootKiB != nil {
		add("Root filesystem", "%", r.At, 100*(1-float64(*m.AvailableRootKiB)/float64(*m.RootKiB)), 90, nil)
	}
	if c.Inodes != nil {
		add("Root inode depletion", "negative free inodes", r.At, -float64(*c.Inodes), -10000, nil)
	}
	for _, d := range projectRunnerDiskHealth(disks, now) {
		if d.State != "current" {
			continue
		}
		for k, z := range map[string][2]string{"bytes": {d.TotalBytes, d.AvailableBytes}, "inodes": {d.TotalInodes, d.AvailableInodes}} {
			total, _ := strconv.ParseFloat(z[0], 64)
			free, _ := strconv.ParseFloat(z[1], 64)
			add("Runner storage "+d.StoragePool+" "+k, "%", d.ObservedAt, 100*(1-free/total), 90, z[0])
		}
	}
	mix := []string{}
	for _, p := range v.Profiles {
		if slices.Contains(v.Config.Pools[p.Pool].Hosts, id) {
			mix = append(mix, p.SizeProfile)
		}
	}
	slices.Sort(mix)
	if m.RAMKiB != nil && m.RootKiB != nil && len(mix) > 0 {
		r.PeerKey = notify.Hash([]any{c.Online, m.RAMKiB, m.RootKiB, host.Budget, mix, host.FairUse})
	}
	if !feed.Recorded.Limited && now.Before(feed.Recorded.Expires) && feed.Coverage == "observed_subset" {
		for _, j := range feed.Recorded.Jobs {
			if j.Server != id || j.Profile == "" || j.Revision == "" {
				continue
			}
			start, _ := time.Parse(time.RFC3339Nano, j.StartedAt)
			profile := j.Profile + " @ " + j.Revision
			if a := j.Timeline["lane_reserved"]; !a.IsZero() && start.After(a) {
				add("Startup "+profile, "seconds", start, start.Sub(a).Seconds(), 300, nil)
			}
			done, _ := time.Parse(time.RFC3339Nano, j.CompletedAt)
			if end := j.Timeline["released"]; !done.IsZero() && end.After(done) {
				add("Retirement "+profile, "seconds", end, end.Sub(done).Seconds(), 300, nil)
			}
			if u := j.AllocationUsage; u != nil && u.Disk.Used != nil {
				n, e := strconv.ParseFloat(u.Disk.Used.SamplePeakBytes, 64)
				size, _ := strconv.ParseFloat(j.Disk, 64)
				if e == nil && size > 0 {
					add("Scratch "+profile, "%", u.Disk.Used.PeakAt, 100*n/(size*1048576), 90, j.Disk)
				}
			}
		}
	}
	return r
}

func (h *Handler) pressureStorage(ctx context.Context, now time.Time) map[string][]RunnerDiskHealthReading {
	if h.runnerDiskHealth != nil {
		return h.runnerDiskHealth.SnapshotRunnerDiskHealth()
	}
	out := map[string][]RunnerDiskHealthReading{}
	if h.observations == nil {
		return out
	}
	f := observations.Filter{IncidentWindow: true, Synthetic: new(bool), From: now.Add(-5 * time.Minute), Until: now, Limit: observations.MaxBatch}
	type location struct{ host, pool string }
	latest := map[location]observations.Event{}
	for range 8 {
		page, e := h.observations.Query(ctx, f)
		if e != nil {
			return nil
		}
		for _, x := range page.Events {
			if x.Confidence != "provider" || x.Kind != "sample" || x.JobID != "" || x.Pool == "" || x.Sample == nil || x.ObservedAt.After(now) {
				continue
			}
			s := x.Sample
			if s.StorageTotalBytes == nil || s.StorageTotalInodes == nil || s.StorageAvailableBytes == nil || s.StorageAvailableInodes == nil {
				continue
			}
			k := location{x.Server, x.Pool}
			if old, ok := latest[k]; ok && old.Source != x.Source {
				return nil
			}
			if x.OccurredAt.After(latest[k].OccurredAt) {
				latest[k] = x
			}
		}
		if page.NextBefore == 0 {
			for k, x := range latest {
				s := x.Sample
				out[k.host] = append(out[k.host], RunnerDiskHealthReading{StoragePool: k.pool, ObservedAt: x.OccurredAt, ExpiresAt: x.OccurredAt.Add(5 * time.Minute), TotalBytes: *s.StorageTotalBytes, AvailableBytes: *s.StorageAvailableBytes, TotalInodes: *s.StorageTotalInodes, AvailableInodes: *s.StorageAvailableInodes})
			}
			return out
		}
		f.Before = page.NextBefore
	}
	return nil
}
func (h *Handler) runPressure(ctx context.Context, feed reportTiming, current func(context.Context) bool, next *reportStatus) {
	next.Pressure = pressureView{}
	w := h.reports
	v, e := h.store.ReadForecastLedger(ctx)
	if e != nil || !current(ctx) {
		return
	}
	b, e := w.pressureLoad(next.History.Site)
	if e != nil {
		return
	}
	view := pressureView{Version: 1, At: v.At, Until: v.At.Add(min(3*time.Minute, time.Duration(w.config.Interval+w.config.Timeout)*time.Second))}
	disks := h.pressureStorage(ctx, v.At)
	var ids []string
	for id := range v.Config.Hosts {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if len(ids) > 128 {
		return
	}
	for k, t := range b.Tracks {
		if _, ok := v.Config.Hosts[t.Host]; !ok || t.Last < v.At.Add(-30*24*time.Hour).Unix() {
			delete(b.Tracks, k)
		}
	}
	for id := range b.Counters {
		if _, ok := v.Config.Hosts[id]; !ok {
			delete(b.Counters, id)
		}
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		r := h.collectHostRisk(ctx, b, v, feed, id, disks[id])
		high := -math.MaxFloat64
		r.Clear = r.Status == "observed"
		for _, t := range b.Tracks {
			if t.Host != id {
				continue
			}
			m, ok := r.Values[t.Metric]
			if !ok {
				if v.At.Unix()-t.Seen > 1200 && t.Seen > 0 {
					t.reset()
				}
				if t.Alert {
					r.Clear = false
				}
				if len(t.Scores) > 0 {
					r.Values[t.Metric] = pressureMetric{Unit: t.Unit, Threshold: t.Threshold, Accuracy: t.Scores}
				}
				continue
			}
			rank := (m.Current - m.Threshold) / math.Abs(m.Threshold)
			for _, g := range m.Forecasts {
				rank = max(rank, (g.Estimate-m.Threshold)/math.Abs(m.Threshold))
			}
			if t.Consecutive >= 2 {
				rank += 1e12
				t.Alert = true
			}
			if t.Alert {
				if len(m.Forecasts) > 0 && t.Consecutive == 0 && m.Current < m.Threshold && !slices.ContainsFunc(m.Forecasts, func(g pressureGuess) bool { return g.High >= m.Threshold }) {
					t.Alert = false
				} else {
					r.Clear = false
				}
			}
			if rank > high || rank == high && t.Metric < r.Leader {
				r.Leader = t.Metric
				high = rank
			}
		}
		if r.Warning {
			view.Warnings++
			r.Advice = "Inspect contributors and check alternative approved routes for future jobs."
		} else if r.Status != "observed" {
			view.Missing++
		} else {
			r.Advice = "Compare peers and recent profile changes before changing capacity."
		}
		view.Hosts = append(view.Hosts, r)
	}
	for i, r := range view.Hosts {
		if r.PeerKey == "" {
			continue
		}
		for _, x := range view.Hosts {
			if r.Host != x.Host && r.PeerKey == x.PeerKey {
				view.Hosts[i].Peers = append(view.Hosts[i].Peers, x.Host)
			}
		}
	}
	sort.SliceStable(view.Hosts, func(i, j int) bool { return view.Hosts[i].Warning && !view.Hosts[j].Warning })
	if !time.Now().Before(view.Until) || w.publish(ctx, pressureFile, b, pressureSize, current) != nil {
		return
	}
	next.Pressure = view
}
func (h *Handler) readPressure(ctx context.Context) (any, error) {
	if h.reports == nil {
		return nil, ErrConfiguration
	}
	v := h.reports.state.Load().Pressure
	now := time.Now().UTC()
	if !h.reportingView(now).Fresh || now.Before(v.At) || !now.Before(v.Until) {
		return nil, ErrConfiguration
	}
	return v, nil
}
func (h *Handler) pressureWarnings(ctx context.Context, out map[signal]bool, evidence map[signal]string) {
	v, e := h.readPressure(ctx)
	if e != nil {
		return
	}
	for _, r := range v.(pressureView).Hosts {
		if r.Warning || r.Clear {
			k := signal{r.Host, "Forecast pressure"}
			out[k] = r.Warning
			evidence[k] = "Leading signal · " + r.Leader + " · " + r.Advice
		}
	}
}
