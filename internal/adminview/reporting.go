package adminview

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type ReportingConfig struct {
	Schedules []PeriodSchedule `json:"summaries,omitempty"`
	Planning  *PlanningConfig  `json:"planning,omitempty"`
	Directory string           `json:"directory"`
	Interval  int              `json:"interval_seconds"`
	Timeout   int              `json:"timeout_seconds"`
	Retain    int              `json:"retain"`
}
type reportSample struct {
	Ledger  admission.ReportingSample `json:"ledger"`
	QueueAt time.Time                 `json:"queue_at,omitzero"`
	Waiting *int                      `json:"waiting,omitempty"`
	Partial bool                      `json:"partial,omitempty"`
}
type reportHistory struct {
	Version int            `json:"version"`
	Site    string         `json:"site"`
	Samples []reportSample `json:"samples"`
}
type reportStatus struct {
	SummaryError   string
	RetentionError string
	Schedules      []periodStatus
	Publications   []periodEdition
	Playback       *playbackBook
	Pressure       pressureView
	Arrivals       []planningArrival
	Planning       []investmentReport
	PlanningError  string
	Targets        targetView
	Forecasts      forecastView
	Attempt        time.Time     `json:"attempt,omitzero"`
	Error          string        `json:"error,omitempty"`
	History        reportHistory `json:"-"`
}
type reportWorker struct {
	config ReportingConfig
	state  atomic.Pointer[reportStatus]
	dir    *os.File
}
type reportView struct {
	Planning      []investmentReport `json:"planning,omitempty"`
	PlanningError string             `json:"planning_error,omitempty"`
	Enabled       bool               `json:"enabled"`
	Attempt       time.Time          `json:"attempt,omitzero"`
	Error         string             `json:"error,omitempty"`
	Fresh         bool               `json:"fresh"`
	Interval      int                `json:"interval_seconds"`
	Lag           *int64             `json:"lag_seconds,omitempty"`
	History       []reportSample     `json:"history"`
}
type reportTiming struct {
	State    string            `json:"state"`
	At       time.Time         `json:"observed_at"`
	Coverage string            `json:"coverage"`
	View     ciTimingView      `json:"timing"`
	Recorded ciRecordedHistory `json:"recorded_jobs"`
}

const reportFile = "operations.v1.json"

func (h *Handler) ConfigureReports(c *ReportingConfig, lineage string) (func(), error) {
	noop := func() {}
	if c == nil {
		return noop, nil
	}
	if !c.Planning.valid() || h.reports != nil || !filepath.IsAbs(c.Directory) || filepath.Clean(c.Directory) != c.Directory || lineage == "" || c.Interval < 30 || c.Interval > 86400 || c.Timeout < 1 || c.Timeout >= c.Interval || c.Timeout > 60 || c.Retain < 1 || c.Retain > 512 {
		return noop, ErrConfiguration
	}
	info, err := os.Lstat(c.Directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return noop, ErrConfiguration
	}
	dir, err := os.Open(c.Directory)
	if err != nil {
		return noop, ErrConfiguration
	}
	closeDir := func() { dir.Close() }
	if syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		closeDir()
		return noop, ErrConfiguration
	}
	site := fmt.Sprintf("%x", sha256.Sum256([]byte("reports/v1\x00"+lineage)))
	if !validSchedules(site, c.Schedules) {
		closeDir()
		return noop, ErrConfiguration
	}
	state := reportStatus{History: reportHistory{Version: 1, Site: site, Samples: []reportSample{}}}
	path := filepath.Join(c.Directory, reportFile)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		raw, err := securefiles.Read(path, 1<<20)
		var prior reportHistory
		if err != nil || json.Unmarshal(raw, &prior) != nil || prior.Version != 1 || prior.Site != site || len(prior.Samples) > 512 || len(prior.Samples) == 0 {
			closeDir()
			return noop, ErrConfiguration
		}
		for _, sample := range prior.Samples {
			if !sample.Ledger.At.After(state.Attempt) || sample.Ledger.At.After(time.Now()) {
				closeDir()
				return noop, ErrConfiguration
			}
			state.Attempt = sample.Ledger.At
		}
		prior.Samples = prior.Samples[max(0, len(prior.Samples)-c.Retain):]
		state.History = prior
		state.Error = "awaiting_refresh"
	}
	worker := &reportWorker{config: *c, dir: dir}
	if c.Planning != nil {
		book, e := worker.loadInvestments(site)
		if e != nil {
			closeDir()
			return noop, e
		}
		state.Arrivals = book.Arrivals
		state.Planning = book.Reports
		state.PlanningError = "Awaiting planning refresh"
	}
	worker.state.Store(&state)
	h.reports = worker
	return closeDir, nil
}

func (w *reportWorker) publish(ctx context.Context, name string, body any, limit int, current func(context.Context) bool) error {
	raw, err := json.Marshal(body)
	if err != nil || len(raw) > limit {
		return ErrConfiguration
	}
	file, err := os.CreateTemp(w.config.Directory, ".publishing-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(raw)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil || ctx.Err() != nil || !current(ctx) || ctx.Err() != nil {
		return ErrConfiguration
	}
	if err := os.Rename(file.Name(), filepath.Join(w.config.Directory, name)); err != nil {
		return err
	}
	return w.dir.Sync()
}

func (h *Handler) reportTiming(now time.Time) (reportTiming, bool) {
	var feed reportTiming
	src := h.ciHealth.Load()
	if src == nil {
		return feed, false
	}
	body := src.timingResponse(false, false, true, true, true)
	if json.Unmarshal(body, &feed) != nil || feed.State != "observed" || feed.At.IsZero() || now.Before(feed.At) || !now.Before(feed.At.Add(ciDisplayLifetime)) {
		return reportTiming{}, false
	}
	return feed, true
}

func (h *Handler) runReport(ctx context.Context, current func(context.Context) bool) {
	w := h.reports
	old := w.state.Load()
	next := *old
	next.Attempt = time.Now().UTC()
	next.Error = "authority_unavailable"
	defer func() { w.state.Store(&next) }()
	if !current(ctx) {
		return
	}
	next.Error = "ledger_unavailable"
	ledger, err := h.store.ReadReportingSample(ctx)
	if err != nil {
		return
	}
	history := old.History.Samples
	if len(history) > 0 && !ledger.At.After(history[len(history)-1].Ledger.At) {
		next.Error = "clock_regressed"
		return
	}
	sample := reportSample{Ledger: ledger}
	feed, ok := h.reportTiming(time.Now().UTC())
	if ok {
		n := 0
		for _, a := range feed.View.Attempts {
			for _, j := range a.Jobs {
				if j.Status == "queued" {
					n++
				}
			}
		}
		sample.QueueAt, sample.Waiting, sample.Partial = feed.At, &n, feed.Coverage == "bounded_partial"
	}
	retained := next.History
	retained.Samples = append(append([]reportSample{}, history[max(0, len(history)-w.config.Retain+1):]...), sample)
	next.Error = "publication_failed"
	if err := w.publish(ctx, reportFile, retained, 1<<20, current); err != nil {
		return
	}
	next.History, next.Error = retained, ""
	next.Targets = targetView{}
	next.Forecasts = h.buildForecasts(ctx, feed, current, &next.Targets)
	h.runInvestment(ctx, feed, current, &next)
	h.runPressure(ctx, feed, current, &next)
	h.recordPlayback(ctx, feed, current, &next)
	h.runPeriods(ctx, feed, current, &next)
	next.RetentionError = ""
	if !current(ctx) || h.recordRetention(ctx, feed) != nil {
		next.RetentionError = "summary_archive_failed"
	}
}

func (h *Handler) reportingView(now time.Time) reportView {
	w := h.reports
	if w == nil {
		return reportView{History: []reportSample{}}
	}
	state := w.state.Load()
	v := reportView{Planning: state.Planning, PlanningError: state.PlanningError, Enabled: true, Attempt: state.Attempt, Interval: w.config.Interval, Error: state.Error, History: state.History.Samples}
	if len(v.History) > 0 {
		age := now.Sub(v.History[len(v.History)-1].Ledger.At)
		if age >= 0 {
			lag := int64(age / time.Second)
			v.Lag = &lag
			v.Fresh = v.Error == "" && age < time.Duration(w.config.Interval+w.config.Timeout)*time.Second
		} else {
			v.Error = "clock_regressed"
		}
	}
	if len(v.Planning) > 0 {
		v.Planning = append([]investmentReport(nil), v.Planning...)
		last := &v.Planning[len(v.Planning)-1]
		if !v.Fresh || v.PlanningError != "" || !last.Inputs.Expires.After(now) || now.Sub(last.At) > time.Duration(w.config.Interval+w.config.Timeout)*time.Second {
			last.Decision = "Historical report only. Refresh demand and price evidence before making decisions."
		}
	}
	return v
}

func (h *Handler) serveMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !adminAuthenticated(r, h.tokenHash) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if h.reports == nil && h.workers == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	now := time.Now().UTC()
	v := h.reportingView(now)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if h.workers != nil {
		h.workers.metrics(w)
		h.databaseMetrics(w)
	}
	if h.reports == nil {
		return
	}
	metric := func(name, kind, help string, value any) {
		fmt.Fprintf(w, "# HELP garm_capacity_%s %s\n# TYPE garm_capacity_%s %s\ngarm_capacity_%s %v\n", name, help, name, kind, name, value)
	}
	flag := func(ok bool) int {
		if ok {
			return 1
		}
		return 0
	}
	metric("report_fresh", "gauge", "Current successful report available.", flag(v.Fresh))
	metric("report_error", "gauge", "Last reporting attempt failed.", flag(v.Error != ""))
	if v.Lag != nil {
		metric("report_lag_seconds", "gauge", "Age of the last published sample in seconds.", *v.Lag)
	}
	if !v.Fresh {
		return
	}
	sample := v.History[len(v.History)-1]
	s := sample.Ledger
	metric("admitted_total", "counter", "Durable DIR lane reservations.", s.Admitted)
	metric("refusals_available", "gauge", "Refusal journal present.", flag(s.Refused != nil))
	if s.Refused != nil {
		metric("refused_requests", "gauge", "Retained distinct DIR refusals in the past day, capped at 128.", *s.Refused)
	}
	metric("charged_slots", "gauge", "Charged runner slots.", s.Charged.Runners)
	metric("charged_cpu_millicores", "gauge", "Charged CPU in millicores.", s.Charged.CPU)
	metric("charged_memory_bytes", "gauge", "Charged memory in bytes.", float64(s.Charged.RAM)*1048576)
	metric("charged_disk_bytes", "gauge", "Charged disk in bytes.", float64(s.Charged.Disk)*1048576)
	metric("held_slots", "gauge", "Failed, unknown or orphaned slots.", s.Held)
	metric("recovery_candidates", "gauge", "Allocations with uncertain evidence or outstanding retirement.", s.Recovery)
	metric("reconciliations_total", "counter", "Completed ledger reconciliations.", s.Reconciliations)
	metric("reconciliation_conflicts_total", "counter", "Recorded reconciliation conflicts.", s.Conflicts)
	available := sample.Waiting != nil && !now.Before(sample.QueueAt) && now.Before(sample.QueueAt.Add(ciDisplayLifetime))
	metric("queue_available", "gauge", "Unexpired queue observation available.", flag(available))
	if available {
		metric("waiting_jobs", "gauge", "Queued jobs in the approved observation subset.", *sample.Waiting)
		metric("queue_partial", "gauge", "Queue observation was truncated.", flag(sample.Partial))
	}
}
