package observations

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

type Filter struct {
	Timeline   bool
	Accounting bool
	// WorkloadWindow is internal to background comparisons. Remove unrelated
	// host telemetry before pagination so collector cadence cannot displace jobs.
	WorkloadWindow bool
	// IncidentWindow is an internal read projection. High-frequency allocation
	// counters and unrelated planning events must not exhaust the monitor's
	// bounded lifecycle page budget. Never set from an HTTP query parameter.
	IncidentWindow                                                       bool
	Coverage                                                             bool
	Before                                                               int64
	Limit                                                                int
	From, Until                                                          time.Time
	Repository, JobID, Group, Server, Kind, Workflow, Profile, RequestID string
	Synthetic                                                            *bool
}

// Coverage counts distinct repository/job identities across matching retained
// observations. Inferred signals cannot establish a measured sample or job.
type Coverage struct {
	Synthetic bool  `json:"synthetic"`
	Jobs      int64 `json:"jobs"`
	Sampled   int64 `json:"sampled_jobs"`
	Completed int64 `json:"completed_jobs"`
}

type Page struct {
	Accounting    *Accounting `json:"accounting,omitempty"`
	Coverage      []Coverage  `json:"coverage,omitempty"`
	Events        []Event     `json:"events"`
	NextBefore    int64       `json:"next_before,omitempty"`
	AsOf          time.Time   `json:"as_of"`
	RetentionDays int         `json:"retention_days"`
	MaxEvents     int         `json:"max_events"`
	Removed       int64       `json:"removed"`
}

func (a *Archive) Query(ctx context.Context, f Filter) (Page, error) {
	now := time.Now().UTC()
	if f.Limit == 0 {
		f.Limit = 100
	}
	if f.Before < 0 || f.Limit < 1 || f.Limit > MaxBatch || f.Kind != "" && !slices.Contains(kinds, f.Kind) || !f.From.IsZero() && (f.From.Year() < 2000 || f.From.Year() > 2200) || !f.Until.IsZero() && (f.Until.Year() < 2000 || f.Until.Year() > 2200 || !f.From.Before(f.Until)) {
		return Page{}, ErrInvalid
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return Page{}, err
	}
	defer a.timings.Reader()()
	defer tx.Rollback()
	page := Page{AsOf: now, Events: []Event{}}
	if tx.QueryRowContext(ctx, "SELECT retention,max_events,removed FROM settings WHERE id=1 AND version=1 AND lineage=?", a.site).Scan(&page.RetentionDays, &page.MaxEvents, &page.Removed) != nil || !validBounds(page.RetentionDays, page.MaxEvents) {
		return Page{}, ErrArchive
	}
	if cutoff := now.AddDate(0, 0, -page.RetentionDays); f.From.Before(cutoff) {
		f.From = cutoff
	}
	query := " FROM events WHERE occurred>=?"
	args := []any{f.From.UnixNano()}
	if !f.Until.IsZero() {
		query += " AND occurred<?"
		args = append(args, f.Until.UnixNano())
	}
	if f.Synthetic != nil {
		query += " AND synthetic=?"
		args = append(args, *f.Synthetic)
	}
	for _, filter := range []struct{ column, value string }{
		{"repository", f.Repository}, {"job_id", f.JobID}, {"group_id", f.Group}, {"server", f.Server}, {"kind", f.Kind}, {"workflow", f.Workflow}, {"profile", f.Profile}, {"request_id", f.RequestID},
	} {
		if filter.value == "" {
			continue
		}
		if !validText(filter.value) {
			return Page{}, ErrInvalid
		}
		query += " AND " + filter.column + "=?"
		args = append(args, filter.value)
	}

	if f.Timeline {
		query += " AND kind!='sample'"
	}
	if f.WorkloadWindow {
		if f.Until.IsZero() || f.Accounting || f.IncidentWindow || f.Coverage {
			return Page{}, ErrInvalid
		}
		query += " AND job_id!='' AND confidence!='inferred'"
	}
	if f.Accounting {
		if !f.From.Before(now) || !f.From.Before(f.Until) || f.Synthetic == nil || f.Until.IsZero() || f.Until.Sub(f.From) > 31*24*time.Hour || f.Before != 0 || f.IncidentWindow || f.Coverage || f.Kind+f.Server+f.Repository+f.Workflow+f.Group+f.JobID+f.Profile+f.RequestID != "" {
			return Page{}, ErrInvalid
		}
		page.Accounting, err = accountUsage(ctx, tx, now, f)
		return page, err
	}
	if f.IncidentWindow {
		if f.Until.IsZero() {
			return Page{}, ErrInvalid
		}
		query += ` AND (kind IN ('preparing','prepared','preparation_failed','started','registered','terminated','cleanup','cleanup_failed','cleanup_verified','released')
 OR (kind='sample' AND occurred>=? AND
 ((job_id='' AND json_extract(CAST(payload AS TEXT),'$.pool') IS NOT NULL)
 OR json_extract(CAST(payload AS TEXT),'$.sample.temp_bytes') IS NOT NULL)))`
		args = append(args, f.Until.Add(-15*time.Minute).UnixNano())
	}
	if f.Coverage {
		coverage, err := tx.QueryContext(ctx, `SELECT synthetic,count(*),sum(sampled),sum(completed) FROM (
 SELECT synthetic,repository,job_id,max(kind='sample') sampled,max(kind='completed') completed`+query+`
 AND confidence!='inferred' AND job_id!='' GROUP BY synthetic,repository,job_id) GROUP BY synthetic ORDER BY synthetic`, args...)
		if err != nil {
			return Page{}, err
		}
		for coverage.Next() {
			var c Coverage
			if err := coverage.Scan(&c.Synthetic, &c.Jobs, &c.Sampled, &c.Completed); err != nil {
				coverage.Close()
				return Page{}, err
			}
			page.Coverage = append(page.Coverage, c)
		}
		if err := coverage.Close(); err != nil {
			return Page{}, err
		}
		if err := coverage.Err(); err != nil {
			return Page{}, err
		}
	}
	if f.Before > 0 {
		query += " AND seq<?"
		args = append(args, f.Before)
	}

	rows, err := tx.QueryContext(ctx, "SELECT seq,payload"+query+" ORDER BY seq DESC LIMIT ?", append(args, f.Limit+1)...)
	if err != nil {
		return Page{}, err
	}
	defer rows.Close()
	size := 0
	for rows.Next() {
		var seq int64
		var payload []byte
		if err := rows.Scan(&seq, &payload); err != nil {
			return Page{}, err
		}
		size += len(payload)
		if len(payload) > MaxEventBytes {
			return Page{}, ErrArchive
		}
		if len(page.Events) >= f.Limit || size > 1<<20 {
			page.NextBefore = page.Events[len(page.Events)-1].Sequence
			break
		}
		var e Event
		if json.Unmarshal(payload, &e) != nil || e.validate(now) != nil {
			return Page{}, ErrArchive
		}
		e.Sequence = seq
		page.Events = append(page.Events, e)
	}
	if err := rows.Err(); err != nil {
		return Page{}, err
	}
	return page, nil
}
