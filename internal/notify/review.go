package notify

import (
	"errors"
	"time"
)

type Review struct {
	Source string `json:"source"`
	Policy Policy `json:"policy"`
	Cases  []Case `json:"cases"`
}
type Case struct {
	// Nil denotes missing ground truth. Positive cases may have no warnings.
	Expected *bool     `json:"expected"`
	Impact   time.Time `json:"impact_at,omitzero"`
	Events   []Event   `json:"events"`
}
type Results struct {
	Source        string       `json:"source"`
	Revision      string       `json:"revision"`
	Cases         int          `json:"cases"`
	Labelled      int          `json:"labelled"`
	Positive      int          `json:"positive"`
	Negative      int          `json:"negative"`
	Missed        int          `json:"missed"`
	FalsePositive int          `json:"false_positive"`
	Observations  int          `json:"observations"`
	Known         int          `json:"known"`
	Duplicate     int          `json:"duplicates"`
	Lead          int64        `json:"lead_seconds_sum"`
	Leads         int          `json:"lead_samples"`
	Lag           int64        `json:"ack_lag_seconds_sum"`
	Lags          int          `json:"ack_samples"`
	Decisions     [][]Decision `json:"decisions"`
}

func (r Review) Preview() (Results, error) {
	fail := errors.New("invalid routing review")
	s := Results{Source: r.Source, Revision: Hash(r.Policy), Cases: len(r.Cases)}
	if !r.Policy.Valid() || s.Cases == 0 || s.Cases > 1024 || r.Source != "recorded" && r.Source != "synthetic" {
		return Results{}, fail
	}
	seen := map[uint64]bool{}
	for _, c := range r.Cases {
		var prev Event
		var d Decision
		var first time.Time
		var ack bool
		log := []Decision{}
		for i, e := range c.Events {
			s.Observations++
			if s.Observations > 4096 || e.ID == 0 || e.Opened.IsZero() || e.At.Before(e.Opened) || e.At.Before(prev.At) || e.Scope == "" || e.Kind == "" || e.Severity != "critical" && e.Severity != "warning" || e.Assigned != "" && !Identifier(e.Assigned) || prev.Recovered {
				return Results{}, fail
			}
			if i == 0 {
				if seen[e.ID] {
					return Results{}, fail
				}
				seen[e.ID] = true
			} else if prev.ID != e.ID || prev.Kind != e.Kind || prev.Scope != e.Scope || !prev.Opened.Equal(e.Opened) {
				return Results{}, fail
			}
			if !e.Unknown {
				s.Known++
			}
			if !e.Ack.IsZero() {
				if e.Ack.Before(e.Opened) || e.Ack.After(e.At) {
					return Results{}, fail
				}
				if !ack {
					ack = true
					s.Lags++
					s.Lag += int64(e.Ack.Sub(e.Opened) / time.Second)
				}
			}
			d = r.Policy.Decide("preview", s.Revision, e, d)
			if d.Reason == "duplicate" {
				s.Duplicate++
			}
			if d.Key != "" && first.IsZero() {
				first = d.Issued
			}
			log = append(log, d)
			prev = e
		}
		s.Decisions = append(s.Decisions, log)
		if c.Expected == nil {
			continue
		}
		s.Labelled++
		if *c.Expected {
			s.Positive++
			if first.IsZero() {
				s.Missed++
			} else if !c.Impact.IsZero() {
				s.Leads++
				s.Lead += int64(c.Impact.Sub(first) / time.Second)
			}
		} else {
			s.Negative++
			if !first.IsZero() {
				s.FalsePositive++
			}
		}
	}
	return s, nil
}
