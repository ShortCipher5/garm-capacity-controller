package cihealthsource

import (
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// QueueSightings belongs to one serial background worker. Only consecutive
// positive reads of the same exact job by the same reader carry a lower
// bound. A missing row, source replacement or restart drops the witness.
type QueueSightings struct {
	source  cycleSourceInstance
	through time.Time
	jobs    map[cihealth.JobKey]queueSighting
}
type queueSighting struct{ first, started, completed time.Time }

func (q *QueueSightings) Observe(c Cycle) Cycle {
	if c.state == CycleUnavailable || c.observedAt.IsZero() {
		*q = QueueSightings{}
		return c
	}
	if q.source != c.source || !q.through.Before(c.observedAt) {
		*q = QueueSightings{}
	}
	next := make(map[cihealth.JobKey]queueSighting)
	c.facts = c.Facts()
	for i := range c.facts {
		for j := range c.facts[i].Jobs {
			row := &c.facts[i].Jobs[j]
			clock := row.Clock
			if clock.ObservedAt.IsZero() {
				continue
			}
			prior, ok := q.jobs[row.Key]
			if ok && (clock.ObservedAt.Before(q.through) || !prior.started.IsZero() && !prior.started.Equal(clock.StartedAt) ||
				!prior.completed.IsZero() && !prior.completed.Equal(clock.CompletedAt)) {
				ok = false
			}
			switch clock.Phase {
			case cihealth.Queued:
				if !clock.StartedAt.IsZero() || !clock.CompletedAt.IsZero() {
					continue
				}
				if !ok || !prior.first.Before(clock.ObservedAt) {
					next[row.Key] = queueSighting{first: clock.ObservedAt}
					continue
				}
			case cihealth.Running, cihealth.Completed:
				if !ok || clock.StartedAt.IsZero() || prior.first.After(clock.StartedAt) {
					continue
				}
			default:
				continue
			}
			// Keep an explicit queue transition if one is ever supplied independently.
			if row.QueuedAt.IsZero() && row.FirstQueuedObservedAt.IsZero() {
				row.FirstQueuedObservedAt = prior.first
			}
			prior.started, prior.completed = clock.StartedAt, clock.CompletedAt
			next[row.Key] = prior
		}
	}
	*q = QueueSightings{source: c.source, through: c.observedAt, jobs: next}
	return c
}
