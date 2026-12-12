package observerview

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
)

const hostInterval = 30 * time.Second
const staleAfter = 90 * time.Second
const headroomHistoryWindow = time.Hour
const headroomHistoryLimit = 120

type HeadroomSource interface {
	ReadHeadroom(context.Context) (sshinventory.Headroom, error)
}
type HeadroomRow struct {
	Host            string                  `json:"host"`
	SampleExpiresAt *time.Time              `json:"sample_expires_at,omitempty"`
	LastObservedAt  *time.Time              `json:"last_observed_at,omitempty"`
	Status          string                  `json:"status"`
	Sample          *sshinventory.Headroom  `json:"sample,omitempty"`
	History         []sshinventory.Headroom `json:"history,omitempty"`
	held            *headroomLease
}
type headroomTarget struct {
	host   string
	source HeadroomSource
}
type HeadroomCache struct {
	targets []headroomTarget
	mu      sync.RWMutex
	rows    []HeadroomRow
}

func NewHeadroomCache(src map[string]HeadroomSource) (*HeadroomCache, error) {
	if len(src) > 8 {
		return nil, errors.New("too many whole-host sources")
	}
	c := &HeadroomCache{}
	for id, s := range src {
		if !hostID.MatchString(id) || s == nil {
			return nil, errors.New("invalid whole-host source")
		}

		if enrolled, ok := s.(*EnrolledHeadroomSource); ok && (enrolled == nil || enrolled.host != id) {
			return nil, errors.New("unmatched enrolled whole-host source")
		}
		c.targets = append(c.targets, headroomTarget{host: id, source: s})
	}
	sort.Slice(c.targets, func(i, j int) bool { return c.targets[i].host < c.targets[j].host })
	for _, t := range c.targets {
		c.rows = append(c.rows, HeadroomRow{Host: t.host, Status: "pending"})
	}
	return c, nil
}

// All sources are fixed at startup; only this worker can connect to them.
// Browsers cannot trigger SSH. No overlapping passes, no unbounded history.
func (c *HeadroomCache) Run(ctx context.Context) {
	if len(c.targets) == 0 {
		return
	}
	for ctx.Err() == nil {
		c.poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(hostInterval):
		}
	}
}
func (c *HeadroomCache) poll(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i, t := range c.targets {
		wg.Go(func() {
			var data sshinventory.Headroom
			var held *headroomLease
			var e error
			if enrolled, ok := t.source.(*EnrolledHeadroomSource); ok {
				data, held, e = enrolled.readHeld(ctx)
			} else {
				data, e = t.source.ReadHeadroom(ctx)
			}
			osOK := e == nil && ctx.Err() == nil && !data.ObservedAt.IsZero()
			c.mu.Lock()
			defer c.mu.Unlock()
			r := &c.rows[i]
			now := time.Now().UTC()
			r.History = headroomHistorySince(r.History, now)
			if !osOK {
				r.Status = "unavailable"
				r.Sample = nil
				r.held = nil
				return
			}
			r.Sample = &data
			r.held = held
			r.LastObservedAt = &data.ObservedAt
			// Static pinned inventory targets already opt in to OS telemetry.
			// Enrolled samples have separate review and withdrawal lifetimes and
			// remain restricted to their existing current-sample lease here.
			if held == nil && !data.ObservedAt.After(now) && now.Before(data.ObservedAt.Add(staleAfter)) &&
				(data.CPUIdleBasisPoints != nil || data.AvailableRAMMiB != nil || data.RootAvailableMiB != nil) &&
				(len(r.History) == 0 || data.ObservedAt.After(r.History[len(r.History)-1].ObservedAt)) {
				if len(r.History) == headroomHistoryLimit {
					copy(r.History, r.History[1:])
					r.History = r.History[:headroomHistoryLimit-1]
				}
				r.History = append(r.History, copyHeldHeadroom(data))
			}
			r.Status = "observed"
			if data.CPUIdleBasisPoints == nil || data.AvailableRAMMiB == nil || data.RootAvailableMiB == nil || data.LogicalCPUs == nil || data.RAMMiB == nil || data.RootDiskMiB == nil {
				r.Status = "partial"
			}
		})
	}
	wg.Wait()
}
func (c *HeadroomCache) snapshot(now time.Time) []HeadroomRow {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	rows := append([]HeadroomRow(nil), c.rows...)
	for i, r := range rows {
		retained := headroomHistorySince(r.History, now)
		rows[i].History = nil
		for _, p := range retained {
			if !p.ObservedAt.After(now) {
				rows[i].History = append(rows[i].History, copyHeldHeadroom(p))
			}
		}
		if r.Status != "unavailable" && r.Sample != nil {
			expiry := r.Sample.ObservedAt.Add(staleAfter)
			if r.held != nil && r.held.expires.Before(expiry) {
				expiry = r.held.expires
			}
			if now.Before(r.Sample.ObservedAt) || !now.Before(expiry) {
				rows[i].Status = "stale"
			} else if r.held != nil && !r.held.current(now) {
				rows[i].Status = "unavailable"
			} else {
				if r.held != nil {
					v := copyHeldHeadroom(*r.Sample)
					rows[i].Sample = &v
				}
				rows[i].SampleExpiresAt = &expiry
			}
		}
		if rows[i].Status == "stale" || rows[i].Status == "unavailable" {
			rows[i].Sample = nil
		}

	}
	return rows
}

func headroomHistorySince(history []sshinventory.Headroom, now time.Time) []sshinventory.Headroom {
	cutoff := now.Add(-headroomHistoryWindow)
	for len(history) > 0 && history[0].ObservedAt.Before(cutoff) {
		history = history[1:]
	}
	return history
}
