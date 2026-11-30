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

type HeadroomSource interface {
	ReadHeadroom(context.Context) (sshinventory.Headroom, error)
}
type HeadroomRow struct {
	Host                string                 `json:"host"`
	SampleExpiresAt     *time.Time             `json:"sample_expires_at,omitempty"`
	LastObservedAt      *time.Time             `json:"last_observed_at,omitempty"`
	RunnerPool          *PoolHeadroom          `json:"runner_pool,omitempty"`
	RunnerStorageStatus string                 `json:"runner_storage_status"`
	Status              string                 `json:"status"`
	Sample              *sshinventory.Headroom `json:"sample,omitempty"`
}
type headroomTarget struct {
	host   string
	source HeadroomSource
	pool   *ReviewedPoolSource
}
type HeadroomCache struct {
	targets []headroomTarget
	mu      sync.RWMutex
	rows    []HeadroomRow
}

func NewHeadroomCache(src map[string]HeadroomSource) (*HeadroomCache, error) {
	return NewReviewedHeadroomCache(src, nil)
}

func NewReviewedHeadroomCache(src map[string]HeadroomSource, pools map[string]ReviewedPoolSource) (*HeadroomCache, error) {
	if len(pools) > len(src) {
		return nil, errors.New("unmatched disk source")
	}
	for id, p := range pools {
		if src[id] == nil || !p.Reader.MatchesReview(p.Review) {
			return nil, errors.New("unmatched disk review")
		}
	}
	if len(src) > 8 {
		return nil, errors.New("too many whole-host sources")
	}
	c := &HeadroomCache{}
	for id, s := range src {
		if !hostID.MatchString(id) || s == nil {
			return nil, errors.New("invalid whole-host source")
		}
		t := headroomTarget{host: id, source: s}
		if p, ok := pools[id]; ok {
			t.pool = &p
		}
		c.targets = append(c.targets, t)
	}
	sort.Slice(c.targets, func(i, j int) bool { return c.targets[i].host < c.targets[j].host })
	for _, t := range c.targets {
		status := "unavailable_unbound_pool"
		if t.pool != nil {
			status = "unavailable"
		}
		c.rows = append(c.rows, HeadroomRow{Host: t.host, Status: "pending", RunnerStorageStatus: status})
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
			data, e := t.source.ReadHeadroom(ctx)
			osOK := e == nil && ctx.Err() == nil && !data.ObservedAt.IsZero()
			var disk *PoolHeadroom
			if t.pool != nil && osOK && data.BootID == t.pool.Review.Scope.BootID && time.Since(data.ObservedAt) <= staleAfter && !data.ObservedAt.After(time.Now().Add(time.Second)) {
				diskCtx, stop := context.WithTimeout(ctx, 3*time.Second)
				reading, err := t.pool.Reader.Read(diskCtx, t.pool.Review)
				stop()
				if err == nil {
					disk = projectPool(*t.pool, reading, time.Now().UTC())
				}
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			r := &c.rows[i]
			if t.pool != nil {
				r.RunnerPool = nil
				r.RunnerStorageStatus = "unavailable"
			}
			if !osOK {
				r.Status = "unavailable"
				r.Sample = nil
				return
			}
			r.Sample = &data
			r.LastObservedAt = &data.ObservedAt
			if disk != nil && ctx.Err() == nil {
				r.RunnerPool = disk
				r.RunnerStorageStatus = "observed"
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
		if r.Status != "unavailable" && r.Sample != nil {
			expiry := r.Sample.ObservedAt.Add(staleAfter)
			if now.Before(r.Sample.ObservedAt) || !now.Before(expiry) {
				rows[i].Status = "stale"
			} else {
				rows[i].SampleExpiresAt = &expiry
			}
		}
		if rows[i].Status == "stale" || rows[i].Status == "unavailable" {
			rows[i].Sample = nil
		}
		if d := r.RunnerPool; d != nil && (rows[i].Sample == nil || now.Before(d.ObservedAt) || !now.Before(d.ExpiresAt)) {
			rows[i].RunnerPool = nil
			rows[i].RunnerStorageStatus = "unavailable"
		}
	}
	return rows
}
