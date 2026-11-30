package observerview

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

// ReportedPoolRow is deliberately independent of whole-host and verified
// runner storage. It never has an available-bytes or admission field.
type ReportedPoolRow struct {
	Source string              `json:"source"`
	Pool   string              `json:"pool"`
	Status string              `json:"status"`
	Sample *ReportedPoolSample `json:"sample,omitempty"`
}

type ReportedPoolSample struct {
	TotalBytes string    `json:"total_bytes"`
	UsedBytes  string    `json:"used_bytes"`
	ObservedAt time.Time `json:"observed_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type ReportedPoolSource interface {
	PoolName() string
	ReadReportedPoolSpace(context.Context) (incusapi.ReportedPoolSpace, error)
}

type ReportedPoolCache struct {
	targets []ReportedPoolSource
	mu      sync.RWMutex
	rows    []ReportedPoolRow
}

func NewReportedPoolCache(src map[string]ReportedPoolSource) (*ReportedPoolCache, error) {
	if len(src) > 8 {
		return nil, errors.New("too many Incus-reported pool sources")
	}
	ids := make([]string, 0, len(src))
	for id, source := range src {
		if !hostID.MatchString(id) || source == nil {
			return nil, errors.New("invalid Incus-reported pool source")
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	c := &ReportedPoolCache{}
	for _, id := range ids {
		source := src[id]
		pool := source.PoolName()
		if !hostID.MatchString(pool) {
			return nil, errors.New("invalid Incus-reported pool name")
		}
		c.targets = append(c.targets, source)
		c.rows = append(c.rows, ReportedPoolRow{Source: id, Pool: pool, Status: "pending"})
	}
	return c, nil
}

// Only a startup-owned timer queries Incus, including when there are no guests
// or browsers connected. A pass does not overlap another and keeps no history.
func (c *ReportedPoolCache) Run(ctx context.Context) {
	if len(c.targets) == 0 {
		return
	}
	for ctx.Err() == nil {
		c.poll(ctx)
		timer := time.NewTimer(hostInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (c *ReportedPoolCache) poll(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i, t := range c.targets {
		wg.Go(func() {
			data, err := t.ReadReportedPoolSpace(ctx)
			now := time.Now().UTC()
			c.mu.Lock()
			defer c.mu.Unlock()
			row := &c.rows[i]
			row.Sample = nil
			row.Status = "unavailable"
			if err != nil || ctx.Err() != nil || data.TotalBytes == 0 || data.UsedBytes > data.TotalBytes {
				return
			}
			row.Sample = &ReportedPoolSample{
				TotalBytes: strconv.FormatUint(data.TotalBytes, 10), UsedBytes: strconv.FormatUint(data.UsedBytes, 10),
				ObservedAt: now, ExpiresAt: now.Add(staleAfter),
			}
			row.Status = "observed"
		})
	}
	wg.Wait()
}

func (c *ReportedPoolCache) snapshot(now time.Time) []ReportedPoolRow {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	rows := append([]ReportedPoolRow(nil), c.rows...)
	for i := range rows {
		row := &rows[i]
		if q := row.Sample; q != nil && (now.Before(q.ObservedAt) || !now.Before(q.ExpiresAt)) {
			row.Sample = nil
			row.Status = "stale"
		}
	}
	return rows
}
