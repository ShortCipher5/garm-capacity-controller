// Package runnercpu controls only an independently commissioned, exclusive
// parent of runner services. It never enumerates workloads by PID or migrates
// processes and never modifies the fixed child or capsule limits.
package runnercpu

import (
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
)

var ErrBoundary = errors.New("runner CPU boundary, authorization or readback mismatch")

type Approval struct {
	DIR      []pressurepolicy.DIRSlice `json:"dir_slices,omitempty"`
	Boot     string                    `json:"boot_sha256"`
	Boundary uint64                    `json:"boundary_inode"`
	Services map[string]uint64         `json:"service_inodes"`
	Ceiling  int64                     `json:"ceiling_millis"`
	Floor    int64                     `json:"minimum_millis"`
	Step     int64                     `json:"restore_step_millis"`
	Reserve  int64                     `json:"reserved_millis"`
	Policy   pressurepolicy.FairUse    `json:"policy"`
}
type Reading struct{ Limit, Usage, Throttled int64 }
type boundary interface {
	read() (Reading, error)
	write(from, to int64) error
}
type journal struct {
	Shares, Intent   []int64
	Measurements     []Reading
	Layout           string
	Boot             string
	Boundary         uint64
	Applied, Pending int64
	Last             Reading
	Samples          []pressurepolicy.Counter
}

func (a Approval) valid() bool {
	return a.Policy.Valid() && a.Policy.Mode == "enforce" && len(a.Boot) == 64 && a.Boundary > 0 && a.validLayout() && a.Floor >= 10 && a.Floor < a.Ceiling && a.Ceiling <= 4096000 && a.Step > 0 && a.Step <= a.Ceiling && a.Reserve >= 0 && a.Reserve < 4096000
}

// A restart can observe either side of a durable intent. A third value
// indicates drift and is never used as a new authorization.
func (a Approval) cycle(now time.Time, c pressurepolicy.Counter, b boundary, j *journal, save func(journal) error) (pressurepolicy.RuntimeReport, error) {
	var empty pressurepolicy.RuntimeReport
	if !a.valid() || c.Boot != a.Boot || c.Online < 1 || c.Online > 4096 || c.At > now.UnixMilli() || now.UnixMilli()-c.At > 5000 {
		return empty, ErrBoundary
	}
	var before Reading
	var err error
	var rows []Reading
	l, hasLanes := b.(lanes)
	if len(a.DIR) > 0 {
		if !hasLanes || len(l) != len(a.DIR) || j.Pending != 0 {
			return empty, ErrBoundary
		}
		rows = make([]Reading, len(l))
		before, err = l.inspect(rows)
	} else {
		before, err = b.read()
	}
	if err != nil || before.Usage < 0 || before.Throttled < 0 || before.Limit < a.Floor || before.Limit > a.Ceiling {
		return empty, ErrBoundary
	}
	// A reviewed new boot must supply fresh slice pins. Never replay
	// an old write or treat missing history as unused credit on this boot.
	if len(a.DIR) > 0 && j.Boundary != 0 && j.Boot != a.Boot && j.Pending == 0 {
		if before.Limit != a.Ceiling || len(j.Samples) == 0 || j.Samples[len(j.Samples)-1].At >= c.At {
			return empty, ErrBoundary
		}
		*j = journal{Layout: a.layout(), Boot: a.Boot, Boundary: a.Boundary, Applied: a.Ceiling, Samples: j.Samples}
	}
	if j.Boundary == 0 {
		if before.Limit != a.Ceiling {
			return empty, ErrBoundary
		}
		*j = journal{Layout: a.layout(), Boot: a.Boot, Boundary: a.Boundary, Applied: a.Ceiling}
	}
	if j.Layout != a.layout() || j.Boot != a.Boot || j.Boundary != a.Boundary || before.Limit != j.Applied && before.Limit != j.Pending {
		return empty, ErrBoundary
	}
	if len(rows) > 0 && !a.matches(rows, j.Shares, before.Limit) {
		return empty, ErrBoundary
	}
	r := pressurepolicy.RuntimeReport{DIR: a.DIR, Boot: c.Boot, At: c.At, Policy: a.Policy.Digest(), Boundary: a.Boundary, Ceiling: a.Ceiling}
	if len(a.DIR) == 0 {
		r.ServiceSet = j.Layout
	}
	capacity := c.Online * 1000
	if a.Policy.Capacity > 0 {
		capacity = min(capacity, a.Policy.Capacity)
	}
	var delta int64
	if n := len(j.Samples); n > 0 {
		prev := j.Samples[n-1]
		delta = c.At - prev.At
		if delta <= 0 {
			return empty, ErrBoundary
		}
		if continuous(rows, j.Measurements) && prev.Boot == a.Boot && delta <= pressurepolicy.MaxCounterGap.Milliseconds() && c.Online == prev.Online && before.Usage >= j.Last.Usage && before.Throttled >= j.Last.Throttled {
			managed := (before.Usage - j.Last.Usage) / delta
			throttle := before.Throttled - j.Last.Throttled
			if managed <= c.Online*1000+100 {
				r.Since = prev.At
				r.Managed = &managed
				r.Throttled = &throttle
			}
		}
	}
	j.Samples = append(j.Samples, c)
	for len(j.Samples) > 3200 || len(j.Samples) > 1 && c.At-j.Samples[1].At > 26*3600000 {
		j.Samples = j.Samples[1:]
	}
	status := a.Policy.EvaluateLimits(now, j.Samples)
	r.Reason = status.Reason
	r.Preferred = a.Policy.Preferred
	// Persist the most consumed window and the limit in force at this sample.
	for _, w := range status.Windows {
		if r.Average == nil || w.Average*float64(r.Limit) > float64(*r.Average*w.Limit) {
			mean := int64(w.Average)
			r.Average = &mean
			r.Window = w.Minutes
			r.Limit = w.Limit
		}
	}
	next := a.Floor
	if r.Managed != nil && status.Breakdown != nil {
		// Includes non-runner work and, for non-idle policies, steal and IO wait.
		other := max(int64(0), (status.Current*capacity+9999)/10000-*r.Managed)
		r.Other = &other
		if !status.Held {
			target := capacity - a.Reserve
			if a.Policy.Instant > 0 {
				target = min(target, capacity*a.Policy.Instant/10000)
			}
			// EvaluateLimits holds an expired burst. A rolling warning
			// alone cannot authorize running above the preferred cap.
			activeBurst := a.Policy.Burst > 0 && status.Current >= a.Policy.Preferred
			if a.Policy.Preferred > 0 && !activeBurst {
				target = min(target, capacity*a.Policy.Preferred/10000)
			}
			for _, w := range status.Windows {
				// Spend no more than the sustainable rate plus one thirtieth
				// of available burst credit per minute. Never borrow future expiry.
				remaining := max(float64(0), w.Remaining-float64(w.Minutes*60*w.Limit*a.Policy.Reserve)/1e8)
				sustainable := capacity * w.Limit * (10000 - a.Policy.Reserve) / 1e8
				target = min(target, sustainable+int64(remaining*float64(capacity)/1800), int64(remaining*float64(capacity)/90))
			}
			next = max(a.Floor, min(a.Ceiling, target-other))
			if next <= a.Floor {
				r.Reason = "Runner floor reached. Background load or remaining CPU credit limits recovery"
			}
			if next > before.Limit {
				if delta < 25000 {
					next = before.Limit
				} else {
					next = min(next, before.Limit+a.Step)
				}
			}
		}
	}
	if len(rows) > 0 && (a.DIR[0].Weight > 0 || len(j.Shares) > 0) {
		return a.redistribute(l, j, save, rows, before, r, next, delta)
	}
	j.Measurements = rows
	j.Last = before
	j.Applied = before.Limit
	j.Pending = next
	if err := save(*j); err != nil {
		return empty, err
	}
	if next != before.Limit {
		if err := b.write(before.Limit, next); err != nil {
			return empty, err
		}
	}
	after, err := b.read()
	if err != nil || after.Limit != next {
		return empty, ErrBoundary
	}
	j.Applied = next
	j.Pending = 0
	if err := save(*j); err != nil {
		return empty, err
	}
	r.Limited = next == a.Floor
	r.Applied = next
	return r, nil
}
