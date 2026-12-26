package runnercpu

import "github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"

// A reset on one lane must not disappear into an increasing host sum.
func continuous(now, last []Reading) bool {
	if len(now) != len(last) {
		return false
	}
	for i, v := range now {
		if v.Usage < last[i].Usage || v.Throttled < last[i].Throttled {
			return false
		}
	}
	return true
}

func (a Approval) validVector(v []int64, total int64) bool {
	if len(v) != len(a.DIR) || total < a.Floor || total > a.Ceiling {
		return false
	}
	var sum int64
	for i, q := range v {
		if q < share(a.Floor, len(v), i) || q > total {
			return false
		}
		sum += q
	}
	return sum == total
}

func (a Approval) matches(rows []Reading, v []int64, total int64) bool {
	if len(v) > 0 && !a.validVector(v, total) {
		return false
	}
	for i, r := range rows {
		q := share(total, len(rows), i)
		if len(v) > 0 {
			q = v[i]
		}
		if r.Limit != q {
			return false
		}
	}
	return true
}

// Give every lane its protected floor. Divide the remainder by approved
// weights. Lanes below 70% with no throttling lend spare bandwidth above
// their usage plus headroom. In the absence of competition keep entitlements.
func (a Approval) distribute(rows, last []Reading, use []int64, total int64) []int64 {
	n := len(rows)
	out := make([]int64, n)
	caps := make([]int64, n)
	var weight int64
	for i, r := range rows {
		out[i] = share(a.Floor, n, i)
		caps[i] = total
		if a.DIR[i].Weight == 0 {
			out[i] = share(total, n, i)
			continue
		}
		weight += a.DIR[i].Weight
		if use != nil && r.Throttled == last[i].Throttled && use[i]*10 < r.Limit*7 {
			caps[i] = max(out[i], use[i]*5/4+10)
		}
	}
	if weight == 0 {
		return out
	}
	remaining := total - a.Floor
	// Remove only lanes that cannot use their weighted share before
	// rounding any awards. Otherwise a lender's position biases its peers.
	var capacity int64
	for i, v := range caps {
		capacity += v - out[i]
	}
	if capacity < remaining {
		for i := range caps {
			caps[i] = total
		}
	}
	for remaining > 0 {
		var w int64
		for i := range out {
			if caps[i] > out[i] {
				w += a.DIR[i].Weight
			}
		}
		capped := false
		for i := range out {
			space := caps[i] - out[i]
			if space > 0 && space*w <= remaining*a.DIR[i].Weight {
				remaining -= space
				out[i] = caps[i]
				capped = true
				break
			}
		}
		if capped {
			continue
		}
		for i := range out {
			if caps[i] <= out[i] {
				continue
			}
			v := a.DIR[i].Weight
			q := remaining * v / w
			out[i] += q
			remaining -= q
			w -= v
		}
	}
	// A tighter host allowance takes effect immediately. Otherwise limit
	// total transfers per sample and ignore small shifts around equilibrium.
	var old int64
	for _, r := range rows {
		old += r.Limit
	}
	if total < old {
		return out
	}
	allowance := a.Step
	for i, r := range rows {
		if r.Limit > out[i] {
			move := min(allowance, r.Limit-out[i])
			if r.Limit-out[i] < max(int64(2), r.Limit/50) {
				move = 0
			}
			allowance -= move
			out[i] = r.Limit - move
		}
	}
	var available int64 = total
	for i, r := range rows {
		available -= min(r.Limit, out[i])
	}
	for i, r := range rows {
		if out[i] > r.Limit {
			give := min(available, out[i]-r.Limit)
			out[i] = r.Limit + give
			available -= give
		}
	}
	return out
}

// Verify the whole reduced vector before allowing any increases. Each
// individual write also compares the expected prior quota at the pinned fd.
func (l lanes) transfer(from, to []int64) error {
	for _, grow := range []bool{false, true} {
		for i, b := range l {
			if (to[i] > from[i]) == grow && to[i] != from[i] {
				if err := b.write(from[i], to[i]); err != nil {
					return err
				}
			}
		}
		for i, b := range l {
			expected := to[i]
			if !grow {
				expected = min(expected, from[i])
			}
			if v, e := b.read(); e != nil || v.Limit != expected {
				return ErrBoundary
			}
		}
	}
	return nil
}

func (a Approval) recoverShares(l lanes, j *journal, save func(journal) error) error {
	if !a.validVector(j.Shares, j.Applied) || !a.validVector(j.Intent, j.Pending) {
		return ErrBoundary
	}
	current, low := make([]int64, len(l)), make([]int64, len(l))
	var total int64
	for i, b := range l {
		v, e := b.read()
		if e != nil || v.Limit != j.Shares[i] && v.Limit != j.Intent[i] {
			return ErrBoundary
		}
		current[i] = v.Limit
		low[i] = min(j.Shares[i], j.Intent[i])
		total += low[i]
	}
	if err := l.transfer(current, low); err != nil {
		return err
	}
	j.Measurements = nil // A partial interval has no single effective share.
	j.Shares, j.Applied, j.Intent, j.Pending = low, total, nil, 0
	return save(*j)
}

func (a Approval) redistribute(l lanes, j *journal, save func(journal) error, rows []Reading, before Reading, r pressurepolicy.RuntimeReport, next, delta int64) (pressurepolicy.RuntimeReport, error) {
	var zero pressurepolicy.RuntimeReport
	dynamic := a.DIR[0].Weight > 0
	from := make([]int64, len(rows))
	for i, v := range rows {
		from[i] = v.Limit
	}
	if dynamic {
		r.Floor = a.Floor
	}
	if dynamic && r.Managed != nil {
		r.Prior = from
		for i, v := range rows {
			r.Usage = append(r.Usage, (v.Usage-j.Measurements[i].Usage)/delta)
		}
	}
	target := a.distribute(rows, j.Measurements, r.Usage, next)
	if dynamic && delta < 25000 && next == before.Limit {
		target = from
	}
	if !a.validVector(target, next) {
		return zero, ErrBoundary
	}
	j.Shares, j.Intent, j.Measurements = from, target, rows
	j.Applied, j.Pending, j.Last = before.Limit, next, before
	if err := save(*j); err != nil {
		return zero, err
	}
	if err := l.transfer(from, target); err != nil {
		return zero, err
	}
	j.Shares, j.Intent, j.Applied, j.Pending = target, nil, next, 0
	if dynamic {
		r.Shares = target
	} else {
		j.Shares = nil
	}
	if err := save(*j); err != nil {
		return zero, err
	}
	r.Applied = next
	r.Limited = next == a.Floor
	return r, nil
}
