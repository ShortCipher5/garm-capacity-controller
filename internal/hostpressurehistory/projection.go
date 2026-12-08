package hostpressurehistory

import "time"

// Point is one historical observation. The initial row has no known
// predecessor in this response. Absence of markers is not proof of coverage.
type Point struct {
	ObservedAt                                                             time.Time
	MemoryAvailableBytes, MemoryFullAvg10Hundredths, IOFullAvg10Hundredths Measurement
	HasPredecessor, ReceiptGap, BootChanged                                bool
}

// RecentProjection returns bounded points for the recorder's immutable
// enrollment only. gapAfter is the caller's positive receipt-gap threshold;
// intervals strictly greater than it are marked, not filled. It returns no
// raw enrollment or boot identifiers, and does not check current authority
// or assert freshness. This is not a public API or access-control boundary.
func (r *Recorder) RecentProjection(since time.Time, limit int, gapAfter time.Duration) ([]Point, error) {
	if r == nil || r.history == nil || gapAfter <= 0 {
		return nil, ErrInvalid
	}
	rows, err := r.history.Recent(r.scope, since, limit)
	if err != nil {
		return nil, err
	}
	points := make([]Point, len(rows))
	for i, row := range rows {
		p := Point{ObservedAt: row.ObservedAt, MemoryAvailableBytes: row.MemoryAvailableBytes, MemoryFullAvg10Hundredths: row.MemoryFullAvg10Hundredths, IOFullAvg10Hundredths: row.IOFullAvg10Hundredths}
		if i > 0 {
			prev := rows[i-1]
			p.HasPredecessor = true
			p.ReceiptGap = row.ObservedAt.Sub(prev.ObservedAt) > gapAfter
			p.BootChanged = row.BootID != prev.BootID
		}
		points[i] = p
	}
	return points, nil
}
