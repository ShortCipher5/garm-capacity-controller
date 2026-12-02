package observerview

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
)

// EnrolledHeadroomSource links one already-reviewed cohort to the existing
// display-only cache. The sampler must return the fixed-command measurement
// and its verified observer identity from the same bound read. The separately
// operated projection is inspected locally; a dashboard request does not
// initiate a review, start sampling, grant authority, or reach any host.
type EnrolledHeadroomSource struct {
	host       string
	projection *enrolledmonitoring.Projection
	gate       *enrolledmonitoring.Gate[sshinventory.Headroom]
}

func NewEnrolledHeadroomSource(config enrolledmonitoring.OptIn, projection *enrolledmonitoring.Projection, sampler enrolledmonitoring.Sampler[sshinventory.Headroom]) (*EnrolledHeadroomSource, error) {
	if projection == nil || !hostID.MatchString(config.Enrollment.HostID) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	g, err := enrolledmonitoring.New(config, projection, sampler)
	if err != nil {
		return nil, err
	}
	return &EnrolledHeadroomSource{config.Enrollment.HostID, projection, g}, nil
}

// ReadHeadroom refuses consumers that do not preserve the lease until display.
func (s *EnrolledHeadroomSource) ReadHeadroom(context.Context) (sshinventory.Headroom, error) {
	return sshinventory.Headroom{}, enrolledmonitoring.ErrUnavailable
}

type headroomLease struct {
	source     *EnrolledHeadroomSource
	generation uint64
	expires    time.Time
}

func (l *headroomLease) current(at time.Time) bool {
	if l == nil || l.source == nil || !at.Before(l.expires) {
		return false
	}
	current, err := l.source.projection.Current(context.Background(), l.source.host)
	return err == nil && current.Generation == l.generation
}

func (s *EnrolledHeadroomSource) readHeld(ctx context.Context) (sshinventory.Headroom, *headroomLease, error) {
	var none sshinventory.Headroom
	before, err := s.projection.Current(ctx, s.host)
	if err != nil {
		return none, nil, enrolledmonitoring.ErrUnavailable
	}
	started := time.Now()
	v, err := s.gate.Read(ctx)
	if err != nil {
		return none, nil, enrolledmonitoring.ErrUnavailable
	}
	after, err := s.projection.Current(ctx, s.host)
	if err != nil || before.Generation != after.Generation || ctx.Err() != nil {
		return none, nil, enrolledmonitoring.ErrUnavailable
	}
	headroom := v.Value
	// Preserve the actual OS observation time. A local receipt or fresh
	// review cannot promote an older or future remote observation.
	if headroom.ObservedAt.IsZero() || headroom.ObservedAt.Before(started.Truncate(time.Millisecond)) ||
		headroom.ObservedAt.After(v.ObservedAt) ||
		!v.ObservedAt.Before(headroom.ObservedAt.Add(staleAfter)) ||
		headroom.CPUIdleBasisPoints == nil && headroom.LogicalCPUs == nil && headroom.RAMMiB == nil &&
			headroom.AvailableRAMMiB == nil && headroom.RootDiskMiB == nil && headroom.RootAvailableMiB == nil {
		return none, nil, enrolledmonitoring.ErrUnavailable
	}
	expires := headroom.ObservedAt.Add(staleAfter)
	for _, observed := range []time.Time{before.IncusAt, before.ObserverAt, after.IncusAt, after.ObserverAt} {
		if expiry := observed.Add(staleAfter); expiry.Before(expires) {
			expires = expiry
		}
	}
	lease := &headroomLease{s, before.Generation, expires}
	if !lease.current(time.Now()) {
		return none, nil, enrolledmonitoring.ErrUnavailable
	}
	return copyHeldHeadroom(headroom), lease, nil
}

func copyHeldHeadroom(s sshinventory.Headroom) sshinventory.Headroom {
	s.CPUIdleBasisPoints = copyMeasurement(s.CPUIdleBasisPoints)
	s.LogicalCPUs = copyMeasurement(s.LogicalCPUs)
	s.RAMMiB = copyMeasurement(s.RAMMiB)
	s.AvailableRAMMiB = copyMeasurement(s.AvailableRAMMiB)
	s.RootDiskMiB = copyMeasurement(s.RootDiskMiB)
	s.RootAvailableMiB = copyMeasurement(s.RootAvailableMiB)
	return s
}

func copyMeasurement[T any](value *T) *T {
	if value == nil {
		return nil
	}
	v := *value
	return &v
}
