package hostpressurehistory

import (
	"context"
	"errors"
	"time"
)

var ErrInactive = errors.New("active host pressure history binding unavailable")

// ActiveBinding is an immutable value returned by the deployment's current
// enrollment authority. Recorder is immutable with respect to its scope.
type ActiveBinding struct {
	Scope      Scope
	Generation uint64
	Recorder   *Recorder
}

// ActiveLookup must resolve the exact canonical host, not normalize aliases or
// fall back to another enrollment. Each call reads current authority anew and
// fails if uncertain. Generations are never reused for a host across replacement,
// revocation, or restore, even when an otherwise identical binding reappears.
type ActiveLookup func(context.Context, string) (ActiveBinding, error)

// ReadActiveProjection is intended only downstream of admin authentication.
// It checks that the same active binding brackets a bounded history read. It
// does not pin that binding after the final lookup or authorize placement.
func ReadActiveProjection(ctx context.Context, lookup ActiveLookup, host string, since time.Time, limit int, gapAfter time.Duration) ([]Point, error) {
	if ctx == nil || lookup == nil || !validID(host) {
		return nil, ErrInvalid
	}
	read := func() (ActiveBinding, error) {
		if err := ctx.Err(); err != nil {
			return ActiveBinding{}, err
		}
		b, err := lookup(ctx, host)
		if canceled := ctx.Err(); canceled != nil {
			return ActiveBinding{}, canceled
		}
		if err != nil || b.Generation == 0 || b.Scope.Host != host ||
			!validScope(b.Scope) || b.Recorder == nil || b.Recorder.scope != b.Scope {
			return ActiveBinding{}, ErrInactive
		}
		return b, nil
	}
	before, err := read()
	if err != nil {
		return nil, err
	}
	points, err := before.Recorder.RecentProjection(since, limit, gapAfter)
	if err != nil {
		return nil, err
	}
	after, err := read()
	if err != nil {
		return nil, err
	}
	if before != after {
		return nil, ErrInactive
	}
	return points, nil
}
