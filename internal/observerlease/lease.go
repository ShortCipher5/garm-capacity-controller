// Package observerlease carries a withdrawal-only guard from the installed
// observer owner to the point where a sample or mutation would be committed.
// It supplements context cancellation and cannot grant any authority.
package observerlease

import (
	"context"
	"errors"
	"time"
)

var ErrExpired = errors.New("installed observation authority expired")

type key struct{}
type windowKey struct{}
type Guard func() bool

// With adds a final freshness test. The existing cancellation and any earlier
// guard remain authoritative; attaching another guard cannot relax either.
func With(ctx context.Context, fresh Guard) context.Context {
	prior, _ := ctx.Value(key{}).(Guard)
	return context.WithValue(ctx, key{}, Guard(func() bool {
		return fresh != nil && fresh() && (prior == nil || prior())
	}))
}

func Bound(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	_, ok := ctx.Value(key{}).(Guard)
	return ok
}

func Check(ctx context.Context) error {
	if ctx == nil {
		return ErrExpired
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if guarded, ok := ctx.Value(key{}).(Guard); ok && !guarded() {
		return ErrExpired
	}
	return nil
}

func Live(ctx context.Context) bool { return Check(ctx) == nil }

// WithWindow attaches the trusted local time left in the same lease. It also
// installs a normal withdrawal guard and never extends an inherited window.
func WithWindow(ctx context.Context, remaining func() time.Duration) context.Context {
	prior, _ := ctx.Value(windowKey{}).(func() time.Duration)
	left := func() time.Duration {
		if remaining == nil {
			return 0
		}
		now := remaining()
		if prior != nil {
			return min(now, prior())
		}
		return now
	}
	return context.WithValue(With(ctx, func() bool { return left() > 0 }), windowKey{}, left)
}

// CheckHeadroom requires extra time at a commit edge when the installed
// owner supplies a measurable lease window. Other guards still have to pass.
func CheckHeadroom(ctx context.Context, minimum time.Duration) error {
	if err := Check(ctx); err != nil {
		return err
	}
	if remaining, ok := ctx.Value(windowKey{}).(func() time.Duration); ok && remaining() <= minimum {
		return ErrExpired
	}
	return nil
}
