// Package observerlease carries a withdrawal-only guard from the installed
// observer owner to the point where a sample or mutation would be committed.
// It supplements context cancellation and cannot grant any authority.
package observerlease

import (
	"context"
	"errors"
)

var ErrExpired = errors.New("installed observation authority expired")

type key struct{}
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
