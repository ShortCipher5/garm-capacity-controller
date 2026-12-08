//go:build linux

package nativeegress

import (
	"context"
	"sync/atomic"
	"testing"
)

func TestEgressCallerCancellationDoesNotPoisonReadback(t *testing.T) {
	for _, drift := range []bool{false, true} {
		b := Birth{failed: &atomic.Bool{}}
		ctx, cancel := context.WithCancel(context.Background())
		if b.recheckWith(ctx, func(check context.Context) error {
			cancel()
			if check.Err() != nil {
				t.Fatal("caller canceled the independent evidence read")
			}
			if drift {
				return ErrUnknown
			}
			return nil
		}) == nil {
			t.Fatal("canceled caller resolved the egress guard")
		}
		if err := b.recheckWith(context.Background(), func(context.Context) error { return nil }); (err != nil) != drift {
			t.Fatal("original egress boundary did not retain only genuine drift", err, drift)
		}
	}
}
