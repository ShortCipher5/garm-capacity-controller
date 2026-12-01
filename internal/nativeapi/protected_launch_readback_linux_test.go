//go:build linux

package nativeapi

import (
	"context"
	"errors"
	"testing"
)

func TestProtectedLaunchObservationWithoutOwnerOrGuest(t *testing.T) {
	for _, c := range []*Client{nil, {}, {identity: Identity{domain: "label"}}} {
		o, err := c.ObserveProtectedLaunchIntent(context.Background(), Prepared{}, WorkloadCounterIdentity{})
		if _, ok := o.Facts(); ok || !errors.Is(err, ErrNative) {
			t.Fatal("zero owner/guest became launch evidence")
		}
	}
}
