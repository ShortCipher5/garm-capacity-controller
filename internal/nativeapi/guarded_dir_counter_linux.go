//go:build linux

package nativeapi

import (
	"context"
	"os"
)

// OpenCounterGroup requires the retained original and exact currently running
// instance before handing a trusted owner a duplicate payload cgroup FD.
func (c *GuardedDirClient) OpenCounterGroup(ctx context.Context, p Prepared, guest GuardedDirGuest) (*os.File, error) {
	if c.VerifyGuardedDirRunning(ctx, p, guest) != nil {
		return nil, ErrNative
	}
	return guest.kernel.OpenGuardedDirCounterGroup(ctx)
}
