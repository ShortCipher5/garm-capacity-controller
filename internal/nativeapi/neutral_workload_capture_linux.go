//go:build linux

package nativeapi

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
)

// NeutralWorkloadCapture is only a local holder for the original retained
// workload. It records no job identity/assignment and publishes nothing.
type NeutralWorkloadCapture struct {
	original WorkloadCounterIdentity
	local    *jobcounters.Provisional
}

func (w WorkloadCounterIdentity) BeginNeutralWorkloadCapture(ctx context.Context) (NeutralWorkloadCapture, error) {
	if ctx == nil || ctx.Err() != nil || !w.identity.Valid() || !uuid(w.resource) || !w.Current() {
		return NeutralWorkloadCapture{}, ErrNative
	}
	p, err := jobcounters.OpenProvisional(ctx, w.kernel)
	if err != nil {
		return NeutralWorkloadCapture{}, err
	}
	return NeutralWorkloadCapture{original: w, local: p}, nil
}

// Seal refuses a replacement or dead guest. The underlying sampler stops and
// consumes its ring, so copying this handle cannot create a second seal.
func (c NeutralWorkloadCapture) Seal(w WorkloadCounterIdentity) (jobcounters.ProvisionalSnapshot, error) {
	if c.local == nil || c.original != w || !w.Current() {
		c.Close()
		return jobcounters.ProvisionalSnapshot{}, ErrNative
	}
	return c.local.Seal(w.kernel)
}

func (c NeutralWorkloadCapture) Close() {
	if c.local != nil {
		c.local.Close()
	}
}
