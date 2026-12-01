//go:build linux

package nativeapi

import (
	"context"
	"time"
)

const launchReadbackLifetime = 5 * time.Second

// ProtectedLaunchFacts report one fixed-file read on the original retained
// guest. They do not identify an accepted job, prove that exec succeeded, or
// attest an exclusive workload interval.
type ProtectedLaunchFacts struct {
	ResourceID, ManifestSHA256         string
	RunnerAgentID                      int64
	DomainID, PolicyDigest, NativeName string
	BootID                             string
	StartTicks                         uint64
	CgroupDevice, CgroupInode          uint64
	IntentAt, ReadAt                   time.Time
}

type ProtectedLaunchObservation struct {
	read func() (ProtectedLaunchFacts, bool)
}

func (o ProtectedLaunchObservation) Facts() (ProtectedLaunchFacts, bool) {
	if o.read == nil {
		return ProtectedLaunchFacts{}, false
	}
	return o.read()
}

// ObserveProtectedLaunchIntent uses only the private client's original
// retained kernel identity and its exact prepared execution. No network API,
// stored PID, path, or caller-provided ownership values are accepted.
func (c *Client) ObserveProtectedLaunchIntent(ctx context.Context, p Prepared, w WorkloadCounterIdentity) (ProtectedLaunchObservation, error) {
	var none ProtectedLaunchObservation
	if ctx == nil || ctx.Err() != nil || c == nil || c.capsule == nil || !c.ownerClaimed.Load() ||
		!c.policy.Protected() || !c.matches(p) || w.identity != c.identity ||
		!w.identity.Valid() || w.name != p.name || !uuid(w.resource) || w.created.IsZero() || w.observed.IsZero() {
		return none, ErrNative
	}
	started := time.Now()
	dev, ino, err := w.WorkloadCgroupIdentity()
	if err != nil {
		return none, ErrNative
	}
	r, err := w.kernel.ReadProtectedLaunchIntent(ctx, w.resource)
	read := time.Now()
	if err != nil || r.ResourceID != w.resource || r.ObservedAt.Before(w.created) ||
		r.ObservedAt.After(read.UTC()) || read.Sub(started) >= launchReadbackLifetime {
		return none, ErrNative
	}
	f := ProtectedLaunchFacts{
		ResourceID: r.ResourceID, ManifestSHA256: r.ManifestSHA256, RunnerAgentID: r.RunnerAgentID,
		DomainID: w.identity.DomainID(), PolicyDigest: c.PolicyDigest(), NativeName: w.name,
		BootID: w.BootID(), StartTicks: w.StartTicks(), IntentAt: r.ObservedAt, ReadAt: read.UTC(),
		CgroupDevice: dev, CgroupInode: ino,
	}
	out := ProtectedLaunchObservation{read: func() (ProtectedLaunchFacts, bool) {
		now := time.Now()
		if ctx.Err() != nil || now.Before(started) || !now.Before(started.Add(launchReadbackLifetime)) || now.UTC().Before(f.ReadAt) ||
			!now.UTC().Before(started.UTC().Add(launchReadbackLifetime)) || !w.Current() {
			return ProtectedLaunchFacts{}, false
		}
		dev, ino, err := w.WorkloadCgroupIdentity()
		if err != nil || dev != f.CgroupDevice || ino != f.CgroupInode || ctx.Err() != nil || !time.Now().Before(started.Add(launchReadbackLifetime)) {
			return ProtectedLaunchFacts{}, false
		}
		return f, true
	}}
	if _, ok := out.Facts(); !ok {
		return none, ErrNative
	}
	return out, nil
}
