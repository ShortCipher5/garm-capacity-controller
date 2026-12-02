//go:build linux

package jobcounters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// FreshScope identifies an exact job and original allocation. Independently
// establish it before issuing a challenge. It conveys no custody.
type FreshScope struct {
	Job         cihealth.JobKey `json:"job"`
	RunnerID    int64           `json:"runner_id"`
	Fingerprint string          `json:"original"`
}

// FreshCounters is one whole-allocation read, not job-only usage or a window.
type FreshCounters struct {
	CPU *uint64 `json:"cpu_ns"`
	RAM *uint64 `json:"ram_bytes"`
}

// FreshProbeScope identifies an existing qualified producer without reopening
// its workload. It cannot turn a GitHub assignment into a producer.
func (p *Producer) FreshProbeScope(ctx context.Context) (FreshScope, error) {
	if p == nil || !freshProbeActive(ctx, time.Now()) || !p.mu.TryLock() {
		return FreshScope{}, ErrUnverified
	}
	defer p.mu.Unlock()
	if !p.freshCurrent(ctx) {
		return FreshScope{}, ErrUnverified
	}
	scope := p.freshScope()
	if !p.freshCustodyActive(ctx, time.Now()) {
		return FreshScope{}, ErrUnverified
	}
	return scope, nil
}

// ReadFreshProbe reads only through the existing held cgroup, checking the
// same custody, active membership, and local deadline around one read. It
// never appends to retention or advances its horizon. The new request cutoff
// and independent local monotonic custody cutoff convey no timing relationship
// with the Producer's legacy wall-clock lease or GitHub-reported times.
// Nothing invokes this on an installed path.
func (p *Producer) ReadFreshProbe(ctx context.Context, want FreshScope) (FreshCounters, error) {
	if p == nil || !freshProbeActive(ctx, time.Now()) || !p.mu.TryLock() {
		return FreshCounters{}, ErrUnverified
	}
	defer p.mu.Unlock()
	if want != p.freshScope() || !p.freshCurrent(ctx) {
		return FreshCounters{}, ErrUnverified
	}
	point, err := Capture(ctx, p.cgroup, "")
	current := p.freshCurrent(ctx)
	if err != nil || !current || point.CgroupDev != p.dev || point.CgroupIno != p.ino ||
		(point.CPUNanos == nil && point.MemoryBytes == nil) || !p.freshCustodyActive(ctx, time.Now()) {
		return FreshCounters{}, ErrUnverified
	}
	return FreshCounters{CPU: point.CPUNanos, RAM: point.MemoryBytes}, nil
}

// Caller owns p.mu. Existing boot and process evidence is owner-observed,
// not a guest assertion or clock equivalence.
func (p *Producer) freshCurrent(ctx context.Context) bool {
	if p.closed || p.stopped || p.cgroup == nil || p.session == nil || !p.freshCustodyActive(ctx, time.Now()) {
		return false
	}
	if _, ok := p.session.proof(time.Now()); !ok || !p.freshCustodyActive(ctx, time.Now()) {
		return false
	}
	dev, ino, err := p.confirmCgroup()
	if err != nil || dev != p.dev || ino != p.ino {
		p.session.revoked = true
		return false
	}
	_, ok := p.session.proof(time.Now())
	return ok && p.freshCustodyActive(ctx, time.Now())
}

// The local lease is fixed at a successful original custody acquisition and
// cannot be refreshed by an RPC, wall-clock movement, or a new assignment
// response. The wall-clock lease and existing origin/epoch gates remain
// independently necessary, not substitutes for this check.
func (p *Producer) freshCustodyActive(ctx context.Context, at time.Time) bool {
	if p.freshOpenedAt == p.freshOpenedAt.Round(0) || at == at.Round(0) ||
		!freshProbeActive(ctx, at) {
		return false
	}
	elapsed := at.Sub(p.freshOpenedAt)
	return elapsed >= 0 && elapsed < cihealth.MaxJobResourceWindow
}

func freshProbeActive(ctx context.Context, at time.Time) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	bound, has := ctx.Deadline()
	return !has || at.Before(bound)
}

func (p *Producer) freshScope() FreshScope {
	h := sha256.New()
	// Only disclose a commitment, never the raw descriptor identity,
	// observer boot ID, local path or process identity.
	fmt.Fprintf(h, "garm-fresh-original-sample/v1\x00%s\x00%s\x00%d\x00%d",
		p.lease.origin, p.lease.scope, p.lease.dev, p.lease.ino)
	return FreshScope{p.job, p.agent, hex.EncodeToString(h.Sum(nil))}
}
