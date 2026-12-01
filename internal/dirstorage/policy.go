// Package dirstorage is a fail-closed admission policy for a fixture-only
// Incus dir pool. Its bytes are planning estimates, not enforced runner quotas.
package dirstorage

import (
	"errors"
	"time"
)

type Mode string

const ModeBoundedDir Mode = "bounded-dir"

var (
	ErrUnqualified = errors.New("bounded dir policy or filesystem observation is invalid")
	ErrConcurrency = errors.New("bounded dir host concurrency ceiling reached")
	ErrHeadroom    = errors.New("bounded dir filesystem headroom is insufficient")
)

// Binding identifies an enrolled host's exact backing mount, not a path or
// display name. Changing storage or re-enrolling a host requires a new binding.
type Binding struct {
	Host          string
	Sequence      int64
	MountIdentity string
}

func (b Binding) valid() bool {
	return b.Host != "" && b.Sequence > 0 && b.MountIdentity != ""
}

type Policy struct {
	Mode              Mode
	Binding           Binding
	FloorBytes        uint64
	MaxConcurrent     uint64
	MaxObservationAge time.Duration
}

// Observation must come from an authorized sampler of the pinned backing
// mount, using allocatable bytes (e.g. statfs Bavail), NOT total minus used
// from the Incus storage-pool resources endpoint.
type Observation struct {
	Binding        Binding
	ObservedAt     time.Time
	AvailableBytes uint64
}

// Charged is the durable, host-wide charge immediately before this candidate:
// include grants, reservations, provisioning, retained/unknown operations and
// instances until proven retired, without double counting canonical identities.
// A nil value means no authoritative charge snapshot; it is not zero.
type Charged struct {
	Binding       Binding
	Runners       uint64
	PlanningBytes uint64
}

// Authorize must run inside the same serialized ledger transaction that charges
// the candidate. A successful return is a planning decision only. The caller
// still owns original request fencing and must never convert estimateBytes into
// an Incus root volume size override in dir mode.
func Authorize(now time.Time, p Policy, o *Observation, charged *Charged, estimateBytes uint64) error {
	if p.Mode != ModeBoundedDir || !p.Binding.valid() || p.FloorBytes == 0 ||
		p.MaxConcurrent == 0 || p.MaxObservationAge <= 0 || p.MaxObservationAge > 5*time.Minute ||
		estimateBytes == 0 || now.IsZero() || o == nil || o.Binding != p.Binding ||
		o.ObservedAt.IsZero() || o.ObservedAt.After(now) || now.Sub(o.ObservedAt) > p.MaxObservationAge ||
		charged == nil || charged.Binding != p.Binding || (charged.Runners == 0) != (charged.PlanningBytes == 0) {
		return ErrUnqualified
	}
	if charged.Runners >= p.MaxConcurrent {
		return ErrConcurrency
	}
	// Subtraction avoids uint64 wrap around the reserved floor and all held
	// planning estimates. Charging full estimates conservatively counts even
	// bytes already reflected in the latest sampled available space.
	if o.AvailableBytes < p.FloorBytes {
		return ErrHeadroom
	}
	afterFloor := o.AvailableBytes - p.FloorBytes
	if charged.PlanningBytes > afterFloor || estimateBytes > afterFloor-charged.PlanningBytes {
		return ErrHeadroom
	}
	return nil
}
