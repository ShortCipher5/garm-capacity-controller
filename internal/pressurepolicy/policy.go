// Package pressurepolicy evaluates one enrolled host's pressure evidence. It
// neither observes hosts nor grants permission to place a workload.
package pressurepolicy

import "time"

type Decision string

const (
	Disabled      Decision = "disabled"
	Unobserved    Decision = "unobserved"
	Open          Decision = "not_blocked_by_pressure"
	Held          Decision = "sustained_pressure"
	RecoveryReady Decision = "operator_recovery_required"
)

type Identity struct {
	Host, Boot, Generation string
}

// PSI limits and samples use hundredths of a percentage point (0–10000).
type Limits struct {
	MemoryHigh, MemoryLow                   uint16
	IOHigh, IOLow                           uint16
	HighDwell, HealthyDwell, MaxGap, MaxAge time.Duration
}

type Evidence struct {
	Identity   Identity
	Captured   time.Time
	Sequence   uint64
	Memory, IO uint16
	// Both independent readings must be present, even if their values are zero.
	Complete bool
}

// State belongs to a single enrolled host. Callers must serialize updates and
// eventually persist any hold before making placement decisions across restarts.
type State struct {
	id                  Identity
	limits              Limits
	last                Evidence
	highSince, lowSince time.Time
	held                bool
}

// New is deliberately opt-in. An invalid enrollment stays unobserved.
func New(id Identity, limits Limits) State {
	return State{id: id, limits: limits}
}

func (s State) enabled() bool { return s.id.Host != "" }

func (s State) valid() bool {
	l := s.limits
	return s.id.Boot != "" && s.id.Generation != "" &&
		l.MemoryLow < l.MemoryHigh && l.MemoryHigh <= 10000 &&
		l.IOLow < l.IOHigh && l.IOHigh <= 10000 &&
		l.HighDwell > 0 && l.HealthyDwell > 0 && l.MaxGap > 0 &&
		l.MaxAge > 0 && l.MaxGap <= l.MaxAge
}

// Rebind changes the verified identity without clearing a same-host hold.
// Evidence from the old boot or generation cannot support recovery.
func (s *State) Rebind(id Identity) bool {
	if !s.enabled() || s.id.Host != id.Host || id.Boot == "" || id.Generation == "" || id == s.id {
		return false
	}
	s.id = id
	s.last = Evidence{}
	s.highSince, s.lowSince = time.Time{}, time.Time{}
	return true
}

// Observe accepts only authenticated evidence; the caller verifies provenance.
// Distinct, current incomplete or invalid readings consume their sequence and
// reset both streaks, but never clear a hold. No capture for longer than
// MaxGap also breaks continuity; exactly MaxGap is still contiguous.
// High dwell means either resource is high at every sample (inclusive).
func (s *State) Observe(now time.Time, e Evidence) bool {
	if !s.enabled() || !s.valid() || e.Identity != s.id || e.Sequence <= s.last.Sequence ||
		!e.Captured.After(s.last.Captured) || !fresh(now, e.Captured, s.limits.MaxAge) {
		return false
	}
	if s.last.Captured.IsZero() || e.Captured.Sub(s.last.Captured) > s.limits.MaxGap {
		s.highSince, s.lowSince = time.Time{}, time.Time{}
	}
	e.Complete = e.Complete && e.Memory <= 10000 && e.IO <= 10000
	s.last = e
	if !e.Complete {
		s.highSince, s.lowSince = time.Time{}, time.Time{}
		return true
	}
	if e.Memory >= s.limits.MemoryHigh || e.IO >= s.limits.IOHigh {
		if s.highSince.IsZero() {
			s.highSince = e.Captured
		}
		if e.Captured.Sub(s.highSince) >= s.limits.HighDwell {
			s.held = true
		}
	} else {
		s.highSince = time.Time{}
	}
	if e.Memory <= s.limits.MemoryLow && e.IO <= s.limits.IOLow {
		if s.lowSince.IsZero() {
			s.lowSince = e.Captured
		}
	} else {
		s.lowSince = time.Time{}
	}
	return true
}

// View never clears a hold, even if evidence is unavailable.
func (s State) View(now time.Time) Decision {
	if !s.enabled() {
		return Disabled
	}
	current := s.valid() && s.last.Complete && fresh(now, s.last.Captured, s.limits.MaxAge)
	if s.held {
		// Missing the next expected sample breaks recovery continuity even
		// while the last observation is within its general freshness lease.
		if current && now.Sub(s.last.Captured) <= s.limits.MaxGap && !s.lowSince.IsZero() &&
			s.last.Captured.Sub(s.lowSince) >= s.limits.HealthyDwell {
			return RecoveryReady
		}
		return Held
	}
	if !current {
		return Unobserved
	}
	return Open
}

// Recover requires a caller-authorized action bound to the latest evidence.
// This pure function cannot authenticate or journal the operator action.
func (s *State) Recover(now time.Time, id Identity, sequence uint64) bool {
	if id != s.id || sequence != s.last.Sequence || s.View(now) != RecoveryReady {
		return false
	}
	s.held = false
	return true
}

func fresh(now, captured time.Time, maxAge time.Duration) bool {
	return !captured.IsZero() && !captured.After(now) && now.Sub(captured) < maxAge
}
