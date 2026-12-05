package pressurehold

import (
	"math"
	"slices"
)

type CheckpointPhase uint8

const (
	CheckpointDisabled CheckpointPhase = iota + 1
	CheckpointReadOnly
	CheckpointRestoring
)

// CheckpointState is an immutable transition value, not a persistence service.
// The external store must commit transitions with CAS on the entire previous
// state. It must keep authority identity and generation outside rollback of the
// hold database. All out-of-band restore paths must obey the same interlock.
type CheckpointState struct {
	checkpoint EnrollmentCheckpoint
	phase      CheckpointPhase
}

func NewDisabledCheckpoint(authority [32]byte, roster []RosterHost) (CheckpointState, error) {
	c, err := canonicalCheckpoint(EnrollmentCheckpoint{authority, 1, roster})
	if err != nil {
		return CheckpointState{}, err
	}
	return CheckpointState{c, CheckpointDisabled}, nil
}

// Inspect returns a defensive copy for persistence and diagnostics, not a
// usable read checkpoint. ReadCheckpoint enforces the state gate.
func (s CheckpointState) Inspect() (EnrollmentCheckpoint, CheckpointPhase) {
	c := s.checkpoint
	c.Roster = slices.Clone(c.Roster)
	return c, s.phase
}

func (s CheckpointState) ReadCheckpoint() (EnrollmentCheckpoint, error) {
	if s.phase != CheckpointReadOnly {
		return EnrollmentCheckpoint{}, ErrUninitialized
	}
	c, _ := s.Inspect()
	return c, nil
}

func (s CheckpointState) advance(phase CheckpointPhase, roster []RosterHost) (CheckpointState, error) {
	if s.checkpoint.Generation == 0 || s.checkpoint.Generation == math.MaxUint64 {
		return CheckpointState{}, ErrInvalid
	}
	c, err := canonicalCheckpoint(EnrollmentCheckpoint{s.checkpoint.Authority, s.checkpoint.Generation + 1, roster})
	if err != nil {
		return CheckpointState{}, err
	}
	return CheckpointState{c, phase}, nil
}

// EnableReadOnly requires the caller to have qualified the initial local hold
// state independently; it does not prove qualification or authorize placement.
func (s CheckpointState) EnableReadOnly() (CheckpointState, error) {
	if s.phase != CheckpointDisabled {
		return CheckpointState{}, ErrInvalid
	}
	return s.advance(CheckpointReadOnly, s.checkpoint.Roster)
}

func (s CheckpointState) ReplaceRoster(roster []RosterHost) (CheckpointState, error) {
	if s.phase != CheckpointReadOnly && s.phase != CheckpointDisabled {
		return CheckpointState{}, ErrInvalid
	}
	return s.advance(s.phase, roster)
}

// BeginRestore must be durably committed before any hold DB restore starts.
func (s CheckpointState) BeginRestore() (CheckpointState, error) {
	if s.phase != CheckpointReadOnly && s.phase != CheckpointDisabled {
		return CheckpointState{}, ErrInvalid
	}
	return s.advance(CheckpointRestoring, s.checkpoint.Roster)
}

// ReconciledHoldEvidence is an assertion supplied only by the future
// independently authenticated reconciliation path. The state machine checks
// binding, not authenticity or correctness of the underlying restored holds.
type ReconciledHoldEvidence struct {
	RestoringCheckpoint EnrollmentCheckpoint
	VerifiedDigest      [32]byte
}

// FinishRestore always returns to disabled. Explicit read-only enablement is
// separate. There is no path from restoring directly to readable.
func (s CheckpointState) FinishRestore(e ReconciledHoldEvidence) (CheckpointState, error) {
	c, err := canonicalCheckpoint(e.RestoringCheckpoint)
	if err != nil || s.phase != CheckpointRestoring || e.VerifiedDigest == ([32]byte{}) ||
		c.Authority != s.checkpoint.Authority || c.Generation != s.checkpoint.Generation ||
		!slices.Equal(c.Roster, s.checkpoint.Roster) {
		return CheckpointState{}, ErrInvalid
	}
	return s.advance(CheckpointDisabled, s.checkpoint.Roster)
}
