package pressurehold

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
)

const checkpointRecordLimit = 64 * 1024

// CheckpointRecordBackend owns exactly one provisioned record. Load and CAS
// must be linearizable on the same key, with exact-byte comparison, independent
// durable retention and exclusive writes through this protocol. An ambiguous
// write outcome must be reported as an error; never retry it blindly. A backend
// must bound bytes before reading/allocating them and return caller-owned bytes.
// CAS must compare all bytes and must not mutate or retain either argument.
// No backend is supplied here.
type CheckpointRecordBackend interface {
	Load(ctx context.Context, limit int) ([]byte, error)
	CompareAndSwap(ctx context.Context, old, next []byte) (bool, error)
}

type checkpointRecord struct {
	Version    uint8
	Phase      CheckpointPhase
	Checkpoint EnrollmentCheckpoint
}

func encodeCheckpointRecord(s CheckpointState) ([]byte, error) {
	c, phase := s.Inspect()
	c, err := canonicalCheckpoint(c)
	if err != nil || phase < CheckpointDisabled || phase > CheckpointRestoring ||
		(c.Generation == 1 && phase != CheckpointDisabled) {
		return nil, ErrInvalid
	}
	raw, err := json.Marshal(checkpointRecord{1, phase, c})
	if err != nil || len(raw) > checkpointRecordLimit {
		return nil, ErrInvalid
	}
	return raw, nil
}

func decodeCheckpointRecord(raw []byte, authority [32]byte) (CheckpointState, error) {
	if len(raw) == 0 || len(raw) > checkpointRecordLimit || authority == ([32]byte{}) {
		return CheckpointState{}, ErrInvalid
	}
	var r checkpointRecord
	if err := json.Unmarshal(raw, &r); err != nil || r.Version != 1 || r.Checkpoint.Authority != authority {
		return CheckpointState{}, ErrInvalid
	}
	s := CheckpointState{r.Checkpoint, r.Phase}
	canonical, err := encodeCheckpointRecord(s)
	if err != nil || !bytes.Equal(raw, canonical) {
		return CheckpointState{}, ErrInvalid
	}
	return s, nil
}

// CheckpointRepository is an EnrollmentAuthority only when constructed over
// a qualified independent backend. It cannot detect a rollback by that backend.
type CheckpointRepository struct {
	backend   CheckpointRecordBackend
	authority [32]byte
}

func NewCheckpointRepository(b CheckpointRecordBackend, authority [32]byte) (*CheckpointRepository, error) {
	if b == nil || authority == ([32]byte{}) {
		return nil, ErrInvalid
	}
	return &CheckpointRepository{b, authority}, nil
}

func (r *CheckpointRepository) load(ctx context.Context) ([]byte, CheckpointState, error) {
	if r == nil || r.backend == nil || ctx == nil {
		return nil, CheckpointState{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, CheckpointState{}, err
	}
	raw, err := r.backend.Load(ctx, checkpointRecordLimit)
	if err != nil {
		return nil, CheckpointState{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, CheckpointState{}, err
	}
	if len(raw) > checkpointRecordLimit {
		return nil, CheckpointState{}, ErrInvalid
	}
	raw = bytes.Clone(raw)
	s, err := decodeCheckpointRecord(raw, r.authority)
	return raw, s, err
}

func (r *CheckpointRepository) Current(ctx context.Context) (EnrollmentCheckpoint, error) {
	_, s, err := r.load(ctx)
	if err != nil {
		return EnrollmentCheckpoint{}, err
	}
	return s.ReadCheckpoint()
}

// Mutations apply exactly one predefined transition against the expected
// generation. Callers authorize mutations and reconcile ambiguous commits.
func (r *CheckpointRepository) advance(ctx context.Context, expected uint64, transition func(CheckpointState) (CheckpointState, error)) error {
	if expected == 0 || expected == math.MaxUint64 || transition == nil {
		return ErrInvalid
	}
	raw, state, err := r.load(ctx)
	if err != nil {
		return err
	}
	if state.checkpoint.Generation != expected {
		return ErrConflict
	}
	next, err := transition(state)
	if err != nil {
		return err
	}
	if next.checkpoint.Authority != state.checkpoint.Authority || next.checkpoint.Generation != expected+1 {
		return ErrInvalid
	}
	encoded, err := encodeCheckpointRecord(next)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ok, err := r.backend.CompareAndSwap(ctx, raw, encoded)
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	return nil
}

func (r *CheckpointRepository) EnableReadOnly(ctx context.Context, expected uint64) error {
	return r.advance(ctx, expected, CheckpointState.EnableReadOnly)
}

func (r *CheckpointRepository) ReplaceRoster(ctx context.Context, expected uint64, roster []RosterHost) error {
	return r.advance(ctx, expected, func(s CheckpointState) (CheckpointState, error) {
		return s.ReplaceRoster(roster)
	})
}

func (r *CheckpointRepository) BeginRestore(ctx context.Context, expected uint64) error {
	return r.advance(ctx, expected, CheckpointState.BeginRestore)
}

// FinishRestore requires independently authenticated reconciliation evidence;
// this repository checks its restoring checkpoint binding, not its provenance.
func (r *CheckpointRepository) FinishRestore(ctx context.Context, expected uint64, evidence ReconciledHoldEvidence) error {
	return r.advance(ctx, expected, func(s CheckpointState) (CheckpointState, error) {
		return s.FinishRestore(evidence)
	})
}
