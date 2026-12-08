package pressurehold

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"
)

// EnrollmentCheckpoint is one authenticated, immutable view of the complete
// opted-in roster. Generation is nonzero, strictly increasing and never reused
// across enrollment or restore changes within Authority's durable namespace.
type EnrollmentCheckpoint struct {
	Authority  [32]byte
	Generation uint64
	Roster     []RosterHost
}

// EnrollmentAuthority must be independent of the restorable SQLite database.
// Current must perform a fresh linearizable read and fail throughout restore,
// authority uncertainty, and until restored hold state is independently reconciled.
// It must never return a checkpoint backed by caller input or a local clock.
// No production implementation is provided.
type EnrollmentAuthority interface {
	Current(context.Context) (EnrollmentCheckpoint, error)
}

func canonicalCheckpoint(c EnrollmentCheckpoint) (EnrollmentCheckpoint, error) {
	if c.Authority == ([32]byte{}) || c.Generation == 0 || len(c.Roster) == 0 || len(c.Roster) > maxSnapshotHosts {
		return EnrollmentCheckpoint{}, ErrInvalid
	}
	c.Roster = slices.Clone(c.Roster)
	slices.SortFunc(c.Roster, func(a, b RosterHost) int { return strings.Compare(a.Host, b.Host) })
	for i, h := range c.Roster {
		if !hostID.MatchString(h.Host) || !digest.MatchString(h.BindingDigest) || (i > 0 && c.Roster[i-1].Host == h.Host) {
			return EnrollmentCheckpoint{}, ErrInvalid
		}
	}
	return c, nil
}

// AdvisoryCheckpoint returns a cache comparison token, never placement authority.
func (s *Store) AdvisoryCheckpoint(ctx context.Context, a EnrollmentAuthority) ([32]byte, error) {
	snapshot, err := s.AdvisorySnapshot(ctx, a)
	return snapshot.Token, err
}

// AdvisorySnapshot brackets the local rows and returns the exact rows covered
// by the composite cache token. The caller owns the returned host slice.
func (s *Store) AdvisorySnapshot(ctx context.Context, a EnrollmentAuthority) (Snapshot, error) {
	if s == nil || s.db == nil || a == nil || ctx == nil {
		return Snapshot{}, ErrInvalid
	}
	return advisorySnapshot(ctx, a, s.Snapshot)
}

func advisoryCheckpoint(ctx context.Context, a EnrollmentAuthority, snapshot func(context.Context, []RosterHost) (Snapshot, error)) ([32]byte, error) {
	v, err := advisorySnapshot(ctx, a, snapshot)
	return v.Token, err
}

func advisorySnapshot(ctx context.Context, a EnrollmentAuthority, snapshot func(context.Context, []RosterHost) (Snapshot, error)) (Snapshot, error) {
	var zero [32]byte
	read := func() (EnrollmentCheckpoint, error) {
		if err := ctx.Err(); err != nil {
			return EnrollmentCheckpoint{}, err
		}
		c, err := a.Current(ctx)
		if err != nil {
			return EnrollmentCheckpoint{}, err
		}
		return canonicalCheckpoint(c)
	}
	before, err := read()
	if err != nil {
		return Snapshot{}, err
	}
	local, err := snapshot(ctx, before.Roster)
	if err != nil {
		return Snapshot{}, err
	}
	after, err := read()
	if err != nil {
		return Snapshot{}, err
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if local.Token == zero || before.Authority != after.Authority || before.Generation != after.Generation || !slices.Equal(before.Roster, after.Roster) {
		return Snapshot{}, ErrInvalid
	}
	bytes := append([]byte("pressurehold/advisory-enrollment/v1\x00"), before.Authority[:]...)
	bytes = binary.BigEndian.AppendUint64(bytes, before.Generation)
	return Snapshot{Token: sha256.Sum256(append(bytes, local.Token[:]...)), Hosts: slices.Clone(local.Hosts)}, nil
}
