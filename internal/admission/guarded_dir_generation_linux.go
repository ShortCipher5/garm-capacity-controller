//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const guardedDirGenerations = `CREATE TABLE guarded_dir_generations (
 scope TEXT NOT NULL CHECK(length(scope)=64),
 serial INTEGER NOT NULL CHECK(serial>0),
 allocation_sha TEXT NOT NULL UNIQUE CHECK(length(allocation_sha)=64),
 payload TEXT NOT NULL,
 payload_sha TEXT NOT NULL CHECK(length(payload_sha)=64),
 PRIMARY KEY(scope,serial)
) STRICT`

func dirGenerationSchema(tx *sql.Tx, create bool) (bool, error) {
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name='guarded_dir_generations' AND sql IS NOT NULL").Scan(&count); err != nil {
		return false, err
	}
	schema := [3][2]string{
		{"guarded_dir_generations", guardedDirGenerations},
		{"dir_generations_no_update", "CREATE TRIGGER dir_generations_no_update BEFORE UPDATE ON guarded_dir_generations BEGIN SELECT RAISE(ABORT,'dir generation immutable'); END"},
		{"dir_generations_no_delete", "CREATE TRIGGER dir_generations_no_delete BEFORE DELETE ON guarded_dir_generations BEGIN SELECT RAISE(ABORT,'dir generation permanent'); END"},
	}
	if count == 0 {
		if !create {
			return false, nil
		}
		for _, row := range schema {
			if _, err := tx.Exec(row[1]); err != nil {
				return false, err
			}
		}
	} else if count != len(schema) {
		return false, ErrGuardedDirLifecycle
	}
	for _, row := range schema {
		var exact string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name=? AND tbl_name='guarded_dir_generations'", row[0]).Scan(&exact) != nil ||
			exact != row[1] {
			return false, ErrGuardedDirLifecycle
		}
	}
	return true, nil
}

func dirGenerationScope(a nativeidentity.DirAllocation) string {
	raw, _ := json.Marshal([5]string{a.Controller, a.RepositoryID, a.GroupID, a.GARMPoolID, a.Host})
	return evidenceDigest(raw)
}

func readDirGeneration(row *sql.Row) (GuardedDirRoute, int64, error) {
	var pin GuardedDirRoute
	var serial int64
	var raw, digest, allocation string
	if err := row.Scan(&serial, &allocation, &raw, &digest); err != nil {
		return pin, 0, err
	}
	if json.Unmarshal([]byte(raw), &pin) != nil || !pin.Valid() || pin.Allocation.Digest() != allocation ||
		evidenceDigest([]byte(raw)) != digest || serial <= 0 {
		return GuardedDirRoute{}, 0, ErrGuardedDirLifecycle
	}
	canonical, err := json.Marshal(pin)
	if err != nil || string(canonical) != raw {
		return GuardedDirRoute{}, 0, ErrGuardedDirLifecycle
	}
	return pin, serial, nil
}

func latestDirGeneration(tx *sql.Tx, a nativeidentity.DirAllocation) (GuardedDirRoute, int64, error) {
	return readDirGeneration(tx.QueryRow("SELECT serial,allocation_sha,payload,payload_sha FROM guarded_dir_generations WHERE scope=? ORDER BY serial DESC LIMIT 1", dirGenerationScope(a)))
}

func exactDirGeneration(tx *sql.Tx, pin GuardedDirRoute) (bool, error) {
	stored, _, err := readDirGeneration(tx.QueryRow("SELECT serial,allocation_sha,payload,payload_sha FROM guarded_dir_generations WHERE scope=? AND allocation_sha=?",
		dirGenerationScope(pin.Allocation), pin.Allocation.Digest()))
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && stored == pin, err
}

func dirGenerationOwnerMatches(tx *sql.Tx, now time.Time, act Tier1ActivationRecord, pin GuardedDirRoute, observation nativeidentity.OwnerEpochObservation) bool {
	owner, ok := pin.ActivatedOwner(act)
	return ok && pin.MatchesOwnerEpoch(observation) && activeGrantOwnerFresh(tx, now, observation) &&
		observation.Record().OwnerClientLeaf == owner.OwnerClientLeaf && observation.Record().OwnerServerLeaf == owner.OwnerServerLeaf
}

// EnrollGuardedDirGeneration is called only from the protected writer
// enrollment loader. The authenticated successor is a new daemon and mount.
// Previous entries and accounting stay immutable. A prior digest is a
// compare-and-swap fence and cannot be inferred from a matching runner name.
func (s *SQLiteStore) EnrollGuardedDirGeneration(ctx context.Context, pin GuardedDirRoute, observation nativeidentity.OwnerEpochObservation) error {
	if !s.ActiveTier1WriterBound() || ctx == nil || !pin.Valid() || !pin.Allocation.Staged() {
		return ErrGuardedDirLifecycle
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || !dirGenerationOwnerMatches(tx, s.now(), act, pin, observation) {
			return ErrGuardedDirLifecycle
		}
		if _, err := dirGenerationSchema(tx, true); err != nil {
			return err
		}
		exact, err := exactDirGeneration(tx, pin)
		if err != nil {
			return err
		}
		previous, serial, err := latestDirGeneration(tx, pin.Allocation)
		if exact {
			if err != nil || previous != pin {
				return ErrGuardedDirLifecycle
			}
			return nil
		}
		if errors.Is(err, sql.ErrNoRows) {
			if pin.PreviousAllocationSHA != "" {
				return ErrGuardedDirLifecycle
			}
			base, ok := pin.ActivatedOwner(act)
			if !ok || activeGrantOwnerCurrent(tx, s.now(), base, observation, nil) != nil {
				return ErrGuardedDirLifecycle
			}
		} else {
			a, b := pin.Allocation, previous.Allocation
			if err != nil || pin.PreviousAllocationSHA != b.Digest() || a.DomainID == b.DomainID || a.NativeServerKey == b.NativeServerKey ||
				a.OwnerIncarnation == b.OwnerIncarnation || a.OwnerScopeSHA256 == b.OwnerScopeSHA256 || a.FilesystemUUID == b.FilesystemUUID ||
				a.ID == b.ID || a.BootID == b.BootID && (a.SourceDirectory.MountID == b.SourceDirectory.MountID ||
				(a.BackingFile.Inode == b.BackingFile.Inode && a.BackingFile.DeviceMajor == b.BackingFile.DeviceMajor &&
					a.BackingFile.DeviceMinor == b.BackingFile.DeviceMinor)) {
				return ErrGuardedDirLifecycle
			}
		}
		raw, err := json.Marshal(pin)
		if err != nil {
			return err
		}
		a := pin.Allocation
		if _, err := tx.Exec("INSERT INTO guarded_dir_generations VALUES(?,?,?,?,?)", dirGenerationScope(a), serial+1, a.Digest(), string(raw), evidenceDigest(raw)); err != nil {
			return err
		}
		return sqliteAudit(tx, "dir_owner_generation_enrolled", a.Digest(), s.now())
	})
}

// VerifyRetainedGuardedDirGeneration permits attaching historical readback
// configuration without dialing or promoting the original owner.
func (s *SQLiteStore) VerifyRetainedGuardedDirGeneration(ctx context.Context, pin GuardedDirRoute) error {
	if !s.ActiveTier1WriterBound() || ctx == nil || !pin.Valid() || !pin.Allocation.Staged() {
		return ErrGuardedDirLifecycle
	}
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || !guardedDirRouteMatches(act, pin, "", nil) {
			return ErrGuardedDirLifecycle
		}
		ok, err := dirGenerationSchema(tx, false)
		if err != nil || !ok {
			return ErrGuardedDirLifecycle
		}
		exact, err := exactDirGeneration(tx, pin)
		if err != nil || !exact {
			return ErrGuardedDirLifecycle
		}
		return nil
	})
}

// CheckGuardedDirCurrentGeneration is a read-only candidate filter. The
// admission and phase transactions independently enforce the same fence.
func (s *SQLiteStore) CheckGuardedDirCurrentGeneration(ctx context.Context, pin GuardedDirRoute) error {
	if !s.ActiveTier1WriterBound() || ctx == nil || !pin.Valid() || !pin.Allocation.Staged() {
		return ErrGuardedDirLifecycle
	}
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || !guardedDirRouteMatches(act, pin, "", nil) {
			return ErrGuardedDirLifecycle
		}
		ok, err := dirGenerationSchema(tx, false)
		if err != nil || !ok {
			return ErrGuardedDirLifecycle
		}
		latest, _, err := latestDirGeneration(tx, pin.Allocation)
		if err != nil || latest != pin {
			return ErrGuardedDirLifecycle
		}
		return nil
	})
}
