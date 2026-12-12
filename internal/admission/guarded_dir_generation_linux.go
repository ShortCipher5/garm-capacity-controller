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

func readDirGeneration(row interface{ Scan(...any) error }) (GuardedDirRoute, int64, error) {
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

// A shared physical site has one backing directory, but each live pool must
// own independent native and storage identities. Mount IDs and disk sequences
// are scoped to the commissioned boot. A second bind of the same inode does
// not make a different backing file.
func independentDirAllocations(a, b nativeidentity.DirAllocation) bool {
	sameDevice := func(x, y nativeidentity.DirMount) bool {
		return x.DeviceMajor == y.DeviceMajor && x.DeviceMinor == y.DeviceMinor
	}
	if a.Host != b.Host || a.BootID != b.BootID || a.GARMPoolID == b.GARMPoolID ||
		a.ID == b.ID || a.RequestKey == b.RequestKey || a.DomainID == b.DomainID ||
		a.NativeServerKey == b.NativeServerKey || a.OwnerIncarnation == b.OwnerIncarnation ||
		a.OwnerScopeSHA256 == b.OwnerScopeSHA256 || a.FilesystemUUID == b.FilesystemUUID ||
		a.LoopIndex == b.LoopIndex || a.DiskSequence == b.DiskSequence ||
		a.SourceDirectory.MountID == b.SourceDirectory.MountID || sameDevice(a.SourceDirectory, b.SourceDirectory) ||
		!sameDevice(a.BackingDirectory, b.BackingDirectory) || a.BackingDirectory.Inode != b.BackingDirectory.Inode ||
		sameDevice(a.BackingFile, b.BackingFile) && a.BackingFile.Inode == b.BackingFile.Inode {
		return false
	}
	x, y := a.DeviceMapper, b.DeviceMapper
	return !x.Present() || !y.Present() || x.Name != y.Name && x.UUID != y.UUID && x.DiskSequence != y.DiskSequence
}

// Check the reservation and every already attached live sibling while holding
// the same writer transaction as the generation append. A merely reserved
// sibling will run the reciprocal check when its own physical identity arrives.
func checkConcurrentDirGeneration(tx *sql.Tx, spec Tier1ActivationSpec, a nativeidentity.DirAllocation, generation uint64, peer string, previous GuardedDirRoute, serial int64) error {
	if generation == 0 || serial < 0 || !nonZeroDigest(peer) {
		return ErrGuardedDirLifecycle
	}
	row, err := scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE request_key=?", a.RequestKey))
	if err != nil || !row.Valid() || !row.matchesConcurrentIdentity(false) || row.State != "reserved" || row.Generation != generation ||
		row.Host != a.Host || row.GroupID != a.GroupID || row.Controller != a.Controller ||
		row.Pool != a.GARMPoolID || row.Epoch != uint64(serial)+1 {
		return ErrGuardedDirLifecycle
	}
	b, commissioned := spec.CommissionedBirthScope(a.GARMPoolID)
	if !commissioned || b.Scope.Host != a.Host || b.Scope.Controller != a.Controller || b.Scope.GroupID != a.GroupID ||
		b.Scope.RepositoryID != a.RepositoryID || b.Scope.RepositoryNumericID != row.RepositoryNumericID ||
		b.BootID != a.BootID || b.BirthClientLeaf != peer {
		return ErrGuardedDirLifecycle
	}
	var disk int64
	if err := tx.QueryRow("SELECT disk FROM guarded_dir_lane_resources WHERE lane_id=?", row.LaneID).Scan(&disk); err != nil ||
		!DiskChargeCoversBacking(disk, a.AllocatedBytes) {
		return ErrGuardedDirLifecycle
	}
	if serial > 0 {
		var released bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM guarded_dir_lane_reservations
			WHERE request_key=? AND host=? AND pool=? AND epoch=? AND state='released')`,
			previous.Allocation.RequestKey, a.Host, a.GARMPoolID, serial).Scan(&released); err != nil || !released {
			return ErrGuardedDirLifecycle
		}
	}
	rows, err := tx.Query(`SELECT g.serial,g.allocation_sha,g.payload,g.payload_sha
		FROM guarded_dir_generations g JOIN guarded_dir_lane_reservations r
		ON json_extract(g.payload,'$.allocation.request_key')=r.request_key
		WHERE r.host=? AND r.state IN ('reserved','consumed')`, a.Host)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		sibling, _, err := readDirGeneration(rows)
		if err != nil || !independentDirAllocations(a, sibling.Allocation) {
			return ErrGuardedDirLifecycle
		}
	}
	return rows.Err()
}

// EnrollGuardedDirGeneration is called only from the protected writer
// enrollment loader. The authenticated successor is a new daemon and mount.
// Previous entries and accounting stay immutable. A prior digest is a
// compare-and-swap fence and cannot be inferred from a matching runner name.
func (s *SQLiteStore) EnrollGuardedDirGeneration(ctx context.Context, pin GuardedDirRoute, observation nativeidentity.OwnerEpochObservation) error {
	return s.enrollGuardedDirGeneration(ctx, pin, observation, 0, "")
}

// EnrollReservedDirGeneration validates the lane reservation and caller in the same
// writer transaction that commits its immutable allocation generation.
func (s *SQLiteStore) EnrollReservedDirGeneration(ctx context.Context, pin GuardedDirRoute, observation nativeidentity.OwnerEpochObservation, generation uint64, peer string) error {
	if generation == 0 || !nonZeroDigest(peer) {
		return ErrGuardedDirLifecycle
	}
	return s.enrollGuardedDirGeneration(ctx, pin, observation, generation, peer)
}

func (s *SQLiteStore) enrollGuardedDirGeneration(ctx context.Context, pin GuardedDirRoute, observation nativeidentity.OwnerEpochObservation, generation uint64, peer string) error {
	if !s.ActiveTier1WriterBound() || ctx == nil || !pin.Valid() || !pin.Allocation.Staged() {
		return ErrGuardedDirLifecycle
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || !dirGenerationOwnerMatches(tx, s.now(), act, pin, observation) {
			return ErrGuardedDirLifecycle
		}
		if generation != 0 {
			a := pin.Allocation
			row, err := scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE request_key=?", a.RequestKey))
			if err != nil || row.Controller != a.Controller || row.Host != a.Host || row.Pool != a.GARMPoolID || row.GroupID != a.GroupID ||
				auth.Generation != generation || row.Generation != generation || !act.Spec.AuthorizesLanePeer(a.Host, a.GARMPoolID, peer) ||
				(row.State != "reserved" && row.State != "consumed") {
				return ErrGuardedDirLifecycle
			}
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
		// A static enrollment may recover the exact current record above,
		// but cannot create a generation in a concurrently provisioned fleet.
		if act.Spec.ConcurrentDirPools {
			if checkErr := checkConcurrentDirGeneration(tx, act.Spec, pin.Allocation, generation, peer, previous, serial); checkErr != nil {
				return checkErr
			}
		}
		if errors.Is(err, sql.ErrNoRows) {
			for _, b := range act.Spec.BirthScopes {
				if b.Scope.PoolID != pin.Allocation.GARMPoolID {
					continue
				}
				record, promoted, err := loadBirthPromotion(tx, b)
				raw, marshalErr := json.Marshal(pin)
				if err != nil || !promoted || marshalErr != nil || record.Allocation != pin.Allocation.Digest() || record.Route != evidenceDigest(raw) || b.Scope.RequestKey != pin.Allocation.ID {
					return ErrGuardedDirLifecycle
				}
			}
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

// LiveDirLaneRoutes reads the previously enrolled routes needed to recover unfinished
// placements after a writer restart. A reservation before attachment has no route yet.
func (s *SQLiteStore) LiveDirLaneRoutes(ctx context.Context, host string) ([]GuardedDirRoute, error) {
	var routes []GuardedDirRoute
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		exists, err := dirLaneTableExists(tx)
		if err != nil || !exists {
			return err
		}
		exists, err = dirGenerationSchema(tx, false)
		if err != nil || !exists {
			return err
		}
		rows, err := tx.Query("SELECT g.serial,g.allocation_sha,g.payload,g.payload_sha FROM guarded_dir_generations g JOIN guarded_dir_lane_reservations r ON json_extract(g.payload,'$.allocation.request_key')=r.request_key WHERE r.host=? AND r.state IN ('reserved','consumed')", host)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			pin, _, err := readDirGeneration(rows)
			if err != nil {
				return err
			}
			routes = append(routes, pin)
		}
		return rows.Err()
	})
	return routes, err
}
