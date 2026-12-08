//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

const guardedDirProviderHandles = `CREATE TABLE guarded_dir_provider_handles (
 request_key TEXT PRIMARY KEY NOT NULL REFERENCES guarded_dir_charges(request_key),
 handle TEXT NOT NULL UNIQUE,
 original_sha TEXT NOT NULL CHECK(length(original_sha)=64)
) STRICT`

func initGuardedDirProviderHandles(tx *sql.Tx) error {
	schema := [][2]string{
		{"guarded_dir_provider_handles", guardedDirProviderHandles},
		{"dir_provider_handle_no_update", "CREATE TRIGGER dir_provider_handle_no_update BEFORE UPDATE ON guarded_dir_provider_handles BEGIN SELECT RAISE(ABORT,'dir provider handle immutable'); END"},
		{"dir_provider_handle_no_delete", "CREATE TRIGGER dir_provider_handle_no_delete BEFORE DELETE ON guarded_dir_provider_handles BEGIN SELECT RAISE(ABORT,'dir provider handle permanent'); END"},
	}
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name='guarded_dir_provider_handles' AND sql IS NOT NULL").Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		for _, item := range schema {
			if _, err := tx.Exec(item[1]); err != nil {
				return err
			}
		}
	} else if count != len(schema) {
		return ErrGuardedDirLifecycle
	}
	for _, item := range schema {
		var exact string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name=? AND tbl_name='guarded_dir_provider_handles'", item[0]).Scan(&exact) != nil || exact != item[1] {
			return ErrGuardedDirLifecycle
		}
	}
	return nil
}

// PublishGuardedDirProviderStart commits the handle only after the current
// owner has recorded the same exact START. Authority to return a live create
// result comes from the caller's completed owner dispatch.
func (s *SQLiteStore) PublishGuardedDirProviderStart(ctx context.Context, env Tier1WriterEnvelope, pin GuardedDirRoute,
	subject Tier1GatewayCreateIdentity, started nativeidentity.DirIncarnation, epoch nativeidentity.OwnerEpochObservation) (string, int64, error) {
	if env.Role != Tier1RoleGateway || !pin.Valid() || !pin.Allocation.Staged() || !started.Valid() ||
		started.PreStart.Allocation != pin.Allocation || env.OperationID != Tier1GatewayCreateOperationID(subject.Authority, subject.RunnerName) ||
		subject.digest() == "" || started.PreStart.NativeName != subject.RunnerName {
		return "", 0, ErrGuardedDirLifecycle
	}
	env.OperationID = evidenceDigest([]byte("dir-provider-start/v1\x00" + env.OperationID))
	env.RequestDigest = evidenceDigest([]byte(subject.digest() + started.Digest()))
	env.OpKind = "publish_guarded_dir_start"
	out, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if !guardedDirRouteMatches(act, pin, "", &subject.Authority) || guardedDirCheckOwner(tx, s.now(), act, pin, epoch, false) != nil {
			return nil, ErrGuardedDirLifecycle
		}
		r, err := guardedDirCharge(tx, pin, auth.Generation)
		if err != nil {
			return nil, err
		}
		origin, err := readDirStockOrigin(tx, r.Key, pin.Allocation)
		var saved nativeidentity.DirIncarnation
		if err != nil || origin.CommandDigest != subject.StockCommandDigest || origin.Authority != subject.Authority ||
			readDirEvent(tx, r.Key, "started", &saved) != nil || saved != started {
			return nil, ErrGuardedDirLifecycle
		}
		if _, err := releaseRecord(tx, r.Key); !errors.Is(err, sql.ErrNoRows) {
			return nil, ErrGuardedDirLifecycle
		}
		var retiring bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM guarded_dir_identity_events WHERE request_key=? AND event='delete'
 UNION ALL SELECT 1 FROM audit WHERE kind='dir_original_stop_claim_issued' AND request_key=?)`, r.Key, r.Key).Scan(&retiring); err != nil || retiring {
			return nil, ErrGuardedDirLifecycle
		}
		if err := initGuardedDirProviderHandles(tx); err != nil {
			return nil, err
		}
		handle, err := stockhandle.New()
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_provider_handles VALUES(?,?,?)", r.Key, handle.String(), started.Digest()); err != nil {
			return nil, err
		}
		if err := sqliteAudit(tx, "dir_provider_handle_published", r.Key, s.now()); err != nil {
			return nil, err
		}
		return json.Marshal(handle.String())
	})
	if err != nil || replay {
		return "", 0, ErrGuardedDirLifecycle
	}
	var handle string
	if json.Unmarshal(out, &handle) != nil {
		return "", 0, ErrUncertain
	}
	if _, err := stockhandle.Parse(handle); err != nil {
		return "", 0, ErrUncertain
	}
	return handle, seq, nil
}
