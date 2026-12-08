//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

type GuardedDirProviderOriginal struct {
	Handle         string
	Authority      StockProviderAuthority
	Request        Request
	Original       nativeidentity.DirIncarnation
	Architecture   string
	Release        *Release
	DeleteRecorded bool
}

// ReadGuardedDirProviderOriginal resolves only the canonical CREATE command
// or the published opaque handle, under the same exact activated provider.
func (s *SQLiteStore) ReadGuardedDirProviderOriginal(ctx context.Context, authority StockProviderAuthority,
	handle string, subject *Tier1GatewayCreateIdentity) (GuardedDirProviderOriginal, error) {
	var out GuardedDirProviderOriginal
	if !s.ActiveTier1WriterBound() || ctx == nil || subject != nil && (handle != "" || subject.Authority != authority || subject.digest() == "") {
		return out, ErrGuardedDirLifecycle
	}
	if subject == nil {
		if _, err := stockhandle.Parse(handle); err != nil {
			return out, ErrGuardedDirLifecycle
		}
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil {
			return err
		}
		var handles bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='guarded_dir_provider_handles' AND type='table')").Scan(&handles); err != nil {
			return err
		}
		key := ""
		if subject != nil {
			key = evidenceDigest([]byte(authority.Controller + "\x00" + authority.PoolID + "\x00" + subject.RunnerName))
		} else if !handles {
			return ErrGuardedDirLifecycle
		} else if err := tx.QueryRow("SELECT request_key FROM guarded_dir_provider_handles WHERE handle=?", handle).Scan(&key); err != nil {
			return ErrGuardedDirLifecycle
		}
		out, err = readDirProviderOriginal(tx, act, authority, key, handles)
		if err != nil || handle != "" && out.Handle != handle {
			return ErrGuardedDirLifecycle
		}
		if subject != nil {
			stock, err := readDirStockOrigin(tx, key, out.Original.PreStart.Allocation)
			if err != nil || stock.CommandDigest != subject.StockCommandDigest || stock.Runner.Name != subject.RunnerName {
				return ErrGuardedDirLifecycle
			}
		}
		return nil
	})
	if err != nil {
		return GuardedDirProviderOriginal{}, err
	}
	return out, nil
}

func readDirProviderOriginal(tx *sql.Tx, act Tier1ActivationRecord, authority StockProviderAuthority,
	key string, handles bool) (GuardedDirProviderOriginal, error) {
	var original nativeidentity.DirIncarnation
	if readDirEvent(tx, key, "started", &original) != nil || !original.Valid() || !original.PreStart.Allocation.Staged() {
		return GuardedDirProviderOriginal{}, ErrGuardedDirLifecycle
	}
	a := original.PreStart.Allocation
	if !slices.ContainsFunc(act.Spec.Scopes, func(sc Tier1ScopePin) bool {
		return sc.Authority == authority && sc.PoolID == a.GARMPoolID && sc.RepositoryID == a.RepositoryID &&
			sc.GroupID == a.GroupID && sc.Host == a.Host && sc.StorageBackend == nativeidentity.DirStorageBackend
	}) {
		return GuardedDirProviderOriginal{}, ErrGuardedDirLifecycle
	}
	origin, err := readDirStockOrigin(tx, key, a)
	if err != nil || origin.Authority != authority || origin.Runner.Name != original.PreStart.NativeName {
		return GuardedDirProviderOriginal{}, ErrGuardedDirLifecycle
	}
	plan, err := executionPlanRecord(tx, key)
	if err != nil || plan.Request.Host != a.Host || plan.Request.Pool != a.GARMPoolID {
		return GuardedDirProviderOriginal{}, ErrGuardedDirLifecycle
	}
	out := GuardedDirProviderOriginal{Original: original, Authority: authority, Request: plan.Request, Architecture: plan.Execution.Arch}
	if handles {
		var sha string
		err := tx.QueryRow("SELECT handle,original_sha FROM guarded_dir_provider_handles WHERE request_key=?", key).Scan(&out.Handle, &sha)
		if !errors.Is(err, sql.ErrNoRows) {
			_, parseErr := stockhandle.Parse(out.Handle)
			if err != nil || parseErr != nil || sha != original.Digest() {
				return GuardedDirProviderOriginal{}, ErrGuardedDirLifecycle
			}
		}
	}
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_identity_events WHERE request_key=? AND event='delete')", key).Scan(&out.DeleteRecorded); err != nil {
		return GuardedDirProviderOriginal{}, err
	}
	if release, err := releaseRecord(tx, key); err == nil {
		var retained dirReleaseRecord
		var audit int
		if !out.DeleteRecorded || release.Request != plan.Request ||
			readDirEvent(tx, key, "release", &retained) != nil || retained.Original != original ||
			retained.Request != plan.Request || tx.QueryRow("SELECT count(*) FROM audit WHERE kind=? AND request_key=?", dirReleaseAudit, key).
			Scan(&audit) != nil || audit != 1 {
			return GuardedDirProviderOriginal{}, ErrGuardedDirLifecycle
		}
		raw, err := json.Marshal(retained)
		if err != nil || evidenceDigest(raw) != release.AbsenceDigest {
			return GuardedDirProviderOriginal{}, ErrGuardedDirLifecycle
		}
		out.Release = &release
	} else if !errors.Is(err, sql.ErrNoRows) {
		return GuardedDirProviderOriginal{}, err
	}
	return out, nil
}

// ListGuardedDirProviderHandles returns the scoped set of unreleased
// originals. An unresolved charged CREATE makes the list incomplete.
func (s *SQLiteStore) ListGuardedDirProviderHandles(ctx context.Context, authority StockProviderAuthority) ([]string, error) {
	handles := []string{}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || !slices.ContainsFunc(act.Spec.Scopes, func(sc Tier1ScopePin) bool {
			return sc.Authority == authority && sc.StorageBackend == nativeidentity.DirStorageBackend
		}) {
			return ErrGuardedDirLifecycle
		}
		var charged, published bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='guarded_dir_charges'),
 EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='guarded_dir_provider_handles')`).Scan(&charged, &published); err != nil || !charged {
			return err
		}
		rows, err := tx.Query(`SELECT c.request_key FROM guarded_dir_charges c JOIN reservations r ON r.request_key=c.request_key
 WHERE r.pool=? AND NOT EXISTS(SELECT 1 FROM releases l WHERE l.request_key=c.request_key)
 ORDER BY c.request_key LIMIT 10001`, authority.PoolID)
		if err != nil {
			return err
		}
		defer rows.Close()
		keys := []string{}
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				return err
			}
			keys = append(keys, key)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(keys) > 10000 {
			return ErrGuardedDirLifecycle
		}
		for _, key := range keys {
			original, err := readDirProviderOriginal(tx, act, authority, key, published)
			if err != nil || original.Handle == "" {
				return ErrGuardedDirLifecycle
			}
			handles = append(handles, original.Handle)
		}
		return nil
	})
	return handles, err
}
