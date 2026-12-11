//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
)

const dirPendingCreateTable = `CREATE TABLE guarded_dir_pending_creates (
 grant_id TEXT PRIMARY KEY NOT NULL REFERENCES guarded_dir_grant_links(grant_id),
 request_key TEXT UNIQUE NOT NULL CHECK(length(request_key)=64),
 stock_source TEXT NOT NULL CHECK(length(stock_source)=64),
 stock_instance TEXT NOT NULL CHECK(length(stock_instance)=36),
 identity_sha TEXT NOT NULL CHECK(length(identity_sha)=64),
 UNIQUE(stock_source, stock_instance)
) STRICT`

func dirPendingCreateSchema(tx *sql.Tx, create bool) (bool, error) {
	schema := [3][2]string{
		{"guarded_dir_pending_creates", dirPendingCreateTable},
		{"dir_pending_create_no_update", "CREATE TRIGGER dir_pending_create_no_update BEFORE UPDATE ON guarded_dir_pending_creates BEGIN SELECT RAISE(ABORT,'dir pending create immutable'); END"},
		{"dir_pending_create_no_delete", "CREATE TRIGGER dir_pending_create_no_delete BEFORE DELETE ON guarded_dir_pending_creates BEGIN SELECT RAISE(ABORT,'dir pending create permanent'); END"},
	}
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name='guarded_dir_pending_creates' AND sql IS NOT NULL").Scan(&count); err != nil {
		return false, err
	}
	if count == 0 {
		if !create {
			return false, nil
		}
		for _, item := range schema {
			if _, err := tx.Exec(item[1]); err != nil {
				return false, err
			}
		}
	} else if count != len(schema) {
		return false, ErrGuardedDirLifecycle
	}
	for _, item := range schema {
		var ddl string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name=? AND tbl_name='guarded_dir_pending_creates'", item[0]).Scan(&ddl) != nil || ddl != item[1] {
			return false, ErrGuardedDirLifecycle
		}
	}
	return true, nil
}

func dirPendingCreateIdentity(env Tier1WriterEnvelope, pin GuardedDirRoute, stock GuardedDirStockOrigin) (string, error) {
	if !nonZeroDigest(env.RequestDigest) || !nonZeroDigest(env.CallerFingerprint) || env.Generation == 0 {
		return "", ErrGuardedDirLifecycle
	}
	raw, err := json.Marshal([]any{env.Generation, env.CallerFingerprint, env.OperationID, env.RequestDigest, pin, stock.registrationIdentity()})
	if err != nil {
		return "", err
	}
	return evidenceDigest(raw), nil
}

// BeginGuardedDirStockRegistration durably dedicates the existing demand grant
// to one authenticated stock command and registration before any one-use call.
// It admits no runner and can be retried only for the same original.
func (s *SQLiteStore) BeginGuardedDirStockRegistration(ctx context.Context, env Tier1WriterEnvelope, request PlacementRequest,
	grantID string, subject Tier1GatewayCreateIdentity, pin GuardedDirRoute, source stockjit.ProtectedBootstrap,
	owner nativeidentity.OwnerEpochObservation, revalidation ...GuardedDirGrantRevalidation) error {
	origin := stockProviderOrigin{Authority: subject.Authority, CommandDigest: subject.StockCommandDigest}
	stock, err := dirStockRegistrationOrigin(request, origin, pin, source)
	if err != nil || !s.ActiveTier1WriterBound() || !pin.Valid() || len(revalidation) > 1 ||
		env.Role != Tier1RoleGateway || env.OperationID != Tier1GatewayCreateOperationID(subject.Authority, subject.RunnerName) ||
		subject.RunnerName != request.Execution.Name || !validStockOrigin(origin, request) || !nonZeroDigest(grantID) {
		return ErrGuardedDirLifecycle
	}
	identity, err := dirPendingCreateIdentity(env, pin, stock)
	if err != nil {
		return err
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil {
			return err
		}
		if auth.GrantsPaused || tier1GatewayCreateAuthorized(act, auth, env, subject) != nil ||
			!guardedDirRouteMatches(act, pin, "", &subject.Authority) || initGuardedDirCatalog(tx) != nil {
			return ErrGuardedDirLifecycle
		}
		now := s.now()
		if err := guardedDirOwnerCurrent(tx, now, act, pin, owner); err != nil {
			return err
		}
		if err := validateDirStockOriginTx(tx, stock, pin, now); err != nil {
			return err
		}
		var allocationSHA string
		if tx.QueryRow("SELECT allocation_sha FROM guarded_dir_grant_links WHERE grant_id=? AND request_key=?",
			grantID, pin.Allocation.RequestKey).Scan(&allocationSHA) != nil || allocationSHA != stock.AllocationSHA {
			return ErrGuardedDirLifecycle
		}
		if _, err := dirPendingCreateSchema(tx, true); err != nil {
			return err
		}
		var previous string
		err = tx.QueryRow("SELECT identity_sha FROM guarded_dir_pending_creates WHERE grant_id=?", grantID).Scan(&previous)
		if err == nil && previous != identity || err != nil && !errors.Is(err, sql.ErrNoRows) {
			return ErrGuardedDirLifecycle
		}
		if previous == "" && len(revalidation) == 0 && pin.Allocation.StorageLayout != nativeidentity.DirCapsuleLayout {
			return ErrGuardedDirLifecycle
		}
		if len(revalidation) == 1 {
			if err := s.revalidateStagedGrant(tx, env, act, auth, origin, request, stock, pin, grantID, revalidation[0]); err != nil {
				return err
			}
		}
		grants, err := sqliteBrokerGrants(tx)
		if err != nil {
			return err
		}
		profiles, err := sqliteBrokerPoolProfiles(tx)
		if err != nil {
			return err
		}
		if err := markSupersededGrants(tx, grants, profiles); err != nil {
			return err
		}
		i := slices.IndexFunc(grants, func(g BrokerGrant) bool { return g.ID == grantID })
		if i < 0 || !grants[i].EvidenceBound || !grants[i].redeemableAt(now, previous != "" || len(revalidation) == 1) ||
			!grantProfileMatches(grants[i].Spec, request, subject.Authority) {
			return ErrBrokerGrant
		}
		if previous != "" {
			return nil
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_pending_creates VALUES(?,?,?,?,?)",
			grantID, stock.RequestKey, stock.StockSource, stock.StockInstance, identity); err != nil {
			return err
		}
		return sqliteAudit(tx, "dir_stock_registration_pending", grantID, now)
	})
}

func pendingDirGrant(tx *sql.Tx, stock GuardedDirStockOrigin, identity string) (string, error) {
	var grantID string
	if tx.QueryRow(`SELECT grant_id FROM guarded_dir_pending_creates
 WHERE request_key=? AND stock_source=? AND stock_instance=? AND identity_sha=?`,
		stock.RequestKey, stock.StockSource, stock.StockInstance, identity).Scan(&grantID) != nil {
		return "", ErrGuardedDirLifecycle
	}
	return grantID, nil
}

// Capsules always require their durable registration. Other staged layouts
// require one once revalidation has dedicated their grant to a stock CREATE.
func requiredPendingDirGrant(tx *sql.Tx, pin GuardedDirRoute, stock *GuardedDirStockOrigin, identity string) (string, error) {
	required := pin.Allocation.StorageLayout == nativeidentity.DirCapsuleLayout
	if !required && stock == nil {
		return "", nil
	}
	installed, err := dirPendingCreateSchema(tx, false)
	if err != nil {
		return "", err
	}
	if !installed {
		if required {
			return "", ErrGuardedDirLifecycle
		}
		return "", nil
	}
	if !required {
		err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM guarded_dir_pending_creates p
 JOIN guarded_dir_grant_links l USING(grant_id) WHERE l.request_key=? OR p.request_key=?)`, pin.Allocation.RequestKey, stock.RequestKey).Scan(&required)
		if err != nil || !required {
			return "", err
		}
	}
	if stock == nil || identity == "" {
		return "", ErrGuardedDirLifecycle
	}
	return pendingDirGrant(tx, *stock, identity)
}

func guardedDirGrantPending(tx *sql.Tx, grantID string) (bool, error) {
	installed, err := dirPendingCreateSchema(tx, false)
	if err != nil || !installed {
		return false, err
	}
	var pending bool
	err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM guarded_dir_pending_creates WHERE grant_id=?)", grantID).Scan(&pending)
	return pending, err
}

func markPendingDirGrants(tx *sql.Tx, grants []BrokerGrant) error {
	installed, err := dirPendingCreateSchema(tx, false)
	if err != nil || !installed {
		return err
	}
	rows, err := tx.Query(`SELECT p.grant_id,p.request_key FROM guarded_dir_pending_creates p
 JOIN broker_grants g ON g.grant_id=p.grant_id WHERE g.state='unused'`)
	if err != nil {
		return err
	}
	defer rows.Close()
	pending := make(map[string]string)
	for rows.Next() {
		var id, requestKey string
		if err := rows.Scan(&id, &requestKey); err != nil {
			return err
		}
		pending[id] = requestKey
	}
	for i := range grants {
		grants[i].PendingDirRequestKey, grants[i].PendingDirCreate = pending[grants[i].ID]
	}
	return rows.Err()
}
